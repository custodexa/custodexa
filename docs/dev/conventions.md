# 開發慣例：架構不變式、安全紅線與程式碼慣例

> 本文記載「改動前必須知道、但看程式碼不會馬上發現」的不變式與慣例。
> 行為規格的權威來源是 `openspec/specs/`；本文是它的導讀與陷阱清單，兩者衝突時以 specs 為準。
> 測試與驗證紀律見 `docs/dev/testing.md`；後端模組邊界與其誠實界定見 `docs/dev/architecture.md`；
> 工作流與提交規範見 `CONTRIBUTING.md`。

## 1. 失敗路徑的兩條對立原則

新增任何失敗處理分支前，先用這兩條定位該 fail-close 還是 best-effort：

- **可用性鐵則：系統絕對不能起不來。** 例如 KEK 切換的收尾不 fail-close——
  這是堡壘機，起不來的代價高於殘留不一致；正解是 best-effort 重試＋明確狀態欄位，
  而不是拒絕啟動。
- **稽核鐵則：完全沒有稽核軌跡時 fail-close，且 admin 不豁免。** 例如 session 記錄
  INSERT 失敗必須關閉連線＋拒絕升級＋告警（能走到該步代表 DB 讀取正常，屬部分故障）。
  與錄影失敗的差別在「殘留稽核程度」：錄影失敗仍留有 session＋指令稽核，故可討論例外；
  session 記錄失敗則全無軌跡，無例外。

判斷新失敗路徑時問兩個問題：「失敗後還剩多少稽核軌跡」、
「fail-close 會不會讓整台機器不可用」。

## 2. 連線收口（安全紅線）

**前端零接觸明文憑證**：資產憑證只存在後端，前端經一次性 connect token 建線。

- **停用資產必須三位一體硬擋**：token 簽發點、SFTP 入口、所有 token 兌換點都要重查
  資產狀態，缺一即旁路。此設計為定案，不留 backlog、不加 admin 豁免、不得移除。
- **connect token 兌換點必須重跑權限與政策現查**（與簽發點對稱）：否則撤權後的
  殘餘窗口等於 token TTL。
- **admin 特權判定必須查 DB 現值，而非 JWT 快照**：否則被降權的 admin 反而享有
  更長殘窗（特權倒置）。
- **connect token 快照 SHALL NOT 攜帶角色**：`pkg/gatewayapi` 的 `ConnectGrant`
  刻意逐欄複製而不嵌入 `ConnectSubject`，避免 `ClaimedRole` 被帶進 token；
  現況以型別層＋守衛欄位白名單（`gwExactFieldSets`，欄位集合精確相等）雙重約束，
  **是守衛強制而非編譯器強制**——擋的是順手加欄的意外，不是有意繞過。

## 3. WS 入口與 middleware 是兩套認證面

HTTP middleware 之外，各 WebSocket 入口（`/ssh` sshproxy、`/connect` proxy、k8sproxy）
各自有**手動** authenticate。因此：

> 凡新增 scope、gate 或使用者狀態檢查，middleware 與**所有 WS 入口
> ＋connect token 的簽發端與消費端**都要一起補。只改 middleware 會留下完整旁路。

同族事實：

- **auditor 權限是顯式獨立定義**（`backend/internal/modules/authz/builtin_templates.go:34-39`
  的稽核員範本，在 `TemplatePermissions` 內逐一列出權限），**不從一般使用者清單繼承**——
  否則從 user 移除 audit/alert view 會連帶架空 auditor。
- **TOTP 防重放**＝記錄已消耗的 time-step 索引（⌊unix/30⌋）並拒絕 step ≤ last。
  「同窗拒絕」不夠：允許 skew=1 時同時有 3 個有效 step。
- **WS 路由漏掛 AuthMiddleware 不會有任何編譯或測試訊號**——handler 內
  `GetAuthContext(c)` 只會恆回零值。新增 WS 路由時**必須確認 authContext 真的被設進 context**，
  且至少一支測試從真實入口走完（見 `docs/dev/testing.md` 守衛假綠「繞過裝配路徑」形態）。

## 4. 憑證世代與鎖序（OIDC／外部身分）

權威見 `openspec/specs/oidc-auth/spec.md`。動認證相關碼前必知：

- **雙層世代**：provider 層 `auth_epoch` ＋使用者層 `credential_epoch`
  （`backend/internal/model/user.go:70-84`，單調遞增、`json:"-"` 不外露）。
  **自動鎖定刻意不推進世代**——推進會使鎖定成為未認證者可觸發的遠端斷線武器，
  勿當成遺漏「補上」。
- **鎖序固定 system → provider → user**；組合出口為 `WithCapabilityLocks`
  （`backend/internal/modules/identity/oidc_provider_lock.go:118`）。
  鎖內只做 DB 判定與標記；關閉 WS、收線一律在鎖外執行。
- **有效角色集與帳號生命週期共用使用者鎖**：凡會改變某位使用者有效角色集的寫入
  （直接指派、群組角色替換——含純新增、群組成員異動、刪群組、映射重算）SHALL 持該使用者的
  憑證鎖（`user_credential_lock.go`）；停用、刪除、啟用的「持保護角色者限超管」判定在同一把鎖內
  重讀角色再寫狀態。
  多使用者路徑先依使用者編號升冪預取全部使用者鎖，再呼叫權限變更的開頭與推進權限版本（已知的兩類例外列在本節最後一點）：
  完整順序 `system → provider → group 列鎖（FOR NO KEY UPDATE）→ user（升冪；每位先憑證鎖、緊接 users 列）→ 拓撲序列化鎖 → 業務列（權限、拓撲與憑證列）→ authz_state`，
  版本推進恆在最後；反向（先推進版本再取使用者鎖或 users 列，或先取拓撲序列化鎖再取使用者或群組鎖）會形成循環等待。
  PG 交錯測試：`protected_account_lifecycle_pg_test.go`、`TestUserLockOrderPG`、`TestSessionUserLockOrderPG`、`TestPermissionWriteLockOrder`；測試期動態守衛：取得拓撲序列化鎖之後再取使用者或群組鎖、同一交易內使用者編號倒退、憑證鎖之後未緊接同一使用者的列鎖，皆失敗（對已持有者重入不算；前兩項另有本節最後一點的已知例外，只在指定位置放行）。
- **使用者層有兩種鎖，不可互相代稱**：使用者憑證鎖（`user_credential_lock.go`；PostgreSQL 為交易級 advisory 鎖，SQLite 為行程內 per-user mutex）與 `users` 實體列鎖。PostgreSQL 上 helper 取得憑證鎖後立即以 `FOR NO KEY UPDATE` 鎖同一使用者的 `users` 列（已軟刪的列照鎖，不存在的列不報錯）。只需要列鎖的路徑（agent 擁有者轉移、agent 自建、簽 agent 憑證、授權規則主體判定、申請人鎖定、agent 熔斷）同樣用 `FOR NO KEY UPDATE`。
- **被外鍵參照的父表（`users`、`user_groups`）的明示列鎖一律 `FOR NO KEY UPDATE`**：這個模式與外鍵檢查取得的 `FOR KEY SHARE` 相容，寫入指向某位使用者或某個群組的列時不會等它的列鎖；鎖與鎖之間仍互斥。這兩張表不得取 `FOR UPDATE`；`users` 不得新增會被外鍵使用的非部分唯一索引；兩張表都不硬刪。硬刪父列一定取 `FOR UPDATE`，必須在任何使用者鎖與拓撲序列化鎖之前取得，且新增前要先分析所有指向它的外鍵寫入者。群組改名會因名稱唯一索引取 `FOR UPDATE` 等級的鎖，改名交易之後不得再取使用者層鎖。`TestParentRowLockModeGuard` 掃描兩種寫法（SQL 字串與 GORM `clause.Locking`）。
- **使用者層的順序是單一全序**：同一交易需要多位使用者時，依編號升冪逐位取得；同一位先取憑證鎖、緊接著取列鎖，中間不取其他使用者的鎖；只需要列鎖的使用者插在同一個編號序列裡。持有較大編號的使用者鎖之後，不得再取較小編號、尚未持有的使用者鎖（重入不受限：對已持有者再執行一次取鎖語句不會阻塞，不算新的取得）。只取列鎖的多列集合以單一 `... ORDER BY id FOR NO KEY UPDATE` 取得，只排序傳入的 slice 不算。所需的使用者集合在取鎖前算出，每位的首次取得都在寫任何權限列、開始權限變更之前完成（群組刪除與成員替換同樣先預取全部成員）；取鎖後重讀判定依據的欄位（例如 agent 的擁有者），與計畫不符時整筆回錯，不在持部分鎖時補取（升冪、首次取得時點與不補取三項的例外只有本節最後一點列的兩類）。SQLite 的 per-user mutex 不可重入，多使用者預取在 SQLite 是 no-op，內層照舊逐人取放。
- **拓撲序列化鎖**由 authz 提供（PostgreSQL 交易級 advisory 鎖、SQLite 不改值寫入）。凡讀取拓撲後寫入、或寫入拓撲與節點歸屬、建立或變更指向資產或節點的授權與審核範圍列或帶節點範圍的角色指派的交易（只因刪除使用者或群組而撤銷、清除既有列者不在此列），在交易開頭（需要的群組與使用者鎖之後）、任何權限、拓撲與憑證列鎖之前取得；取得之後不得再取尚未持有的使用者或群組鎖（本節最後一點的第三類除外）；判定在取鎖之後於同一交易重讀（Read Committed），不沿用鎖前結果。`BeginPermissionChange` 不取任何鎖。不讀也不寫拓撲的權限寫入不取此鎖。
- **業務列在使用者層之後**：申請單、agent 憑證等業務列鎖在需要的使用者鎖之後取得；核決申請時先鎖申請人列、再鎖申請單。
- **已知的三類例外與風險**（只有這三類；其他違反上述順序的寫法都是缺陷，新增路徑不得援引）：
  - 群組角色替換與群組刪除先鎖群組、預取當下的全部成員。若外部身分對應在預取之後才把新成員加入同一群組，兩者在原處補取該成員的使用者鎖（群組角色替換在推進權限版本之後、群組刪除在逐人處理時），補取前記一行警告（群組編號與成員編號）；不跳過該成員的失權處理，也不改成拒絕。互等可涉及三方以上（例如晚加入的成員與 agent 憑證簽發、擁有者轉移），結果相同：恰一方死結中止、整筆回滾、可重試。
  - 外部身分對應與外部來源的撤銷入口先開始權限變更，再逐位取受影響使用者的鎖。
  - 帶節點範圍的群組角色替換已先取得拓撲序列化鎖，第一類的補取因此也發生在拓撲序列化鎖之後；與另一筆持該成員使用者鎖、等拓撲序列化鎖的交易同時發生時，同樣中止其中一筆，警告行與處理方式同第一類。

  這三類可能違反升冪、在推進權限版本之後或在拓撲序列化鎖之後取使用者鎖。與另一筆持同一使用者鎖的交易同時發生時，PostgreSQL 以死結中止其中一筆並整筆回滾，操作可重試，權限狀態與事件鏈不留下半筆變更。測試期的鎖序檢查須能辨識這兩處：第一類與第三類只在指定的補取點、且同時有警告行時放行，第二類只在這些撤銷入口放行，其餘逆序照常報錯。
- **凡「以既有身分產生新長效能力」皆須鎖內三步**（重查前提 → 讀世代 → 建立）：
  兌換建 session、監看訂閱加入、callback 簽票、exchange、refresh 輪替皆屬之。
  refresh 輪替以 refresh 列**自身**的世代簽發 access，不得改成現查（洗世代缺陷）。
- **角色變更必須推進 `credential_epoch`**：不推進的話，降權前簽出的憑證會活到自然過期。
  已知殘留（現況、誠實記載）：進行中的**唯讀監看訂閱**無時間上界，
  MonitorHub 只在 join 時查一次 role＋世代閘、之後不再重驗；
  錄影播放 rtoken 播放端不查 epoch，殘窗上界＝TTL 120s。
- **簽發／驗證貫穿點的守衛清冊是雙向的**（登記者必須存在＋未登記者不得寫入）；
  新增呼叫點先補清冊。只驗單向（「登記的都還在」）的清冊擋不住**新增一個未登記的
  簽發點**——而那正是這面最容易漏、且漏了不會有任何測試轉紅的方向。

## 5. 錄影與媒體存取的三條獨立路徑

三條路徑各自獨立（程式碼註解的說法與下列不符時，以下列為準）：

1. **WS 連線**：一次性 connect token，60s TTL、記憶體存放、解析即焚。
2. **圖形錄影（RDP/VNC）**：Bearer header ＋一次抓取完整 Blob，不走 query 參數。
3. **文字錄影（SSH）**：專用短效 rtoken（asciinema-player 只吃 URL、無法加 header），
   不透明隨機值、綁定 (user, session)、TTL 120s 內可重用。

兩種播放器都是「一次抓完整檔 → 前端本地播放」，seek 純本地不重新 fetch——
**rtoken 的 TTL 是取用授權窗口，不是播放時長上限**。

**guacd 對錄影失敗 100% fail-open 且不回傳後端**（上游 `guacamole-server` 原始碼行為：
`recording.c`／`rdp.c`）。因此「會後 stat 檢查」是圖形錄影路徑唯一的後端偵測點，
錄影落地鏈（rename／stat／metadata）的失敗全部要接偵測，勿刪。

**guacd 連線參數真正生效的位置是 `backend/internal/proxy/handler.go`**
（`GuacdHost`／`GuacdPort` 由 `NewConnectionHandler` 收）。改 guacd 行為前先確認呼叫鏈。

## 6. 稽核寫入：兩種 sink 與 fail-close 語義

稽核列的產生點目前有 **67 個**（AST 全庫掃描判準：產生一筆 `audit_logs` 列的位置），
權威清冊在 `openspec/changes/archive/2026-08-11-modular-architecture/research/manifest-audit-points.md`，
由 `backend/cmd/server/audit_points_manifest_guard_test.go` 雙向守衛。

- **交易內（吃呼叫方 `tx`）＝ 21 點，全部走 `port.TxSink`（同交易 fail-close），零例外**。
  收口形態一律 `port.WriteInTx(sink, tx, ev)`；sink 未注入時回 `port.ErrTxSinkMissing`
  使業務回滾——**「沒接線」也是 fail-close**。
- **非交易內走 `gatewayapi.AsyncSink`（at-most-once，fire-and-forget）**。
- **`model.Asset` 的三個 GORM hook 維持直寫**（`AfterCreate`／`AfterUpdate`／`AfterDelete`，
  `backend/internal/model/asset_audit.go`；以 `tx.Session(&gorm.Session{NewDB: true})`
  脫離呼叫方交易），刻意不改走 sink：改走 sink 需再造一個包級全域的可漏接旗標，
  收益不值該風險。
- **新增稽核產生點時必須同步 manifest**，否則守衛紅。交易歸屬欄（是否吃呼叫方 tx）
  由 AST def-use 判定器機器比對，**人工標錯會轉紅**——不要手動「修」成綠的。
- `model.AuditLog` 是 append-only：`(*AuditLog).BeforeUpdate`
  （`backend/internal/model/audit_log.go:387-390`）直接回 `gorm.ErrInvalidValue`，
  ORM 改寫既有稽核列不會成功。
- 蓋章與 syslog tee 掛在 `model.SetAuditCreateHooks`
  （`backend/internal/model/audit_log.go:345`，由 `cmd/server` 於啟動第 7 步注入）。
  **此註冊點之前寫出的稽核列 HMAC 為空且不進 tee，而驗章端會把空章列當歷史列而不計入
  竄改判定**——失敗形態是「更安靜」而非「更吵」。動 stage2 結構時必須確認註冊時點未後移。

## 7. 啟停順序即契約

`cmd/server` 的啟動步驟、注入點與釋放登記全部登記在
`openspec/changes/archive/2026-08-11-modular-architecture/research/manifest-lifecycle.md`
（機器可讀清冊；受管列數以守衛的 `minLifecycleUniqueIDs` 為準——現況 302、下限釘 260），
並由 `backend/cmd/server/lifecycle_manifest_guard_test.go` 與
`lifecycle_startup_shutdown_test.go` 守住。三個最危險的順序敏感點（失敗形態全部是「安靜」的）：

1. **稽核蓋章 hook 的註冊時點**（見上節）。
2. **`StopAlertNotifierForRelease` 要晚於持有推送器的排程器停止**：排程器在第一階段停止，
   推送器列在 `releasedAfterKeys`、第四階段才釋放。把推送器移出那張清單，先後就不再有保證。
3. **`keyManager.ZeroizeForRelease` 在第四階段的位置**：它覆寫記憶體中的根材料，依登記的反序
   倒數第 3 個執行。登記位置變晚（＝執行變早）時，根材料已清而衍生材料仍在；
   由 `TestLifecycleManifestOrderedSequencesMatch` 釘住。

**收束分階段**（`cmd/server/release_phases.go`）：稽核列在寫入當下才簽章，所以先停背景工作
與連線並等它們收完，再關閉稽核服務、收回金鑰，最後釋放其餘資源。新增的背景工作只要登記進
`ResourceBag` 就會在金鑰仍可用時停止；它的停止函式要等進行中的那一輪結束，並遵守傳入的期限。
停止函式回錯或逾時會讓運行中封存失敗，要重新啟動才能解封；等待時間取決於外部主機或目的地的工作，
到期只記日誌、不回錯（`scheduler.stopRound` 是範例）。
協議連線（WS）不經 HTTP Shutdown，由連線那一列關閉後等處理程序返回，上限 1 秒。

## 8. SQL 與資料層陷阱

- **LIKE 整詞比對必須跳脫並明寫 `ESCAPE '\'`**：SQLite 的 LIKE 預設沒有跳脫字元，
  缺了就是「測試綠、生產誤中」（`db_prod` 會誤中 `dbxprod`）。跳脫 `\`、`%`、`_` 三者。
- **已發布版本的 schema 變更一律新增 migration**，不回頭改 baseline 或既有 migration 的 DDL：
  既有部署的 `schema_migrations` 已記錄該版本而會跳過，欄位不存在卻沒有任何錯誤。
- **欄位改 nullable 時，raw SQL 的 select 與 scan 目標同屬盤查面**：
  raw select 把 nullable 欄掃進非 nullable struct 會導致整頁 500。
  盤查不能只看 GORM model。
- **DB 無外鍵約束時，跨列不變量必須靠鎖＋全交易化**：樹結構變更（節點增刪搬移、
  資產掛載與刪除）一律先取結構鎖，否則並發互搬可建出環、可掛到已刪節點。
- **軟刪除的幽靈成員**會讓空節點永不可刪——涉及成員遷移的 migration
  要排除軟刪組與軟刪資產。
- **GORM `Pluck` 的 dest 必須是 slice**：純量 dest 恆回
  `Scan called without calling Next`；若呼叫端是 fail-close 守門（讀不到即拒），
  就會演成「所有請求被拒」級事故，而單測仍全綠
  （見 `docs/dev/testing.md` 守衛假綠章節形態 11）。

## 9. i18n 強制規範

後端使用者可見文字已全面單軌化：**任何新文字不得硬編單語散文**——守衛測試會直接紅，
不是靠自覺。

### HTTP 錯誤：唯一出口是 apierror 三函式

1. `apierror.Respond(c, status, Code, params)`（已知錯誤）、
   `apierror.RespondInternal(c, status, Code, err)`（5xx，細節落 log）、
   `apierror.Write(c, status, ErrorResponse{Code, Meta})`（需附機器欄位如 reason 時）。
   舊的散文回應函式（`api.RespondError`／`RespondInternalError`／`WriteLegacy`）
   **已刪除，編譯期即不可回潮**。
2. 新錯誤碼在 `backend/internal/apierror/codes_<domain>.go` 依 domain 分檔 `register`；
   命名空間 `AUTH_ / VALIDATION_ / NOTFOUND_ / CONFLICT_ / RULE_ / INTERNAL_`
   ＋ `<RESOURCE>_<VERB>`。`err.Error()` 直傳會被守衛擋下；
   已知 sentinel 用 `errors.Is/As` 映射，未知一律 `RespondInternal`。
3. params 有三種 kind：enum（有 `ZhLabels` 允許清單）、int、opaque（自由字串，
   經 `notifycat.SanitizeOpaque` 淨化：128 rune 上限、strip 換行／ANSI／Cf 類控制字元）。
4. 三語 locale（`frontend/src/i18n/locales/*.json`）的 `apiError` 段補鍵；
   zh-TW 與後端 `ZhFallback` 語義一致，由 `TestCodeTranslationsComplete`
   bijection 守衛強制——漏補必紅。
5. 全域 sink 守衛 `TestNoRawErrorSinks` 掃描 handler 層直寫 `{error,message}` 鍵；
   **豁免清單已歸零並保持零**。成功回應不帶 message 文案欄位。

### 出站通知

- 一律走 `NotifyEvent(notifycat 事件常數, params)`；event 必須用匯出常數
  （字面量會被守衛擋）。webhook payload 為 `{event, params, sent_at}` 零散文；
  Slack 類通道由 `notifycat.Render(channel 語言, ...)` 組字（per-channel `language` 欄）。
- 未註冊事件或缺參數時**降級投遞、不得消失**（合規告警不可因格式問題丟失）。
- 稽核失敗的 cause 走 `model.Cause*` 機器碼＋params，detail 只落庫不出站；
  `sessions.recording_error` 同碼集。

### WS／終端：送碼、前端查譯

- 錯誤幀 `EncodeErrorMessage(ErrCode, zhFallback)` code 必填；阻斷提示走
  `MsgNotice{Code, Data, Params}`（params 過 `SanitizeOpaque`）。
  **不做伺服端串流渲染、無 lang 參數**（阻斷警告不進錄影是既定行為）。
  串流字面量守衛：sshproxy／proxy 中文字面量僅允許出現在 log 與內部 error。

### vue-i18n 的 `@` 陷阱

vue-i18n 把 `@` 視為 linked message 起手（`@:key`／`@.modifier:key`）。
**訊息內出現裸 `@` 會在 render 期拋 `Invalid linked format` 並中斷整個元件渲染**
——不是顯示錯字，是整頁掛掉，且只在使用者真的觸發該訊息時才炸。

- locale 檔一律寫 `{'@'}`（如「帳號名稱不得以 {'@'} 開頭」）。
- 後端 registry 的 `ZhFallback` 不帶前端模板語法（它是給非前端消費者的 wire fallback）；
  完備性守衛比對前先 `unescapeVueI18nAt` 正規化，**比對語義而非位元組**。
- `i18n.spec.js` 有守衛掃三語全部訊息的裸 `@`。

### 例外（spec 定性）

- 後端 log、啟動期 fail-close 訊息：運維面，不譯。
- 稽核欄位的 forensic 原文（如 `audit_logs.error_msg`、`Details`）：保留原文。

## 10. 前端 UI 慣例

### 枚舉顯示鐵則

- 前端枚舉的顯示中繼資料一律走 `frontend/src/constants/` 單一事實源，並附
  「值域硬拷後端（註記後端 file:line）＋完備性單測」。已有多組現成範例可循。
- 元件內手寫的 option 陣列或本地 map，在後端新增枚舉值時不會有任何訊號。
  完備性測試要鎖**後端全集**，不是鎖前端目前已映射的值。
- 可指派角色一律走 `/roles` API，不硬編碼。
- 動態枚舉的 i18n 用模板字串 `` $t(`prefix.${var}`) ``，不用字串拼接
  ——否則 key 存在性檢查掃不到。

### Element Plus 實測行為（2.9 實測；「看起來像 bug」的多半是下列已知行為）

- `el-select`：`value=''` 會被當空值而顯示 placeholder；
  解法 `:empty-values="[null, undefined]"`（EP 2.7+）。
- **表格佈局首選「常見可視寬（1280px）內總寬收斂」**；`fixed="right"` 是
  溢寬不可免時的備案——fixed 欄在溢寬時會**蓋住**相鄰資料欄，比「藏在卷軸外」更糟。
  正解＝欄寬收斂＋次要欄移入展開列，讓表格根本不橫捲；真收不下才用 fixed
  （可用 `getBoundingClientRect` ＋`elementFromPoint` 確認目標寬度下每欄可見）。
- **欄寬不等於內容寬**：`.cell` 預設左右 padding 各 12px，文字被截斷時只調
  `width` 無效，要同時調該欄 padding。（1366 寬螢幕的表格可用寬約 842px。）
- `el-radio-button` 綁 `:value` 而非 `:label`。
- **批量選取的 `reserve-selection` 必須在重置時顯式 `clearSelection()`**：
  EP 內部選擇會跨資料替換保留，重開精靈殘留勾選＝溢授（安全後果，非體驗問題）。
  切換挑選模式時也要清對面模式的殘留。
- `el-tag` 是 inline-block 且不換行，內文過長會**無聲裁掉**
  （text-overflow 對它無效）——多語標籤定稿前要量測最寬語言。
- `el-dropdown` 的包裝元素會破壞相鄰按鈕的 margin（gap 歸零、基線錯位），
  按鈕列混用 dropdown 時要自行補 `margin-left` 與 `vertical-align`。
- **破壞性確認框一律 `autofocus: false`**（否則 Enter 反射直接執行危險操作）。
  由 `frontend/src/utils/confirm.js:27` 的 `confirmDestructive` 收口。
- `popper-options` 傳入 `preventOverflow` 會**整組取代**內建 modifiers 而破壞 flip
  （選單越出視窗下緣）——要自訂就得完整重述所有 modifiers。
- 抽屜型功能把內容抽成獨立元件、`el-drawer` 只當殼——單測直接掛內容元件
  （teleport 在測試環境不友善，見 `docs/dev/testing.md`）。

### 篩選與非同步

**伺服端篩選必配 latest-request-wins**：debounce 只降低頻率、不防亂序回應，兩者都要有。

### 同型缺陷換條路徑

修法若綁在「觸發缺陷的那個具體狀態」而非「該不變式應涵蓋的狀態集合」，就必然漏。
UI／互動類修正容易漏的是「**動作 × 狀態**」的其他格（例：`儲存／刪除／測試`
× `loading／loadFailed／正常`），驗收時依風險挑格。

### 視覺與品牌

- 品牌唯一真相：`docs/DESIGN_SPEC.md`，錨定 `frontend/src/styles/tokens.css` 的 `--ot-*`；
  動品牌 token 須先開 issue 討論。
- 亮底設計的品牌主色直接放暗底會過不了對比度 AA：暗底連結用亮階、品牌原值降為按下態。
  語義色與終端色盤永不隨品牌變動。
- 技術識別字（稽核用途的 HKDF info、錄影路徑、module 名、seed email 等）
  **絕不因視覺改版而更名**。

### 頁面結構

每個角色的功能頁單獨切開（原則與實例見 `CONTRIBUTING.md` 設計原則章節）。

## 11. 通用程式碼風格

- **匯出面是預算**：搬包／重構時，「搬包所需」不等於「機械大寫化」。
  每新增一個匯出符號都要說得出唯一消費者；優先窄 façade、消費者側宣告的介面、
  或組裝根 adapter（詳見 `docs/dev/testing.md` §11.3 export budget）。
- 產品程式碼須有測試覆蓋關鍵行為（詳見 `docs/dev/testing.md`）。

## 12. 管理 API 的開放與設計規則

新增或開放一條管理 API 之前先讀本節。規則的權威條文在 `openspec/specs/api-token/spec.md`（路由分類）與
`openspec/specs/declarative-api-contract/spec.md`（納管資源規則）；本節說明要改哪些地方、守衛會檢查什麼。

### 12.1 路由登錄的三項分類

每一條已註冊的路由都要登錄在 `backend/internal/middleware/api_token_route_registry.go`，三項都填具名值：

| 項目 | 值 | 判準 |
|---|---|---|
| 開放 | `open`／`closed` | 只有程式化管理所需、且不會讓平台以保存的秘密對外連線、不回傳機敏內容的管理與設定端點才開放。新路由預設 `closed` |
| 性質 | `read`／`write` | 請求會改變保存下來的資料為 `write`；稽核留痕與最近使用時間不算。不改變資料的預覽與試算為 `read`，方法不是 GET 時另列入方法與性質不符清單 |
| 對外連線 | `none`／`immediate`／`deferred` | 請求處理中就連出去為 `immediate`（開放者要列入例外清單並附理由）；改變平台日後會連去的位址、送往目的地的是哪一筆秘密、或會讓平台主動對外連線的排程與觸發條件為 `deferred` |

不開放的路由兩項分類可以是 `unclassified`；要開放就必須先分類。性質填錯的後果是唯讀的 API token 可以寫入，
審查時以這個後果檢視。改了登錄要同步 `backend/internal/middleware/testdata/api-token-route-scope.tsv`。

### 12.2 納管資源的設計規則

可由宣告式工具建立、讀取、修改、刪除的資源列在納管資源登錄表
（`backend/internal/guards/managedapi/registry.go`）。列入的資源要滿足：

- 依識別讀取單筆；單筆讀取含同一位呼叫者在列表看到的每個欄位且值相同，詳情可以多欄位。
- 呼叫者在列表看不到的資源，單筆讀取回 404，狀態碼、機器碼與本文都與識別不存在時相同。
- 列表回 `data` 與 `total`；分頁時每頁筆數有上限，超過時套用上限，回應帶實際套用的 `page` 與 `page_size`。
- 有名稱或自然鍵者，列表提供可唯一定位一筆的查詢參數，參數名等於欄位名，比對規則與唯一性判定一致
  （唯一性只在某個上層之下成立時，查找參數要包含那個上層）；同一參數出現多次回 400。
- 建立回 201；修改時請求中沒有出現的欄位代表不動，清除要明確表示；修改不換發識別；刪除回 204
  （有連帶效果要回報時回 200 加本文）；刪除後可以用同一個名稱重建；同一資源的讀取與寫入使用相同的回應外層。
- 寫入回應與同一位呼叫者隨後讀取的同名欄位相同；伺服器改寫輸入時回改寫後的值，原樣重送不再產生差異。
- 時間欄位為 RFC 3339。秘密只寫不讀：讀取回報是否已設定，可比對者回指紋；寫入時空值代表不動，清除有明確途徑。
- 重複回 409 與專屬機器碼；先查再寫的預查擋不住兩個同時送出的請求，寫入撞唯一索引時要轉成同一個 409；
  樂觀鎖的版本過期另有專屬機器碼，不與名稱重複共用；並行寫入不回 500；錯誤一律經 `apierror` 的統一出口。

### 12.3 新增一個納管資源

1. 先照 12.1 把這個資源的每條路由在 API token 路由登錄設為開放並分類。登錄表引用不開放或未分類的路由時，
   `TestRegistryRoutesOpenAndClassified` 失敗。
2. 在 `laterResources` 加一列：各操作的路由、精確查找的參數與比對規則、識別的唯一範圍、秘密欄位，
   以及每一條規則的狀態。狀態只能是「符合」或「不適用」（只在規則依賴的操作或欄位不存在時可用）；
   現有的已知例外只限初始名單，新資源不得引用，確有需要時新增一個例外種類並同步規格。
3. 這些路由原本在 `attributions` 裡（例如把一個尚未納管的家族改為納管）時，從 `attributions` 移除；
   家族因此沒有任何路由時，同時從 `frozenUnmanagedFamilies` 移除。一條路由同時出現在登錄表與歸屬表，
   或凍結名單留著沒有路由的家族，`TestRouteAttributionMatchesTokenRegistry` 都會失敗。
4. 在 `backend/cmd/server/managed_resource_read_contract_test.go` 提供兩份測試資料：`mrFixtureTable`
   放讀取面的資料（建立一筆並回傳識別、精確查找的命中值與不存在的值、受限呼叫者，以及範圍內、範圍外、
   不存在的識別）；`mrWriteFixtures` 放寫入面的 `mrWriteFixture`，建立、修改、刪除三個函式都要提供。
   缺讀取面的資料、或寫入面少任何一個函式，`TestManagedResourceReadContract` 失敗。寫入面的共用檢查
   （寫入回應等於隨後讀取、刪除後同名重建、缺欄位不動、原樣重送不變）在第一個新資源加入時一併實作，
   在那之前這道閘門只確認三個函式都有提供。
5. 重生機器可讀副本並逐條審視 diff：
   `docker compose exec backend go test ./internal/guards/managedapi -run '^TestRegistryJSONCopyUpToDate$' -update`。
6. 驗證。結構面的守衛不需要資料庫，CI 每次都會跑：
   `docker compose exec backend go test ./internal/guards/managedapi/`。
   讀取面的共用測試是端到端情境，在 CI 含競態偵測的整包步驟裡略過（`AUTHZ_BASELINE=deferred`），
   改在 CI 的授權基準步驟與 `scripts/authz_baseline.sh compare` 執行；這兩處執行的名單在
   `backend/cmd/server/testdata/ci-deferred-scenarios.txt`，`TestDeferredScenariosAreScheduled` 確認名單與
   測試同步。本機直接跑：
   `docker compose exec backend go test ./cmd/server -run '^TestManagedResourceReadContract$'`。

讀取面的共用測試以三位呼叫者比對單筆讀取與列表：超級管理者、節點範圍的管理者、只有連線授權的一般使用者。
呼叫者的列表看得到剛建立的那一筆，單筆讀取就必須回 200 且欄位一致。

### 12.4 路由歸屬

對 API token 開放的每一條路由都要有一個歸屬：某個納管資源的某個操作（由登錄表導出）、非資源的查詢或動作、
唯讀的資源家族，或已開放寫入但尚未納管的既有家族（家族名在凍結名單內）。歸屬表在同一個檔案的 `attributions`。
守衛檢查的是：新開放的路由沒有歸屬時失敗；歸到非資源或唯讀家族的路由，性質必須是讀；尚未納管的家族名必須在
凍結名單內。新增尚未納管的家族要改凍結名單，屬於規則的變更，要經明確的審查。

守衛分不出語義。一條新的可寫路由歸到凍結名單內既有的家族，守衛會放行；這類改動要在審查時對照機器可讀副本
（`route_attribution`）的 diff，確認它確實屬於那個家族，而不是一個應該列入登錄表的新資源。
