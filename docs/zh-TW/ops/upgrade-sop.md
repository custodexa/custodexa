# 部署與升級 SOP

[English](../../ops/upgrade-sop.md) | **繁體中文** | [日本語](../../ja/ops/upgrade-sop.md) | [其他語言 →](../../README.md)

> 適用版本：Custodexa 1.0。第 2 節的管理腳本小節自 1.13.0 起適用。
>
> 本文涵蓋兩件事：**新裝交付的必做檢核**，與**既有部署的版本升級程序**。
>
> **升級委託金鑰的部署（`KEK_PROVIDER=kms`，即 AWS KMS、GCP Cloud KMS 或 HashiCorp Vault）之前先讀這段：自本版起，這類部署不再能無人值守重啟。** 連到金鑰保管處的憑證只保存在當次解封世代的記憶體，封存時即抹除，行程一旦結束就沒有任何地方讀得回來。**於是每一次冷啟動都回到已封存並等待管理者到場**：主機重開、容器重建、擴縮事件、夜間維護窗、本文這次升級，以及還原後的第一次啟動。到場的人在解封頁以本地管理者的帳號與密碼驗證身分、拿畫面上顯示的保管處與部署紀錄核對，再重新提供該服務商的憑證。等待期間行程不會退出——那個狀態是設計，不是組態錯誤。**`ui` 與 `env` 兩種模式的啟動與改版前完全相同。** 要準備什麼見 §2.0，第一次啟動長什麼樣見 §2.5，之後要回退需要什麼見 §4.1；由此產生的營運限制見[部署形態限制](./deployment-topology-limits.md)。
>
> 相關文件：[備份與還原](./backup-and-restore.md)、[部署形態限制](./deployment-topology-limits.md)、
> [平台自身特權憑證輪替](./privileged-credential-rotation.md)。
>
> 本文的 `docker compose` 指令假定原始碼部署由 `scripts/quickstart.sh` 啟動：堆疊包含哪些部分，來自 `.env` 末端的管理區，
> 那是腳本依 `EXTERNAL_DB_HOST` 與 `TLS_MODE` 寫入的。不論 TLS 是內建或由你自己的 ingress 承載（`TLS_MODE=external`），
> 都不需要 `-f`。在某個資料夾裡手打這些指令之前，先在那裡跑一次腳本；腳本從未跑過的地方，`docker compose` 不會啟動資料庫與代理。
> 安裝包部署由管理腳本升級（第 2 節第一小節）；在其部署目錄下手打 compose 指令時，見
> [備份與還原 §2.3](./backup-and-restore.md#23-本文-shell-指令如何取得部署變數動手前先讀)。
> 本文指令帶有 `-f docker-compose.yml` 時，安裝包部署請去掉這個參數：部署目錄裡沒有這個檔案，`.env` 的 `COMPOSE_FILE` 已指向正確的 compose 檔。
> 原始碼部署的 `.env` 若把 `COMPOSE_FILE` 指向別的檔案（例如 `docker-compose.dev.yml`），則相反：沒有帶 `-f` 的 `docker compose` 指令，都要加上 `-f docker-compose.yml`。

---

## 升級後的 agent 識別字告知紀錄

`agent_visibility_exposures` migration 開始累積告知 agent 的資產識別字：僅清單過濾、分頁後實際回傳的資產 id，以及任務項核准給執行主體的資產 id。人類請求不寫入。撤權後保留紀錄；這是識別字告知證據，不是群組或授權歷史回推。

被拒絕的目標不存在或已軟刪時分類為 `retired`；存在且有 exposure 為 `revoked`；存在且無紀錄為 `never_visible`。僅 `never_visible` 計入門檻，同一 id 在窗內只計一次。三類對外皆回相同 404。

升級前的會話與群組歷史不回填。升級前已獲知、其後未重新列舉或核准的識別字，直到取得 exposure 之前被拒都會記為 `never_visible`。**不限首個時間窗；管理員可填原因解除。** 解除只清除未處置標記，不恢復停用 token；須重新核發。回滾以停用讀寫為限，保留 exposure 表。通知沿既有 webhook／Slack 通道推送並帶 `owner_id`，不代表已保證個人收件。


## 1. 新裝交付檢核清單（交付必做項）

以下每一項都是**交付人員必須執行的步驟**，不是「建議考慮」。
未執行的後果寫在各項的「不做的話」欄；請在交付驗收時逐項簽核。

### 1.1 套用合規基準值

**出廠預設採易用取向，未套用合規基準即代表新裝系統處於不合規狀態。**

安全政策的出廠值是為了讓系統裝完就能動，不是為了合規。例如：

| 政策 | 出廠值 | 生效政策組的要求 |
|---|---|---|
| 傳輸強制等級（RDP／VNC／資料庫／LDAP／syslog／通知，共六鍵） | `off`（不強制） | 未定值：傳輸加密那條條文要求的是強加密，沒有指名三段（`off`／`warn`／`strict`）中的哪一段，見本項最後一段 |
| 全域預設存取政策段位 | `open` | `approval` |

**做法**：以 admin 身分逐一開啟各政策頁（安全政策、傳輸安全、存取管控、金鑰管理），
以該頁的「套用政策建議值」選單填入值，**再按儲存**。每個政策頁的頁首都會列出目前生效的政策組，
選單裡每個政策組各一項，另有「一次滿足所有政策」：

- **指定一組**：填入該組對本頁政策鍵的要求。現值已嚴於該組要求的不動；
  已符合另一個生效政策組要求的值也不會被放寬——套用其中一組，不會把另一組已經守住的設定讓出去。
- **一次滿足所有政策**：每個設定取所有生效政策組中最嚴的要求（要求是下限的取最大值、是上限的取最小值）。
  例如 PCI DSS 要求密碼最小長度 12 位、電支基準要求 6 位，這個選項填入的是 12，
  不會為了遷就較寬鬆的那一邊而調低設定。同一個設定被兩組要求成相反的值時，該設定**維持原狀**：
  預覽會列出這一項並說明是哪兩條要求互相牴觸，由你決定。

兩種方式都會先出預覽，只列會變動的設定，每列有目前值、要改成的值，以及該值依據的政策組。

改密通道 WinRM **不在這六鍵內**：改密是系統路徑而非使用者連線，沒有強制等級也沒有同意閘；其加密狀態
（http 的訊息層加密、https 的憑證驗證模式）只在傳輸清冊的 `winrm` 列與資產風險徽章上呈現，見 §2.5 的 Windows 段。
資料庫帳號自行改密（通道 `db_native`）同理：改密是否走 TLS 只在傳輸清冊的 `db_rotation` 列與資產風險徽章
（`db_rotation_unencrypted`）上呈現，計算使用者連線的 `db` 列不受改密設定影響。

確認預覽只填入表單值，**按下「儲存」才生效**，儲存前隨時可還原。
套用範圍是「當前頁的政策鍵」，故必須逐頁執行，一次不會蓋到全部。

**套用不會把六個傳輸強制等級往上調**：兩個內建政策組都沒有替它們指名段位，
故它們維持出廠值，合規對照頁把它們列為待稽核判讀並顯示目前值。
每個協定要設到哪一段是由你決定的，這也算在本項清單內。

> **不做的話**：新裝系統的傳輸強制與存取管控全部處於最寬鬆狀態，且沒有任何警示。
> 系統不會替你判斷該不該收緊。

### 1.2 設定離機日誌收集器（syslog 轉發）——必要配套，非選配

**位置**：系統設定 → 安全政策 → syslog 日誌轉發。

稽核完整性機制（檢查點鏈）在**未設定離機收集器時只覆蓋本地完整性**。
它可以證明「資料庫裡的紀錄沒有被改過」，但無法對抗「把本地資料連同檢查點整套換掉」
（包含以一份舊備份整庫回滾）。要讓這種攻擊被發現，必須有一份系統本身控制不到的副本。

未設定時，產品內的驗證頁最上方會標示為降級狀態並指引至該設定；
**但那是產品在事後提醒，不是部署前的檢核。本清單就是那個檢核。**

> **不做的話**：完整性機制的對外主張範圍必須相應縮小。**不得**在未設定收集器的部署上
> 宣稱系統可對抗「掌握資料庫的內部人抽換紀錄」：那條防線的承擔者是收集端的留存，
> 收集端不存在，防線就不存在。

轉發本身的傳輸加密另受 `transport_syslog_level` 政策鍵管制（見 1.1）。

### 1.3 檢查 `DATA_PATH` 的檔案權限

`audit/keystrokes` 資料夾由後端啟動時自建、權限 `0700`，不需要手動處理，但 `DATA_PATH` 下的 `audit` 資料夾必須維持後端可寫。`audit/keystrokes` 保持 `0700`。`audit` 資料夾可以與錄影資料夾分開、使用獨立的掛載，只要後端可寫即可。

bind mount 情境下映像內的權限設定不生效，主機端目錄權限由部署方負責。
錄影檔含使用者在目標主機上鍵入的完整內容。詳見
[備份與還原 §3.6](./backup-and-restore.md#36-data_path-的檔案權限部署方責任)。

> **不做的話**：主機上任何本地帳號都能讀取全部會話錄影。

**錄影目錄的擁有者與模式是固定的**：`${DATA_PATH}/recordings` 為 `1000:0`、模式 `2770`。guacd 以 uid 1000 寫入 RDP 與 VNC 錄影，後端經由群組 0 讀取、改名與依保留期刪除；setgid 讓新檔沿用群組 0。目錄歸其他擁有者時，RDP 與 VNC 錄不到。目錄少了群組 0，後端既不能改名也不能回放這些錄影；少了 setgid，後端能改名但無法回放，因為新檔會帶著 guacd 的群組 1000。原始碼樹的 `bash scripts/quickstart.sh --up` 會在啟動前設定好；安裝包的 `install` 於第 4 步準備。手動設定時在部署目錄執行（`DATA_PATH` 改過的話，把 `$PWD/data` 換成該路徑）：

```bash
docker run --rm --network none -v "$PWD/data/recordings:/r" --entrypoint /bin/sh alpine/openssl:3.5.4 -c \
  'chown 1000:0 /r && chmod 2770 /r && find /r -mindepth 1 -maxdepth 1 -type f -group 1000 -exec chgrp 0 {} +'
```

可以重複執行，對執行中的服務立即生效，不必重啟。

**若要啟用離機證據儲存**，另外準備一個給本系統專用的儲存身分，權限只要下列這個最小集合：

- **上傳**：在你指定的前綴下寫入物件。
- **取回**：讀取物件與其 metadata。
- **讀取儲存桶組態**：供管理介面的測試連線如實呈現版本化與保留設定的現況。
  讀不到只會顯示為警告（**不影響上傳**），所以這一項可視你的權限政策決定給不給。

**不需要保留欄位的寫入權限**——產品從不設定物件的保留期。**也不需要刪除權限**：正式路徑對遠端
零刪除，唯一會用到刪除的是測試連線清除自己留下的探測物件，那一步失敗只記為警告。
儲存桶本身的版本化、保留與生命週期規則的建議值見
[備份與還原 §3.7](./backup-and-restore.md#37-物件儲存桶的建議設定部署方責任)。

### 1.4 更換出廠機密值，並移除初始密碼

- `JWT_SECRET`：出廠值即為佔位字串；release 模式偵測到未更改會拒絕啟動（fail-close）。
- `ENCRYPTION_KEY`（僅 KEK 模式 A 需要）：出貨預設是 `KEK_PROVIDER=ui`（金鑰不落地），
  該模式下本鍵必須維持無值——有值即為組態矛盾，系統拒絕啟動。
  **若採模式 A**，須以 CSPRNG 生成 32 字元材料，並**顯式宣告 `KEK_PROVIDER=env`**：
  顯式宣告時材料格式不合格會拒絕啟動；未宣告而僅設 `ENCRYPTION_KEY` 走的是既有部署的
  向後相容路徑，**刻意不套格式驗證**，新裝依賴該路徑等於放棄這道把關。
- `ADMIN_INITIAL_PASSWORD`：資料庫初始化完成後，**自 `.env` 移除**。
  仍留有效格式值時系統會在啟動日誌告警提醒（此項不 fail-close，只告警），
  但留著就是一組長期有效的靜態憑證。

### 1.5 確認部署形態

本版**為單實例部署**。交付前確認架構規劃中沒有多實例、負載平衡後端多副本、
或滾動更新的假設。詳見[部署形態限制](./deployment-topology-limits.md)。

本版對同一資料庫啟動的第二個應用實例會**攔下並要求確認**（訊息判讀與救援見 §2.6b）。
攔下的保證範圍有兩條邊界，交付時一併告知客戶：

- 只在守衛版之間成立。不含守衛的舊版本不持鎖，混版並存不會被攔。
- 攔的是「不知情的並存」，不是並存本身。操作者以確認碼啟動後，兩個實例會同時執行；
  資料後果由確認者承擔，守衛保證的是這件事被記錄（`audit_logs` 事件、指標、管理介面橫幅）。

### 1.6 建立備份程序與首次演練

交付不是把系統裝起來就結束。請同時完成：

- 依[備份與還原](./backup-and-restore.md)建立定期備份，並確認 KEK 材料的離機保管已就位。
- **記錄金鑰清冊的四個指紋**（`ENCRYPTION_KEY (KEK)`、`JWT_SECRET`、`匯出簽章鑰 (Ed25519)`、
  `檢查點簽章鑰 (Ed25519)`），隨備份保存。
- KEK 若採介面填鑰模式，向客戶完成**部署前揭露**：材料遺失即資料永久不可解，
  產品不提供任何救回途徑。

### 1.7 設定登入告示

**位置**：系統設定 → 安全政策 → 登入告示。

登入頁在使用者登入之前顯示一段由貴方撰寫的文字，用來聲明「本系統僅供獲授權者使用、
所有操作將被記錄」。這段聲明的措辭屬貴方的法務與人資範疇，
產品不預設任何內容——**出廠是空的，空的就不顯示**。

**做法**：填寫標題（選填，上限 120 字元、單行）與內文（上限 2000 字元、可換行），
按儲存。存好後登出，開登入頁確認告示出現在登入表單之前、換行如預期。
內容為**純文字**：HTML 標記與連結不會被解讀，會原樣顯示。
內文清空即停止顯示（標題不會單獨顯示）。
每次變更留一筆稽核，含變更前後的全文。

> **內容在登入前對任何人可讀**，包含尚未登入與無帳號者。不要寫入內部主機名、
> 聯絡人分機、系統版本或任何只該給內部人看的資訊。

> **不做的話**：登入入口沒有任何存取聲明。事後要對未授權使用者主張「你已被告知」時，
> 沒有可指認的告知時點——系統能證明他登入過，不能證明他登入前看過什麼。

### 1.8 執行部署驗證

跑 `docs/QUICKSTART.md`「部署驗證」段的五步（服務起、後端健康檢查、前端可達、
登入鏈路、啟動日誌無 fatal）。

---

## 2. 版本升級程序

安裝包部署的正式升級入口是 `custodexa.sh upgrade`。下方保留編號的手動程序供舊原始碼部署參考，並說明腳本的檢查；它不是腳本轉換路徑。`custodexa.sh` 在寫入或停機前就會拒絕舊 git clone 樹。轉入安裝包請依[舊原始碼部署的手動遷移](#舊原始碼部署的手動遷移)規劃。

### 以管理腳本升級

> 適用於安裝包部署，自 1.13.0 起。

不支援把平台安裝在 CentOS 7。管理腳本需要 Bash 4.4 以上，可用 `bash --version` 查詢。CentOS 7 內建的 Bash 4.2 不符合此要求。CentOS 7 仍可作為被平台管理的主機。

**開始之前**

1. 讀 §2.0。其中適用於你這個部署的檢查照樣適用；腳本的預覽會提醒委託金鑰（`KEK_PROVIDER=kms`）
   要準備的事，但不會代為完成。
2. 規劃停機。停止服務會結束所有進行中的連線；預覽會顯示目前有幾條連線、預計停機多久。
   先公告維護時段，讓連線結束。
3. 在主機上的 `tmux` 或 `screen` 內執行升級，SSH 斷線時升級才不會中斷。

**開始升級。** 執行 `sudo /opt/custodexa/custodexa.sh`，在選單選「**升級**」，再選最新版、指定版本，
或已下載的安裝包（主機無法連網時）。回答預覽之前不會停止執行中的服務；安裝包檔案可能已下載並核對。自動化時可用對應的指令：

```bash
sudo /opt/custodexa/custodexa.sh upgrade                 # 只查詢有沒有新版，不做任何變更
sudo /opt/custodexa/custodexa.sh upgrade X.Y.Z           # 下載、驗證並升級
sudo /opt/custodexa/custodexa.sh upgrade /path/to/custodexa-X.Y.Z.tar.gz    # SHA256SUMS 放在同一處
```

從 1.14.0 起，重新執行 `get-custodexa.sh` 並以 `--dir` 指向既有部署時，腳本不會覆寫檔案，而是交給已安裝的 `custodexa.sh`。請在其選單選升級，或使用上方已安裝腳本的 `upgrade` 指令。

已安裝的腳本為 1.14.0 或更新版時，選定目標後選單會詢問映像來源；Enter 選 `auto`。指令未帶 `--images-from` 時使用 `auto`，依序嘗試本機、離線包、GHCR、Docker Hub、最後本機建置。`--images-from source` 先核對新版安裝包原始碼校驗和，再於本機建置 backend 與 frontend；較慢，且上游映像、基底映像與建置依賴仍須取得，不是完全離線選項，也不能與 `--images <映像包>` 同用。不帶目標的 `upgrade` 只查詢，不接受 `--images-from`。

從 1.13.x 安裝包部署第一次升到 1.14.0 時，由已安裝的 1.13.x 腳本啟動升級；該腳本不接受 `--images-from`，選單也沒有映像來源選項。執行時不帶此旗標，1.14.0 目標版會使用 `auto`。安裝 1.14.0 後，後續升級才可在選單或以 `--images-from source` 選擇原始碼建置。

`--yes` 代為回答確認，但不會略過稽核佇列的檢查。主機無法連到映像倉庫時，以 `--images <映像包>`
指定離線映像包，或先用 `load` 載入。已安裝的腳本只負責取得安裝包、以 `SHA256SUMS` 核對，
有 `cosign` 時再驗 `SHA256SUMS` 的簽章，然後解到 `releases/<版本>/`，交給新版的腳本執行升級。
降版、升到目前已安裝的版本、以及目前版本低於新版要求的最低來源版本，都會以結束碼 3 拒絕且不做任何變更；
最後一種情形畫面會列出須先升到的版本。

**腳本做什麼**

| 步 | 內容 | 對應的手動步驟 |
|---|---|---|
| 1 | 檢查：上述版本規則、上次沒有完成的升級、新映像、備份與（需要轉換資料庫時）轉換所需的空間（帶 `--backup-ref` 時腳本不做備份，不計備份）；需要轉換資料庫時，另檢查它能不能轉換（見下）；外接資料庫時，先檢查資料庫本身（見下） | §2.0 |
| 2 | 取得並驗證新版映像 | §2.2 |
| 3 | 預覽與確認；在此之前尚未停止執行中的服務 | |
| 4 | 最多等 120 秒讓稽核佇列歸 0。讀不到佇列時，只有系統回報已封存、且這個容器啟動後從未解封過才放行；其他情形一律停下，服務照常運作、沒有任何變更 | §2.3 步驟 3、§2.4 |
| 5 | 停止 backend、guacd、frontend（資料庫保持運作），並從後端日誌檢查有無排空逾時 | §2.3 步驟 4、§3.1 |
| 6 | 確認舊實例已完全停止：應用帳號的連線數為 0；外接資料庫而這次沒有用戶端時，改為警告（見下） | §2.3 步驟 5 |
| 7 | 記下快照並備份（見下） | §2.1 |
| 8 | 內建資料庫的資料在較舊的大版本時，把它轉換到 PostgreSQL 18；否則記為略過（外接資料庫，或已是 18）。見[把內建資料庫轉換到 PostgreSQL 18](#把內建資料庫轉換到-postgresql-18) | |
| 9 | 把 `current` 指到新版，準備錄影目錄 | §1.3、§2.5 |
| 10 | 啟動服務 | §2.5 |
| 11 | 最多等 180 秒，直到後端回應健康檢查 | §2.5 |
| 12 | 核對：版本、執行中的映像 ID、空資料庫、`schema_migrations` 仍包含升級前每一筆、`users` 與 `sessions` 筆數不變且 `audit_logs` 不減、四個金鑰指紋、單實例鎖、對外入口 | §2.5「升級後第一件事」、§2.7 |
| 13 | 記錄這次升級、清除舊版映像（見下）並印出結果 | §2.7 |

第 12 步若發現空資料庫（日誌有 baseline migration，或使用者數由多於一個降到一個以下），
會立即停止所有服務（含資料庫），且不改動任何資料目錄；畫面會說明要核對什麼，與 §2.5 相同。

升級成功後，畫面會列出留給人做的事：主金鑰模式需要時的解封，以及腳本做不到的 §2.7 檢查——
稽核鏈驗證、播放一段升級前的錄影、建一條測試連線並確認其指令出現在稽核紀錄。最後一項不可省略。
這些做完再讓使用者連線。

**升級後的舊映像。** 第 13 步把升級記為成功後，腳本會清除本產品的 backend 與 frontend 映像中，既不是新版也不是前一版的部分。部署因此在磁碟上保留兩個版本，`rollback` 要用的映像都還在。清理範圍：

- 映像的取得來源 repository（GHCR，以及發行清單為各映像列出的鏡像），和本機建置的 `custodexa-local/backend`、`custodexa-local/frontend`；
- 曾以 git clone 方式部署的主機留下的 `custodexa/backend`、`custodexa/frontend` tag。先前幾次升級累積舊映像的主機，會在下一次升級成功時一併清掉。

下列映像一律不清：上游映像（PostgreSQL、guacd、nginx、openssl、PostgreSQL 客戶端）、任何容器（執行中或已停止）使用的映像、`load` 與最近一次 `rollback` 記錄的映像，以及同時掛著其他 repository tag 的映像（例如你自己加的 tag）。映像逐個參照移除，不強制刪除。刪不掉的會列為警告，附上要手動執行的 `docker rmi` 指令，升級結果仍是成功。完成畫面列出清除的映像數與釋放的空間；沒有可清除的映像時不顯示這一段。升級失敗或中斷時不清除，`install`、`rollback`、`restore`、`load` 也不清除。

要保留所有映像，在 `upgrade` 指令加上 `--keep-images`，完成畫面會說明已略過清理。發起升級的是已安裝的腳本，所以這個旗標只有在該腳本為 1.17.6 或更新版時有效；更早的腳本會以未知選項拒絕 `--keep-images`，所以由它發起的升級一律會清理。被清掉的舊版本，日後還原它的備份前需要重新取得，見[備份與還原 §5](./backup-and-restore.md#以-restore-還原)。

**第 7 步的備份。** 預設由腳本做停機備份，內容見
[備份與還原 §3.8](./backup-and-restore.md#38-管理腳本做的備份安裝包部署)：`backups/` 裡的一個備份檔，含錄影與升級當時腳本的紀錄，且不加密（[升級所做的備份](./backup-and-restore.md#升級所做的備份)）。它不會問錄影或加密的問題。在終端機上，腳本會先問要不要做這份備份，
你也可以改用自己的備份，例如虛擬機或儲存設備快照：

- 畫面會列出稽核佇列確認清空的時間與服務停止的時間。請在此時做快照：快照必須在停止之後開始，
  並涵蓋資料目錄、`.env` 與 `tls/`；外接資料庫形態另須有停止之後開始的資料庫備份。
- 依序輸入快照名稱、開始時間、還原程序寫在哪裡，再以 `yes` 確認。開始時間早於停止時間會被拒絕；
  服務維持停止，畫面會印出重新啟動的指令。腳本無法檢查快照的內容。
- 沒有終端機時，三個參數一起給：`--backup-ref <名稱> --backup-time "YYYY-MM-DD HH:MM" --backup-restore <位置>`。
  這只在你於執行前、依 §2.4 確認稽核佇列後自行停止了服務時才接受；服務仍在執行就拒絕。
  時間必須晚於後端停止的時間，且後端日誌不能有排空逾時。

**外接資料庫時。** 腳本會像 `backup` 一樣備份外接資料庫（[備份與還原 §3.8](./backup-and-restore.md#外接資料庫的部署)），第 7 步兩種選擇都提供。為此，在第 1 步其他檢查之前，升級會從與其他映像相同的來源（這台主機、離線映像包、映像庫）取得目標發行版的 PostgreSQL 16、17、18 用戶端映像，對照目標的發行清單檢查，並用它們檢查資料庫。第一次升級到 1.16.0 也會取得它們；沒有映像庫連線的主機，請以 `--images <映像包>` 給目標的離線映像包，或先載入。資料庫能備份時，備份所需的空間與資料筆數的檢查與內建資料庫相同。

這次腳本無法備份資料庫時，原因可能是取不到用戶端映像、連不上伺服器、發行版沒有該主版本的用戶端，或資料庫有備份不支援的設定：

- 在終端機上、沒帶 `--yes` 時，升級繼續。預覽會說明原因，第 7 步只提供自備備份。
- 沒有終端機、或帶了 `--yes`，又沒帶 `--backup-ref` 時，升級會在停止任何服務之前以結束碼 3 拒絕，並依序印出該做的事：以 `stop` 停止服務，它會先排空稽核佇列；以 `status` 確認服務已停止；停止之後，開始自備的備份，涵蓋外接資料庫、資料目錄、`.env` 與 `tls/`（部署有的話），並記下開始時間；再帶 `--backup-ref`、`--backup-time` 與 `--backup-restore` 重新執行升級。
- 帶了 `--backup-ref` 時，升級既不取得用戶端映像，也不檢查資料庫。

第 6 步經由同一個用戶端計算應用帳號的連線數，仍有連線時，與內建資料庫一樣停下，並印出外接伺服器用的 `psql` 指令。這次沒有用戶端時（只能自備備份，或帶了 `--backup-ref`），腳本無法計算：第 6 步標為 WARN，升級在服務停止的狀態下繼續。此時請確認沒有其他主機上的 backend，例如備援主機，連著資料庫。沒有用戶端時，第 12 步的核對也無法拿資料庫與升級前的狀態比對；請自己做這些比對（§2.5）。

**停下來時**

| 停在哪 | 狀態 | 怎麼做 |
|---|---|---|
| 第 1 到 4 步 | 舊版照常運作，沒有任何變更 | 排除畫面指出的原因後再執行一次升級 |
| 第 5 到 7 步 | 服務已停止；版本與資料都沒變 | 用畫面上的指令啟動舊版，或排除原因後再執行一次升級 |
| 第 8 步 | 資料庫轉換失敗或被中斷 | 失敗後舊版已重新運作、沒有換版、舊資料沒有被改動：排除畫面指出的原因後再執行一次升級。中斷後，下一次 `upgrade` 會說明怎麼接續。兩種情形都寫在[把內建資料庫轉換到 PostgreSQL 18](#把內建資料庫轉換到-postgresql-18) |
| 第 9 到 12 步 | 新版已經換上 | 先執行 `sudo /opt/custodexa/custodexa.sh status`，畫面會說明升級停在哪一步與記錄檔位置。要回到舊版，請依[備份與還原 §5.1](./backup-and-restore.md#51-以管理腳本升級後回到升級前的版本)執行 `sudo /opt/custodexa/custodexa.sh rollback`；再次升級前，請先回到上一版，也就是 `rollback` 完成，或 `restore` 完成（例如回退被拒時畫面印出的那一條）。以 `rollback --revert` 放棄回退會回到新版，升級仍然被拒 |

如果在第 9 到 12 步按下 Ctrl-C 或斷線，請先執行 `sudo /opt/custodexa/custodexa.sh status` 查看停在哪一步與記錄檔位置，再照上表的做法回到舊版。此時再執行 `upgrade`，可能只會說指定版本已安裝，並提示查看 `status`。
中斷在第 1 到 4 步，
或中斷在第 5 到 7 步但舊版已重新啟動時，下次升級會先警告再從頭開始。這些畫面上的指令都帶完整路徑、
專案名稱與 compose 檔，在任何目錄下都能執行。

**回到舊版。** 升級成功後要回到上一版，請依照完成畫面的指引操作。腳本會先核對升級紀錄、未完成的作業、資料庫和本機的上一版映像，確認能直接退回才列出 `rollback`。無法確認時，畫面會列出使用升級前備份的 `restore` 指令，或說明如何手動還原。
新版沒有改動過資料庫時，`rollback` 會把部署指回上一版並保留資料。升級把內建資料庫換了大版本時（自 1.23.0 起，見[把內建資料庫轉換到 PostgreSQL 18](#把內建資料庫轉換到-postgresql-18)），`rollback` 同樣能指回，但新版啟動後寫入的資料不在退回後的資料庫裡。還原該次升級所做的備份，備份之後記錄的一切會遺失；換成 PostgreSQL 18 之後的 `rollback` 也一樣。
細節見[備份與還原 §5.1](./backup-and-restore.md#51-以管理腳本升級後回到升級前的版本)。

#### 讀不到後端日誌時

管理腳本靠後端日誌確認稽核紀錄已經寫完。系統封存時，它在停止服務之前讀一次；升級時，後端停止之後還會再讀一次。升級之前，請先確認讀得到：

```bash
sudo docker logs --tail 1 custodexa-backend
```

有輸出且沒有錯誤就可以。若顯示 `configured logging driver does not support reading`，表示 Docker 的日誌設定不能讀回，例如 `none`，或關閉了本機快取的 `syslog`。這時請先改設定再升級；否則升級會停下，而且系統若沒有封存，會在服務已經停止之後才停下。過程會中斷所有連線，重新啟動 Docker 也可能停止這台主機上的其他容器，請安排維護時段。

1. 在 Docker 的設定檔（通常是 `/etc/docker/daemon.json`）把 `log-driver` 設為 `json-file` 或 `local`，並移除 `log-opts` 裡屬於原驅動的選項。要繼續用 `syslog`，則改為移除 `log-opts` 裡的 `cache-disabled`。若您自己的 compose 檔為後端設定了 `logging`，請改那裡。
2. 系統若是封存的，請先解封。封存時讀不到日誌，`stop` 不會停止服務。解不了封時，見本節最後。
3. 重新建立後端容器，因為既有容器會沿用舊的日誌設定。安裝包部署請逐行執行下列指令，`/opt/custodexa` 請換成實際的部署資料夾。第一行會要求確認，請回答 `y`。重新啟動 Docker 可能會自動帶起服務，請繼續執行第三行：

   ```bash
   sudo /opt/custodexa/custodexa.sh stop
   sudo systemctl restart docker
   sudo bash -c 'cd /opt/custodexa && set -a && . ./current/images.env && set +a && docker compose --project-directory . up -d --force-recreate backend'
   sudo /opt/custodexa/custodexa.sh start
   ```

   其他 Compose 部署請重新啟動 Docker，再執行 `docker compose up -d --force-recreate backend`。
4. 採 `KEK_PROVIDER=ui` 或 `kms` 時，請解封系統。然後再執行一次上面的 `docker logs` 指令。

**解不了封時**（例如連不上金鑰服務），請在步驟 3 的第一行之前，先手動停掉後端容器：

```bash
sudo docker stop custodexa-backend
```

後端已經不在執行，`stop` 就會繼續。這樣做會略過稽核紀錄的確認：後端這次啟動之後，系統若曾經解封過，可能有稽核紀錄沒有寫入。日誌讀得到之後，系統仍封存也可以升級。

#### 把內建資料庫轉換到 PostgreSQL 18

> 適用於使用內建資料庫的安裝包部署，從執行 PostgreSQL 16 的版本升到 1.23.0 或更新版時。使用外接資料庫的部署不受影響：腳本不會連上外接伺服器去變更它，第 8 步對它記為略過。

自 1.23.0 起，內建資料庫是 PostgreSQL 18.6；更早的版本執行 PostgreSQL 16，其社群支援在 2028 年 11 月結束。大版本不能靠換映像來變更，所以升級在第 8 步轉換資料。你照常執行 `upgrade`（從選單或指令列都可以），資料庫的部分不需要手動做任何事。低於 1.17.0 的部署一開始就會被拒絕（結束碼 3，沒有任何變更），畫面會指出要先升到哪個版本（`upgrade 1.17.0`）；請先升到 1.17.0 或更新的版本，再升到 1.23.0。

**第 8 步做了什麼**

- 第 8 步在第 7 步備份之後、第 9 步換上新版之前執行，且只在要升上去的版本所帶的資料庫大版本比目前執行的新時執行。資料已在該版本，或資料庫是外接的，第 8 步就略過。服務在這整段期間保持停止，所以升級的停機時間包含轉換。
- 腳本用 PostgreSQL 18 的匯出工具，從仍在運作的舊資料庫伺服器另做一次獨立的匯出。它不取用第 7 步備份檔裡的資料庫，所以帶 `--backup-ref` 時轉換的做法相同。
- 它在 `${DATA_PATH}/postgresql/18/docker` 建立新資料庫，編碼與定序和舊的相同，並開啟資料校驗碼（data checksums），再以單一交易匯入，遇到第一個錯誤就中止。
- 新版啟動之前，它比對兩邊的資料庫：每個資料表的筆數、`schema_migrations` 的每一列、每個序列的目前值、編碼與定序都必須相等，資料校驗碼（data checksums）必須回報 `on`。然後更新查詢規劃器使用的統計資訊。
- 舊的資料庫資料夾 `${DATA_PATH}/postgres` 不會被轉換寫入、改名或刪除，轉換失敗時也一樣。舊資料庫伺服器在轉換期間持續運作，會像任何運作中的 PostgreSQL 一樣更動自己的檔案，那不算轉換動作。
- 畫面顯示目前的子步驟（匯出、建立新資料庫、匯入、核對、統計資訊）、已經過時間與預估時間，以及資料大小。請不要中斷；中斷也不會損壞舊資料。

**停機之前的空間與內容檢查**

第 1 步在停止任何服務之前做這兩項檢查。被拒絕時沒有任何變更。

- **可用空間。** 每一筆寫入都算在它實際落到的檔案系統上，落在同一個檔案系統的項目合計：`backups/` 裡的備份、Docker 映像儲存區裡的新映像、新資料庫（資料庫大小加 2 GiB）與暫時匯出檔（資料庫大小）。它們在同一個檔案系統時，除了備份與映像之外，轉換約需資料庫大小的兩倍再加 2 GiB。帶 `--backup-ref` 時不計備份，但仍計轉換。這些位置中任一處判定不出所在的檔案系統或可用空間時，升級會拒絕並指出是哪個位置。拒絕畫面會逐個檔案系統列出需要量與可用量。
- **腳本無法轉換的內容。** 資料庫有 `plpgsql` 以外的擴充、有自訂 tablespace，或有授權給應用帳號、`PUBLIC` 與 `pg_` 開頭的內建角色之外的角色時，升級會拒絕並指出名稱。腳本不轉換這樣的資料庫；請依[資料庫含額外設定時](#資料庫含額外設定時)移除指出的設定，再執行一次升級。

**怎麼看預覽。** 在任何東西停止之前顯示的預覽有一段資料庫轉換。它說明資料庫會從 PostgreSQL 16 換成 18 以及原因；舊資料保留在哪裡；每個檔案系統所需與可用的空間；預估時間，以分鐘範圍表示（下限是估計值，上限是兩倍，磁碟慢時可能更久），這個時間會加進預計停機時間；轉換失敗時版本不變、舊版照常運作；以及轉換之後回到舊版的兩條路（見下）。公告停機時段之前，請先讀停機時間與空間。

**轉換失敗時**

任一子步驟失敗時，腳本依序做這些事：移除暫時容器；把新資料庫資料夾改名為 `postgresql.failed-convert-<時間>` 並保留供診斷；刪除暫時匯出檔；記下轉換失敗，以及這次的停機確認、備份與快照不得再沿用；然後重新啟動舊版的應用服務並等到健康。升級記為失敗在第 8 步。畫面會指出失敗的子步驟與原因，說明舊版已重新運作、沒有換版、舊資料沒有被改動，並給出保留資料夾與日誌的位置。

這之後可以放心再執行一次升級。排除原因後，執行同一個指令：

```bash
sudo /opt/custodexa/custodexa.sh upgrade 1.23.0
```

新的一次是從第 1 步開始的全新升級：排空稽核佇列、停止服務、確認連線數為 0，並做新的備份與快照。失敗那次的任何東西都不沿用，因為舊版回來之後可能已經接受過寫入。帶 `--backup-ref` 時，你自備的備份必須在這次新停機之後開始；失敗那次的備份會被拒絕。舊服務無法重新啟動時，腳本會印出恢復它們的指令，不會自行處理。

**轉換被中斷時**

第 8 步期間斷電或行程被強制結束，可能留下暫時容器與建到一半的資料夾。下一次 `upgrade` 先完成或核對任何未完成的資料夾改名（腳本在改名之前就先記下每一次改名），再決定怎麼接續，畫面會說明適用哪一種情形：

- 舊服務正在執行，或無法證明它們自第 5 步以來一直停著：整個升級重跑：先檢查與預覽，第 4 步排空稽核佇列、第 5 步停止服務、第 7 步做新的備份。服務會再停一次。
- 服務停著，且能證明自第 5 步以來沒有任何服務被啟動過：升級移除暫時容器，把建到一半的資料夾改名為 `postgresql.partial-convert-<時間>`，並沿用第 7 步的備份重新執行第 8 步。
- 中斷發生在失敗轉換的收尾期間：視同上述的轉換失敗，從第 1 步全新升級。

這樣的升級未完成時，其他子命令會拒絕並印出同一則提示。腳本無法判斷改名讓兩個資料夾中的哪一個留在原位時，不會啟動任何資料庫，而是列出兩個路徑與各自的版本檔，等你確認；見[資料目錄改名中斷時](#資料目錄改名中斷時)。

**失敗的轉換留下什麼。** `postgresql.failed-convert-*` 與 `postgresql.partial-convert-*` 資料夾只被暫時的轉換容器寫過，應用從未使用。它們佔用空間，下一次的空間檢查會把這些空間再算一次。部署仍在舊版且健康時，下一次 `upgrade` 只在第 1 步的空間檢查不足時處理它們：逐一列出路徑與大小，在終端機下詢問是否先清除（預設為否），然後重新計算空間；空間足夠時不會提到它們，資料夾留在原處。沒有終端機時什麼都不清除；因空間被拒絕時會列出它們，並說明在終端機下重跑升級就能選擇清除。1.23.0 運作之後，同樣的資料夾可用 `db-upgrade --remove-old` 清除（見下）。

**升級之後。** 第 12 步另外核對資料夾是 PostgreSQL 18、伺服器回報版本 18，且資料位於該版本指定的資料夾；migration、筆數與金鑰指紋的核對照舊。完成畫面說明舊的 PostgreSQL 16 資料保留在哪裡、佔多少空間。它會一直保留到你清除為止：腳本從不自行清除。

**轉換之後回到舊版。** 有兩條路：

- 只要舊的 PostgreSQL 16 資料夾還在，`rollback` 就可以跨資料庫版本回到上一版。它以升級時原樣保留的那個資料夾啟動上一版，並把 PostgreSQL 18 資料夾改名為 `postgresql.rolled-back-<時間>` 保留。新版從未啟動過時，不會遺失任何資料。新版啟動過時，**它寫入的資料不在回退後的資料庫中**：稽核紀錄、連線紀錄、錄影索引（錄影檔留在磁碟上，但資料庫已不認得它們），以及設定與帳號的異動。預覽在你確認之前就說明這些；確認的預設為否，沒有終端機時需要 `--yes`（警告照樣印出）。
- 以升級所做的備份執行 `restore`（畫面會給出路徑）會回到同一個時間點，遺失的範圍也相同。

之後再升級，會重新轉換舊資料；保留在 `postgresql.rolled-back-<時間>` 的資料不會合併回來。舊資料夾已被清除時，`rollback` 會拒絕、不做任何變更並印出 `restore` 指令；它還原的是升級當時的資料，所以之後記錄的一切都會遺失。規則與指令見[備份與還原：跨資料庫大版本回到上一版](./backup-and-restore.md#跨資料庫大版本回到上一版)。

**清除舊的資料庫資料夾。** 只有你能清除，從選單（**資料庫升級**）或用下列指令：

```bash
sudo /opt/custodexa/custodexa.sh db-upgrade               # 顯示資料庫版本；提供清除保留的資料夾
sudo /opt/custodexa/custodexa.sh db-upgrade --remove-old  # 列出保留的資料夾，清除你確認的那些
sudo /opt/custodexa/custodexa.sh status                   # 資料庫版本、資料位置、校驗碼、保留的資料夾
```

清單列出每個保留資料夾的完整路徑、版本與大小：舊的 `postgres/`（目前資料夾不是它時）、`postgresql.before-convert-*`、`postgresql.rolled-back-*`、`postgres*.before-restore-*`（`restore` 保留的）、`postgresql.failed-convert-*`、`postgresql.partial-convert-*`，以及清除到一半的 `*.removing-*`。保留的舊資料庫只有在下列全部成立時才提供清除：目前資料位於該版本的資料庫版本且資料庫健康；上一次升級已結算為成功；新版至少啟動過一次；沒有未完成的升級、指回或還原。有一項不成立時，畫面會說明是哪一項，並且不清除任何東西。清除在終端機下要求輸入確認字，沒有終端機時要 `--yes`。確認之前，畫面會說明清除無法復原、上一版的資料清除之後 `rollback` 就不能再回到上一版（只能用升級所做的備份），以及該備份在哪裡。資料夾會先改名為 `<名稱>.removing-<時間>` 再刪除；被中斷的清除會在下一次 `status` 看到，可以重跑。失敗轉換的資料夾條件較寬：部署健康、除了記為失敗的第 8 步之外沒有未完成的操作，且該資料夾不是目前或上一版的資料目錄。

**選單。** 使用內建資料庫時，主選單的第 8 項是**資料庫升級**，位於載入離線映像包與說明之間（說明移為第 9 項）。第 1 到 7 項與 0 的編號不變，外接資料庫時選單沒有這一項。這一項執行 `db-upgrade`。在 1.23.0 上它會說資料庫已是這個版本支援的最新版，因為轉換已在第 8 步做過；這個入口是為之後的版本保留的。外接資料庫時它只說明資料庫由你自己管理，並以結束碼 0 結束。資料比程式新時，它會拒絕並說明要升級程式。

##### 資料目錄改名中斷時

腳本在幾個地方會改名整個資料庫資料目錄：轉換失敗後把新資料庫移到一旁、回到上一版時把 PostgreSQL 18 的目錄保留為 `postgresql.rolled-back-<時間>`、清除前先改名。每一次改名在動手前先寫進 `state.json`，改完再標為完成。執行在兩者之間被切斷時，下一個會啟動資料庫的指令（`upgrade`、`rollback --resume`、`rollback --revert`、`start`、還原）會先讀這筆紀錄。兩個目錄剛好只有一個存在時，腳本自己把紀錄補完：來源還在就做完改名，只剩目的地就標為已完成，你不會看到任何畫面，也不會被詢問。

兩個目錄都在、或都不在時，腳本無法判斷發生了什麼。它不啟動任何資料庫服務、不改動任何目錄，並印出它當時在做的操作、兩個路徑、各目錄的 PostgreSQL 版本（該目錄 `PG_VERSION` 檔的內容）與大小。硬要啟動，可能在空目錄初始化一個沒有資料的新資料庫，或讓服務接到不完整的資料。處理方式：

1. 先不要改名、移動或刪除任何東西。用 `ls -ld` 與 `du -sh` 看兩個目錄，並讀各自的 `PG_VERSION`（PostgreSQL 18 的配置在 `18/docker/` 之下）。「上次的操作」那一行說明這兩個目錄原本的用途。完整的那一份，是版本符合預期、大小合理、修改時間較新的那一份。
2. **兩個都在**：把完整的那一份留在兩個路徑之一，另一份用你自己的名稱搬出資料目錄（確定之前不要刪除）。兩個路徑剛好只剩一個後，重新執行同一個指令：留下的是來源路徑，腳本做完紀錄中的改名；留下的是目的地路徑，腳本把它標為已完成。
3. **兩個都不在**：資料被移到別處，或被刪除。找找看有 `PG_VERSION` 的目錄（例如 `sudo find / -maxdepth 9 -name PG_VERSION -not -path '/proc/*' -not -path '/var/lib/docker/*' -not -path '*/base/*' 2>/dev/null`；資料可能在另一顆磁碟上），放回畫面上的來源或目的地路徑，再重新執行同一個指令。
4. 找不到完整的資料、或無法判斷哪一份才對時，不要猜：用升級時做的備份還原。畫面會印出指令（`sudo /opt/custodexa/custodexa.sh restore <那份備份>`），見[備份與還原](./backup-and-restore.md)。

資料目錄只是沒有 `PG_VERSION`、也沒有改名紀錄時，同樣的指令會以較短的畫面拒絕（「資料目錄不完整」）：到保留下來的 `postgresql.*` 目錄中找回資料，或照上面的方式用備份還原。尚未建立資料目錄的全新安裝不受影響。

##### 資料庫含額外設定時

升級第 1 步拒絕並指出擴充套件、自訂 tablespace 或角色時，適用本節。腳本不轉換這樣的資料庫，本節的操作也不由腳本代勞：以下指令由你以資料庫管理者的身分，對舊資料庫執行；舊版仍在原處時，舊資料庫持續運作。請在部署資料夾中執行；`DB_USER` 與 `DB_NAME` 來自 `.env`（取得方式見[備份與還原 §2.3](./backup-and-restore.md#23-本文-shell-指令如何取得部署變數動手前先讀)）。把角括號中的名稱換成拒絕畫面印出的名稱。

**先備份。** 移除這些設定會改動資料庫，所以在第一個指令之前先做一份可以退回的備份：

```bash
sudo /opt/custodexa/custodexa.sh backup
```

**擴充套件。** 列出 `plpgsql` 以外的擴充套件：

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "SELECT extname, extversion FROM pg_extension WHERE extname <> 'plpgsql'"
```

逐一移除拒絕畫面指出的擴充套件。若有你的物件依賴該擴充套件，指令會拒絕並列出依賴它的項目；請先處理那些物件，不要加 `CASCADE`，因為 `CASCADE` 會把它們一併刪除。上面的查詢不再回傳任何列，就表示已沒有擴充套件。

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "DROP EXTENSION <extension name>"
```

**自訂 tablespace。** 列出兩個內建 tablespace 以外的 tablespace，以及存放在其中的物件：

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "SELECT spcname, pg_tablespace_location(oid) FROM pg_tablespace
   WHERE spcname NOT IN ('pg_default', 'pg_global')" -c \
  "SELECT n.nspname, c.relname, c.relkind FROM pg_class c
   JOIN pg_namespace n ON n.oid = c.relnamespace
   JOIN pg_tablespace t ON t.oid = c.reltablespace
   WHERE t.spcname NOT IN ('pg_default', 'pg_global')"
```

把該 tablespace 中的全部物件移到預設 tablespace，再刪除該 tablespace。搬移會重寫每張表的檔案並在執行期間鎖住該表，請選在離峰時段。上面兩個查詢都不再回傳任何列，就表示已沒有自訂 tablespace。

```bash
docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "ALTER TABLE ALL IN TABLESPACE <tablespace name> SET TABLESPACE pg_default" -c \
  "ALTER INDEX ALL IN TABLESPACE <tablespace name> SET TABLESPACE pg_default" -c \
  "ALTER MATERIALIZED VIEW ALL IN TABLESPACE <tablespace name> SET TABLESPACE pg_default" -c \
  "DROP TABLESPACE <tablespace name>"
```

**應用帳號以外的角色。** 列出不是應用帳號與 `pg_` 開頭內建角色、卻在應用 schema 的物件（資料表或序列、欄位、schema、函式、型別、大型物件、外部伺服器）、預設權限（`ALTER DEFAULT PRIVILEGES`）或資料庫上持有權限的角色。這與升級所用的判準相同：

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "WITH us AS (SELECT oid FROM pg_namespace
     WHERE nspname NOT IN ('pg_catalog', 'information_schema') AND nspname NOT LIKE 'pg\_toast%')
   SELECT DISTINCT r.rolname FROM (
     SELECT relacl AS acl FROM pg_class WHERE relnamespace IN (SELECT oid FROM us)
     UNION ALL SELECT a.attacl FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
       WHERE c.relnamespace IN (SELECT oid FROM us)
     UNION ALL SELECT nspacl FROM pg_namespace WHERE oid IN (SELECT oid FROM us)
     UNION ALL SELECT proacl FROM pg_proc WHERE pronamespace IN (SELECT oid FROM us)
     UNION ALL SELECT typacl FROM pg_type WHERE typnamespace IN (SELECT oid FROM us)
     UNION ALL SELECT defaclacl FROM pg_default_acl
     UNION ALL SELECT lomacl FROM pg_largeobject_metadata
     UNION ALL SELECT srvacl FROM pg_foreign_server
     UNION ALL SELECT datacl FROM pg_database WHERE datname = current_database()
   ) s CROSS JOIN LATERAL aclexplode(s.acl) a
   JOIN pg_roles r ON r.oid = a.grantee
   WHERE a.grantee <> 0 AND r.rolname !~ '^pg_' AND r.rolname <> current_user"
```

對每個角色，先確認沒有任何程式還用它登入，再把它擁有的物件轉給應用帳號、撤銷它的授權並刪除它。`DROP OWNED` 也會移除該角色的預設權限，且只撤銷目前資料庫內的授權；若 `DROP ROLE` 回報該角色在另一個資料庫仍持有權限，請對那個資料庫（改 `-d`）先執行同樣的兩條語句。上面的查詢不再回傳任何列，就表示已沒有這類角色。

```bash
docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U "${DB_USER:?}" -d "${DB_NAME:?}" -c \
  "REASSIGN OWNED BY <role name> TO CURRENT_USER" -c \
  "DROP OWNED BY <role name>" -c \
  "DROP ROLE <role name>"
```

**重新執行升級。** 三個查詢都清空後，執行與先前相同的指令：

```bash
sudo /opt/custodexa/custodexa.sh upgrade 1.23.0
```

**不想移除時。** 把這些設定留在你自己管理的資料庫伺服器上：依[備份與還原 §5.4，換到外接資料庫](./backup-and-restore.md#54-換到外接資料庫)把部署換到外接資料庫，再以外接資料庫部署的方式升級；腳本不會動外接資料庫（第 8 步會跳過）。

### 舊原始碼部署的手動遷移

以 git clone 為根的舊部署不能由 `custodexa.sh` 就地安裝或升級；腳本會在變更檔案或服務前拒絕。請規劃兩條路徑之一：核對本 SOP 的拓撲與備份後人工遷移；或在另一個乾淨目錄安裝發行包，再依[備份與還原](./backup-and-restore.md)手動還原。兩者都不是自動轉換，管理腳本也不提供可照抄的遷移命令。

1. 記下現行版、目標版、資料庫形態、儲存路徑與映像取得方式；排定切換前先確認來源版本和資料庫結構與目標版相容。
2. 規劃停機，禁止兩個環境同時寫同一資料庫。停止舊應用服務，確認連線與稽核佇列排空後，才取得一致備份。
3. 在同一停機時點備份資料庫、錄影、稽核檔、`.env` 與 `tls/`；另記外接資料庫與儲存位置，保管好 KEK 材料、其他金鑰與還原程序。例行備份不包含已匯出的證據產物。
4. 選另一乾淨目錄時，先核對並安裝發行包，還原資料前停止新應用服務。依目標拓撲調整路徑與部署設定；不可將舊樹的 compose 命令直接套到安裝包目錄。
5. 依[備份與還原](./backup-and-restore.md)對應的資料庫與檔案程序還原，再核對版本相容性、schema migration、資料筆數、金鑰指紋、錄影及對外入口，確認後才重新開放服務。期間舊實例保持停止。

具體檔案、資料庫與 compose 指令取決於舊版與部署拓撲；先在隔離副本驗證整套步驟，再用於運作中的部署。先前版本已完成轉換的安裝包部署仍是安裝包部署，其既有狀態與備份會繼續讀取。

### 2.0 先確定回退方案，確認前提成立，並做升級前預檢

**升級失敗時的回退路徑只有一條：還原備份**（程序見第 4 節）。代價是遺失最近一次備份
之後產生的全部資料，請據此決定備份時點與停機視窗，不要升級到一半才發現沒有退路。

**回退要兩樣東西，缺一樣都退不回去：升級前的備份，以及舊版的映像。**
備份見 §2.1；映像這一格特別容易漏——本專案自建的 backend、frontend 兩顆映像，參照都是 `custodexa/*:latest`，
新版一建置、或一載入交付的映像檔，就把同名 tag 覆蓋掉，舊版映像沒有另一個名字就找不回來了。
1.13.0 起這兩顆映像也發佈到 GitHub Container Registry，並鏡像到 Docker Hub（見 [README](../README.md#預建映像)「預建映像」一節），
但 repo 內的編排檔不引用已發佈的映像：照本 SOP 部署者，映像來源仍是原始碼樹的建置或交付的映像檔。
自行建置者見 §2.2 的另存 tag，以交付映像部署者請先確認舊版映像檔仍在手上。
guacd 服務不由本專案建置：1.13.0 起編排檔以版本加 digest 引用官方映像 `guacamole/guacd:1.6.0`，
舊版映像保有自己的名字。以映像檔交付時，交付的映像也包含這顆官方映像。

> **本節的適用範圍**：`Custodexa 1.0` 的資料庫 schema 以單一 baseline
> （`20260816_schema_baseline`）為起點，其後以**增量 migration** 演進（本版的七十四條見下 §2.5）；
> 因此本節適用於同屬 1.0 baseline 世代的版本更替，
> 也就是資料庫已套用過該 baseline 的部署。
>
> 若資料庫的 `schema_migrations` 表內含有本版程式碼不認識的版本值、而 baseline 尚未套用，
> 後端會拒絕啟動（見 §2.6）。這類跨越 baseline 世代的升級請視為「新裝＋資料移轉專案」，
> 移轉的範圍與工具須與交付方另行議定，不在本 SOP 之內。
>
> 請在規劃升級前確認貴方的來源版本。

> **單實例守衛的保證範圍**：本版起，第二個應用實例對同一資料庫啟動會被攔下並要求確認（§2.6b）。
> 這道互斥**只在守衛版之間成立**：不含守衛的舊版本不持鎖，首次自無守衛版升級到本版時，
> 新版能取得鎖**不代表**舊版已停。§2.3 步驟 5 的首次升級檢核就是為此而設，不可略過。

#### 升級到 1.31.0 之前

**開始升級之前，先確認沒有進行中的部署工作。** 升級時停止的是目前安裝的版本，所以這一次停止仍依那個版本的方式進行，1.31.0 的停止方式從下一次停止開始生效。請在「專用帳號部署」頁確認沒有「進行中」的工作；升級完成之前不要再送出新的工作，包括由 API token 送出的。

這一頁只列出您自己送出的工作，以及至少有一台主機的專用帳號歸您管理的工作，請由能管理全部資產專用帳號的人查看。還有主機在排隊時，工作會一直是「進行中」。想縮短等待，就開啟該工作，按「取消排隊中的 … 台」，再等正在進行的主機做完。只有送出工作的人，或能在全系統管理專用帳號的人可以取消。取消的主機可以在升級後重試。

**也請確認讀得到後端日誌。** 讀不到時升級會停下。檢查的指令與處理步驟見[讀不到後端日誌時](#讀不到後端日誌時)。

較早的版本停止時，若有部署工作正在收尾，最後那一步的稽核紀錄可能寫入資料庫卻沒有簽章。「操作日誌」頁的「完整性驗證」會把它們列為不符。同時符合以下幾點的紀錄，才屬於這種情形：

- 紀錄的時間在某次停止服務的期間。可以和後端日誌的「收到關閉訊號，開始優雅關閉」對照。
- 紀錄沒有簽章，金鑰版本（`key_version`）是 0。
- 紀錄的內容是主機動作的結束，例如專用帳號的設定、移除或部署結果，而且同一時間有對應的部署工作。

這些紀錄無法補簽，升級之後驗證仍會把它們列為不符。請記下停止的時間、工作編號與紀錄編號，作為說明。只符合其中一部分的紀錄，請照一般的不符紀錄調查。

從 1.31.0 起，停止服務期間結束的部署工作，稽核紀錄都有簽章。其他工作若超過停止的期限，少數情況下仍可能留下沒有簽章的紀錄。這時後端日誌通常有一行「金鑰已收回，稽核列沒有簽章」，可用動作、資源與時間對照。找不到對應那一行的紀錄，請照一般的不符紀錄調查。

在 1.31.0，到「金鑰管理」頁按「封存」時，封存前幾秒內的操作紀錄可能沒有簽章，包括登入和瀏覽頁面，不限於部署工作。「完整性驗證」會把它們列為不符，之後也無法補簽。紀錄本身仍在，後端日誌中每一筆都有一行「金鑰已收回，稽核列沒有簽章」，可用動作、資源與時間對照。

要減少這種情形，請在沒有其他人使用、也沒有進行中的工作時封存，並在開啟「金鑰管理」頁之後等 10 秒再按「封存」。只是要停止服務時，直接停止即可，不需要先封存。

封存時，如果有其他背景工作正卡住，例如在等資料庫回應，封存可能會失敗。這時狀態顯示「已封存（故障）」，再解封也不會成功。請先排除卡住的原因，例如確認資料庫正常，再重新啟動後端，然後照平常的方式解封。1.30.x 也有同樣的限制。

#### 升到 1.31.0

新增一條遷移。`20261231_executor_host_item_debug_info` 在 `executor_host_job_items` 加上 `debug_info` 欄，預設為空字串，沒有資料步驟。套用之後，回退的方式是還原升級前備份（§4.1），與「升到 1.30.0」所述相同。

**從 1.30.0 之前的版本升級時，** 也請讀中間各版的小節，它們的遷移會在同一次升級執行。若這次升級同時把內建資料庫轉換到 PostgreSQL 18，退回的方式見「升到 1.24.0」。退回 1.28.x 或更早的版本之前，請先照[退回 1.29.0 之前的版本](#退回-1290-之前的版本)處理。

- **新增一項對主機的查詢，預設開啟。** 平台登入主機建立、重新部署或移除專用帳號，卻拿不到 root 時，可以在主機上多執行幾條只讀的指令查原因。執行哪些指令、會留下哪些紀錄，見[平台拿不到 root 時](#平台拿不到-root-時)。主機監控嚴格的環境，請先在升級前讓所有部署工作結束或取消，因為還在排隊的主機會在升級後繼續執行。升級之後，在送出下一個工作之前關閉這項查詢。
- **讀取部署工作或稽核紀錄的整合程式，會看到兩個值改變。** 失敗的情形與以前相同，只有值不同：
  - sudo 可以使用，但規則不含平台需要的指令時，原因碼改為 `EXECUTOR_HOST_ESCALATION_DENIED`，原本是 `EXECUTOR_HOST_ESCALATION_UNAVAILABLE`。無法判斷原因時仍會使用舊的原因碼，兩個都要處理。
  - 登入之後、平台取得 root 之前就失敗的項目，`failed_step` 改為 `connect`，原本是 `host`。在 `steps` 裡，`connect` 的結果改為 `failed`，原本是 `ok`，而且不再有 `host` 這一筆。主機動作結束的稽核紀錄裡，停下的步驟也同樣改變。**因此 `connect` 不再只代表連不上主機或登入被拒，請用原因碼區分。** 升級前就失敗的項目維持舊的值。

升級之前，請先確認讀得到後端日誌，做法見[讀不到後端日誌時](#讀不到後端日誌時)。

**退回舊版。** 還原升級前的備份（§4.1、§4.2）。升級過的資料庫，不要用更早的版本啟動。舊版不會清除偵錯資訊，這些資訊會留超過 30 天，直到再次升級。後端在查詢某台主機的途中停止時，舊版還會把那一台標為「中斷」，不顯示已經查明的失敗，工作剛設定的專用帳號也會留在平台上。

#### 升到 1.30.0

新增兩條遷移。`20261225_executor_token_access` 在 `host_account_scans`、`assets`、`executor_host_jobs` 與 `executor_host_job_items` 加上可為空的欄位，重建 `host_account_scans` 上盤點狀態的約束，並在 `executor_host_job_items` 加一條約束。`20261226_executor_bulk_operations` 在 `executor_host_jobs` 加一個可為空的欄位，並放寬工作動作的約束。兩條都沒有資料步驟，也不改寫任何一列。套用任何一條之後，回退的方式是還原升級前備份（§4.1）：`custodexa.sh rollback` 不會停止任何東西，以代碼 3 結束，並印出 `restore` 指令，或在自備備份等情形下改為指引手動還原程序。若這次升級同時把內建資料庫轉換到 PostgreSQL 18，則例外，見「升到 1.24.0」所述。

升級之前先做這四件事：

1. 找出升級後會失去部分主機操作權的帳號與 API token，並調整它們的角色。做法見下面三節。
2. 檢視既有的讀寫 API token。讀寫角色含有管理專用帳號或盤點主機帳號權限的 token，升級後不必重新建立，就能讓平台連到主機。請讀[讀寫 token 能讓平台做什麼](./deployment-topology-limits.md#讀寫-token-能讓平台做什麼)，並撤銷不該有這種能力的 token。
3. 從 1.29.0 升級時，建議在沒有進行中的部署工作時才開始。升級前不久，開啟「資產 → 專用帳號部署」，看有沒有標示「進行中」的工作。這一頁只列出含有您可管理專用帳號之主機的工作，請由能管理全部資產專用帳號的人查看。
   - 等這些工作結束。想縮短等待，就開啟該工作，按「取消排隊中的 … 台」，再等正在進行的主機做完。只有發起工作的人，或能在全系統管理專用帳號的人可以取消。取消的主機可以在升級後重試。
   - 服務停止時仍在進行的主機，下次啟動時會標為「中斷」。平台不會自動重做，主機上可能做了一部分，也可能已經做完。升級後請開啟該工作，核對每一台中斷主機的結果，等工作結束後再用「重試…」。
   - 仍在排隊的主機會留在佇列，升級後平台會接著處理。

   1.29.0 停止時，進行中的主機可能用完寫入剩餘稽核紀錄的時間。若有紀錄沒能寫入，升級會停下，畫面會說明要檢查什麼。
4. 確認讀得到後端日誌。升級時要靠它確認後端停止時稽核紀錄已經寫完。檢查的指令，以及讀不到時的做法，見[讀不到後端日誌時](#讀不到後端日誌時)。

   下列三種情況升級會停下，服務維持停止：

   - 讀不到後端日誌。系統若是封存的，升級會在停止服務之前就停下，服務仍在運作。
   - 後端沒有在期限內自己停完，被強制結束。這時畫面只會說停止服務失敗；部分稽核紀錄可能沒有寫入。
   - 後端停止期間，有稽核紀錄寫不進資料庫。

   此時升級還沒有更動資料庫。請照畫面上的指令啟動舊版，排除原因後再升級。使用 `--backup-ref` 時，畫面只顯示原因：請執行 `sudo /opt/custodexa/custodexa.sh start` 啟動舊版，再次停止服務之後重新建立快照。

**API 呼叫端會看到的改變。**

- **確認共用憑證的台數。** 用共用憑證設定或更換專用帳號時，要確認的總台數現在也計入未完成工作中還在排隊的主機。自行計算這個數字的腳本可能收到 409，回應裡有正確的數字。
- **主機回報的訊息。** 以 API token 發出的請求不再收到主機回報的訊息。工作項目與資產專用帳號裡的 `diagnostic` 固定是空字串，`diagnostic_expired` 固定是 `false`，無法從這兩欄判斷是否曾有訊息。步驟與原因碼照常提供。
- **有效的 token 從不允許的位址使用時**，現在收到 403 `AUTH_API_TOKEN_SOURCE_NOT_ALLOWED`，不再是 401。見 [API token 因來源位址被擋時](./deployment-topology-limits.md#api-token-因來源位址被擋時)。

**升級前由 API token 設定位址的資產沒有標記。** 這些資產第一次連線時，只有由 API token 發起的連線才會產生新的告警「API token 首次記錄主機金鑰」。

##### 哪些人不能再操作看不到的主機

1.30.0 起，測試登入、主機帳號盤點與部署工作都另外要求帳號看得到該資產。帳號或 API token 只在下列情形看得到資產：

- 帳號是超級管理者或稽核人員。使用 API token 時，建立 token 所選的角色必須包含它。
- 持有含檢視資產權限的角色，以指定節點的方式指派，而且資產在這些節點內。**以全系統指派的檢視資產權限不算。**
- 帳號有該資產的連線授權。
- 帳號是審核人員，而且資產在它的審核範圍內。

下列指派會受影響，直接指派或透過使用者群組都一樣：

- 自訂角色含管理專用帳號或盤點主機帳號的權限，但沒有檢視資產。
- 自訂角色含上述任一權限，也有檢視資產，而以全系統指派。
- 內建的資產管理員以全系統指派。受影響的只有盤點，因為這個角色不能管理專用帳號。

| 動作 | 升級後，對帳號或 token 看不到的資產 |
|---|---|
| 測試登入，或讀取最近一次的結果 | 404，與資產不存在時相同 |
| 發起盤點，或忽略、重新開啟盤點發現 | 404，與資產不存在時相同 |
| 部署工作的送出前檢查 | 計入無法使用的台數，回應不說是哪一台 |
| 送出或重試部署工作 | 有一台就整批拒絕，回應只有台數 |

這些帳號在 1.29.0 也打不開這些資產、讀不到盤點結果，資產清單也不會列出它們。因此受影響的主要是腳本、API token 與 Terraform。1.29.0 的 API token 已經可以讀取最近一次測試登入的結果，以及忽略或重新開啟盤點發現，使用這些功能的自動化可能停止運作。設定或清除專用帳號，以及查看或取消工作，都與先前相同。

##### 找出受影響的帳號與 API token

在 1.29.0 的資料庫上執行這個查詢。它只會讀取，結果不含 token 的值或雜湊。請在部署資料夾存成 `executor-access-check.sql`：

```sql
WITH RECURSIVE actions (permission_key, by_login, by_token, token_needs_write) AS (
  VALUES ('asset:executor-manage', 'Login test, host jobs', 'Read last login test result', false),
         ('account:discover', 'Host account inventory', 'Ignore or reopen inventory findings', true)
), grants AS (  -- roles each active account holds now, directly or through a group
  SELECT ur.user_id, 'user' AS kind, ur.user_id AS subject_id, NULL AS group_name, ur.role_id, ur.scope_kind FROM user_roles ur
  UNION ALL
  SELECT m.user_id, 'user_group', ug.id, ug.name, gr.role_id, gr.scope_kind
  FROM user_group_roles gr
  JOIN user_groups ug ON ug.id = gr.user_group_id AND ug.deleted_at IS NULL
  JOIN user_group_members m ON m.user_group_id = ug.id
), counted AS (  -- roles that count: all of them for a login session (token_id 0), only the selected ones for a token
  SELECT g.*, 0::bigint AS token_id, a.permission_key FROM grants g CROSS JOIN actions a
  UNION ALL
  SELECT g.*, t.id, a.permission_key
  FROM api_tokens t
  JOIN api_token_roles tr ON tr.api_token_id = t.id
  JOIN grants g ON g.user_id = t.user_id AND g.role_id = tr.role_id
  CROSS JOIN actions a
  WHERE t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
    AND t.restore_generation = (SELECT restore_generation FROM authz_state WHERE id = 1)
    AND (tr.level = 'read_write' OR NOT a.token_needs_write)
), role_perms AS (
  SELECT r.id AS role_id, p.permission_key FROM roles r JOIN role_permissions p ON p.role_id = r.id
  WHERE r.deleted_at IS NULL AND r.builtin_key IS NULL
  UNION ALL
  SELECT r.id, k FROM roles r CROSS JOIN unnest(ARRAY['asset:view', 'account:discover']) k
  WHERE r.deleted_at IS NULL AND r.builtin_key = 'asset_admin'
), tree AS (  -- every node with everything below it
  SELECT id AS root, id FROM asset_groups WHERE deleted_at IS NULL
  UNION ALL
  SELECT t.root, c.id FROM tree t JOIN asset_groups c ON c.parent_id = t.id AND c.deleted_at IS NULL
), node_assets AS (
  SELECT DISTINCT b.subject_kind, b.subject_id, b.role_id, an.asset_id
  FROM role_binding_nodes b JOIN tree t ON t.root = b.node_id JOIN asset_nodes an ON an.node_id = t.id
), can_act AS (
  SELECT c.user_id, c.token_id, c.permission_key, a.id AS asset_id
  FROM counted c JOIN role_perms p USING (role_id, permission_key) CROSS JOIN assets a WHERE c.scope_kind = 'global'
  UNION
  SELECT c.user_id, c.token_id, c.permission_key, n.asset_id
  FROM counted c JOIN role_perms p USING (role_id, permission_key)
  JOIN node_assets n ON n.subject_kind = c.kind AND n.subject_id = c.subject_id AND n.role_id = c.role_id
  WHERE c.scope_kind = 'nodes'
), can_see AS (
  SELECT DISTINCT c.user_id, c.token_id, c.permission_key, n.asset_id
  FROM counted c JOIN role_perms v ON v.role_id = c.role_id AND v.permission_key = 'asset:view'
  JOIN node_assets n ON n.subject_kind = c.kind AND n.subject_id = c.subject_id AND n.role_id = c.role_id
  WHERE c.scope_kind = 'nodes'
), sees_all AS (
  SELECT DISTINCT c.user_id, c.token_id, c.permission_key
  FROM counted c JOIN roles r ON r.id = c.role_id AND r.deleted_at IS NULL
  WHERE c.scope_kind = 'global' AND r.builtin_key IN ('super_admin', 'auditor')
), affected AS (
  SELECT x.user_id, x.token_id, x.permission_key, count(*) AS assets,
         count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM asset_nodes an WHERE an.asset_id = x.asset_id)) AS without_node
  FROM can_act x JOIN assets a ON a.id = x.asset_id AND a.deleted_at IS NULL
  WHERE NOT EXISTS (SELECT 1 FROM can_see s WHERE (s.user_id, s.token_id, s.permission_key, s.asset_id) = (x.user_id, x.token_id, x.permission_key, x.asset_id))
    AND NOT EXISTS (SELECT 1 FROM sees_all s WHERE (s.user_id, s.token_id, s.permission_key) = (x.user_id, x.token_id, x.permission_key))
  GROUP BY 1, 2, 3
)
SELECT u.username AS account,
       CASE WHEN f.token_id = 0 THEN 'login session' ELSE 'API token' END AS used_through,
       COALESCE(t.name, '') AS token_name,
       CASE WHEN f.token_id = 0 THEN a.by_login ELSE a.by_token END AS action,
       f.assets AS assets_blocked,
       f.without_node AS of_which_in_no_node,
       (SELECT string_agg(DISTINCT r.name
                 || CASE WHEN c.group_name IS NULL THEN ' (assigned directly' ELSE ' (through group ' || c.group_name END
                 || CASE c.scope_kind WHEN 'global' THEN ', all system' ELSE ', selected nodes' END
                 || CASE WHEN EXISTS (SELECT 1 FROM role_perms v WHERE v.role_id = r.id AND v.permission_key = 'asset:view')
                         THEN ', includes asset view)' ELSE ', no asset view)' END, '; ')
        FROM counted c JOIN role_perms p USING (role_id, permission_key) JOIN roles r ON r.id = c.role_id
        WHERE (c.user_id, c.token_id, c.permission_key) = (f.user_id, f.token_id, f.permission_key)) AS roles_allowing_it
FROM affected f
JOIN users u ON u.id = f.user_id AND u.deleted_at IS NULL AND u.active AND u.kind = 'human'
JOIN actions a USING (permission_key)
LEFT JOIN api_tokens t ON t.id = f.token_id
ORDER BY 1, 2 DESC, 3, 4;
```

在同一個資料夾執行。`DB_USER` 與 `DB_NAME` 取自 `.env`（見[備份與還原 §2.3](./backup-and-restore.md#23-本文-shell-指令如何取得部署變數動手前先讀)）。使用外部資料庫時，請用自己的用戶端執行這個檔案。

```bash
docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U "${DB_USER:?}" -d "${DB_NAME:?}" \
  < executor-access-check.sql
```

每一列是一個帳號以登入或某一把 API token 使用的一類動作，以及升級後可能被拒的資產數。沒有任何列時，不必調整。

| 欄位 | 意義 |
|---|---|
| `account` | 帳號名稱。`API token` 的列是 token 的持有人 |
| `used_through` | `login session`：本人登入。`API token`：個人 API token |
| `token_name` | token 的名稱，本人登入的列為空 |
| `action` | `Login test, host jobs`：測試登入與讀取結果，以及部署工作的送出前檢查、送出與重試。`Host account inventory`：發起盤點、忽略或重新開啟發現。`Read last login test result` 與 `Ignore or reopen inventory findings`：同樣的動作中，1.29.0 的 API token 已經能用的部分 |
| `assets_blocked` | 這個動作在 1.29.0 可用、升級後可能被拒的資產數 |
| `of_which_in_no_node` | 其中不屬於任何節點的資產數。調整角色指派對它們沒有作用 |
| `roles_allowing_it` | 允許這個動作的角色。括號內依序是：直接指派或透過哪個群組、全系統或指定節點、角色是否含檢視資產 |

- **每一列都要分別處理。** 帳號本人沒有問題時，它的 token 仍可能受影響，例如建立 token 時沒有選到提供檢視的角色。
- **查詢可能多列，但不會少列。** 它沒有扣除連線授權與審核範圍。要核對某一列，請以該帳號登入後看資產清單，或以那把 token 呼叫 `GET /api/v1/assets`：清單上的資產不受影響。
- **`Ignore or reopen inventory findings` 不能只看這份清單**，因為清單也計入唯讀的角色。請確認 token 中含檢視資產的角色是讀寫，或帳號對這些資產有連線授權或審核範圍。
- **已撤銷、到期或因還原而失效的 token，以及停用或刪除的帳號，都不會列出。** 升級前若啟用帳號，或改動角色、群組或節點，請再查一次。

##### 調整角色指派

除非 token 很難更換，請用第一種方式。標示 `no asset view` 的角色只能用第一種。

| | 1. 另外指派一個只含檢視資產的角色，指定節點 | 2. 把既有角色改為指定節點 |
|---|---|---|
| 前提 | 沒有。既有指派保留 | 角色含檢視資產，而且沒有只在全系統才生效的權限 |
| 角色的其他權限 | 不變 | 一併縮小到這些節點 |
| 別人發起的部署工作 | 與先前相同。重試時還要看得到每一台目標 | 不能再取消或重試，除非另有全系統的指派提供管理專用帳號的權限 |
| 既有的 API token | 不會取得新角色。請重新建立 token 並選取兩個角色；需要改動內容時，兩個都選讀寫 | 使用這個角色的 token 不必重新建立 |

只有 token 受影響，而且持有人已有提供檢視的角色時，重新建立 token 並一併選取那個角色即可，不必改動指派。

指定節點的指派有三種情形涵蓋不到，請逐項檢查：

- **每個最上層節點都要各自指派。** 指派最上層節點會涵蓋它底下的全部內容，但沒有一個節點能涵蓋所有最上層節點。
- **之後新增的最上層節點不會涵蓋**，要另外指派。
- **不屬於任何節點、顯示在「未分組」的資產永遠不會涵蓋。** 請先把它放進節點。連線授權也能讓人看到它，但同時也讓那個人能連線。

調整之後再查一次。

**退回 1.29.0。** 唯一的方式是還原升級前的備份（§4.1、§4.2）。**1.30.0 遷移過的資料庫，不要用更早的版本啟動**，即使改動看起來很小：舊版不認得新版寫入的全部內容，也會繼續執行還在排隊的部署工作。主機上已經做的事不會隨資料庫退回。還原之前，先[匯出備份之後的清單](#還原或退回舊版之前先保留紀錄)。還原之後，照清單[逐台核對主機](#還原資料庫備份之後)。1.29.0 會拒絕含 `executor_credential_id` 欄的匯入檔，請改用舊的範本。

#### 升到 1.29.0

新增六條遷移。`20261221_system_alert_skipped_channels` 為 `system_alert_details` 加一個可為空的欄位 `skipped_channels`。`20261222_executor_host_jobs` 為主機準備建立三張表與它們的索引：`executor_host_provisions`、`executor_host_jobs` 與 `executor_host_job_items`，並重建 `credential_job_authorizations` 的一條約束，讓這張表接受這類工作。`20261224_executor_host_source_mode`、`20261224_executor_host_item_account_origin`、`20261224_executor_host_item_provision_origin` 與 `20261224_executor_host_item_provision_ref` 只調整這三張新表，從先前版本升級時它們還是空的。既有的列都不會改寫。套用之後，回退的方式是還原升級前備份（§4.1）：`custodexa.sh rollback` 不會停止任何東西，以代碼 3 結束，並印出 `restore` 指令，或在自備備份等情形下改為指引手動還原程序。若這次升級同時把內建資料庫轉換到 PostgreSQL 18，則例外，見「升到 1.24.0」所述。

**檢查各通道會排入哪些系統安全告警。** 升級前，推送門檻只適用於一般告警。升級後，新產生的系統安全告警也依同一設定篩選，既有設定維持不變。啟用中的通道若選「中、高等級」，低等級告警不會排入。若選「只有高等級」，低、中等級告警都不會排入。略過的告警仍記在告警頁，門檻不影響 syslog 轉發或已排入的通知。

有兩個例外。「告警分級調整」會排入每一個啟用中的通道。「通知通道變更」會排入被變更通道在變更前後設定讀得出來的各個目的地，不受該通道的門檻限制。其他啟用中的通道依各自的門檻篩選。

如要維持各等級的系統安全告警都排入，請在升級前開啟「系統設定 → 通知通道」。逐一編輯受影響的通道，將「推送哪些告警」設為「全部告警」並儲存。這也會讓各等級的一般告警都排入。事後調低門檻不會補排先前略過的告警。

**升級前先檢查 RDP 與 VNC 連線的檔案下載。** 安全政策「檔案自資產下載」開啟時（預設開啟），使用者升級後就能在這些連線中下載檔案。
不想開放時，請先關閉這項政策。它同時管 SFTP、K8s 與查詢結果匯出，關閉後這些新的下載也會被拒絕。

**決定 RDP 的 Shared 檔案放在哪裡。** 以前放在 guacd 容器的記憶體。升級後改為主機上 `${DATA_PATH}/rdp-shared` 的明文檔案。平台會在連線結束時嘗試刪除。連線異常結束或刪除失敗時，檔案可能留在目錄裡。

- 要維持放在記憶體，請在升級前於 `.env` 設定 `RDP_SHARED_PATH=rdp-shared-memory`。
- 要放在獨立且加密的分割區，請把 `RDP_SHARED_PATH` 設為該分割區中一個新建目錄的絕對路徑。
  這個目錄只能給 Shared 使用，不能與其他資料或備份來源重疊。後端會改變它的擁有者與權限。
- 維持預設時，請對 `DATA_PATH` 所在磁碟執行 `df -h`。預設門檻下，升級後可用空間低於 5 GiB 時，新的 RDP 連線沒有 Shared，也不能上傳。
  請清出空間，或調整 `RDP_SHARED_MIN_FREE`。

**另外檢查以下幾點。**

- **升級時 Shared 裡的檔案會消失**，因為 guacd 容器會重建。請使用者先存好需要的檔案。
- **VNC**：後端要連得到目標主機的檔案傳輸埠。
- **自備反向代理**：檢查下載路徑的緩衝與逾時。
- **自行維護的 compose 檔**：`guacd` 與 `backend` 都要加上新的掛載，`backend` 另加 `RDP_SHARED_DIR`。沒有加時，RDP 仍可上傳，但沒有下載。

各項設定、代理的要求與 compose 片段，見[RDP 與 VNC 連線的檔案傳輸](./deployment-topology-limits.md#rdp-與-vnc-連線的檔案傳輸)。

**升級後**，開一條 RDP 連線，上傳一個小檔案再下載回來。Windows 主機以及無頭模式 Chrome 以外的瀏覽器尚未驗證，請以使用者實際使用的環境試一次。

**退回前一版時**，舊版會改回使用 guacd 容器的 `/tmp`，也不認得新目錄。**停止服務之前**，先請使用者把 Shared 裡還需要的檔案存到別處，並確認已經存好，因為停止服務就可能刪除它們。然後停止服務，核對實際掛載的是哪個目錄（尤其是設定過 `RDP_SHARED_PATH` 時），並列出其中的內容。確認全部都可以刪除之後，才自行刪除（§4.2）。設為 `rdp-shared-memory` 時，沒有目錄要清除。解除安裝時也一樣。

**平台可以代為準備專用帳號的主機。** 升級本身不會改動任何主機，已經設定的專用帳號照常使用。部署到主機之前，請先讀[專用帳號的主機準備](#專用帳號的主機準備)。之後若退回舊版，升級後部署的帳號會留在主機上，平台則失去它們的紀錄。請先照[退回 1.29.0 之前的版本](#退回-1290-之前的版本)處理。

**平台輪替 SSH 金鑰時，主機上找得到舊公鑰那一行，新公鑰就會沿用它的限制**，例如 `from=`。凡是由平台輪替 SSH 金鑰的帳號都是如此。找不到舊公鑰那一行，或新公鑰已經在檔案裡時，不保證沿用。限制重要的主機，輪替之後請核對。升級前輪替時已經失去的限制不會自動補回，處理方式見[限定來源位址](#限定來源位址)。

#### 升到 1.28.0

新增兩條遷移。`20261201_webauthn` 建立兩張表與它們的索引：`webauthn_credentials` 存放帳號登錄的 passkey，`webauthn_challenges` 存放登錄與使用 passkey 時短效的步驟。它不改動任何既有的表，沒有資料步驟，它的 `Down` 一律回傳拒絕的錯誤。`20261201_passkey_admin_alert_mark` 為 `users` 加一個可為空的欄位 `passkey_admin_alerted_at`，沒有資料步驟，也不改寫任何列。套用之後，回退的方式是還原升級前備份（§4.1）：`custodexa.sh rollback` 不會停止任何東西，以代碼 3 結束，並印出還原該升級備份的 `restore` 指令。若這次升級同時把內建資料庫轉換到 PostgreSQL 18，則例外，見「升到 1.24.0」所述。

- **升級時既有帳號沒有任何改變。** 升級後沒有任何帳號有 passkey，所以哪些帳號登入時需要第二步、怎麼完成，都和以前一樣。Passkey 是與驗證器 App 並列的第二步方式，只有在人們於個人資料頁或設定步驟登錄之後才會出現。
- **暫時還不能用 passkey 的部署。** 只有在 `PUBLIC_BASE_URL` 是主機為網域名稱的 https 位址，或主機為 `localhost` 的位址時，才能使用 passkey。不含句點的主機名稱（例如 `https://bastion`）不算網域名稱。值為空、為主機不是 `localhost` 的 http 位址、或以 IP 位址為主機時，passkey 的一切都不提供：個人資料頁說明這個系統不能使用 passkey 與原因，登入時的設定步驟只提供驗證器 App，`GET /auth/passkeys` 回報 `available` 為 false，原因在 `unavailable_reason`。後端在啟動時讀取這個值。請在人們登錄 passkey 之前定下主機名稱：每把 passkey 都綁定它登錄時的主機名稱，之後更換主機名稱會讓所有已登錄的 passkey 無法使用（[部署形態限制](./deployment-topology-limits.md#passkey-與對外位址)）。
- **能管理使用者的帳號要保留驗證器 App。** 有效權限包含 `user:manage` 的帳號，在有驗證器 App 之前不能登錄 passkey；有 passkey 時不能停用或重設驗證器 App；在設定步驟只會看到驗證器 App，不論多因素政策設成什麼。這類帳號若升級前沒有任何第二因子，只有在它嘗試新增時才受影響。
- **一則新的系統安全告警。** `passkey_only_admin`（預設嚴重度為中）針對持有 `user:manage`、有 passkey 但沒有驗證器 App 的帳號發出，權限在 passkey 登錄之後才授予時可能發生這種情形。每 10 分鐘檢查一次，帳號每進入這個狀態一次就發出一則；使用者清單在帳號維持這個狀態期間標示它。
- **API 呼叫端會看到什麼。** 登入回應新增 `mfa_methods`（帳號當下可用的第二步方式）與 `mfa_unavailable_reason`；要求設定的登入回應新增 `enrollment_methods`，對必須使用驗證器 App 的帳號另有 `enrollment_totp_required`。`totp_enabled` 仍然只指驗證器 App，而登入回應中的帳號、`GET /auth/me`、`GET /users` 與 `GET /users/:id` 新增 `passkey_count`。`POST /users/:id/mfa/disable` 現在也會移除該帳號的每一把 passkey 與進行中的 passkey 步驟，並回傳 `passkeys_removed`。以第二步完成登入的稽核列帶有 `mfa_factor`（`totp` 或 `passkey`），使用 passkey 時另帶該 passkey 的名稱。Passkey 的端點只接受人的登入；個人 API token 與 agent 憑證會被拒絕。
- **不要在 1.28.0 已遷移的資料庫上啟動更早的版本。** 更早的版本不認得 passkey，所以唯一的第二因子是 passkey 的帳號只憑密碼就能登入。支援的退回方式沒有這個問題：升級備份裡沒有任何 passkey，還原之後每個帳號的第二因子都是升級前的樣子。升級後登錄的 passkey 隨還原一起消失，再次升級後，它們的擁有者要重新登錄。

#### 升到 1.27.0

新增四條遷移。`20261120_notification_delivery_layer` 建立 `notification_messages` 表（存放指令告警與系統事件的通知內容），為 `system_alert_outbox` 加上欄位、約束與索引（本版起它存放所有類別通知的投遞），並為 `notification_channels` 加上 Slack 應用程式類型與四個欄位。它有一個資料步驟：把 `system_alert_outbox` 既有每筆投遞的分級，從所屬告警複製過來。`20261121_notification_delivery_last_failed` 與 `20261121_notification_delivery_ended_at` 各為 `system_alert_outbox` 加一個可為空的欄位，沒有資料步驟。`20261121_targeted_notification` 為對個人派送審核類通知，替 `notification_channels` 加上兩個欄位、一條約束與一個索引，替 `system_alert_outbox` 加上兩個欄位、兩條約束與一個索引（供送給個人的投遞使用），並重建投遞結束原因的約束與背景程序挑選到期投遞的索引，沒有資料步驟。系統安全告警的投遞隨告警記錄保存，所以第一條遷移的耗時隨 `system_alert_outbox` 的列數增長，請算進停機窗口。第一條與最後一條遷移沒有 `Down`：套用之後，回退的方式是還原升級前備份（§4.1）。

- **新版啟動前，先停掉舊版的每一個實例；不支援滾動升級。** 仍連著已遷移資料庫運行的舊版，會照它自己的規則投遞通知：它自己直接送出指令告警與系統事件，接收端可能收到兩次；它也會在投遞排入滿 72 小時後標為放棄。請停掉備機，以及位於其他主機或其他 compose 專案、連同一資料庫的任何實例（§2.3 的步驟 5 與管理腳本的步驟 6 會為此計算應用帳號的連線數）。若新版被單實例守衛攔下（§2.6b），表示還有另一個實例在跑：停掉那個實例，不要確認放行。
- **升級前已排入的投遞。** 仍在等待的系統安全告警投遞保留原本的目的地、投遞識別與嘗試次數，依新規則繼續。舊版最快每 10 分鐘重試一次、最長 72 小時，所以送往長時間故障通道的投遞，嘗試次數可能已達 48 次以上：啟動後的頭幾輪會把這些標為放棄（每輪最多 100 筆，約每 2 秒一輪），每個受影響的通道 24 小時內最多產生一則「通知投遞已放棄」。升級時正在故障的通道，預期會一次出現多筆放棄。舊版只放在記憶體中的指令告警與系統事件，在舊版停止時遺失，與以往相同；升級之後它們存在資料庫中。
- **投遞行為的改變。** 投遞在嘗試 48 次後放棄，約在第一次失敗後 70 小時，取代原本的「排入後 72 小時」；指令告警與系統事件也照同樣方式重試，不再是幾秒內重試三次，它們的投遞也可在各通道逐筆查看。webhook 與 Slack（Incoming Webhook）通道仍跟隨轉址，但最多 5 次（原本是 10 次），而且從 https 轉到 http、或轉到帶有儲存網址本來沒有之傳輸風險項的位址，現在會計一次失敗。完整規則見[部署形態限制](./deployment-topology-limits.md#系統安全告警與通知通道)。
- **webhook 接收端看到的改變。** 三種本文形狀的既有欄位，名稱、型別與意義都不變，每種形狀都多一個頂層 `notification` 物件。有一個值因為先前是錯的而改變：角色定義變更所產生的 `management_role_granted` 告警，不再把角色名稱當成 `recipient`，改帶 `other_holder_count`。連線申請逐項拒絕或逐項撤銷的通知新增參數 `item_asset_name`，是被決定那一項的資產（`asset_name` 仍是申請單的資產）。一次核准沒有涵蓋整張申請的全部項目時，核准的通知同樣帶 `item_asset_name`，值是這次核准的第一個項目的資產；這次核准多於一項時另帶 `approved_item_count`，仍有待審項目時另帶 `pending_item_count`。改密工作停止或失敗的提醒先前以指令告警的形狀送出（`event` 為 `command_alert`，`alert.rule_name` 是一句說明、`alert.command` 是處置說明）；現在是系統事件，`event` 為 `credential_rotation_alert`，`params.kind` 是機器碼（`authz_stopped`、`plan_failed`、`recovery_verify`、`candidate_abandoned`、`cleanup_pending`、`restart_interrupted`、`plan_reauth_incomplete`、`schedule_reauth_required`、`host_identity_stopped`），處置說明在 `params.detail`。以 `rule_name` 辨識這類提醒的接收端，需要改讀 `event` 與 `params.kind`。系統事件參數中的人員名稱一律是登入帳號，在通知分派到各通道時解析。
- **升級後對個人派送審核類通知是關閉的。** 同一時間只能在一個 Slack 應用程式通道上開啟，並需要額外的 Slack 權限；條件與限制見[部署形態限制](./deployment-topology-limits.md#系統安全告警與通知通道)。要開啟時，該 Slack 應用程式通道的網址主機必須是 `slack.com`，除非部署在 `NOTIFY_DM_EXTRA_HOSTS` 列出其他主機；沒有開啟對個人派送的通道不受這項檢查限制。
- **連結。** 只有 `PUBLIC_BASE_URL` 設為不帶使用者資訊、查詢字串與片段，也不含空白與 `<`、`>`、`|` 字元的網址時，通知才附上相關頁面的連結；否則通知照常送出但不附連結，啟動日誌會說明。
- **檢查點寬限。** 本版新增的告警批次審閱最長可能要 30 秒才提交。若 `AUDIT_CHECKPOINT_GRACE_SECONDS` 設在 30 秒以下，請在審閱者開始使用批次審閱前調到 30 秒以上；預設的 30 秒不需調整。原因與否則驗證會回報什麼，見[部署形態限制](./deployment-topology-limits.md#檢查點寬限與寫入稽核紀錄的交易)。

#### 升到 1.26.0

新增一條遷移 `20261118_api_token_role_level`。它加上兩個帶預設值的欄位：`api_token_roles` 的 `level` 與 `api_tokens` 的 `levels_recorded`。沒有資料步驟，不改寫任何一列，兩張表都很小。套用之後，回退的方式是還原升級前備份（§4.1）：`custodexa.sh rollback` 不停止任何服務，以結束碼 3 結束，並印出升級備份的 `restore` 指令。同一次升級也把內建資料庫轉換到 PostgreSQL 18 時的例外，即「升到 1.24.0」所述的那一條。

- **既有的 API token 照常運作。** 升級前建立的 token，每個授權角色都維持讀寫，token 清單會標出它是升級前建立的。1.26.0 起建立 token 時，每個授權角色各設為唯讀或讀寫，畫面預設唯讀。以 `role_ids` 建立 token 的請求仍把列出的每個角色授權為讀寫；`roles` 可為每個角色指定層級。授權角色全部為唯讀的 token，呼叫任何會改變資料的端點都會被 403 `AUTH_API_TOKEN_READ_ONLY` 拒絕。
- **不要讓較早的版本直接跑在 1.26.0 遷移過的資料庫上。** 較早的版本不認得層級，會把每個授權角色都當成讀寫，唯讀的 token 就能改變資料。支援的回退方式沒有這個問題：升級備份裡沒有升級後才建立的 token，而且以管理腳本還原時，還原前已存在的 API token 會全部終止。非得讓較早的版本跑在遷移過的資料庫上時，先撤銷每一把含有唯讀角色的 token。
- **API 呼叫端看到的機器碼與上限。** 下列回應改變：
  - 以已被使用的名稱建立使用者，由 400 改回 409，機器碼維持 `CONFLICT_USERNAME_EXISTS`。
  - 以其他帳號使用中的電子郵件建立使用者，回 409 `CONFLICT_EMAIL`，與修改使用者時相同；原本回 500。比對時不分大小寫。
  - 兩個請求同時建立同一個使用者名稱、同一個電子郵件或同一個自訂角色名稱，或同時把兩個自訂角色改成同一個名稱時，沒搶到的那一個回上述的 409，不再回 500。
  - 儲存或刪除一個期間被別人改過的自訂角色，回 409 `ROLE_DEFINITION_VERSION_CONFLICT`。`ROLE_DEFINITION_CONFLICT` 現在只表示名稱已被使用。
  - 刪除仍有掛載的共用憑證，回的仍是 409 `RULE_CREDENTIAL_IN_USE`，另外多了標準的 `error` 欄位；`code`、`assets` 與呼叫者範圍外的台數仍在頂層。
  - 資產列表與使用者列表的 `page_size` 上限為 1000。超過 1000 的整數會降為 1000，回應回報實際套用的值；原本一頁取更多筆的呼叫端要改為讀取後續各頁。不是整數的值，包括位數多到無法當成數字讀取的值，與先前一樣套用預設的 20。
- **私鑰的公鑰指紋。** 資產的帳號列與共用憑證會回報公鑰指紋，對象是升級後寫入或更換的私鑰。升級前保存的私鑰沒有指紋，以它連線不受影響；例外是平台為堡壘機專用帳號產生的金鑰，它原本就有指紋，升級後照舊。DSA 私鑰照常接受、照常可用，但一律沒有指紋，因為它的公鑰無法由私鑰本身確認。重新設定同一把私鑰就會記錄；與任何由人設定的秘密一樣，這會建立新的秘密版本，並產生系統告警「使用了自訂秘密」。共用憑證回報的是現行版本的指紋；輪替進行中或中斷之後，某一台資產的帳號列可能回報不同的指紋，那一台實際用哪一把鑰以帳號列為準。
- **設定私鑰時的檢查更嚴格。** 公鑰部分與私鑰部分不相符的私鑰，會被當成無效私鑰拒絕。已保存的金鑰不會重新檢查。

#### 升到 1.25.0

新增一條遷移 `20261115_user_group_name_live_unique`。它把使用者群組名稱的唯一索引 `idx_user_groups_name` 換成只計入未刪除群組的索引。沒有資料步驟，不改寫任何一列；已刪除的群組保留原本的名稱。新索引比舊索引寬鬆，既有資料不會讓升級停下來；使用者群組表很小，建立索引只要片刻。套用之後，回退的方式是還原升級前備份（§4.1）：`custodexa.sh rollback` 不停止任何服務，以結束碼 3 結束，並印出升級備份的 `restore` 指令。同一次升級也把內建資料庫轉換到 PostgreSQL 18 時的例外，即「升到 1.24.0」所述的那一條。

- **已刪除使用者群組的名稱。** 升級後，可以用已刪除群組的名稱建立新群組。新群組有自己的 id，舊群組刪除時撤銷的授權維持撤銷。與現存群組同名仍以 409 `CONFLICT_USER_GROUP_NAME_EXISTS` 拒絕。以升級備份回到 1.24.0 之後，已刪除群組的名稱會再次被拒絕。
- **API token 與既有憑證。** 升級後，授權角色具備掛載憑證能力的 API token 可以引用系統已保存的憑證；在 1.24.0 建立的 token 不必重建就具備這項能力。每一次這樣的掛載都會產生一則系統告警，送到每一個啟用中的通知通道。升級前請檢視現有 token 被授予的角色。
- **還原之後的 id。** 還原會把 id 的計數連同資料一起帶回備份當時。備份之後才建立的紀錄在還原後不存在，之後新建的同類紀錄可能拿到它用過的 id（以使用者群組實測）。系統之外的工具若記著 id，例如宣告式設定工具的狀態檔，還原之後先核對它的紀錄與系統現況，再用它套用變更。

#### 升到 1.24.0

新增一條遷移 `20261113_api_tokens`。它建立個人 API token 的兩張資料表 `api_tokens` 與 `api_token_roles`，並在 `audit_logs` 加上兩個可為空的欄位 `api_token_id`、`api_token_name` 與一條涵蓋它們的索引。沒有資料步驟：不回填，既有稽核列的這兩欄維持空值，登入、agent 與連線照常運作。加欄不會改寫 `audit_logs`，但建立索引要讀過它的每一列，耗時隨稽核資料的存量成長，請把它算進停機視窗。它的 `Down` 一律回傳拒絕錯誤，所以套用之後，回退的方式是還原升級前備份（§4.1）。另一條回退的路只在同一次升級也把內建資料庫轉換到 PostgreSQL 18 時存在：`custodexa.sh rollback` 會回到上一版，使用該次升級保留的 PostgreSQL 16 資料夾，不執行任何 `Down`（見[把內建資料庫轉換到 PostgreSQL 18](#把內建資料庫轉換到-postgresql-18)）。那份備份裡沒有 API token，升級後才設定 token 的工具，在下次升級後要換上新的 token。

- **API token 與之後的還原。** 以管理腳本還原備份，會讓還原前建立的 API token 全部失效，由持有人重新建立。手動還原則在停止點多執行一條語句撤銷它們（[備份與還原 §5](./backup-and-restore.md#手動還原)）。
- **API token 與帳號處置。** 重設密碼與登入失敗造成的帳號鎖定，都不影響該帳號的 API token；要讓它們失效，請撤銷 token，或停用、刪除帳號（[部署形態限制](./deployment-topology-limits.md#個人-api-token-與帳號處置)）。

#### 升到 1.23.0

本版有數項功能對輸入的檢查更嚴格，部分操作需要先前不需要的權限。升級前請讀完下列各項，並處理適用於你部署的部分。

- **內建資料庫從 PostgreSQL 16 換成 18（使用內建資料庫的安裝包部署）。** 升級在第 8 步轉換資料，並保留舊的資料夾。請為轉換的停機時間，以及約資料庫大小兩倍再加 2 GiB 的額外可用空間預作安排；預覽在任何東西停止之前就列出這兩項。舊資料會一直保留到你清除為止，`rollback` 仍可用它回到 1.22.x，但新版寫入的資料會遺失。低於 1.17.0 的部署要先升到 1.17.0 或更新的版本。程序、失敗的情形與清除寫在[把內建資料庫轉換到 PostgreSQL 18](#把內建資料庫轉換到-postgresql-18)。使用外接資料庫的部署不受影響。
- **原始碼部署與資料庫。** 原始碼部署的內建資料庫自本版起是 PostgreSQL 18，放在 `data/postgresql`。`data/postgres` 仍有舊資料而新資料夾是空的時候，`scripts/quickstart.sh` 會停下、不啟動任何東西。請依[快速開始 §8](../QUICKSTART.md#8-原始碼部署換到-postgresql-18-moving-a-source-deployment-to-postgresql-18)手動搬一次資料。
- **升級會調整一次 `.env`（安裝包部署）。** 自 1.23.0 起，部署形態由 `.env` 的兩行決定：資料庫看 `EXTERNAL_DB_HOST`，網頁入口看 `TLS_MODE`。
  從 1.22 或更早的版本升上來時，第 9 步會把 `.env` 重寫一次，升級的預覽在任何東西停止之前就列出這項變更。
  管理區之外的 `COMPOSE_FILE` 與 `COMPOSE_PROFILES` 行會被移除；原本以自家 ingress 運行的部署，`TLS_MODE` 會變成 `external`；
  檔案末端寫入管理區。`.env` 的其他部分都不變。部署形態維持不變：同名的容器照常運行，外接伺服器上的資料庫繼續使用，內建資料目錄不被動到。
  這已針對從 1.22.0 升上來的四種形態（內建或外接資料庫、內建 TLS 或自家 ingress）與從 1.17.9 升上來的外接資料庫加自家 ingress 演練過。
  檔案是經由暫存檔與單次 rename 重寫的，所以中斷的升級會讓 `.env` 維持原樣，或是完整重寫後的樣子。
- **升級因形態而停下的情況。** `.env` 列出外接資料庫、`EXTERNAL_DB_HOST` 卻是空的，升級會在任何東西停止之前停下。
  部署紀錄裡有位址時會印出該位址；1.22 或更早安裝的部署沒有記錄位址，畫面會明說，請把資料庫伺服器的位址填進 `EXTERNAL_DB_HOST`。`.env` 指向外接資料庫、部署實際運行的卻是內建資料庫（或相反），
  則以結束碼 3 停下、什麼都不改。修正那一行後再跑一次升級。
- **回到 1.22.x。** `rollback` 會把管理區改回你所回到那個版本的寫法；`.env` 的其他行維持原樣，服務名稱也不變。
- **1.22.x 做的備份可以用 1.23 的腳本還原。** 還原以自家 ingress 運行的部署的備份之後，`start`、`backup`、`upgrade` 都能執行，`TLS_MODE` 是 `external`。
- **原始碼部署。** 兩個疊加檔已不再隨附。`scripts/quickstart.sh` 在下次執行時會翻譯列出它們的 `COMPOSE_FILE` 行，並印出每一項改動
  （[快速開始 §7](../QUICKSTART.md#7-資料庫放在另一台伺服器外接資料庫)）。請以 `bash scripts/quickstart.sh --up` 啟動，不要直接跑 `docker compose up -d`。

- **Google Cloud Storage 離機儲存：金鑰與端點規則。** 為 GCS 提供者填入的金鑰必須是服務帳號金鑰：`type` 為 `service_account`，`client_email`、`private_key`、`token_uri` 都存在，且 `token_uri` 為 `https://oauth2.googleapis.com/token`。連線測試、儲存、確認世代切換，以及從環境變數做的首次設定，都套用這條規則；不合規的金鑰會以 `VALIDATION_OFFSITE_GCS_CREDENTIAL_INVALID` 拒絕，回應只指出欄位名，不回顯內容。設定沒有顯式金鑰時（金鑰欄留空而現行世代沒有保存的金鑰，或金鑰被清除），端點必須為空，或主機屬 `googleapis.com` 底下；否則上述四個入口會以 `VALIDATION_OFFSITE_GCS_ENDPOINT_NEEDS_CREDENTIAL` 拒絕。經由非 Google 位址連到 GCS 的部署，必須改填服務帳號金鑰。
- **升級前離機儲存該做的事。** 打開現行的離機儲存世代。若它保存的金鑰不是服務帳號金鑰，或 `token_uri` 不是上述值，請填入有效的服務帳號金鑰。若它使用預設憑證鏈、端點又設在 `googleapis.com` 之外，請改填服務帳號金鑰，或把端點改回空白。在處理完之前，現行世代的上傳與取回會失敗，上傳以既有的上傳失敗狀態呈現。已退役世代的取回不受新增的端點規則限制；金鑰規則與其他存取條件仍然適用，所以保存的金鑰不符金鑰規則的退役世代無法取回。
- **連線申請需要常設連線權限。** 提出連線申請時，申請人必須已對每一個被申請的資產持有常設連線權限；申請指定了執行者時，執行者也必須持有。常設權限指時效窗內、並非由已核准申請所核發的連線權限；經使用者群組或資產節點取得的權限也算。不符的申請會以 403 `RULE_ACCESS_REQUEST_CONNECT_REQUIRED` 拒絕，資產列表也不會對這類資產顯示申請入口。在 `reason` 與 `approval` 政策段位下，常設連線權限仍然不能免申請直接連線，它只是讓持有者具備申請資格。升級前，請為仍需透過申請連線的使用者與 agent 授予連線權限。
- **升級當下已在途或已核准的申請。** 升級前核發的臨時授權維持有效直到到期，要提前結束可用既有的申請提前撤銷。申請人或執行者沒有常設連線權限的待審申請，仍可被拒絕、撤回或等到逾時，但核准它會以相同的錯誤碼被拒。
- **自動核准不超出常設帳號範圍。** `reason` 段自動核准的項目，以及 `open` 段的 agent 項目，只限於連線主體靠常設連線權限持有的帳號。沒有指名帳號的項目只就這些帳號核准。指名了範圍之外帳號的項目不會自動核准，而是維持待審交人工審核，所以 `reason` 段申請的回應現在可能是 `pending`。破窗票證限於同一組帳號。除了既有「不得決定自己擁有的 agent 所提的申請」之外，審核者也不能核准或拒絕執行者是自己擁有之 agent 的申請。
- **為這些資產配置審核者。** 人工審核需要審核範圍涵蓋該資產的審核者。請為 `reason` 段位的資產，以及 agent 會連線的 `open` 段位資產（含未歸入任何節點的資產）配置審核範圍，並確認排除申請人、執行者與執行者 agent 的擁有者之後，可審人數仍不少於 `access_request_min_approvals`。若沒有人能決定某個項目，申請會維持待審，直到 `access_request_pending_timeout_hours` 屆滿後作廢。
- **重設驗證器須輸入目前驗證碼。** 對已啟用 MFA 的帳號呼叫 `POST /auth/mfa/setup`，現在須在 `code` 帶入目前的驗證碼。缺碼以 `RULE_MFA_CURRENT_CODE_REQUIRED` 拒絕，碼錯以 `RULE_MFA_INVALID_CODE` 拒絕。首次註冊不變。遺失驗證器的使用者，請持有 `user:manage` 的管理員為該帳號停用 MFA（`POST /users/:id/mfa/disable`），再註冊新的驗證器。以目前驗證碼重設後，新驗證器的第一組碼必須比剛用過的那組更晚，所以請等它顯示下一組碼再啟用。
- **目錄登入的英文字母不分大小寫，對應既有帳號。** 目錄使用者以和已存名稱只差英文字母（ASCII）大小寫的名稱登入時，現在會進入既有帳號，不會另建第二個帳號。差異若是空白、全形等其他寫法，登入會被拒，請以目錄中的名稱登入。若同一位目錄使用者存在多個名稱只差大小寫的帳號，請分三步整併。第一，選定一個保留的帳號，確認它是啟用的。第二，把其他帳號上仍需要的直接授權與使用者群組成員資格移到保留的帳號（目錄群組映射會在保留帳號下次登入時重算）。第三，刪除其他帳號。只停用是不夠的：同名的另一個帳號只要停用或鎖定，該使用者就無法登入；存在多個目錄帳號、而輸入的大小寫與任何一個都不相符時，登入也會被拒。刪除帳號會保留它的審計歷史與錄影。名稱和某位目錄使用者只差大小寫的本地或外部身分帳號，同樣會讓該目錄使用者的首次登入被拒。
- **檢查點驗證頁的兩個新結果。** 區間內有操作日誌列被標記為已刪除時，該區間會出現 `rows_hidden`（顯示為「有隱藏的紀錄」）。系統從不刪除操作日誌列，所以這些列會照常顯示在「操作日誌」頁。請保留離機的資料副本，依你平常的流程調查，查清之前不要把該範圍當作稽核依據。排程的內容層驗證會像其他內容層失敗一樣為它開立事件。既有修剪記錄載明有段落在修剪時未經簽章驗證時，鏈報告會出現 `trim_unverified`（顯示為「修剪時未驗章」），並顯示段數。它只是揭露：總狀態仍可為 `passed`、不開立事件，且會持續顯示。從本版起，修剪會先驗證檢查點簽章、清除證明與鏈頭的錨定，其中任何一項驗證不過，該輪就不修剪，驗證頁會顯示修剪已暫停。請調查它指出的檢查點；驗證通過後，修剪會在下一輪排程恢復。
- **agent 指令逐行送出。** `run_command` 每次呼叫只收一行指令。含換行或其他控制字元（包括 tab）的指令會以 `VALIDATION_BAD_REQUEST` 拒絕，所以原本在一次呼叫送出多條指令的 agent，必須改為分次呼叫。真人在終端貼上多行、其中有一行命中已啟用的阻斷規則時，所有行都不會送出，終端會顯示 `RULE_COMMAND_BLOCKED_MULTILINE`。

#### 升到 1.22.0

新增一條遷移 `20261105_keystroke_records`。它建立一張資料表（鍵盤紀錄的中繼資料，一個會話一列）與三條索引，沒有資料步驟：不回填、不改既有資料表，既有資料、資產與連線照常運作。它的 `Down` 一律回傳拒絕錯誤，所以套用之後，回退的方式是還原升級前備份（§4.1）。

- **升級後誰能查看鍵盤紀錄。** 內建稽核員角色持有查看鍵盤紀錄的新權限，升級完成後其持有者即可查看。這個權限只在該角色以全系統指派時生效。若不希望現有的稽核人員取得，請在升級前把他們改用不含此權限的自訂角色。
- **紀錄存放位置與備份。** 鍵盤紀錄是審計目錄下 `keystrokes/` 子資料夾中的加密檔案（`DATA_PATH` 下的 `audit/keystrokes`），由後端在首次使用時建立。它們包含在 `audit.tar.gz` 內，因此每一份備份都會帶上，§2.1 的升級前備份也不例外；不能像錄影那樣被排除。內容可能包含使用者自己鍵入的密碼，備份檔請用對應的保護等級保管，見[備份與還原 §4](./backup-and-restore.md#4-加密金鑰的災難復原前提部署前必讀)中關於鍵盤紀錄的說明。

#### 升到 1.21.0

新增六條遷移。它們新增三張資料表及其索引、在 `asset_accounts` 與 `change_secret_records` 加欄，並在既有資料表加一條索引，沒有資料步驟：既有列取欄位預設值，既有資產、帳號與連線照常運作。套用之後，回退的方式是還原升級前備份（§4.1）。

- **改密紀錄的傳輸風險欄（`20261102_db_account_rotation`）。** 這條遷移在 `change_secret_records` 加一欄 `transport_risk`（非空、預設空字串）。它沒有資料步驟，既有紀錄維持空值，表示當時未標示，沒有 `Down`。升級後資料庫資產的改密通道仍是未設定：在管理員對該資產顯式設定通道 `db_native` 之前，不會有任何資料庫密碼被更換。唯一看得到的差異是既有計畫涵蓋的資料庫資產，跳過原因由「協定不支援」改為「未設定改密通道」，會出現在升級後的第一份輪替報告。
- **主機帳號盤點（`20261102_host_account_inventory`）。** 這條遷移新增兩張表 `host_account_scans`（盤點紀錄）與 `host_account_findings`（每台資產每個主機帳號的最新盤點結果）及其索引。它只建表、不回填，不改任何既有資料表，升級後兩張表都是空的，沒有 `Down`。
- **資產帳號用途（`20261102_asset_account_purpose`）。** 這條遷移在 `asset_accounts` 加一欄 `purpose`（`login` 或 `executor`），既有列經欄位預設值一律為 `login`，並新增一條部分唯一索引，讓每台資產至多一筆未刪除的堡壘機專用帳號。它沒有資料步驟，既有帳號都維持登入帳號，連線照常。它的 `Down` 不是正式環境的回退手段（§4.1）。
- **資產帳號的專用帳號來源（`20261103_asset_account_executor_source`）。** 這條遷移在 `asset_accounts` 加一欄 `executor_source`，既有列經欄位預設值一律為空字串，讀取端點視為「未記錄」。它沒有資料步驟、不回填，既有帳號與連線不受影響。它的 `Down` 不是正式環境的回退手段（§4.1）。
- **改密紀錄的執行方式欄（`20261103_change_secret_execution_method`）。** 這條遷移在 `change_secret_records` 加四欄：`execution_method`（非空、預設 `self`）、`executor_account_id`、`executor_username` 與 `executor_credential_id`，記下代改當下所用堡壘機專用帳號的快照。它沒有資料步驟，既有紀錄一律視為帳號自行改密，沒有 `Down`。管理員為資產設定堡壘機專用帳號之前，既有資產的改密方式不變。
- **堡壘機專用帳號的測試登入結果（`20261103_executor_login_checks`）。** 這條遷移建一張新表 `executor_login_checks`，每個專用帳號保留最近一次測試登入的結果（一個帳號一列，重測即覆蓋），不存任何秘密與遠端輸出。它沒有資料步驟、不回填，升級後這張表是空的，既有資產與連線不受影響，沒有 `Down`。

#### 升到 1.18.0：權限模型遷移

會跑十八條新 migration。第一條 `20261016_authz_permission_model` 新增結構（`roles` 上的內建範本標記、`user_roles` 上的範圍種類，以及 `user_group_roles`、`role_binding_nodes`、`authz_state` 三張表），外加針對四個內建角色的一小段資料步驟。耗時與稽核資料量無關；資料步驟會讀角色、角色指派與帳號三張表來產生下述報告。第二條 `20261017_permission_state_attestation` 只新增結構、沒有資料步驟：`permission_state_events` 表、`audit_checkpoints` 上的附證欄（升級後為空）、`authz_state` 上的還原世代與最近一次還原的紀錄，以及 `refresh_tokens`、`agent_tokens`、`asset_authorizations` 上的簽發世代欄。第三條 `20261017_permission_state_event_integrity` 為 `permission_state_events` 加上存放逐列完整性驗證碼的兩欄，沒有資料步驟。第四條 `20261017_role_definitions` 在 `roles` 上新增定義版本欄與範本來源欄、新增 `role_permissions` 表（升級後為空），並新增兩個鎖定的角色範本 `identity_admin` 與 `security_admin`，沒有任何人持有它們。第五條 `20261018_system_security_alerts` 只新增結構、沒有資料步驟：`command_alerts` 上的一種新告警類別，以及 `system_alert_details`、`system_alert_outbox`、`system_alert_severity_overrides` 三張表。第六條 `20261019_asset_host_key_address` 在 `asset_host_keys` 上新增撥號位址與重置標記，並補上既有記錄的位址。第七條 `20261020_mapping_observation_times` 新增 `user_channel_observations` 表，凡持有外部群組映射賦予、或有既有群組快照的帳號與登入通道各補一列，持有映射賦予的通道時間取快照時間與升級當下兩者中較晚的，其餘取快照時間。第八條 `20261018_checkpoint_v4_attestation` 只新增結構、沒有資料步驟：`audit_checkpoints` 上的起點欄與一條索引（同時卸下原本獨立的附證簽章欄），以及 `audit_checkpoint_trims` 上的三欄。第九條 `20261022_credential_job_authorization` 新增 `credential_job_authorizations` 表，並在改密計畫、批次、輪替、候選與輪替成員各表加欄；資料步驟依稽核紀錄為每個已啟用且有排程的計畫記下發起者，找不到的計畫暫停（§2.5b）。第十條 `20261023_credential_recovery_alert` 只加結構、沒有資料步驟：在 `change_secret_candidates` 與 `credential_rotation_members` 各加一欄，記錄有限驗證告警的發出時間（§2.5b）。第十一條 `20261024_system_alert_delivery_key` 在 `system_alert_outbox` 加一欄隨機投遞識別，為已排入的每筆投遞各補一個值並建唯一索引；升級時佇列通常是空的。第十二條 `20261025_host_key_mismatch` 新增資料表 `asset_host_key_mismatches`，並以（資產、出示的指紋）建唯一索引，沒有資料步驟，也不動 `asset_host_keys`。第十三條 `20261026_security_policy_floor_raises` 只新增一張資料表，本身沒有資料步驟（見下面「保留天數下限」那一點）。第十四條 `20261027_credential_host_identity` 在 `asset_host_keys` 新增信任世代，在改密的候選憑證與輪替成員上新增身分欄位，在輪替成員上新增送出標記，並新增資料表 `credential_host_identity_confirmations`；它唯一的資料步驟，是為已在進行中的輪替成員寫入送出標記（見下面主機身分那一點與 §2.5b）。第十五條 `20261028_user_release_guidance` 只新增一張資料表，記錄哪些使用者已關閉新版說明卡，沒有資料步驟，也不動任何既有資料表（見下面「新版說明」那一點）。第十六條 `20261029_credential_ownership` 在 `credentials` 加上歸屬種類與歸屬節點兩欄，並新增資料表 `credential_impact_confirmations`；它唯一的資料步驟，是為尚未有歸屬的既有憑證設定歸屬（見下面「憑證歸屬」那幾點）。第十七條 `20261031_change_secret_scope_columns` 在 `change_secret_batches` 加兩欄、在 `credential_job_authorizations` 加一欄，沒有資料步驟（見下面「改密範圍欄位」一點）。第十八條 `20261101_scoped_template_builtin_keys` 放寬 `roles` 上內建識別值的允許集合，多收兩個值，沒有資料步驟（見下面「內建識別值」一點）。啟動前要知道（檢查、資料步驟與報告說的是第一條；第四到第八條在下面有自己的幾點，第九、第十條見 §2.5b，第十四條見下面自己的一點與 §2.5b，第十六條見下面「憑證歸屬」那幾點，第十七條見下面「改密範圍欄位」一點，第十八條見下面「內建識別值」一點）：

- **寫入任何東西之前先做檢查。** 四個內建角色名（`admin`、`auditor`、`user`、`approver`）在資料庫裡都必須「恰好一列未刪除」或「完全沒有列」。完全沒有列的角色依出廠種子建立。只剩軟刪除列、或有多列未刪除的角色會讓遷移停下：什麼都不套用，後端在啟動時停止並印出指名該角色的錯誤，資料庫維持原形狀。請還原該角色列後重新啟動，或還原升級前備份。
- **遷移與它的版本記錄是同一筆交易。** 任何一步失敗（含下述報告比對）都會整筆復原，所以啟動失敗不會留下套用到一半的狀態。排除原因後，下一次啟動從頭評估這條遷移。資料步驟重複執行不會改變資料庫；結構語句只執行一次，由已套用版本的記錄擋住重跑。
- **資料步驟改了什麼。** 把四個內建角色列標記為內建範本。不新增、不移除、不改寫任何使用者的角色指派。它在前後各算一次報告，兩份不同就整筆復原。
- **遷移報告。** 內容有：每個內建角色的指派數（全部、只由外部群組映射賦予的數量、外部群組映射與管理者指派並存的數量）、本地管理員數、其餘每個角色名與其指派數、指向已刪除或不存在角色的指派數，以及本次建立的內建角色。報告不含時間與環境資訊，同樣的資料會得到同樣的文字。它存在 `authz_state.model_migration_report`，並以前綴 `[AuthzModelMigration] report=` 在後端日誌印出一次。
- **正式升級前先演練。** 把升級前備份（§2.1）還原到隔離環境（不可還原到正式資料庫上），用新版對它啟動，保存它產出的報告。演練能事先告訴你檢查是否會過。正式升級之後，拿它存下的報告與演練報告比對。角色資料與備份當時相同時兩者一致；不同代表期間內指派、角色或帳號狀態有變動，值得讀，但不代表升級失敗。產品不會替你比對兩份報告，比對由你自己做。
- **角色定義遷移不動的東西。** 升級當下已存在的每個角色、使用者與使用者群組的每筆角色指派、每條外部群組映射都維持原樣，兩個新範本不指派給任何人。超級管理者可以在角色管理頁面與 API 建立、複製、修改與刪除自訂角色。兩個範本與自訂角色的指派規則與既有角色相同：可在帳號的「角色與範圍」分頁、經使用者群組，或經外部群組映射指派（自訂角色要經使用者群組才能接上映射）。建立帳號的表單與角色清單 API `GET /api/v1/roles` 仍只提供升級前就有的角色。
- **同名衝突會讓它在寫入任何東西之前停下。** 只要有任何一列角色（含已軟刪除的）已經使用 `identity_admin` 或 `security_admin` 這個名稱，就什麼都不套用，後端在啟動時停止並印出指名該角色的錯誤，資料庫維持原形狀。請排除衝突後重新啟動，或還原升級前備份。
- **它會檢查自己的結果，且沒有報告需要保存。** 在同一筆交易內，遷移於變更前後各算一次既有角色與所有直接、群組角色指派的摘要值，兩者不同就整筆復原。這項比對不印出也不保存，不需要你做任何事。上面的演練同樣涵蓋這條遷移：演練啟動能完成，就表示同名檢查在你的資料上會通過。與第一條不同，這一條沒有可與正式升級對照的報告。
- **系統安全告警從空開始。** `20261018_system_security_alerts` 讓 `command_alerts` 能存放系統對自身發出的告警，這類告警不屬於任何會話，也不屬於任何規則；另建三張表：每筆這類告警的明細、每個目的地一列的投遞佇列（目的地位址與簽章密鑰以加密形式保存），以及各類型的分級覆寫。升級本身不產生任何告警、不排入任何投遞，既有告警不變。重建 `command_alerts` 上的兩條約束會檢查該表的既有列，耗時可能隨列數增加，但不改寫任何列。
- **既有主機金鑰記錄補上位址。** `20261019_asset_host_key_address` 在 `asset_host_keys` 新增 `host`、`port`、`reset_pending` 三欄與位址索引，並依每筆既有記錄所屬資產補上 `host` 與 `port`，已刪除的資產也包含在內。推不出位址的記錄留空：資產的協定沒有 SSH 連線者，在協定改回 SSH 後第一次與記錄相符的連線補上；所屬資產已不存在者維持空白。指紋、公鑰與記錄所屬的資產都不改。耗時隨主機金鑰記錄數成長，每個資產至多一筆。
- **每條登入通道最近一次讀到群組的時間。** `20261020_mapping_observation_times` 建立 `user_channel_observations`，逐帳號、逐登入通道記下上一次讀到該帳號群組的時間。凡持有外部群組映射所賦予的角色或使用者群組成員身分的帳號與登入通道，以及既有群組快照的來源通道，都會補上一列；持有映射賦予的通道，記下的時間取快照時間與升級當下兩者中較晚的，所以下述時限從升級起算，升級本身不會收回任何東西；快照來源通道若沒有映射賦予，照舊記快照時間。既沒有映射賦予、也沒有快照的帳號沒有列。之後若某次登入在某通道讀不到帳號的群組，該通道映射賦予的角色與使用者群組成員身分只在最近一次讀到的時間仍在安全政策 `mapping_revalidation_hours`（預設 12，0 為不設限）之內時保留，超過即收回；沒有列的帳號視同從未讀到。登入憑證帶著表示群組清單過長、未附上的標記時，算讀不到。Microsoft Entra ID 這類身分提供者在帳號所屬群組過多（OIDC 憑證超過 200 個）時就會這樣做。憑證既沒有群組宣告、也沒有這個標記，或目錄項目上沒有群組屬性，視為帳號不屬於任何群組：該次登入即收回該通道映射賦予的角色與使用者群組成員身分，`mapping_revalidation_hours` 不會延後。升級前請在測試機以持有映射角色的帳號登入，確認登入後角色仍在；若被收回，先讓身分提供者或目錄送出群組再升級。若有帳號的群組清單因過長而未附上，且這些帳號超過時限仍須保有角色，把 `mapping_revalidation_hours` 設為 0。管理者指派的角色與成員身分不受影響。這條遷移不改任何規則、支持或角色列，耗時隨帳號數成長。
- **重跑不改變任何東西。** 升級後或還原後，重新啟動，或對同一個資料庫再跑一次遷移，角色、指派與其來源、還原世代與遷移報告都維持原樣。
- **升級不會讓人登出。** 還原世代一開始是空的；世代為空時，登入簽章金鑰就是原本的 `JWT_SECRET`，所以升級不會結束任何登入。只有還原備份會換上新世代（[備份與還原 §5](./backup-and-restore.md#以-restore-還原)）。有一個例外來自安全政策 `mapping_revalidation_hours`（預設 12）：持有外部群組映射角色或使用者群組成員資格的帳號，一次登入從開始起最長維持這麼多小時，升級前就已存在的登入也在下一次權杖續期時套用。原本「Web 工作階段最長時數」大於 12 或設為 0 的部署，這類超過 12 小時的登入會在升級後第一次續期時結束，當事人須再經來源登入（[部署形態限制](./deployment-topology-limits.md#外部身分來源賦予的角色那一端的變更何時生效)）。
- **從第一個帶有附證的檢查點起，權限狀態有附證。** 通常是升級後封出的第一個檢查點。那一刻讀不到權限狀態時，檢查點照常封出，只是不帶附證；後端會記入日誌，並把讀取失敗以失效事件回報，附證要等到之後狀態讀得到的某個檢查點才開始。從第一個有附證的檢查點起，每個檢查點另簽入權限狀態的摘要，其中也涵蓋每個不屬於內建範本的角色的定義（定義版本、起手的範本與權限鍵，不含名稱與說明；剛升級時沒有這種角色），之後每一次權限變更都隨之記錄；繞過應用程式直接在資料庫做的變更，也要從那時起才會以失效事件回報（[部署形態限制](./deployment-topology-limits.md#產品角色管不到的地方主機)）。附證是檢查點自己簽章內容的一部分（載荷版本 `cp-agg-v4`）：附證被清除或改動，該檢查點就驗證失敗。第一個帶附證的檢查點要成為可信的起點，鏈上既有的每一個檢查點都必須通過驗證，且鏈上沒有任何更早附證的痕跡；升級前鏈就已經在回報失敗時，比對會以「無法完成」開始，需要一次超級管理員重設（那條鏈本來就在告警）。升級前封出的檢查點不會被改寫，檢查點頁面顯示的欄位與先前相同；API 的檢查點列表會在升級後封出的檢查點上多帶 `perm`。
- **沒有本地管理員，或有指向不存在對象的指派。** 升級不會因此停下，報告會列出來（見上）。在依賴備份之前請先修正：資料沒有本地超級管理員，或有指派、成員、映射指向不存在的東西時所做的備份，會被標為不可用於還原，`restore` 會拒絕它（[備份與還原 §3.8](./backup-and-restore.md#38-管理腳本做的備份安裝包部署)）。產品不會自行建立管理員或修補指派。遷移本身發現沒有本地超級管理員，或有指派指向已刪除或不存在的角色時，會在升級當下說出來：後端日誌出現以 `[AuthzModelMigration] WARN` 開頭的一行，腳本升級的收尾畫面以警告列出「權限」一列，服務啟動後後端另寫一筆稽核（資源 `role`、狀態 `failure`、`permission_model_upgrade_warning`），內容是計數、一句之後的備份不可還原的說明與補救方向。全新安裝時，遷移當下沒有任何帳號，初始管理員緊接著建立，所以單是沒有本地超級管理員不會在那裡觸發這項警示；指派指向不存在的對象時仍照常警示。「之後的備份不可還原」這句說明是保守的讀法。`restore` 拒絕的是：沒有本地超級管理員、指派指向不存在的角色、內建角色已刪除或出現不只一列。指派指向仍然存在、但已被刪除的角色（內建角色除外）時，警示會計入，`restore` 並不會單憑這一點拒絕。某一份備份能不能還原，以它的 `snapshot.txt` 的 `authz.refs` 行與 `restore` 的核對為準，而不是警示。稽核是服務啟動時寫入；若行程在那之前就停了，日誌那一行與已保存的遷移報告仍在。這些都不阻擋任何操作。要讓本地帳號持有超管角色，請用管理頁面；若沒有人能登入處理，那是資料庫層的變更，須由你們自己的變更管理記錄。
- **保留天數下限。** `20261026_security_policy_floor_raises` 建立一張表，記錄哪些保留值被抬升。它不改任何既有資料表，也沒有 `Down`。抬升本身不在遷移裡做，而是在每次啟動、保留排程啟動之前的一個步驟：儲存為 1 到 6 天的資料保留天數（操作日誌、指令流、告警記錄、錄影）會變成 7；檢查點保留天數若大於 0 且小於 7、並且涵蓋過被抬升的其中一項，也會變成 7，讓原本成立的關係繼續成立。每一筆變更都會連同鍵名、舊值與新值、原因寫入稽核日誌（`retention_floor_raised`）與該表，並且不產生告警。沒有任何值被調低，0 仍是 0，所以升級後資料的保留時間與之前相同或更長。因為這個步驟每次啟動都會執行，還原一份含 1 到 6 的備份後，下次啟動會再抬升一次。
- **它不修補原本就衝突的設定。** 若檢查點保留天數原本就短於某項資料保留天數，或某項資料保留為 0 而檢查點保留不是 0，這些維持原樣，啟動也不會失敗。啟動日誌會逐組列出仍未被涵蓋的關係（以 `[SecurityPolicy]` 開頭、指出設定名稱的行），因檢查點保留被抬升才順帶成立的關係則另行列出。在你到安全政策頁修正之前，任何觸及保留設定的儲存都會被既有的跨設定檢查拒絕，檢查點修剪也持續被跳過。升級後請查看啟動日誌。
- **改密工作的主機身分（`20261027_credential_host_identity`）。** 這條遷移新增結構與一個資料步驟，沒有 `Down`。它為每筆主機金鑰記錄加上信任世代（既有記錄從 1 起算），在候選憑證與輪替成員上加上身分欄位，在輪替成員上加上送出標記，並新增資料表 `credential_host_identity_confirmations`，升級後該表為空。世代由應用程式推進，與造成它的那項變更在同一筆交易內：採用不同的金鑰、重置記錄，或重置後第一次連線出示了不同的金鑰。資料庫不會推進它，所以以任何其他方式對主機金鑰記錄做的變更，包括仍在執行的舊版服務所做的，都不會推進世代。資料步驟為已在進行中、且有送出證據的輪替成員，把送出標記設為升級當下的時間：狀態為「改密中」「已改未驗證」或「就位」的成員；帳號有一筆變更紀錄以「未驗證」或「成功」結束的成員（每台各自隨機的輪替，看的是輪替開始後同一憑證的紀錄；全部主機共用一個新秘密的輪替，看的是同一目標版本的紀錄）；以及在全部主機共用一個新秘密的輪替裡，帳號有候選憑證的成員。它不記錄任何主機身分：升級前就存在的工作維持沒有記錄身分。這對那些工作的影響見 §2.5b。
- **升級前停止全部舊版實例。** 信任世代只由新版服務推進，而單實例守衛（§2.6b）在被確認放行之後，並不會阻止第二個實例運行。所以升級前請停止舊版的每一個實例：備機，以及位於其他主機或其他 compose 專案、連同一資料庫的任何實例（§2.3 的步驟 5 與管理腳本的步驟 6 會為此計算應用帳號的連線數），並讓正在某一步驟中途的改密工作先做完，使服務停止時沒有任何輪替成員處於「改密中」。若新版被單實例守衛攔下，表示還有另一個實例在跑：回頭停掉那個實例，不要確認放行。新版啟動時若發現有其他實例的跡象，會發出系統告警 `concurrent_instance_detected`（每次啟動一次，並附一筆單實例守衛的稽核）：不是啟動時被確認放行，就是查詢找到了帶守衛的其他實例的連線。看到它就停掉另一個實例。偵測只認得帶守衛的實例；它分不出舊版與同版本的第二個實例，寫入失敗，或查詢失敗而啟動並未被確認放行時，只在後端日誌留一行、別無其他。沒看到告警，不能當成沒有其他實例在運行的證據。
- **接受的風險：混版期間在舊版做的主機金鑰變更。** 若有人在舊版上採用或重置主機金鑰，而新版同時對同一資料庫運行，且此時有改密工作在進行，系統看不出該主機的信任已經改變，也不會阻止這件事。金鑰改成另一把不同的，仍會被指紋比對攔住；暴露的情形是金鑰改了又改回記錄中的那把。處置如上一點：升級前先停掉舊版實例。
- **接受的風險：先前的送出沒有留下痕跡的輪替成員。** 對升級前就在進行中的輪替成員，遷移只在找得到送出證據時才標記送出。若該成員確實送出過秘密，但它的狀態與變更紀錄都已看不出來（紀錄已過保留期，或當時寫入失敗），之後主機的身分被改變、該成員又被補跑，系統會把它當成尚未送出，並綁定到新的身分。系統不會阻止這件事。它需要四個條件同時成立：升級前已送出、已無剩餘證據、主機身分被改變、並且再次執行。
- **建議，不是前置條件。** 建議在升級前，讓進行中的輪替就位或放棄。升級並不依賴這一點，升級時仍開著的輪替會依 §2.5b 所述繼續。
- **新版說明。** `20261028_user_release_guidance` 建立 `user_release_guidance` 一張表，使用者每關閉一個說明版本就記一列。它不改任何既有資料表、不回填，也沒有 `Down`。表裡只有個人偏好：還原備份會把關閉狀態帶回備份當時的樣子，代價只是說明卡再出現一次。因為不回填，升級後每位使用者第一次登入，都會在儀表板最上方看到 1.18.0 的新版說明卡。關閉狀態存在伺服器、記在該使用者名下，換瀏覽器或換裝置登入仍是關閉的。關閉後想再看，可從使用者選單的「新版說明」重新打開；這只是本次造訪重新展開，不改伺服器上的關閉狀態。
- **說明卡的內容。** 卡片列出這一版的變動與建議的下一步，並只顯示適用於登入者的段落，判準是該使用者實際打得開哪些頁面（只能連線的使用者只會看到基本說明）。持有安全政策管理能力的使用者，還會在同一張卡看到兩份保留天數資訊：升級時被抬升的保留項目（項目名稱、抬升前與抬升後的天數；同一項目抬升多次時只列最後一筆），以及檢查點保留目前未涵蓋的資料保留項目（0 顯示為永久保留）。前者是升級當下的調整紀錄，不是目前設定值；後者依目前設定計算；兩者都空時不顯示這一區。
- **通知通道換了位置。** 通知通道改在「系統設定」下的獨立頁「通知通道」管理，不再是告警頁的頁籤；這一頁只需要通知通道管理能力。「告警」選單項目改為持有下列任一能力者可見：告警記錄檢視（`audit:view`）、告警規則管理（`alertrule:manage`）、系統告警管理（`systemalert:manage`）。只持有通知通道管理能力的使用者不再看得到「告警」，直接開 `/alerts` 會被導回儀表板，改從「系統設定」進入通道頁。通道本身（名稱、網址、密鑰、啟用狀態）不受升級影響。
- **套用之後，不能再用管理腳本直接指回上一版。** 這十八條遷移都不提供正式環境的直接降版路徑。腳本的回退會拒絕回到前一版，讀得到資料庫時會指出這條遷移（讀不到時則說讀不到資料庫），並印出還原指令。發行版也不能把 1.18.0 之前的版本列為可直接回到的版本：建置這樣的發行版會中止，`rollback` 也不採納這種清單。唯一的回頭路是還原升級前備份（§4）。要回到 1.18.0 之前的版本，還必須更換登入簽章秘密（`JWT_SECRET`）並撤銷長效登入。`rollback` 印出的 `restore` 指令由目前安裝版本的腳本執行，這兩件事會自行完成（[備份與還原 §5.1](./backup-and-restore.md#從-1180-以後回到更早的版本)）；手動退回時，步驟見[平台自身特權憑證輪替 §7](./privileged-credential-rotation.md#7-jwt_secret)。單改 `JWT_SECRET` 不會結束靠已存的續期權杖延續的瀏覽器登入，這些登入也要一併撤銷。
- **憑證歸屬（`20261029_credential_ownership`）。** 這條遷移在 `credentials` 加兩欄（歸屬種類與歸屬節點）與其索引，並新增資料表 `credential_impact_confirmations`，升級後該表是空的。它唯一的資料步驟，是為尚未有歸屬的憑證設定歸屬：既有的共用憑證一律設為全域，專用憑證設為隨資產。已經有歸屬的憑證保持原樣，所以這個步驟可以重複執行。遷移不改動任何秘密、秘密版本、掛載或資產，連線照常。它只動憑證表，耗時取決於憑證的筆數，與稽核或連線資料的量無關。沒有 `Down`。
- **改密範圍欄位（`20261031_change_secret_scope_columns`）。** 這條遷移在 `change_secret_batches` 加兩欄（整批同一組模式要新建的共用憑證的歸屬種類與歸屬節點），在 `credential_job_authorizations` 加一欄（憑證目標計畫的掛載上界）。既有批次經欄位預設值取得「全域」歸屬，既有授權列的上界為空，與升級前的行為相同。它沒有資料步驟，不改任何計畫、批次、輪替或候選，沒有 `Down`。
- **內建識別值（`20261101_scoped_template_builtin_keys`）。** 這條遷移只放寬一條約束：`roles` 上的檢查 `roles_builtin_key_check` 除原本允許的六個值外，另外接受 `asset_admin` 與 `authz_admin`。它沒有資料步驟，不寫入任何角色列，不改任何指派，沒有 `Down`。
- **升級後「全域」代表什麼，哪些事不會自己發生。** 歸屬為全域的共用憑證，只有不受節點限制的主體（超級管理者，或指派範圍涵蓋整個系統的人）能管理與掛載。只被指派到部分節點的資產管理員在帳號憑證庫看不到它；在資產抽屜裡，使用它的帳號會標示為使用範圍外的憑證。沒有任何憑證會自己移到節點下：由有權限的管理者逐筆或批次把共用憑證改歸到節點，之後憑證權限指派在該節點或其上層節點的管理員才能管理它。已經使用該憑證的資產不受影響。規劃升級時，請不要假設憑證會自動歸屬到節點。
- **開始之前先檢查。** 對資料庫執行 `SELECT count(*) FROM credentials WHERE scope NOT IN ('dedicated','shared')`，結果必須是 0。資料步驟只處理這兩種範圍，其他值的列會留在沒有歸屬的狀態。結果不是 0 時先停下，處理那些列；遷移不會猜。
- **先演練，再比對報告。** 把升級前備份（§2.1）還原到隔離環境（不可還原到正式資料庫上），用新版對它啟動，並保存後端日誌。資料步驟會只印一行，以 `credential_ownership_migration_report` 開頭，後面是四個筆數：`shared_to_global`、`dedicated_to_asset`、`already_set`、`dedicated_not_single_binding`。內容只有筆數。把正式升級印出的那一行與演練的那一行逐欄比對。憑證與備份當時相同時兩者一致；有差異表示這段期間憑證有變動，值得讀一讀，不代表升級失敗。產品不會替你比對這兩份。同一個資料庫下一次啟動時這一行不會再出現，因為遷移已記錄為已套用。
- **遷移會檢查自己的結果。** 設定歸屬之後，它在同一筆交易內再算一次；與第一次預估的筆數不一致時，整條遷移復原，後端不啟動。排除原因後重新啟動即可。
- **未剛好只有一個掛載的專用憑證。** `dedicated_not_single_binding` 計的是本身未刪除、且未刪除掛載數不是一的專用憑證。它們不會擋住升級，只會列在報告裡。沒有任何掛載的專用憑證，只有不受節點限制的主體看得到、也只有他們能處理。有兩個以上掛載的專用憑證，只要其中任一掛載的資產在只被指派到部分節點的管理員範圍內，該管理員就看得到它；能否管理則依最早建立的那一筆掛載所屬資產判定。建議升級後由不受節點限制的主體逐筆處理這些憑證。
- **一個行為變化。** 已登入帳號被授予的角色，從下一個請求起生效，不必等到權杖換發或下次登入。要求管理者註冊多因素驗證的檢查仍在登入時進行。

##### 新增兩個內建角色：資產管理員與授權管理員

升級後角色管理頁多出兩個內建角色：**資產管理員**與**授權管理員**，兩者都是鎖定的範本，指派時都可以限定節點。它們在服務啟動時、結構遷移之後，以一個資料步驟加入，日誌前綴為 `[ScopedTemplateSeed]`（一行 `mode=dry-run`，接著一行 `mode=apply`）。

升級後沒有人持有這兩個角色。既有角色、自訂角色與指派都不變，升級不會讓任何人多出或失去權限。內建一般使用者與審核者仍只在全系統指派時生效。

若已有角色使用了儲存名稱 `asset_admin` 或 `authz_admin`，或同識別的列內容不同，服務照常啟動，但這兩個角色都不會新增，日誌行會指出衝突（`conflicts` 與 `conflict_detail`）。若原因是可編輯的自訂角色只占用了其中一個名稱，把該角色改名後重新啟動服務，下次啟動時會新增這兩個角色。內建識別本身的衝突、已刪除的列，或版本、權限列不同的列，改名無法排除：該列維持原狀，這兩個角色在該列於資料庫中修正之前都不會新增。

##### 對外 API 呼叫端看到的碼變更

自 1.18.0 起，缺權限的拒絕一律是 HTTP 403 與單一碼 `AUTH_PERMISSION_DENIED`，回應本文不再帶 `required_permission` 或角色參數。包含 `AUTH_ROLE_REQUIRED` 在內、原有的缺能力拒絕碼不再由任何端點回傳。其他驗證、業務規則與目標範圍的錯誤，依各端點規格維持原碼。依這些碼或依 `required_permission` 分流的整合，升級後只能依 HTTP 403 與 `AUTH_PERMISSION_DENIED` 判斷；升級前請先檢查這類整合。

#### 以 1.12.2 或更早版本部署的 Linux 主機

這類主機的錄影目錄通常是 Docker 在首次啟動時建立的 `root:root 0755`，此時 RDP 與 VNC 會話沒有錄影，SSH 錄影不受影響。照 §1.3 設定一次即可。單獨執行該處的指令會對執行中的服務立即生效，不必重啟，也不必重新解封，升級前後執行皆可。`sudo bash scripts/quickstart.sh --up` 也會設定這個目錄，但它同時會用當下的原始碼建置映像並啟動服務：升級時原始碼已換新，它會和一般升級一樣重建映像有變的容器，`KEK_PROVIDER=ui` 的部署也要重新解封。

#### 升到 1.11.1

- **一條純資料的 migration** `20260923_agent_lateral_rule_pattern`，不動 schema，只碰一列：阻斷自動化操作者橫向移動的出廠規則。同名出廠規則未被管理員改過者會更新為新樣式。新樣式以整行原文比對、不做 shell 分詞，名稱出現在引數位置也會命中（`man ssh`、`which nc`、`ls /usr/bin/ssh`），讀取 `~/.ssh` 這類路徑則不再誤觸；改過的保留管理員自己的樣式。耗時與累積量無關。

#### 升到 1.10.0

本版有四件事改變升級的內容，各自的細節在下方對應的段落。

- **一條新的 migration** `20260913_kek_topology`，建一張存委託金鑰拓撲的單列表（§2.5）。它只建這張表，不動其他任何表，耗時與累積量無關。
- **委託金鑰的部署（`KEK_PROVIDER=kms`）在這次升級之後、以及其後每一次重啟，都會停在解封頁。** 要據以規劃的是下一項預檢；`ui` 與 `env` 的部署升級方式與以往相同。
- **`.env` 保留兩個委託設定鍵**：`KEK_PROVIDER` 與 `KEK_KMS_PROVIDER`。其餘委託設定在第一次啟動時一次讀入資料庫，之後在金鑰管理頁設定。在第一次啟動跑完、回退方案定案之前，`.env` 的舊行先留著；每一個鍵的去向見下一項預檢的第 2 點與第 3 點。
- **backend 容器以縮減的能力集與資源限制執行**，由本版隨附的 compose 檔提供。自行編排 backend 的部署要自己提供這些設定，清單見[部署形態的限制](./deployment-topology-limits.md)。

#### 升級前預檢：委託金鑰的部署（`KEK_PROVIDER=kms`）

本項對 `ui` 與 `env` 完全不適用；那兩種模式升級後的啟動與改版前相同。

**1. 安排一個人在升級結束時到場。** 系統會停在已封存，直到有人解封為止。那個人在當下需要三樣東西，事後才去取任何一樣都是停機時間：

- **一個本地管理者帳號與它的密碼。** 已封存期間，由目錄服務或身分提供者建立的帳號無法驗證，因為外部認證的路徑要解封之後才組裝。升級前先確認至少存在一個本地管理者帳號，而且有人登得進去。
- **保管處的憑證**：AWS 的 access key id 與 secret access key、GCP 服務帳號金鑰檔的內容，或 Vault 的角色密鑰或權杖。它不在任何備份、任何資料表、主機上的任何檔案裡，只能向簽發它的人取得。
- **拓撲的部署紀錄**，用來與解封頁顯示的內容比對：保管處、位址、角色識別與金鑰。

**2. `.env` 少了什麼。** 只剩 `KEK_PROVIDER` 與 `KEK_KMS_PROVIDER` 仍然生效。`KEK_KMS_REGION`、`KEK_KMS_KEY_ID`、`KEK_VAULT_ADDR`、`KEK_VAULT_ROLE_ID`、`KEK_VAULT_SECRET_ID` 都不生效了。**升級前不要把它們自 `.env` 移除**：其中的非秘密鍵正是第一次啟動要讀入的來源，也是回退時要用的東西（§4.1）。

**3. 第一次啟動會讀入什麼。** 資料庫裡尚未設定拓撲時，升級後的第一次啟動會把環境中的非秘密值讀入一次並寫進資料庫：

| `KEK_KMS_PROVIDER` | 自 `.env` 讀入 | 金鑰識別來自哪裡 |
|---|---|---|
| `aws` | `KEK_KMS_REGION` | 既有金鑰列的 `kek_id`，不必準備 |
| `vault` | `KEK_VAULT_ADDR`、`KEK_VAULT_ROLE_ID`，以及作為 Transit 金鑰名稱的 `KEK_KMS_KEY_ID` | 同上 |
| `gcp` | 沒有，因為 GCP 沒有可編輯的拓撲欄位 | 同上 |

這一步有四個性質要知道。它**永遠不讀 `KEK_VAULT_SECRET_ID`、也不儲存它**——角色密鑰請改在解封頁提供。它是**冪等的，不覆寫**資料庫裡已有的值。它**失敗不阻擋啟動**，那些值改由人在金鑰管理頁填。而**不通過現行驗證的值不會被讀入**——最常見的是不是 `https://` 起點的 Vault 位址——日誌會據實說明，而不是存下半套目的地。啟動日誌另會列出 `.env` 中已不再生效的鍵，**只列鍵名、永不列值**。

**4. 解封頁一律先要求帳號與密碼，三種模式皆然。** 這對 `ui` 與 `env` 也是新的，它核對的是管理者本人的帳號。升級前有兩條界線要納入你的安全評估：

- **已封存狀態下只核對帳號與密碼，不核對動態驗證碼。** 動態驗證碼的種子受資料金鑰保護，封存時解不開，要求它會構成「先解封才能驗證、先驗證才能解封」的循環。**因此這一步不是雙因子，紀錄上也不得這樣寫。** 站在它背後的是：封存端點自身的來源退避與有時限的冷卻、`SEAL_UNSEAL_ALLOWED_CIDRS` 設定的來源網段、密碼錯與帳號不存在無法區分的回應、每一次嘗試在後端日誌留下的一行，以及效期十分鐘、每次使用都重新確認該帳號仍是啟用中管理者的授權脈絡。**已在鎖定期的帳號在這裡同樣被拒**；這一步不做的事是累加失敗計數或把帳號鎖起來——帳號鎖定政策屬於解封之後才存在的那一段。
- 與前一版相比，這是淨增益而非淨損失：改版前的委託解封，只要一個 bearer 權杖就能觸發。

**5. 之後要回退，需要把拓撲填回 `.env`。** 設定已經搬進資料庫，而舊版不讀 `kek_topologies` 表。請在決定回退方案時就讀 §4.1，不要等到要回退才讀。

#### 升級前預檢：對外以 http 提供服務的部署

Web 會話刷新 cookie 要不要只在 https 連線保存，由安全政策
**「登入狀態僅在 https 連線保存」**決定（系統設定 → 安全政策 →「連線與帳號」），
出廠值為開啟。這個政策不是本版新增的，**v1.0.4 的部署就有**；下表講的是它**還沒有值**時
第一次啟動的播種規則：

| 升級後首次啟動時的 `.env` | 政策初值 |
|---|---|
| 有 `AUTH_REFRESH_COOKIE_SECURE=true` 或 `false` | 直接採用 |
| 未設，`PUBLIC_BASE_URL` 為 `https://…` | 開啟 |
| 未設，`PUBLIC_BASE_URL` 為 `http://…` | 關閉 |
| 兩者都沒有 | 開啟（出廠值） |

**貴方若以 http 對外提供服務，升級前請在 `.env` 設 `AUTH_REFRESH_COOKIE_SECURE=false`。**
這樣升級後的登入行為與升級前一致。

**但貴方的部署很可能已經有值了**（既有部署只要曾以 `AUTH_REFRESH_COOKIE_SECURE` 或
`PUBLIC_BASE_URL` 啟動過，播種在那時就發生了），這種情況下改 `.env` 不會有任何效果
——見本節末的提醒。**要確認現況，看的是安全政策頁上那個開關的實際值，不是 `.env`。**

沒設不會讓系統無法使用：服務照常啟動、連線照常建立。代價是瀏覽器不保存刷新 cookie，
使用者的登入狀態最多維持 15 分鐘（存取權杖的壽命），時間一到，下一次操作就會被帶回
登入頁，手上正在看的畫面跟著中斷。登入頁會提示使用者 http 連線下不保存登入狀態；管理員以
同一個 http 位址登入後，安全政策頁上方也會出現對應提示。
**系統不會自行改動這個政策。**

**升級後才發現的話，不必再動部署檔**：以 admin 登入，在系統設定 → 安全政策把
「登入狀態僅在 https 連線保存」關掉並儲存，下一次發放的 cookie 即採用新值，不需重啟。

以 https 對外的部署不必做這一項，政策維持開啟就是正確設定。

> 這個政策只在沒有值的時候接受 `.env` 播種。播種過、或有人在安全政策頁存過之後，
> 再改 `.env` 不會有任何效果，調整一律回到安全政策頁。

> **已經確認政策是關閉的，登入頁卻還是說「使用 http 連線，將不保存登入狀態（15 分鐘需重新登入）」**：
> 那則提示由前端依三個**本機**條件顯示——頁面以 http 開啟、這個分頁不曾成功續期過、
> 刷新終告失敗——**它不查政策的實際值**。因此一個全新的瀏覽器（或無痕視窗）第一次開登入頁，
> 即使政策已經關閉也會看到它。**判斷政策現況一律以安全政策頁的開關為準**；
> 成功登入之後不再出現，就是這個情形，不必去追一個不存在的設定問題。

#### 升級前預檢：升到 1.4.0 的對外埠與內建 TLS 代理

1.4.0 的正式版 compose 內建一個終止 TLS 的反向代理（`tls-init` 與 `tls-proxy` 兩個服務），
對外入口因此改變，升級前有四件事要處理：

- **對外埠改為 443（https）與 80（http）**，frontend 與 backend 不再對外映射埠。
  主機上這兩個埠已經有別的服務時，升級前先在 `.env` 設另一組 `TLS_HTTPS_PORT` 與
  `TLS_HTTP_PORT`（8443 與 8088 是常見的選擇），對外網址就要跟著帶埠。
  防火牆規則、使用者書籤與 SSO 回呼網址（`PUBLIC_BASE_URL`）都要對上新的對外網址。
- **http 埠只做轉向**：http 埠收到的請求一律 301 到 https 的對外埠，不再提供內容。
- **`TRUSTED_PROXIES` 要涵蓋內建代理**：沒設它時每一筆請求都算在代理自己的位址上，
  稽核記到的與登入限流算到的都是那個位址。原始碼樹的 `bash scripts/quickstart.sh` 與安裝包的 `custodexa.sh install` 會填入 Docker 子網；自帶 ingress 的部署改填該 ingress 的位址。
- **先停掉自己起的代理容器**：依舊版指南手動起的反向代理不在 compose 生命週期內，
  `docker compose down` 不會停它；留著會與內建代理搶埠與憑證檔。升級前先停止並移除它。
- **自帶 ingress 的部署在升級前先在 `.env` 設 `TLS_MODE=external`**（1.23.0 以前的版本是用疊加檔做這件事），
  並以 `bash scripts/quickstart.sh --up` 啟動，內建代理不啟動，
  frontend 恢復對外 http 埠（預設 80，改埠設 `.env` 的 `HTTP_PORT`）。
  另有兩件事屬於你的 ingress：轉發的 Host 標頭要帶上使用者實際連的那個埠
  （後端以 Origin 對 Host 判定同源請求，`Host` 少了埠，已認證的請求會被當成跨來源），
  以及把 `TRUSTED_PROXIES` 設成該 ingress 的位址。

憑證來源由 `.env` 的 `TLS_MODE` 決定：`selfsigned`（預設）在首次啟動產生本地 CA 與伺服器憑證，
落在專案目錄下的 `tls/`；`provided` 要求先放好 `tls/fullchain.pem` 與 `tls/privkey.pem`，
缺檔會在初始化步驟明確失敗、代理不啟動。`tls/` 含私鑰與本地 CA，
屬備份範圍（見[備份與還原 §2.1](./backup-and-restore.md)）。

### 2.1 升級前備份（必要，不可略過）

依[備份與還原 §3.2](./backup-and-restore.md#32-建議程序服務停機一致性最佳)執行**停機備份**。

升級前的備份必須是停機備份，不接受不停機備份：升級失敗時要還原的是一個一致的時點，
而不是一個「資料庫與錄影差幾分鐘」的時點。

同時確認：

- 備份檔可讀——即[備份與還原 §3.2](./backup-and-restore.md#32-建議程序服務停機一致性最佳) 的步驟 6
  （走容器內的 `pg_restore --list` 與 `tar -tzf`，不要求操作機安裝 PostgreSQL 用戶端）。
- KEK 材料在手：模式 A 是 `.env`、模式 B 是解封材料；模式 C 是保管處的憑證加上一個本地管理者帳號，升級結束時的那次解封兩者都要用（見 §2.0 的委託部署預檢）。
- 已記錄金鑰清冊的四個指紋（`ENCRYPTION_KEY (KEK)`、`JWT_SECRET`、
  `匯出簽章鑰 (Ed25519)`、`檢查點簽章鑰 (Ed25519)`）。
- **已記下幾張業務表的列數**，供 §2.5 升級後核對「接到的是同一份資料」：

  ```bash
  docker compose exec -T postgres \
    psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
    "SELECT 'users', count(*) FROM users
     UNION ALL SELECT 'sessions', count(*) FROM sessions
     UNION ALL SELECT 'audit_logs', count(*) FROM audit_logs"
  ```

### 2.2 建置驗證（部署新映像前）

**適用對象是自行建置映像者**：此步驟需要完整的原始碼樹（`docker-compose.yml` 與各 Dockerfile
都在建置範圍內）。以交付的映像部署、手上沒有原始碼樹者，此步驟不適用，跳到 §2.3。

> **部署目錄本身是原始碼的 `git clone`、原地升級時：先把原始碼樹切到發版 tag。**
> QUICKSTART 的安裝方式就是這種配置。新版的原始碼（含 compose 檔）是在同一個目錄裡
> checkout 發版 tag 取得的，這一步要在下面的映像改名留存與建置之前做。這段期間服務照常運作，
> 執行中的容器要到 §2.5 才受影響。
>
> ```bash
> git status --short               # 必須沒有任何輸出：沒有被改過的受版控檔案
> git fetch --tags origin
> git checkout v<新版號>           # 發版 tag，例如 v1.13.0
> git status --short --ignored     # 應只剩被忽略的項目：`!! .env`、`!! data/`、`!! tls/` 之類
> ```
>
> `.env`、`data/`（`DATA_PATH` 的預設值）與 `tls/` 都被 git 忽略，checkout 不會動到它們。
> 第一個 `git status` 若列出被改過的受版控檔案（例如手改過的 compose 檔或範本），checkout 前先處理：
> 該檔在兩個版本之間有差異時，`git checkout` 會拒絕切換；沒有差異時，你的修改會被默默帶過去。
> 本地調整請放在自己的 compose override 檔裡，不要改隨附的檔案。

> **新版原始碼樹放在另一個目錄時，先處理 `.env` 裡的相對路徑。**
> 正式版 compose 的資料落點（`postgresql`，1.23.0 之前是 `postgres`；`recordings`；`audit`；
> `exports`；1.29.0 起另有 `rdp-shared`）預設全是 `${DATA_PATH:-./data}` 底下的
> **bind mount，不是 named volume**（唯一的 named volume 是選用的記憶體 Shared）；而 `docker compose`
> 解析相對路徑的基準是**該 compose 檔所在的目錄**。
> 因此把既有部署的 `.env` 原封複製到另一個目錄下的新原始碼樹之後，`DATA_PATH=./data`
> （範本出廠值）指的是**新目錄底下那個還不存在的空 data**，不是原本那份資料。
> 服務會照常起來、當作新裝把 baseline 從頭跑一次，而且**不會有任何錯誤訊息**——
> 系統無從分辨「這是新裝」與「你接錯了目錄」。
>
> **做法**：升級前把 `.env` 的 `DATA_PATH` 改成**絕對路徑**（例如 `DATA_PATH=/opt/custodexa/data`），
> 或確認它在新目錄下仍指得回原本的資料目錄。`.env` 內其他以 `./`、`../` 開頭的路徑設定
> 同樣要逐一檢查。在原目錄就地更新原始碼與映像者不受影響。
>
> `COMPOSE_PROJECT_NAME` 不提供保護：它隔離的是容器與網路的命名，不是 bind mount 的落點。
> 萬一還是接錯了，怎麼在還沒造成損失前發現，見 §2.5 的「升級後第一件事」。
>
> **`tls/` 也要一併交接到新目錄**：內建 TLS 反向代理的憑證材料放在專案目錄下的 `tls/`，
> 不在 `DATA_PATH` 內，新目錄少了它，`TLS_MODE=selfsigned` 會在啟動時重新簽發一組自簽 CA，
> 於是所有信任舊 CA 的用戶端在升級當下失去這份信任。把該目錄複製過去，
> 或把 §2.1 備份裡的 `tls` 壓縮檔解開到新樹：
>
> ```bash
> cp -a /opt/custodexa/tls /opt/custodexa-new/
> # 或者，從升級前備份解開：
> tar -xzf "custodexa-tls-${STAMP}.tar.gz" -C /opt/custodexa-new
> ```

> **建置會覆蓋同名 tag：先把現行映像另存一份，否則沒有東西可回退。**
> 本專案自建的兩顆映像參照都是 `:latest`（`custodexa/backend:latest`、`custodexa/frontend:latest`），
> 新版建置一跑，現行運作中的那兩顆就不再有名字可指。
> 回退程序（§4.2 步驟 2）要的正是它們。**在下面的 `build` 之前**先執行：
>
> ```bash
> for img in backend frontend; do
>   docker tag "custodexa/${img}:latest" "custodexa/${img}:pre-upgrade"
> done
> docker images | grep pre-upgrade    # 兩行都在，才往下建置
> ```
>
> guacd 不需要這一步：建置不會動到它，舊版所用的映像以原本的名字留在主機上。
>
> 以交付映像部署者同理：**保留舊版映像檔**，不要只靠 `:latest`。

於專案根對正式版 compose 的全部 build 目標執行一次真實建置，任一目標失敗即不得部署：

```bash
docker compose -f docker-compose.yml --profile bundled-db --profile builtin-tls build
```

**一律顯式帶 `-f docker-compose.yml`**：本機 `.env` 若設有 `COMPOSE_FILE`，不帶旗標時
建到的可能不是正式版目標。兩個 profile 要明寫，因為 frontend 屬於某個 profile，沒帶就不會被建置。正式版與開發版的映像名已分離（`custodexa/*:latest` 與
`custodexa/*:dev`），故建置正式版不會覆蓋開發版映像。

建置成功後，另核對一項正式版才有的性質：**backend 映像內不存在可執行的 shell 解譯器**
（資料庫 CLI 的逃逸面因此在結構上關閉）：

```bash
for sh_path in /bin/sh /bin/ash /bin/bash /usr/bin/sh; do
  docker run --rm --entrypoint "$sh_path" custodexa/backend:latest -c true 2>/dev/null \
    && echo "FAIL: ${sh_path} 仍可執行"
done
```

**沒有任何 `FAIL` 輸出**才算通過；印出 FAIL 代表該建置的映像不符本版的執行環境前提。

正式版 backend 映像刻意不含 `/bin/sh`。管理員要進入執行中的 backend 容器排查時，請用 `docker exec -it custodexa-backend /bin/busybox sh`。

**改動了 Dockerfile、`.dockerignore` 或 compose 的 build 區塊後，此步驟為必跑。**

#### 換基底映像版本時，授權文件要跟著改

全部出貨基底皆已釘到具體版本：Dockerfile 內的 `alpine:3.24.1`、`nginx:1.31.3-alpine3.24`，
編排檔內的 `guacamole/guacd:1.6.0`（連同 digest）與 `postgres:18.6-alpine3.24`。
`THIRD-PARTY-LICENSES.md` 第 3 節對外承諾「提供這些映像內 GPL／LGPL 元件的對應源碼」，
而「對應」的前提是版本可指名。基底一浮動，承諾就無法履行。

因此**動了任何 `FROM` 行、或編排檔中 guacd 的 `image:` 行的版本，同一個 commit 內必須連帶更新**：

1. `THIRD-PARTY-LICENSES.md` §3.1 的版本表——三欄都要重讀，不可只改一欄：
   Dockerfile 或編排檔內的釘定值、映像內 `/etc/alpine-release` 實測值、GPL／LGPL 套件數。
   實測指令（三個映像各跑一次，`<img>` 換成 `custodexa/backend:latest` 等）：

   ```bash
   cid=$(docker create <img>)
   docker cp "$cid":/etc/alpine-release - | tar -xO
   docker cp "$cid":/lib/apk/db/installed - | tar -xO \
     | awk '/^P:/{p=substr($0,3)} /^L:/{if (substr($0,3) ~ /GPL/) print p}' | wc -l
   docker rm "$cid"
   ```

2. `THIRD-PARTY-LICENSES.md` §3.2 的 aports 分支名——Alpine major 版跳號時
   `3.24-stable` 會變成別的分支，指向舊分支的源碼連結即失效。
3. §2.8 的發佈存檔（新版本＝新的一份清單，舊版本的三年期不因升級而終止）。

> **換基底後須重新做一次授權盤點。** 請以貴方既有的 SBOM／授權掃描工具
> （如 `syft`＋`grype`、`trivy`）對正式版堆疊所用的 backend、frontend、guacd 三個映像各執行一次，
> 判準是「每個套件至少有一個 OSI 認可的授權選項」，確認新基底沒有引入
> 不符該判準的套件。
>
> **無論用哪個工具，它都不會檢查上述文件是否同步；那是人工項。**

### 2.3 停機

**選擇低流量時段。** 理由見第 3 節：優雅關閉有兩個殘留缺口，流量越低，受影響的
稽核列越少。

停機前的順序：

1. **停止新連線進入**（於前端反向代理層擋掉，或公告維護視窗）。
2. **等待進行中的會話結束**，或依營運判斷主動終止。升到 1.18.0 時，另請讓正在某一步驟中途的改密工作先做完：各憑證的輪替頁不應再有處於「改密中」的成員（需先停止的其他實例見 §2.0 的升級說明）。
3. **趁 backend 還在跑，確認稽核佇列已排空。** 這項檢查要從 backend 容器內讀取指標，
   所以必須在第 4 步停機之前做。預設設定下的指令如下；`METRICS_TOKEN` 有設值時的寫法與判讀方式見 §2.4。

   ```bash
   docker compose exec -T backend \
     wget -qO- http://localhost:8080/metrics | grep custodexa_audit_queue_depth
   ```

4. 只停應用服務、讓資料庫繼續跑：`docker compose stop backend guacd frontend`
   （會送 SIGTERM，走優雅關閉路徑）。postgres 保持運作，因為第 5 步要向它查連線數；
   它由 §2.5 的 `up -d` 與其他服務一併處理。若下的是不帶服務名的 `docker compose stop`，
   postgres 也會一起停掉，第 5 步的查詢就會以 `service "postgres" is not running` 失敗。
5. **首次升級到守衛版的檢核**（來源版本不含單實例守衛時必做；之後每次升級照做也無害）。
   守衛在這個窗口**不提供保護**：舊版不持鎖，新版起來一定取得到鎖。兩項都要成立才能進 §2.5：
   - `docker compose ps` 沒有 backend 在跑。曾在其他主機、或以另一個 compose project
     （例如開發版與正式版並存）指向同一資料庫起過實例的，每一處都要看。
   - 應用帳號在資料庫上的連線數為 0（`DB_USER`／`DB_NAME` 自 `.env` 取得，取法見
     [備份與還原 §2.3](./backup-and-restore.md#23-本文-shell-指令如何取得部署變數動手前先讀)）：

     ```bash
     docker compose exec -T postgres \
       psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
       "SELECT count(*) FROM pg_stat_activity
        WHERE datname = current_database() AND usename = current_user
          AND pid <> pg_backend_pid()"
     ```

     `pid <> pg_backend_pid()` 排除的是這條 psql 自己的連線。**非 0 ＝舊實例還在，
     或它的工作階段尚未被回收，不得部署**：回頭找出它並停掉，再查一次直到為 0。
   - 判讀：**新版起來後取得鎖，不能當作舊版已停的證據。** 這一步的證據只有上面兩項。

### 2.4 停機前確認稽核佇列已排空

**何時做**：在 §2.3 的第 3 步、backend 還在跑的時候。第 4 步把 backend 停掉之後，這條指令就沒有容器可以執行。

指標 `custodexa_audit_queue_depth` 曝露稽核非同步寫入佇列的目前深度。

**此端點自外部打不到**（見下方第一點），所以取用方式是自 backend 容器內打：

```bash
# METRICS_TOKEN 為空（預設）時
docker compose exec -T backend \
  wget -qO- http://localhost:8080/metrics | grep custodexa_audit_queue_depth

# METRICS_TOKEN 有設值時（token 未帶或不符一律回 401 且回應體不含任何指標）
docker compose exec -T backend \
  wget -qO- --header="Authorization: Bearer <token>" http://localhost:8080/metrics \
  | grep custodexa_audit_queue_depth
```

- **端點**：`/metrics`，掛在 backend 自己的 HTTP 服務（容器內 8080）上。
  **刻意不在 `/api` 之下**：正式版的 edge 只代理 `location /api` 與 `/ws`。
  加上正式版 compose 只對外發佈 nginx 的 80 埠、backend 的 8080 不發佈，
  此端點在預設部署下只在 compose 網路內可達，自外部打不到。
  若貴方另行把 backend 接進可直達的內部網路（供 Prometheus 採集），
  自該處以 `curl -s http://<backend>:8080/metrics` 取用亦可。
  同主機或跨主機的採集做法見[部署形態限制：取用營運指標](./deployment-topology-limits.md#取用營運指標metrics)。
- **認證**：`METRICS_TOKEN` 環境變數非空時，須帶 `Authorization: Bearer <token>`；
  為空時免認證曝光（安全性由「edge 不代理」承擔）。
- **判準**：值為 `0` 再停機為佳。自本版起，關機路徑會自行排空佇列（見 §3.1），
  SIGTERM 當下值非零，不再表示那些列會遺失，而是表示關機要用掉一部分預算把它們寫完。
  等到 `0` 再停，關機時間短，也不會動到降級檔案。
- **這個指標只在系統已解封時存在**。已封存時 `/metrics` 回得出來，但裡面只有封存狀態
  與單實例守衛那兩組，`grep` 不到 `custodexa_audit_queue_depth`——**那不是指標壞了，
  是非同步稽核還沒起來**（它與其餘業務元件同屬解封後才裝配的段 2）。
  採 `KEK_PROVIDER=ui`（模式 B）者尤其會遇到：backend 每次重啟都回到已封存，
  包含[備份與還原 §3.2](./backup-and-restore.md#32-建議程序服務停機一致性最佳)的例行備份之後。
  **已封存時沒有稽核佇列可排空**，先解封再做這項確認。

> **這個指標的邊界**：它讀的是佇列本身的長度，代表「還有多少列尚未被 worker 取走」。
> **值為 0 不等於「全部稽核列都已經寫進資料庫」**：worker 手上可能還握著一批尚未
> flush 的列。關機路徑會把這些批次 flush 掉，也會把佇列裡剩下的列排空（§3.1）；
> 這項確認換到的是一次短而乾淨的關機，不會動到降級檔案。
>
> 另：佇列只在非同步稽核啟用時存在。同步模式下寫入直接阻塞完成，此指標恆為 0。

### 2.5 部署新版本

```bash
docker compose -f docker-compose.yml pull    # 只更新上游映像（postgres、guacd、tls-init、tls-proxy）
docker compose -f docker-compose.yml up -d
```

**執行上面兩行之前：若要被取代的 backend 容器沒有掛載匯出目錄，先把匯出產物搬出來一次。**
正式版 compose 把匯出目錄（`EXPORT_ARTIFACT_PATH`，容器內 `/var/lib/custodexa/exports`）
掛載到 `${DATA_PATH}/exports`，產物因此撐得過這一次與之後每一次容器重建。
以沒有這個掛載的 compose 檔建立的 backend 容器，產物存在容器裡面，`up -d` 會連同容器一起丟掉。
這一步真正要顧的是報告產物：它們的保留期可長達數年，證據包則 24 小時就到期。
§2.3 停下的 backend 容器還在，現在就從裡面把產物複製出來
（`DATA_PATH` 的取法見[備份與還原 §2.3](./backup-and-restore.md#23-本文-shell-指令如何取得部署變數動手前先讀)）：

```bash
docker inspect custodexa-backend --format '{{range .Mounts}}{{println .Destination}}{{end}}'
# 只有在上面沒有列出 /var/lib/custodexa/exports 時才執行：
mkdir -p "${DATA_PATH:?}/exports"
docker compose -f docker-compose.yml cp backend:/var/lib/custodexa/exports/. "${DATA_PATH:?}/exports/"
```

已經列出 `/var/lib/custodexa/exports` 時，產物本來就在主機上，不需要複製。
複製出來的檔案保持 `0600`，backend 啟動時會把目錄設為 `0700`。其中包括含解密明文的證據包，
該目錄的處置方式見[備份與還原 §4](./backup-and-restore.md#4-加密金鑰的災難復原前提部署前必讀)。
啟用離機儲存時，不論如何，已完成的產物在保留期內另有一份遠端副本。

**`pull` 不會動到本產品自建的兩顆映像。** compose 檔對 `custodexa/backend`、`custodexa/frontend`
標了 `pull_policy: never`，compose 預設不會從 registry 拉取它們。
在指令列強制拉取時（`docker compose pull --policy always`、`up -d --pull always`），
compose 仍會嘗試拉取這些映像，因此對本產品自建的映像不要使用這類旗標。
`up -d` 直接使用本機已有的同名映像，只有本機沒有時才從原始碼樹建置，已存在的映像不會重建。
因此新版映像來自 §2.2 的建置，這一步之前必須已經跑過。以交付映像部署、手上沒有原始碼樹者，
先載入新版映像檔，`up -d` 即以載入的映像啟動。

guacd 服務沒有 build 區塊，映像是官方的 `guacamole/guacd:1.6.0`，並以 digest 引用，
因此 `pull` 取得的一定是那一份映像內容，不會是更新的版本。

資料庫 migration 於後端啟動時自動執行。**啟動日誌是判斷 migration 是否成功的唯一依據**，
不要在沒看日誌的情況下宣告升級完成。

升級到**未引入任何新 migration** 的版本時（資料庫已套用過 baseline 與全部既有增量），日誌會出現：

```
開始執行 database migrations...
  跳過已執行的 migration: 20260816_schema_baseline (schema_baseline)
所有 migrations 都已執行，無需更新
```

**升級到引入新增量 migration 的版本時**，每套用一條就多出一行 `執行 migration: <版本> (<名稱>)`，
該增量在同一交易內套用；未見對應行即代表該增量**未跑**（多半是來源版本已含它），非異常。
本版的七十四條增量對應的日誌行逐字為：

```
  執行 migration: 20260824_audit_export_jobs (audit_export_jobs)
  執行 migration: 20260825_evidence_offsite (evidence_offsite)
  執行 migration: 20260826_source_ip_forensics (source_ip_forensics)
  執行 migration: 20260826_db_query_console (db_query_console)
  執行 migration: 20260903_security_policies_value_text (security_policies_value_text)
  執行 migration: 20260903_rotation_evidence_report (rotation_evidence_report)
  執行 migration: 20260904_windows_local_account_rotation (windows_local_account_rotation)
  執行 migration: 20260905_account_batch_rotation (account_batch_rotation)
  執行 migration: 20260906_credential_library (credential_library)
  執行 migration: 20260906_credential_library_contract (credential_library_contract)
  執行 migration: 20260908_role_state_checkpoint (role_state_checkpoint)
  執行 migration: 20260908_group_role_mapping (group_role_mapping)
  執行 migration: 20260909_policy_groups (policy_groups)
  執行 migration: 20260913_kek_topology (kek_topology)
  執行 migration: 20260921_alert_rule_direction (alert_rule_direction)
  執行 migration: 20260921_agent_audit_actions (agent_audit_actions)
  執行 migration: 20260921_identity_agent_principal (identity_agent_principal)
  執行 migration: 20260921_principal_integrity (principal_integrity)
  執行 migration: 20260921_access_request_items (access_request_items)
  執行 migration: 20260921_access_request_item_decisions (access_request_item_decisions)
  執行 migration: 20260921_agent_audit_ledger (agent_audit_ledger)
  執行 migration: 20260921_agent_breaker_alert (agent_breaker_alert)
  執行 migration: 20260921_agent_visibility_exposures (agent_visibility_exposures)
  執行 migration: 20260921_agent_subject_rules (agent_subject_rules)
  執行 migration: 20260922_agent_session_token_name (agent_session_token_name)
  執行 migration: 20260923_agent_lateral_rule_pattern (agent_lateral_rule_pattern)
  執行 migration: 20260924_agent_tool_call_args_retained (agent_tool_call_args_retained)
  執行 migration: 20260924_sensitive_reveal_alert (sensitive_reveal_alert)
  執行 migration: 20260929_notification_channel_min_severity (notification_channel_min_severity)
  執行 migration: 20260930_identity_group_mappings (identity_group_mappings)
  執行 migration: 20261012_daily_review_signoff (daily_review_signoff)
  執行 migration: 20261016_authz_permission_model (authz_permission_model)
  執行 migration: 20261017_permission_state_attestation (permission_state_attestation)
  執行 migration: 20261017_permission_state_event_integrity (permission_state_event_integrity)
  執行 migration: 20261017_role_definitions (role_definitions)
  執行 migration: 20261018_system_security_alerts (system_security_alerts)
  執行 migration: 20261019_asset_host_key_address (asset_host_key_address)
  執行 migration: 20261020_mapping_observation_times (mapping_observation_times)
  執行 migration: 20261018_checkpoint_v4_attestation (checkpoint_v4_attestation)
  執行 migration: 20261022_credential_job_authorization (credential_job_authorization)
  執行 migration: 20261023_credential_recovery_alert (credential_recovery_alert)
  執行 migration: 20261024_system_alert_delivery_key (system_alert_delivery_key)
  執行 migration: 20261025_host_key_mismatch (host_key_mismatch)
  執行 migration: 20261026_security_policy_floor_raises (security_policy_floor_raises)
  執行 migration: 20261027_credential_host_identity (credential_host_identity)
  執行 migration: 20261028_user_release_guidance (user_release_guidance)
  執行 migration: 20261029_credential_ownership (credential_ownership)
  執行 migration: 20261031_change_secret_scope_columns (change_secret_scope_columns)
  執行 migration: 20261101_scoped_template_builtin_keys (scoped_template_builtin_keys)
  執行 migration: 20261102_db_account_rotation (db_account_rotation)
  執行 migration: 20261102_host_account_inventory (host_account_inventory)
  執行 migration: 20261102_asset_account_purpose (asset_account_purpose)
  執行 migration: 20261103_asset_account_executor_source (asset_account_executor_source)
  執行 migration: 20261103_change_secret_execution_method (change_secret_execution_method)
  執行 migration: 20261103_executor_login_checks (executor_login_checks)
  執行 migration: 20261105_keystroke_records (keystroke_records)
  執行 migration: 20261113_api_tokens (api_tokens)
  執行 migration: 20261115_user_group_name_live_unique (user_group_name_live_unique)
  執行 migration: 20261118_api_token_role_level (api_token_role_level)
  執行 migration: 20261120_notification_delivery_layer (notification_delivery_layer)
  執行 migration: 20261121_notification_delivery_last_failed (notification_delivery_last_failed)
  執行 migration: 20261121_notification_delivery_ended_at (notification_delivery_ended_at)
  執行 migration: 20261121_targeted_notification (targeted_notification)
  執行 migration: 20261201_webauthn (webauthn)
  執行 migration: 20261201_passkey_admin_alert_mark (passkey_admin_alert_mark)
  執行 migration: 20261221_system_alert_skipped_channels (system_alert_skipped_channels)
  執行 migration: 20261222_executor_host_jobs (executor_host_jobs)
  執行 migration: 20261224_executor_host_source_mode (executor_host_source_mode)
  執行 migration: 20261224_executor_host_item_account_origin (executor_host_item_account_origin)
  執行 migration: 20261224_executor_host_item_provision_origin (executor_host_item_provision_origin)
  執行 migration: 20261224_executor_host_item_provision_ref (executor_host_item_provision_ref)
  執行 migration: 20261225_executor_token_access (executor_token_access)
  執行 migration: 20261226_executor_bulk_operations (executor_bulk_operations)
  執行 migration: 20261231_executor_host_item_debug_info (executor_host_item_debug_info)
```

`20260825_evidence_offsite` 建立離機儲存的兩張表（設定世代表與保管帳冊）並對會話與匯出 job
各加兩個欄位。**純加法、無資料回填、無 codec 依賴**，耗時與存量無關。
**它的 Down 是資料追蹤不可逆**，回退前必須先匯出帳冊清冊——見 §4。

`20260826_source_ip_forensics` 除了建表與加欄之外還做一次**冷啟動回填**（自既有會話全史與
登入成功紀錄整理出每個帳號已見過的來源位址），使升級當下已經看得到的位址不會觸發
新來源位址告警。回填的耗時隨 `sessions` 與 `audit_logs` 的存量成長，請把它算進停機視窗；
正式升級前建議先在資料量相當的複本環境試跑一次，量出實際耗時再敲定停機視窗。

`20260826_db_query_console` 對三張既有表加欄（資產的允許資料庫清單、會話的主控台標記、
指令稽核表的十一個結果事實欄），並加三條值域約束與三個索引。
**純加欄、無資料回填**，全部欄位帶預設值，耗時與存量無關。
**它的 `Down` 有損**，回退前請先讀 §4.1。

`20260903_security_policies_value_text` 把安全政策表的值欄位由固定長度放寬為不限長度
（登入告示的內文需要它）。**純型別放寬、無資料轉換、無回填**，既有政策值原封不動，
耗時與存量無關。它不建表也不加欄，故升級後**唯一看得到的訊號就是上面那行啟動日誌**。

`20260903_rotation_evidence_report` 為輪替證據報告建立資料層：對資產帳號、改密計劃與匯出工作單
三張既有表各加一欄（並加兩條索引），另建一張報告排程表。**純加法、無資料回填**，加的欄位
都帶預設或可空，耗時與存量無關。**它的 `Down` 有損**，回退前請先讀 §4.1。

`20260904_windows_local_account_rotation` 對資產表加六個改密通道欄位（通道、WinRM 連線方式、埠、憑證驗證模式、
CA 憑證、改密用 SSH 埠），不建表、不加索引或約束。**純加欄、無資料回填**：通道欄升級後為空（＝依協定推導，
ssh 資產維持既有改密路徑、其餘維持不改密），其餘五欄可空，耗時與存量無關。**它的 `Down` 有損**，回退前請先讀 §4.1。

`20260905_account_batch_rotation` 為以帳號為主軸的批次改密建立資料層：新建一張批次表（帳號名上有索引）、對改密記錄表加一個批次參照欄（含索引）、對候選憑證表加兩欄（批次參照，以及候選驗證通過後要歸入的共用憑證群組）。**純加法、無資料回填**：加的欄都帶預設或可空，既有記錄與候選一律標為「來自計劃」（它們本來就是），耗時與存量無關。批次表不存任何密碼。**其 `Down` 有損**，回滾前先讀 §4.1。

`20260906_credential_library` 把登入秘密自帳號列搬到獨立的憑證上：建立四張表（憑證本體、
不可變的密文版本、一次輪替，以及該輪替的逐台成員）與其索引，對資產帳號加兩欄
（這台以哪筆憑證登入、當下用的是哪一版）、對改密計劃加兩欄（目標種類與目標憑證）、
對改密記錄與候選憑證各加三個快照欄。**並在同一交易內轉換既有資料**：每筆存活的資產帳號
各得一筆自己的憑證，原本持有秘密者另建其第 1 版。升級前已移除的資產所遺留的帳號列同樣轉換，
再於同一交易連同其憑證一併標記為已移除，憑證庫不會顯示它們，密文保留。密文原樣搬移、不解密重加密，
故這一步不需要任何金鑰。其耗時隨資產帳號數成長，一般部署下遠小於會話與稽核的存量。
**它不是冪等的**：任一步失敗即整個交易回滾、資料庫回到執行前的樣子，修正原因後可再跑一次
——**那個回滾是這條 migration 自己的交易，不是升級的退路**；本產品沒有回滾入口，
要退回舊版走的是部署回舊版映像並還原升級前的備份。**它的 `Down` 有損**，
規劃任何退路之前先讀 §4.1。

`20260906_credential_library_contract` 卸下已經沒有讀者的東西：資產帳號上的兩個密文欄
（登入秘密的落點已改為憑證的密文版本）、候選憑證與批次上的共用群組欄（共用關係現在由憑證
本身表達），以及帳號群組欄上的索引。**它自成一條版本而不是併進前一條**，因為前一條在帶有它
的資料庫上已經套用過，往已套用的 migration 追加語句只會留下「程式碼宣告的形狀資料庫沒有」
的落差。它只刪欄、無資料轉換，耗時與存量無關。**它的 `Down` 有損**，
規劃任何退路之前先讀 §4.1。

`20260908_role_state_checkpoint` 對稽核檢查點表加四個可空欄，使檢查點一併存證當下生效的
角色指派（快照的雜湊、快照本身、筆數，以及是否對得上）。不建表、不加索引或約束。
**只加欄、無資料轉換、無回填**，耗時與存量無關。**升級前存證的檢查點一律留空**，
那是「那一段不涵蓋角色指派」的誠實表述，不做回填——把今天的快照寫進過去的檢查點，
等於替歷史簽下一個它當時沒簽過的主張。**它的 `Down` 有損**，規劃任何退路之前先讀 §4.1。

`20260908_group_role_mapping` 加上「外部目錄或身分提供者的群組對應到本系統角色」的資料層：
對使用者與角色的關聯加一個來源欄（這個角色是管理者指派的、群組映射賦予的，還是兩者並存）、
建兩張新表（管理者維護的映射規則，以及各條登入途徑每次重算後認定的映射事實）、
對目錄設定加一個群組成員資格屬性名、對帳號表加三個群組觀測快照欄、
對身分提供者設定加一個群組宣告名與三個宣告對應欄，另有六條外鍵與三條索引。
**純加法、無資料回填**：加的欄位皆可空或帶預設，耗時與存量無關。
**關聯上的存量列一律以預設值落在「管理者指派」**，那正是它們的實情——這個欄位出現之前，
角色沒有第二種賦予途徑。**新增的設定欄在留空時一律代表「未設定、行為不變」**：
群組屬性名或群組宣告名為空即代表本部署不讓外部群組決定角色，三個宣告對應欄為空即沿用
現行的解析方式。一項都不設定的部署，升級後的行為與升級前逐字相同。
**它的 `Down` 有損**，規劃任何退路之前先讀 §4.1。

`20260909_policy_groups` 加上「政策組與合規對照」的資料層：建四張新表
（政策組本體、組內的條文、條文對個別安全設定的要求，以及機構的備註與人工確認記錄）
與一條唯一索引。**只建表**：不動任何既有表、不加欄、無資料轉換、無回填，耗時與存量無關。
內建組的內容由啟動時的種子寫入而不是由 migration 寫入，在那之前四張表都是空的。
一個頁面都不打開的部署，升級後的行為與升級前逐字相同。
**它的 `Down` 有損，且其中一部分還原不回來**，規劃任何退路之前先讀 §4.1。

`20260913_kek_topology` 建一張存委託金鑰拓撲的單列表：保管處、位址、Transit 金鑰名、
AppRole 角色識別與服務區域，以及最後變更者與變更時間。保管處的秘密不在這張表裡，
也不在其他任何會留存的位置。**只建這一張表**：不動既有表、不加欄、無回填，耗時與存量無關。
在第一次啟動自 `.env` 讀入非秘密值（§2.0）、或管理者在金鑰管理頁設定之前，這張表是空的。
**它的 `Down` 有損**，規劃任何退路之前先讀 §4.1。

`20260921_alert_rule_direction` 對告警規則加一個方向欄（輸入或輸出，附值域約束）。
既有規則一律取預設值「輸入」，照舊比對鍵入的內容。同一步插入兩條內建的輸出規則
（輸出中可能含信用卡號、可能含私鑰標頭），名稱已存在者略過。**不回填、不改寫任何既有規則**；
告警規則表很小，耗時與存量無關。**它的 `Down` 有損**，規劃任何退路之前先讀 §4.1。

`20260921_agent_audit_actions` 把稽核日誌的動作欄由 20 字元放寬為 32 字元，
讓自動化操作者通道較長的動作名稱放得下。**純型別放寬、無資料轉換、無回填**；
既有稽核列不動。依 PostgreSQL 的一般行為，這類純型別放寬通常不需掃描或改寫既有列，
耗時通常與存量無關。**它的 `Down` 拒絕執行**，見 §4.1。

`20260921_identity_agent_principal` 為帳號加上種別（人員或自動化操作者）、
擁有者參照（自動化操作者必須有、人員不得有），以及探測熔斷觸發後等待解除的時刻。
它建立 agent token 表（具名、有到期時間、只存雜湊，並記錄由誰建立、由誰撤銷及撤銷備註，
以及暫停的時刻與原因），並對會話加兩個參照欄（開啟會話所用的 token，以及會話所屬的存取申請）。
**既有帳號一律成為人員，既有會話的兩個參照欄留空；不做任何回填。**
依 PostgreSQL 的一般行為，每加一條約束，資料庫會掃描該表既有列以檢查，
耗時可能隨帳號與會話的列數增加；資料列本身不會被改寫。
**它的 `Down` 拒絕執行**，見 §4.1。

`20260921_principal_integrity` 在稽核失效事件上重建一條部分唯一索引並新增一條，
使主體狀態完整性檢查能對它監看的每張表各保有一段未結束的失效區間，其他機制則照舊至多一段。
**不改任何欄位、不碰資料**；耗時取決於稽核失效事件表的大小，與會話及稽核存量無關。
**它的 `Down` 拒絕執行**，見 §4.1。

`20260921_access_request_items` 把一張存取申請拆成多個項目，每個申請的資產一項。
它對存取申請加上實際執行的帳號與結案時刻，並建立項目表（資產、帳號、狀態、核准時段、決定者、
撤銷，以及當時生效的存取政策快照）與其索引。**同一交易內把每一張未刪除的既有存取申請轉成恰好一個項目**，
帶上原本的狀態（已撤銷、已取消或已過期的申請轉成已撤銷的項目）、核准時段與決定；
轉出的項目，政策快照為空。接著它檢查每張申請都恰好得到一個項目，只要對不上就停下，
整個交易回滾，資料庫維持原狀。「同一申請人對同一資產只能有一個待審項目」的規則在這項檢查之後才建立。
**耗時隨存取申請的筆數成長**，一般部署中遠小於會話與稽核的存量。**它的 `Down` 拒絕執行**，見 §4.1。

`20260921_access_request_item_decisions` 把決定綁到項目上：對每個項目加上它產生的授權票證與撤銷備註，
對核准票加上項目參照，並把「每位核准者只能投一票」的規則改為逐項目適用，沒有項目的票另有一條規則。
**同一交易內依既有資料填入**：每個項目取其申請的票證與備註；仍無票證的項目，
只在恰好一張票證與其執行帳號、資產和核准時段相符時才連上，相符的不只一張就留空、不猜；
每張既有的核准票連到其申請資產對應的項目。**耗時隨存取申請與核准票的筆數成長。**
**它的 `Down` 拒絕執行**，見 §4.1。

`20260921_agent_audit_ledger` 建立自動化操作者通道的證據層：三張表（工具呼叫帳本，每列帶完整性碼與金鑰版本；
任務報告及其各版；探測事件，即指向操作者可及範圍之外之資產的參照）、
會話上的四個欄（行為者種別、代誰執行、擁有者、因撤銷而結束會話的時刻）與一條值域約束、
告警規則上的主體欄（全部、人員或自動化操作者），以及稽核檢查點上記錄工具呼叫範圍、筆數與聚合雜湊的四個欄。
**純加法、無回填**：既有規則預設為「全部」，照舊對所有人比對；升級前存證的檢查點，新欄一律留空。
依 PostgreSQL 的一般行為，加上會話約束會使資料庫掃描會話表既有列以檢查，耗時可能隨會話列數增加，
但不改寫任何既有列。**它的 `Down` 拒絕執行**，見 §4.1。

`20260921_agent_breaker_alert` 讓告警表能存放探測熔斷的告警：把告警種類欄由 20 字元放寬為 32 字元、
把新種類加進值域，並只對該種類允許會話參照為空。既有告警不變。依 PostgreSQL 的一般行為，
放寬欄位型別與重建值域約束都會使資料庫掃描告警表既有列以檢查，耗時可能隨列數增加，但不改寫任何列。
**它的 `Down` 拒絕執行**，見 §4.1。

`20260921_agent_visibility_exposures` 建一張表，依自動化操作者與資產記錄該資產首次與最近一次
呈現給該操作者的時刻。**只建表、不回填**，耗時與存量無關。記錄自本次升級起算，
不回推升級前呈現過什麼（見下方「Agent 稽核鏈：驗證與回退邊界」）。**它的 `Down` 拒絕執行**，見 §4.1。

`20260921_agent_subject_rules` 不動 schema。它插入兩條只適用於自動化操作者、命中即阻斷指令的內建規則
（橫向移動，以及讀取 SSH 金鑰、shadow 檔等敏感路徑；適用 SSH 與 Kubernetes 會話），
名稱已存在者略過，管理員已用該名稱保有的規則維持原樣。耗時與存量無關。
**它的 `Down` 拒絕執行**，見 §4.1。

`20260922_agent_session_token_name` 對會話加一個可空欄：開啟會話所用的 agent token 名稱，
在建立會話時記下。**既有會話留空、不回填**，耗時與存量無關。**它的 `Down` 什麼都不做**，見 §4.1。

`20260923_agent_lateral_rule_pattern` 不動 schema。只有在已存的樣式仍是先前出廠過的某個值時，
才把內建的橫向移動規則更新為現行樣式；管理員改過的規則不動（新樣式比對什麼，見 §2.0「升到 1.11.1」）。
至多碰一列，耗時與存量無關。**它的 `Down` 什麼都不做**，見 §4.1。

`20260924_agent_tool_call_args_retained` 對工具呼叫帳本加兩個欄：引數中有敏感片段被遮罩的呼叫，其原始引數（加密存放），
以及標示該列連同原始引數一起記錄的旗標。旗標納入該列完整性碼的涵蓋範圍；調閱原始引數是另一個動作，
解密之前先寫入稽核記錄。**既有帳本列的原始引數留空、旗標為否；不回填，也不重新簽署任何既有列**，
耗時與存量無關。**它的 `Down` 什麼都不做**，見 §4.1。

`20260924_sensitive_reveal_alert` 在告警表的值域加一個種類：要求此告警的安全政策開啟時，
有人調閱受保護的原文（剪貼簿記錄，或工具呼叫的原始引數）所發出的告警。該政策預設關閉，
管理員開啟之前行為不變。既有告警不變。依 PostgreSQL 的一般行為，重建值域約束會使資料庫掃描
告警表既有列以檢查，耗時可能隨列數增加，但不改寫任何列。**它的 `Down` 拒絕執行**，見 §4.1。

`20260929_notification_channel_min_severity` 在通知通道表加一個推送門檻欄與值域約束（`low`、`medium`、`high`）。
**既有通道取得 `low`，即全部告警，因此每個通道推送的內容與升級前完全相同**；不回填。
通道表只有少數幾列，約束檢查瞬間完成。**它的 `Down` 有損**，見 §4.1。


`20260930_identity_group_mappings` 建立共用外部群組字典、使用者群組映射規則及兩類逐規則支持表，並為有效使用者群組成員加入手動旗標、讓既有角色規則參照字典。既有成員標為手動；既有角色映射事實依同來源、同角色的所有啟用規則建立支持。沒有可歸屬規則的事實會撤除並記遷移稽核。遷移本身不推進憑證世代、不撤刷新憑證，也不迫使登出。依本節流程停妥服務並完成升級前備份，再由新版後端啟動執行；失敗整筆回滾且啟動失敗，重跑具有冪等性。啟動後核對遷移報表中過度歸屬支持與無規則撤除筆數；相關使用者下次成功登入時按實際群組重算。回退須還原升級前備份。

#### 查詢主控台（本版新增的功能，影響升級決策的部分）

本版對既有的 mysql／postgres／mssql 資產多開一個**入口**：除了原本的命令列連線之外，
可以開一個查詢主控台，在畫面上寫語句、看結果表、把結果匯出成 CSV。
以下六件事是規劃升級時要先知道的：

- **這是新入口，不是新授權。** 伺服端的授權判定與命令列**完全相同**：同一種一次性連線票、
  同一張閘序表、同一個憑證解封點。能開主控台的人，就是原本就對該資產具連線授權的人。
- **可及的資料庫範圍與同帳號的命令列相同。** 主控台用的是同一組資產帳號，
  能看到與能動的資料庫由**目標端的帳號權限**決定——命令列會話本來就能切到該帳號看得到的任一個庫。
- **結果匯出受既有的傳輸政策管轄。** 匯出走的是既有的檔案下載能力（`file_download_enabled`），
  貴方目前對誰關閉了下載，誰就匯不出結果；每次匯出成功、被拒或中途中斷都留稽核。
- **資產新增一個「允許資料庫」欄位，預設為空，空即不限制。** 升級不會替既有資產填任何值，
  故升級前後的行為一致。填了之後，限制的是**主控台的執行目標**（樹只列清單內的庫、
  切庫與每次執行前重新確認）；它不是資料庫級的存取控制，也不解析語句內容，
  **且完全不影響命令列會話**。
- **同時進行的主控台會話有上限**（每人 4、全域 64）。達上限時新的主控台連線被拒並留痕，
  既有連線不受影響；命令列會話不佔這個名額。
- **每一個執行單位留一筆稽核**（語句原文、目標資料庫、終態與原因碼、列數、耗時、
  執行後的交易態），與命令列的指令紀錄同一張表、同一份保留期、同一個匯出。
  紀錄寫不進去即不執行。

**本版另有一次性的剪貼簿內容加密轉換**（`content` → `content_enc`）：它需要 codec，
故不在上述段 1 migration 內，而在 **KEK 解封後（段 2）** 執行，完成時日誌印出
`[ClipboardMigration] 剪貼簿內容加密轉換完成：<N> 筆既有列已回填，明文欄已移除`。
此轉換以「`content` 欄是否存在」判冪等（升級後重啟不會重跑），回填失敗即整段 rollback、
保留明文欄（fail-close）。**KEK 未解封前不會執行**——採介面填鑰（模式 B）者，
須完成解封才會走到這一步。

**本版另有一次性的憑證秘密轉換**，它在 **KEK 解封後（段 2）** 執行，不在上述段 1 migration 內。
它在同一交易內做兩件事：把段 1 搬進密文版本表的那批密文改綁到新的欄位身分，再以解密後的值
比對，判定既有的隱性共用關係裡哪些真的是同一組秘密。兩者都需要金鑰，這正是它們不能留在段 1 的原因。
完成時日誌印出
`[CredentialSecretConversion] 完成：改綁密文 <N> 筆、合併共用 <M> 組、標記待處理 <K> 組`，
其後接 `[PostUnsealMigration] credential_secret_conversion 完成`。

**宣告升級完成前先確認這兩行。** 轉換失敗會把整段的變更撤回、不寫完成標記，並在下次啟動時重試——
但**它不會阻止服務起來**。每次失敗另在交易之外寫一筆稽核列（資源 `credential`、動作 `migration`、
狀態 failure），記下停在哪一階段與待處理筆數，事後仍查得到升級曾失敗；錯誤原文留在啟動日誌。在它成功之前，搬過來的密文仍綁著舊的欄位身分，
納管資產的連線因此取不到憑證而失敗，且失敗是明確可見的。常見原因是金鑰當下不可用；
排除原因後重啟，轉換會再跑一次。它的冪等以 `schema_migrations` 內的標記列
（`20260906_credential_secrets_converted`）判定，而不是欄位形狀，故成功之後重啟不會重跑。

無法證明為同一組秘密的群組，其憑證原樣保留並標記待處理：備註前置
`[MIGRATION_GROUP_MISMATCH:<群組值>]`（顯示在憑證詳情的備註，管理者可自行清除），
每組另寫一筆稽核列（資源 `credential`、動作 `migration`）列出涉及的憑證識別與未合併的原因
（秘密本身不同，或只是憑證屬性不同：帳號名、秘密型別、認證方式、協定族）——
要找出它們就從這裡：憑證庫的搜尋框只比對名稱與帳號名，不比對備註。那些主機照常運作；標記說的是系統無法確認它們共用同一組秘密，
不是有什麼東西壞了。

#### 輪替證據報告（本版新增的功能，影響升級決策的部分）

本版新增一份可排程產出的報告：以系統內登記的資產帳號為母體，陳述每個帳號的適用天數、
最後成功改密事實、剩餘天數與狀態，供稽核核對。規劃升級時要先知道以下七件事。

- **升級不改變任何既有行為。** 新的安全政策鍵出廠為 0（關閉），改密計劃的天數覆蓋欄預設為 0
  （沿用全域），沒有排程即不產任何報告。下載中心的「我的匯出」分頁與既有的匯出行為一字未動。
- **後端映像增加約 21 MB。** 報告的 PDF 需要一套能正確呈現繁體中文與日文的字型，該字型編進
  後端二進位，故映像體積相應增加（實測約 20.6 MiB）。拉取與磁碟配額請據此預留。
- **選單多一個項目、下載中心多一個分頁。** 報告頁在「稽核」群組下，只有持有 `audit:view` 的角色看得到（內建的超級管理員與稽核員範本具備）；
  下載中心多一個「輪替報告」分頁列出報告產物。既有選單項的位置、名稱與路徑不變。
- **報告的下載規則與證據包不同，這是刻意的。** 證據包綁申請者本人（因為它含錄影與剪貼簿明文）；
  報告不含錄影、剪貼簿內容或任何憑證材料，其內容全是已對稽核開放的事實投影，
  且排程產出的報告沒有自然人申請者可綁，故**具稽核檢視權限者皆可列出與下載**。
  證據包的規則一字未動。每次下載照常留稽核。
- **報告產物與證據包產物落在同一個目錄**（`EXPORT_ARTIFACT_PATH`，預設 `/var/lib/custodexa/exports`），
  **備份範圍不變**：該目錄仍非備份對象。報告陳述的事實全部來自資料庫
  （帳號、改密記錄、政策設定），備份含這些事實；重新產出得到的是新的一份報告，
  帶新的產出時刻與新的簽章，不是同一份文件。
  差別在保留期：證據包固定 24 小時，報告的保留期由排程設定（1 至 3650 天），故該目錄的
  尖峰用量會比升級前高，請把它算進磁碟規劃。
- **報告產物存於後端容器的匯出暫存目錄，未掛載 volume 時容器重建即消失。**
  預設的 compose 設定不為該目錄掛載 volume 或 bind mount，容器重建（含本 SOP 的升級步驟）
  會清掉其中的產物。要讓報告確實留到排程設定的保留期，請把該目錄掛載為 volume 或 bind mount，
  或啟用離機儲存；兩者都沒有時，保留期只在容器存活期間有效。
  自 1.13.0 起，預設的 compose 設定已把該目錄掛載到 `${DATA_PATH}/exports`；
  從較早版本升級時，依 §2.5 把既有產物搬出一次。
- **報告的口徑有兩處邊界，稽核讀報告前要先知道。** 一是母體只含**登記於系統的**資產帳號，
  系統不探勘目標主機；二是「共用憑證」標記來自憑證庫：帳號以共用憑證登入即標為共用，不論那筆憑證是管理者
  建立、批次改密產生，還是本版的一次性轉換把證明持有同一組秘密的帳號合併而成；
  無法證明的群組不標（見 §2.5）。兩點都寫在報告本身的口徑說明上。

#### Windows 本機帳號改密（本版新增的功能，影響升級決策的部分）

本版讓以 rdp 登記的 Windows 主機（以及以 ssh 登記的 Windows 主機）能納入改密計劃：資產上多一組「改密通道」設定，
通道為 WinRM（NTLM 認證、訊息層加密）或 SSH 到 PowerShell 二擇一，改密指令一律是 PowerShell 的 `Set-LocalUser`，
只做本機帳號。規劃升級時要先知道以下四件事。

- **升級不改變任何既有行為。** 通道欄位升級後為「未設定」：ssh 資產照舊以既有的 SSH 路徑改密，rdp 資產維持不改密
  （計劃涵蓋到它時記為 skipped，原因為未設定改密通道），其餘協定不變。要對某台 Windows 主機改密，須由管理者在該資產的
  表單上設定通道；沒有任何自動啟用。
- **備份範圍不變。** 通道設定（含上傳的 CA 憑證）存在資料庫的資產表內，隨 §2.1 的資料庫備份一起走；沒有新的落點、
  沒有新的環境變數。
- **後端容器要能對目標主機建立出站連線。** WinRM 通道連目標的 5985（http）或 5986（https）埠（資產可另設埠），
  SSH 通道連目標的 SSH 埠（rdp 資產預設 22，可另設）。改密的傳輸層**不讀取 proxy 環境變數、不跟隨 HTTP 轉址**，
  必須經代理或轉址才到得了目標的網路拓撲連不上。
- **前端多幾個欄位，路徑不變。** 資產表單的 rdp 區塊多一段「改密通道」（ssh 區塊多一個「Windows OpenSSH」開關）；
  改密計劃的資產下拉只列已設通道的資產；執行記錄多一個「通道」欄，顯示該資產目前設定的改密通道，而不是執行當時
  走的那一條（記錄本身不存通道；管理者事後改了通道，舊記錄跟著顯示新值）。既有選單與 API 路徑零新增。

##### Windows 目標機前置條件

以下是目標主機要具備的狀態，每一條都對應本產品實際會走到的機制；本產品用不到的設定不列。

| 項目 | 要求 | 為什麼 |
|---|---|---|
| WinRM 服務與監聽器（WinRM 通道） | 啟用，例如 `Enable-PSRemoting -Force`（網路設定檔為 Public 的機器加 `-SkipNetworkProfileCheck`）；防火牆放行 5985（http）或 5986（https） | 本產品以 WS-Management 對該監聽器建立工作階段 |
| `LocalAccountTokenFilterPolicy`（WinRM 通道） | 登錄 `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` 下的 DWORD 設為 `1` | 改密以被改密帳號自己的憑證登入。未設時，內建 Administrator 以外的本機管理員帳號經網路登入拿到的是受 UAC 過濾的受限權杖，WinRM 服務在建立工作階段時就會拒絕，改密指令不會送出；該次記為 failed（原因碼依目標拒絕的形式為憑證被拒或無法建立工作階段），候選清除，系統不會重試。本產品的自動化回歸一律在設為 `1` 的主機上進行，未設時的實際結局未經實測。SSH 通道的權杖由 OpenSSH 服務建立，是否受此設定影響本版未驗證，建議同一台主機一併設定 |
| `WSMan:\localhost\Service\AllowUnencrypted` | **維持預設 `false`**，不要為了本產品打開 | 本產品對每一則訊息都做 NTLM 訊息層加密，預設組態即可用。目標若只接受未加密請求，本產品拒連並記錄「WinRM 加密不可用」，不會回退明文 |
| `WSMan:\localhost\Service\Auth\Basic` | **維持關閉**（部分版本預設為開啟，請確認） | 本產品不使用 Basic，且傳輸層對帶 Basic 標頭的請求一律拒送；開著它只是多一個攻擊面 |
| `WSMan:\localhost\Service\Auth\Negotiate` | 維持預設開啟 | NTLM 交握經 Negotiate 標頭進行；目標關掉它就是連不上，沒有退而求其次的路徑 |
| 被改密的帳號 | 本機帳號，屬本機 Administrators 群組；帳號名依 Windows 本機帳號的規則（長度 1 至 20，不含 `" / \ [ ] : ; | = , + * ? < >`，首尾非空白），含非 ASCII 字元或 `@` 的名字照常可用 | 帳號以自己的憑證登入後改自己的密碼；帳號名在送出前依同一套規則本地驗證，不合者記 failed 且不觸碰遠端。網域帳號（`DOMAIN\user`）本版不支援 |
| 含 `Set-LocalUser` 的 PowerShell（`Microsoft.PowerShell.LocalAccounts` 模組） | 可用；Server 2012 R2 以下沒有這個指令，本版不支援 | 改密指令為 `Set-LocalUser`，由 64 位元的 `powershell.exe` 執行（該模組在 32 位元宿主上不可用） |
| OpenSSH Server（SSH 通道） | 啟用並放行 SSH 埠；預設 shell 為 cmd 或 PowerShell 皆可 | 指令顯式呼叫 `powershell.exe -NoProfile -NonInteractive -EncodedCommand`，不依賴預設 shell。主機金鑰沿既有的首次信任機制記錄：從未有過記錄的位址，首次連線即信任並記錄。之後若主機出示的金鑰與記錄不符（例如資產改到另一個位址、主機重灌），改密與輪替會停止，須由超級管理員重置該資產的主機金鑰。首次信任無法判斷第一次連上的主機是否就是預期的那一台 |

**不需要設定 `TrustedHosts`。** `WSMan:\localhost\Client\TrustedHosts` 是發起端 Windows 機器的客戶端設定，用來允許
Windows 客戶端對非網域主機使用 Negotiate；本產品的客戶端不是 Windows、不讀該設定，要求它只是多一個不影響結果的變更。

##### https（5986）的憑證驗證三模式

WinRM 通道選 https 時，資產上要選一種伺服器憑證驗證模式，沒有預設值，空著存不進去：

| 模式 | 行為 | 清冊與徽章 |
|---|---|---|
| `system` | 以後端容器作業系統的信任錨驗證目標憑證 | 無風險 |
| `ca` | 只信任該資產上傳的 CA 憑證（PEM，儲存時驗可解析）；內部 CA 簽發的監聽器憑證走這裡 | 無風險 |
| `insecure` | 不驗證憑證 | 標示 `winrm_tls_insecure` |

http（5985）沒有 TLS，載荷仍有 NTLM 訊息層加密，清冊與徽章標示 `winrm_http_ntlm`。憑證不受信任的 https 連線
**不會自動降級**成 `insecure`：該次改密在指令送出前失敗，記為 failed（無法建立工作階段，遠端未動，候選清除），要改模式得回到資產表單，系統不會自行重試。
TLS 最低版本 1.2。目標的監聽器憑證由貴方準備（需含 Server Authentication 用途），本產品不代簽。

##### 改密記錄的判讀邊界（稽核讀記錄前要知道）

- 新密碼與現行密碼只經標準輸入投遞，不進命令列、不進腳本文字；但在目標的 PowerShell 行程記憶體中會短暫以明文存在，
  這是 `Set-LocalUser` 介面所致。
- 記錄三態的語義與 Linux 路徑相同：failed＝遠端確定未變更、unverified＝遠端狀態不可知（候選保留，系統重試）、
  success＝以新密碼另建連線驗證通過（固定序列重試三次：立即、2 秒後、再 5 秒後）。分界是改密指令有沒有送出：送出前就失敗（連不上、建立工作階段逾時（WinRM 30 秒、SSH 撥號 10 秒）、憑證不受信任、憑證被拒）
  一律 failed 且候選清除；送出後才中斷或逾時（指令 90 秒，兩通道同值）才是 unverified。
- 改密腳本在目標機上自驗：設定新密碼後立刻在該主機本機驗證新密碼能登入，驗不過就當場改回原密碼。主機離開腳本時只會是「已驗證的新密碼」或「原密碼」；
  改回原密碼的那一次記 failed（原因為目標自驗失敗已回滾，候選清除，主機仍是原密碼），改回也失敗的極端情況記 unverified（原因為目標自驗失敗且回滾失敗，候選保留，系統重試）。
  主機的本機驗證器不可用時（腳本先以原密碼校準，校準不過即不信任它），腳本不自驗也不回滾，改密結果交上一條的重連驗證判定。
- 腳本的結局以它印在標準輸出的結果標記為準，不依賴主機 shell 回報的退出碼，兩通道（WinRM、SSH）的記錄語義相同。
  標記收不到而腳本又非零結束、或標記值不在契約表內的那一次記 unverified（原因為遠端狀態不可知，候選保留，系統重試），不會記成 failed。
- 候選保留期間，同一帳號的後續改密會以「候選待驗」跳過。確認主機上仍是原密碼後，管理員可在改密計劃頁的「未驗證憑證」分頁清除該候選，
  後續改密即恢復；清除是不可逆的，若主機其實已是新密碼，清除後只能經主機 console 等帶外途徑重設。
- 同一時刻只有一則 WinRM 請求在飛（全行程序列化），批次改密不並行；每台主機的每個帳號依序處理。
- 本產品對 Windows 改密路徑的自動化回歸在單一 Windows Server 主機的 loopback 網路上進行（該主機同時是客戶端與目標）。
  跨主機的網路拓撲、內部 CA 憑證鏈、Server 2012 R2 以下的主機不在其射程內；正式啟用前，請先對一台代表性主機
  手動觸發一次計劃並確認記錄為 success（§2.7 第 10 項）。

#### 以堡壘機專用帳號代改 Linux／Unix 帳號密碼（本版新增，影響升級判斷的部分）

資產設定了堡壘機專用帳號時，以帳號為目標的密碼改密（秘密型別為密碼的改密計劃與批次，Linux／Unix 主機的 SSH 通道）改由專用帳號執行：平台以專用帳號登入主機，替目標帳號改密。目標帳號不再需要可用的 sudo 規則，也不需要正確的舊密碼。金鑰輪替、Windows 主機、共用憑證的整組改密與其他整組處理憑證的路徑維持原樣：帳號以自己的舊秘密登入、改自己。

- **目標主機要設定什麼。** 1.29.0 起，金鑰型專用帳號可以由平台代為準備，見[專用帳號的主機準備](#專用帳號的主機準備)。手動準備時支援三種方式，由專用帳號本身決定。(1) 專用帳號是 `root`：不需任何設定。(2) 金鑰型專用帳號：允許它以 root 免密碼執行改密程式，例如 `custodexa-exec ALL=(root) NOPASSWD: /usr/sbin/chpasswd`。(3) 密碼型專用帳號：允許它以 root 執行同一支程式並讓 sudo 要求密碼，例如 `custodexa-exec ALL=(root) /usr/sbin/chpasswd`。平台直接執行該程式、不經殼層，這一條規則就夠了。
- **這條規則的意義。** 規則能改主機上任何帳號（含 root）的密碼，開放它等同把 root 交給專用帳號。產品不宣稱能限縮專用帳號的行為，也不偵測專用帳號在平台以外被使用。
- **密碼型專用帳號。** 平台先試免密碼的規則，只有主機要求密碼時才送出專用帳號的密碼。主機的 sudo 必須驗專用帳號自己的密碼；若 sudo 設成驗其他密碼（例如 root 或目標使用者的密碼），或接了另一套驗證（例如一次性密碼），驗證失敗時 sudo 會把下一列（內含新密碼）當成另一次密碼嘗試讀走。這類環境請改用金鑰型專用帳號。
- **共用的密碼型專用帳號。** 每次改密都以同一組密碼登入主機，提權時再送一次。只要其中一台主機被入侵，攻擊者就能在下一次改密時取得這組密碼，並用它登入掛同一筆憑證的其餘所有主機。跨主機共用時，請使用平台產生的金鑰。
- **失敗不退回。** 專用帳號登入不了、沒有權限執行該程式、沒有可用秘密，或目標帳號不存在時，紀錄會如實寫出並指明專用帳號；平台不會改以目標帳號的舊密碼重試。跳過的情形（專用帳號正在自己改密，或在這次執行中被更換）由下一次執行處理。
- **專用帳號自己的輪替。** 密碼型專用帳號同樣只需要這一條 `chpasswd` 規則；金鑰型專用帳號只改寫自己的 `authorized_keys`，不需要 sudo。1.29.0 起，主機上找得到舊公鑰那一行時，新公鑰會沿用它的限制。限制重要的主機，輪替之後請核對，見[限定來源位址](#限定來源位址)。
- **盤點時讀取 sudo 規則。** 資產有專用帳號時，主機帳號盤點改以專用帳號登入，不再用預設帳號。專用帳號是 `root` 時不需額外設定；不是 `root` 時，帳號與群組清單照常讀取，但要讀 sudo 規則，主機上須再有一條只讀規則，例如 `custodexa-exec ALL=(root) NOPASSWD: /usr/bin/tar -cf - -C /etc sudoers sudoers.d`（密碼型專用帳號用同一條、去掉 `NOPASSWD:`；`tar` 的路徑以主機上 `command -v tar` 的結果為準）。參數照範例逐字寫時，這條規則只能讀 `/etc/sudoers` 與 `/etc/sudoers.d` 兩個位置。沒有這條規則時盤點仍會完成，結果標示為可能不完整，不會宣稱沒有發現規則。參數必須逐字照抄：不可省略參數、不可使用萬用字元、不可加上 SETENV，也不可以 env_keep 保留 TAR_OPTIONS 或關閉 env_reset。任一種寫法都會讓這個帳號能以任意選項執行 tar，等同交出 root 權限。
- **測試登入。** 在資產的專用帳號區塊按「測試登入」，平台會以專用帳號登入主機，並執行一次改密程式、輸入中不帶任何帳號，所以不會改任何密碼。結果會說明能不能登入、帳號有沒有執行該程式的權限，專用帳號不是 `root` 時還會說明讀不讀得到 sudo 規則。主機的登入紀錄與 sudo 紀錄會出現這次操作。短時間內多次失敗（尤其是密碼型專用帳號）可能觸發主機的鎖帳設定；平台對測試登入與以專用帳號發起的盤點合併限制頻率，但無從得知主機的鎖帳門檻。主機指紋與記錄不符時，在送出任何憑證之前就會拒絕。
- **升級影響。** 沒有設定專用帳號的資產不受影響。設定之後，該資產以帳號為目標的密碼改密改由專用帳號執行，失敗不會退回帳號自行改密。紀錄多一欄執行方式與專用帳號的快照。
- **備份範圍與升級步驟不變。** 新欄位在既有資料表內，測試登入結果在同一資料庫的一張新表。

#### 專用帳號的主機準備

1.29.0 起，平台可以代為準備以 SSH 管理的 Linux 主機：建立堡壘機專用帳號、放入公鑰並寫入 sudo 規則。建議採用這個做法。Unix 主機，以及不符合下列前提的 Linux 主機，請照本節最後的說明手動準備。

這些動作可以在畫面上做。1.30.0 起，個人 API token 也能設定專用帳號、測試它的登入，以及建立、查看、取消或重試部署工作。讓 token 具有這種能力之前，請先讀[讀寫 token 能讓平台做什麼](./deployment-topology-limits.md#讀寫-token-能讓平台做什麼)。

##### 各個動作會做什麼

| 動作 | 結果 |
|---|---|
| **由平台在主機上建立** | 建立帳號、放入平台的公鑰並寫入 sudo 規則。主機上已有同名帳號、而且不是這次部署建立的時候會停下，不做任何改動。 |
| **接管這個帳號** | 一次一台。在既有的帳號上加入平台的公鑰與 sudo 規則。帳號原有的密碼與其他金鑰會保留。 |
| **重新部署** | 重寫目前的公鑰與 sudo 規則。主機上沒有這個帳號時會重新建立。**平台建立的帳號，其他金鑰會全部移除。** 接管的帳號則會保留其他金鑰。 |
| **在主機上移除** | 拿掉平台寫入的規則檔與可辨識的平台公鑰。規則檔內容不符時會留在主機上。**不論資產顯示哪一種來源，都可能連同帳號與家目錄一起刪除。** 請先確認主機上的帳號並備份資料，見[從主機上移除帳號](#從主機上移除帳號)。 |
| **掛上共用憑證** | 在平台上，用憑證庫裡的一筆憑證設定多台資產的專用帳號。不會寫入主機，見[使用既有的共用金鑰](#使用既有的共用金鑰)。 |
| **清除** | 只改平台上的設定。帳號、公鑰與規則都留在主機上，之後也不能再用「在主機上移除」。 |

平台建立的帳號預設名為 `custodexa-exec`，可以改用其他名稱。它沒有可用的密碼，家目錄只有自己能存取。平台也會嘗試取消這個帳號在主機本機的密碼與帳號到期設定；設有到期政策的主機尚未驗證。註解欄是 `Custodexa executor` 加一組識別碼，平台靠這一欄認出帳號，請勿修改。

sudo 規則放在 `/etc/sudoers.d/custodexa-executor`，程式路徑由平台在各台主機上查得：

```
custodexa-exec ALL=(root) NOPASSWD: /usr/sbin/chpasswd
custodexa-exec ALL=(root) NOPASSWD: /usr/bin/tar -cf - -C /etc sudoers sudoers.d
```

第一條等同 root 權限。第二條只讀取 sudo 設定，供盤點使用。

**重新部署會重設平台建立的帳號。** `.ssh/authorized_keys` 只留下平台的公鑰，`.ssh/authorized_keys2` 會刪除，所以自行加入的金鑰會失效。家目錄權限、密碼欄與到期設定都會重新寫入。這個帳號請只給平台使用。有人用其他金鑰登入這個帳號時，請先提供別的登入方式，再重新部署。

**只有在開始寫入之前的檢查失敗，才保證主機沒有被改動。** 平台先檢查主機，再依序寫入帳號、公鑰與 sudo 規則。開始寫入之後才失敗時，可能已經做了一部分，見[工作失敗時](#工作失敗時)。寫入成功後，平台會測試登入。有勾選盤點時，接著執行盤點。

##### 部署到單台或多台主機

請先讀下面的主機前提與登入帳號說明。

單台：

1. 在「資產管理」打開資產，在「堡壘機專用帳號」區塊按「由平台在主機上建立」。
2. 在「用哪個帳號登入主機」選一個既有帳號，它必須是 root 或可以使用 sudo。確認帳號名稱。在「金鑰從哪裡來」選「為這台產生一把金鑰」或共用金鑰。
3. 視需要勾選「只允許從平台的來源位址登入」與「測試登入通過後，接著盤點這台主機上的帳號」。
4. 按「開始建立」。進度與結果顯示在同一個區塊。關掉資產畫面，工作仍會繼續。
5. 確認「主機上的帳號」顯示「由平台建立」與「已部署」，而且測試登入通過。

因為已有同名帳號而停下時，區塊裡會出現「接管這個帳號」。使用前請先讀[接管既有帳號的後果](#接管既有帳號的後果)，或換一個名稱重新開始。

多台：

1. 在「資產管理」勾選主機，最多 500 台，再按「堡壘機專用帳號」。
2. 在「要做什麼」選「在主機上建立」，並選擇金鑰與其他選項。登入主機時使用「每台用各自的預設帳號」。
3. 按「下一步：送出前檢查」。查看會執行幾台、其他台略過的原因，以及有幾台是第一次連線。這項檢查只看平台上的資料。
4. 按「下一步：確認並送出」，然後送出。「專用帳號部署」的工作頁會列出每一台的結果。
5. 排除失敗主機的原因後，在工作頁按「重試…」。批次不接管既有帳號，這些主機請從資產逐台處理。

##### 使用既有的共用金鑰

如果團隊已經在許多主機上準備好同一個帳號，或想讓它們都用同一把金鑰，可以把金鑰存一次，再掛到各台資產。這只會在平台上設定專用帳號，不會寫入主機。

1. 在「帳號憑證庫」建立一筆 SSH 用的共用憑證，填入帳號名稱與私鑰。也可以使用密碼。
2. 用下列任一方式掛上：
   - **隨新資產一起匯入。** 在匯入檔的 `executor_credential_id` 欄填入憑證的編號。這一欄選填，只適用於 `ssh` 資產，帳號名稱取自憑證。匯入不會連到任何主機，也不會發起工作。有一列不合格，就整批不建立。檔案裡有空白列時，錯誤訊息的列號仍與試算表顯示的一致。
   - **掛到既有的資產。** 在「資產管理」勾選主機，最多 500 台，按「堡壘機專用帳號」，選「掛上共用憑證」。已有專用帳號的主機會略過，不會覆寫。「掛上之後，接著測試登入與盤點」預設勾選，主機上的帳號還沒備好時請取消。
3. 確認使用這筆憑證的總台數。數字包含已經在使用的主機，以及其他工作中還在排隊的主機。送出之前數字若有變動，不會寫入任何內容，請確認新的數字。
4. 依主機的狀況接著處理：
   - 帳號已經備好：還沒測試過的主機，選「只做測試登入與盤點」。
   - 帳號還不存在：選「重新部署」，平台會用這把金鑰建立帳號。憑證必須是私鑰型並存有公鑰，帳號名稱最多 32 個字元，只能用小寫英文字母、數字、連字號與底線，並以字母或底線開頭。其他憑證請手動準備帳號。

兩種方式都需要對目標資產管理專用帳號的權限，以及掛載這筆憑證的權限。權限只涵蓋部分節點時，匯入檔中填了這一欄的每一台資產，都要至少有一個節點在涵蓋範圍內。兩項權限分別判斷，有一項不符，整批都會被拒絕。

- **這筆憑證能登入掛上它的每一台主機。** 任何人取得它，就能用在全部主機上。每台各用一把金鑰時，影響只限一台。
- **測試登入會連到主機。** 主機沒有指紋紀錄時，平台會記下看到的指紋，並以這筆憑證登入，見[登入帳號](#登入帳號)。使用密碼時，送出的就是密碼本身。
- **密碼要連續五台被拒，工作才會停下**，依完成的先後計算。停下後，還在等待的主機不會掛上。中間有主機登入成功或連不到時會重新計數，所以主機狀況不一時，收到錯誤密碼的可能遠多於五台。帳號由目錄服務集中驗證時，這些失敗可能累計在一起而鎖定帳號。請先用少數主機試，重試之前也請核對密碼。

##### 主機前提

- **程式。** 已安裝 `sudo`、`visudo`、`chpasswd`、`tar`、`flock`、`timeout`，以及常用的帳號工具（`useradd`、`usermod`、`chage`、`userdel`，或 BusyBox 的對應工具）。也需要 `awk`、`sed`、`stat`、`readlink` 等基本系統工具。`timeout` 要支援 `-k`，`mv` 要支援 `-T`。Alpine 3.13、3.14、3.15 的 BusyBox 至少缺其中一項。`/run` 或 `/root` 要屬於 root 而且可以寫入。缺少程式時工作會停下，主機回報的訊息會寫出是哪一個。
- **sudo 設定。** `/etc/sudoers` 有引入 `/etc/sudoers.d`，該目錄屬於 root，而且 `visudo -cf /etc/sudoers` 沒有回報錯誤。
- **程式路徑的擁有者。** `chpasswd`、`tar`，以及路徑上的每一層目錄，都必須屬於 root，群組與其他人不能寫入。路徑中有符號連結時，連結本身必須屬於 root，它指向的檔案或目錄也要符合同樣的條件。否則能寫入的人可以換掉程式，再藉免密碼規則取得 root。遇到這種情形平台會停下，請修正擁有者與權限後重試。
- **新建帳號時，名稱沒有被占用。** 主機上沒有同名的帳號、群組與家目錄，放家目錄的位置可以寫入。主機也從目錄服務取得帳號時，請確認目錄裡沒有同名帳號。
- **SSH 伺服器設定。** `AllowUsers` 與 `AllowGroups` 允許專用帳號登入，`AuthorizedKeysFile` 仍指向家目錄的 `.ssh/authorized_keys`。否則帳號會建立完成，但測試登入會失敗。

登入帳號的 sudo 有下列設定時不支援：要求第二因素、`noexec`、`requiretty`、預設目標使用者不是 root。啟動檔（例如 `.bashrc`）會等待輸入時，部署也無法進行。登入帳號需要的 sudo 規則，見[平台拿不到 root 時](#平台拿不到-root-時)。

下列情形**尚未驗證**，請勿視為支援：

- 真機，包括實體機與虛擬機。目前的測試都在 arm64 容器內進行
- 任何主機的 SELinux 強制模式，包括 CentOS 7
- 設有密碼或帳號到期政策的主機
- x86_64 主機

##### 實測過的發行版

下列發行版的建立帳號、測試登入、移除帳號都通過。測試在 arm64 容器內進行，不是實體機或虛擬機，登入帳號使用免密碼的 sudo。x86_64、SELinux 強制模式與帳號到期政策不在這次測試範圍內。

| 發行版 | 版本 | 架構 | 結果 |
|---|---|---|---|
| CentOS | 7 | arm64 | 通過 |
| Rocky Linux | 9.9 | arm64 | 通過 |
| AlmaLinux | 8.10 | arm64 | 通過 |
| Oracle Linux | 9.9 | arm64 | 通過 |
| Amazon Linux | 2023 | arm64 | 通過 |
| Amazon Linux | 2 | arm64 | 通過 |
| Ubuntu | 24.04 | arm64 | 通過 |
| Ubuntu | 22.04 | arm64 | 通過 |
| Ubuntu | 20.04 | arm64 | 通過 |
| Debian | 12 | arm64 | 通過 |
| Debian | 11 | arm64 | 通過 |
| openSUSE Leap | 15.6 | arm64 | 通過 |
| Alpine Linux | 3.20.10 | arm64 | 通過 |

不在表內的發行版或版本沒有測過。請先用一台主機試過，再用到更多主機。

##### 登入帳號

平台以主機上既有的帳號登入來完成這些工作。預設用資產的預設帳號。單台操作時，可以改選該資產的其他帳號。批次固定使用各台的預設帳號。這個帳號必須是 root，或能使用 sudo。平台存有它的密碼時，sudo 可以要求輸入這組密碼。平台只有它的金鑰時，sudo 必須免密碼。平台不會更動這個帳號。

- **第一次連線就會送出它的秘密。** 平台沒有某台主機的指紋時，會記下當時看到的指紋，並立刻以這個帳號的密碼或金鑰登入。也就是說，密碼會送給在該位址回應的那一台。送出前的檢查會列出有幾台屬於這種情形。第一次連線請在可信的網路中進行，並先確認位址正確。主機已有指紋紀錄而指紋不符時，平台會在送出任何秘密之前拒絕。
- **密碼錯誤會計入主機的鎖定次數。** 每個動作最多把密碼交給 sudo 一次，但主機可能把一次錯誤的密碼計為兩次失敗。在鎖定門檻低的主機上，兩次失敗的動作就可能鎖住帳號。重試前請先確認密碼。
- **共用帳號先用一台確認。** 多台主機使用同一個登入帳號時，請先以一台確認密碼正確，再送出整批。最近完成的五台都是驗證失敗時，工作會自動停下。中間有主機成功或連不到時，會重新計數。計入的情形是登入被拒、sudo 拒絕密碼，以及以密碼測試登入被拒。以金鑰測試登入被拒不計入。停下時只取消還在排隊的主機，另外可能有至多兩台正在進行。從第一台起就都被拒時，最多會連到七台。前面有成功的主機時，總台數會更多。帳號由目錄服務集中鎖定時，這些失敗可能累計在一起。
- **沒有 sudo 權限的帳號會留下紀錄。** 主機會記下一筆未授權的 sudo 嘗試，並可能依設定通知主機管理者。送出前的檢查不會連到主機，因此無法事先得知。
- **sudo 的輸入輸出紀錄。** 主機有記錄 sudo 輸入時，紀錄會留下平台送出的整份腳本，包括專用帳號名稱、公鑰、識別碼與來源位址。sudo 要求密碼時，密碼直接交給 sudo，不在這份紀錄裡。
- **工作進行中，請不要在平台上更改這個帳號的名稱。** 平台可能以新名稱登入，稽核紀錄寫的卻是舊名稱。

##### 限定來源位址

可以限制專用帳號的金鑰只能從平台的位址登入。請在「安全政策 → 平台連到主機時的來源位址」填入主機看到的平台位址，最多 16 個 IP 位址或網段。寫入限定之前，主機會核對平台目前的位址在不在清單內，不在就停下。

**風險。** 主機看見的平台新來源不在該主機現有的清單內時，就無法用這把金鑰登入。那台主機上由專用帳號進行的改密與盤點都會停擺。新位址仍在清單的網段內時不受影響。

- **預定要換位址時**，先把新位址加進政策，再對限定來源的主機重新部署，選「套用現在的清單」。只儲存政策不會改動主機。
- **事後要救回時**，先更新政策，再以原本的登入帳號重新部署，選「套用現在的清單」。登入帳號不受這項限定影響。使用來源限定期間，請把登入帳號留在主機與平台上。

**限制重要的主機，輪替金鑰之後請核對。** 1.29.0 起，平台輪替 SSH 金鑰時，主機上找得到舊公鑰那一行，新公鑰就會沿用它的選項，例如 `from=`。凡是由平台輪替 SSH 金鑰的帳號都是如此，不只專用帳號。找不到舊公鑰那一行，或新公鑰已經在檔案裡時，不保證沿用。

**升級前已經失去的限制不會自動補回。** 如果你曾自行在主機上限制某把金鑰，而它在升級前輪替過，請檢查它在 `authorized_keys` 裡的那一行。以重新部署補回時，只會套用平台現在的來源清單，不會還原以前手動設定的其他選項，也不會還原各台不同的限制。專用帳號請先確認清單符合原意，再從資產部署到主機，並選「套用現在的清單」。升級前設定的專用帳號在主機上已經存在時，還要選「接管這個帳號」，請先看[接管既有帳號的後果](#接管既有帳號的後果)。清單不符合原意、無法部署，或是其他帳號時，請主機管理者把限制加回去。

**更換專用帳號不是輪替。** 來源限定不會帶到新的設定，請在部署新的專用帳號時重新選擇。

##### 接管既有帳號的後果

帳號原有的密碼與所有金鑰都會保留。原本能登入這個帳號的人，從此都能不經平台取得 root，平台的錄影與稽核看不到。接管 root 或系統帳號時也一樣。接管前請先確認有誰能登入這個帳號。要避免這個後果，請改用其他名稱建立新帳號。

##### 從主機上移除帳號

**不論資產顯示「由平台建立」或「接管既有帳號」，移除都可能刪掉帳號、家目錄與其中全部內容。** 移除之前，請先確認主機上現在是哪一個帳號、誰在使用，並備份需要的資料。請不要用移除來試探帳號的身分。

- **註解欄只能當提示。** `getent passwd <帳號名稱>` 會輸出帳號的那一行。註解欄以 `Custodexa executor` 開頭，不能證明帳號屬於這次部署。指令沒有輸出或無法使用時，也不能證明什麼。
- **資產顯示的來源可能已經過時。** 例如接管的帳號在主機上被刪除，後來又由平台重新建立。

移除時，平台會拿整個註解欄和紀錄比對，並檢查沒有其他帳號共用識別碼或家目錄、家目錄底下沒有掛載、沒有程式以這個帳號執行。只有資產顯示「由平台建立」、而且紀錄裡有識別碼與家目錄時，才會再比對這兩項。除非這些檢查實際發現不符或衝突，否則請當作帳號會被刪除。註解欄不符而資產顯示「接管既有帳號」時，平台仍會拿掉它寫入的規則檔與可辨識的公鑰。規則檔內容不符時會留在主機上，工作仍可能顯示成功，請主機管理者確認。帳號已經不在時，它留下的家目錄仍可能被刪除。家目錄以外的檔案與這個帳號的排程不會清理。

以下兩種情形需要另外處理：

- **接管的帳號：請核對留下的公鑰。** 平台會嘗試移除它能辨識的公鑰，包括部署紀錄裡的與現在使用的。更早的公鑰仍可能留在主機上，輪替結果也不一定提示過。工作顯示成功時，也請到主機上打開這個帳號家目錄的 `.ssh/authorized_keys`，只刪除能確認屬於平台的公鑰行。其餘先保留，由主機管理者查明。主機上已經沒有這個帳號或這個檔案時，不需要核對。請不要把同名的新帳號當成原來的帳號。
- **帳號在主機上被刪除，重新部署時又中斷。** 主機上可能已經有一個由平台新建的帳號。不論顯示哪一種來源，移除都可能刪掉它與家目錄。只有紀錄裡的識別碼和主機上的實際不同時，移除才會停在「主機上的帳號和當初建立的不是同一個（識別碼不同）」。新帳號可能剛好用了相同的識別碼，紀錄裡也可能沒有識別碼。請先確認主機上的帳號並備份資料，重新部署到成功，確認「主機上的帳號」這時顯示的來源，再移除。重新部署因為帳號已不是當初接管的那一個而停下時，請主機管理者先查明那是誰的帳號。

##### 已部署的帳號要改用其他名稱

**帳號部署到主機之後，請不要在平台上更改帳號名稱。** 在帳號憑證庫改名只會改平台上的設定，主機上仍是舊名稱的帳號：

- 平台會以新名稱登入，所以由專用帳號進行的改密與盤點通常會失敗。
- 資產仍顯示先前的測試結果與「已部署」，兩者都不會因為改名而更新。
- 「重新部署」通常會在寫入之前停下，因為主機上的規則檔屬於舊名稱。
- 「在主機上移除」不會移除舊名稱的帳號、它的公鑰與規則。舊名稱的規則檔還在時，工作通常會失敗，平台上的設定會保留。畫面顯示「主機上的 sudo 規則檔屬於另一個帳號或被改過」，或「主機上找不到目前名稱的帳號，但還有東西留著」。後者不代表舊名稱的帳號已經刪除。沒有改過名的帳號也可能看到前者：`/etc/sudoers.d/custodexa-executor.prev` 有不是平台為這個帳號寫的檔案。這時請主機管理者處理那個檔案，不要改名稱。
- **「在主機上移除」也可能顯示成功**，並清除平台上的設定。例如規則檔已經不在或是 root 所有的空檔，或接管的帳號改成了主機上另一個帳號的名稱。這時舊名稱的帳號與它的公鑰可能還在主機上。

處理完之前，平台的公鑰與舊名稱的 sudo 規則可能在主機上仍然有效。

要改用其他名稱時：

1. 已經改名的，請先改回主機上的名稱，再按「測試登入」（已有測試結果時顯示為「再測一次」），確認通過。改不回去或測試沒有通過時，請先停下，改照下面的步驟處理。
2. 選「在主機上移除」。請先看[從主機上移除帳號](#從主機上移除帳號)。
3. 移除成功後，選「由平台在主機上建立」並填入新名稱，確認測試登入通過。

接管的帳號在第 2 步之後通常仍留在主機上，由主機管理者決定如何處理。

**改不回舊名稱時：**

1. 保留平台上的設定，先不要用「清除」。設定已經因為移除而清除時，直接做第 2 步。這時平台上可能沒有公鑰可供比對，無法確認的每一行都交由主機管理者查明。
2. 請主機管理者核對舊名稱的帳號、它的 `authorized_keys` 與規則檔，並依[手動收回存取](#手動收回存取)處理，其中的帳號名一律以舊名稱為準。無法確認歸屬的項目不要刪除。
3. 整個程序完成，而且資產上已沒有原來的設定之後，才以新名稱建立。舊名稱的規則檔還在時，以新名稱部署會停下。

##### 工作失敗時

- **「寫入主機時失敗：…」。** 這時已經開始寫入，帳號、公鑰或規則可能已經改變。請看主機回報的訊息，並到主機上核對帳號、它的 `authorized_keys` 與規則檔。排除原因後再重試。
- **「中斷：主機上的結果不確定」，或訊息指出執行超過時限、主機處理得太慢、被主機要求停下。** 主機上可能做了一部分，也可能已經做完。請重試，平台會先核對主機再接著做。
- **盤點還沒做完，服務就重新啟動。** 工作只負責發起盤點，之後盤點獨立執行。服務重新啟動會讓它中斷，按「重試…」也不會再發起。重新啟動之後，請到資產上查看盤點結果；顯示中斷時，請在那裡另外再盤點一次。
- **「已停下：API token 失效」。** 工作由 API token 發起，而那把 token 已撤銷或到期，或它的帳號已不能使用。還在等待的主機已經取消，平台沒有連線。請由有權限的人按「重試…」，或用另一把 token 重新送出這些主機。
- **短時間內次數過多。** 同一台主機、同一帳號名的測試登入與盤點共用次數限制，幾分鐘內重複操作就可能碰到。如果是建立或重新部署的工作，此時主機上的工作已經完成。「測試登入與盤點」的工作則完全不寫入主機。請等幾分鐘再重試。
- **主機暫時拒絕連線。** OpenSSH 9.8 起有一項保護：同一來源短時間內多次登入失敗後，會暫時拒絕它的連線。部分發行版預設開啟，例如 Oracle Linux 9 與 Rocky Linux 9。在 Oracle Linux 9.9（OpenSSH 9.9p1）的測試中，約 20 秒後恢復登入。依預設值，單一來源最長 10 分鐘。平台只會顯示「連不到主機」，改密則可能顯示「以目前的憑證登入目標失敗」，這時憑證不一定有錯。請先看主機的 sshd 紀錄有沒有 `penalty`。有的話，修正帳號或金鑰，等一下再重試。頻繁發生時，可由主機管理者評估在 `sshd_config` 用 `PerSourcePenaltyExemptList` 排除平台的位址。排除之後，該來源就不受這項保護。
- **從哪裡重試，做的事不同。** 主機那一步已經成功、平台上也仍是同一個專用帳號時，工作頁的「重試…」會接著做測試登入與盤點。工作套用了來源清單而測試登入被拒時，會再寫一次主機。資產上的「重試這一台」會重新部署已經部署好的帳號，所以也會再寫一次主機。
- **送出之後，專用帳號被更換、改了名稱或清除。** 送出時主機已有專用帳號的，工作只處理那一個，接續未完成的建立也一樣。建立的工作在平台上設定好帳號之後，同樣只處理那一個。連線之前發現已經更換或改名時，那一台會停下，不連線，也不改動主機。帳號已被清除時，那一台通常記為略過，不會重新建立。改密與金鑰輪替不算更換。除了移除以外，按「重試…」時仍以原本的帳號為準，會再次停下。要處理現在的專用帳號，或要重新建立，請重新送出工作。掛上共用憑證的工作不同：按「重試…」之前帳號已被清除的，會重新掛上這筆憑證。移除的工作在重試時會要求重新確認，之後以現在的專用帳號為準。
- **「主機的帳號檔旁邊留有未完成的暫存檔」。** BusyBox 主機的帳號工具被強制結束時可能發生。這個檔留著時，整台主機都改不了密碼、建不了帳號。請主機管理者先確認沒有其他程式正在修改帳號，再刪除主機回報訊息裡指出的檔案（例如 `/etc/passwd+`），然後重試。
- **帳號憑證庫裡留下共用金鑰。** 選擇產生共用金鑰，而每一台的主機步驟都失敗時，金鑰會留在憑證庫。重試同一個工作會沿用它。另開新工作時，再次選擇「產生一把共用的金鑰」才會再產生一把。是否刪除由管理者決定。刪除之前，請確認工作中沒有任何一台的結果是不確定，而且不會再重試這個工作。

##### 平台拿不到 root 時

平台在主機上工作的方式，是透過 sudo 以 root 執行 `sh`。登入成功但 sudo 不允許時，工作會停在「連線並取得 root」這一步。這時還沒有送出執行工作的腳本。

其中一部分失敗，平台會接著在同一條連線上執行幾條只讀的指令查原因。設定在「安全政策 → 主機上的專用帳號 → 拿不到 root 時自動查詢原因」，預設開啟。

**執行哪些指令。** 第一組讀取登入後的身分，以及 sudo、系統與核心的版本：

```
env LC_ALL=C sh -c 'echo; echo CXP_SYSTEM_BEGIN; echo "uid $(id -u 2>/dev/null)"; echo "path $(command -v sudo 2>/dev/null)"; sudo -V 2>/dev/null | { IFS= read -r l; printf "%s\n" "sudo $l"; }; { while IFS= read -r l; do case "$l" in ID=*|VERSION_ID=*) printf "%s\n" "os $l";; esac; done; } 2>/dev/null </etc/os-release; echo "kernel $(uname -sr 2>/dev/null)"; echo CXP_SYSTEM_END'
```

第二組向 sudo 詢問規則允許什麼。平台嘗試取得 root 時會執行 `env LC_ALL=C sudo -n -v`，同一次嘗試中這條指令成功，而且第一組有做完，才會執行第二組：

```
env LC_ALL=C sh -c 'echo; echo CXP_RULES_BEGIN; l=$(sudo -n -l 2>/dev/null); c=$?; echo "list $c"; if [ "$c" = 0 ]; then sudo -n -l sh >/dev/null 2>&1; echo "sh $?"; sudo -n -l su >/dev/null 2>&1; echo "su $?"; sudo -n -l su - >/dev/null 2>&1; echo "su- $?"; printf "%s\n" "$l"; fi; echo CXP_RULES_END'
```

- 不送密碼，也不重試。指令本身不寫入檔案，但 sudo 與 SSH 可能留下自己的紀錄，見下文。
- 原因已經清楚時不查，例如 sudo 要求密碼，或拒絕了平台送出的密碼。連線沒有正常回應時也不查。
- 一個工作最多查 20 台。重試是新的工作，可以再查最多 20 台。
- 兩組合計 10 秒。主機剩下的執行時間不到 15 秒時不查。**時限只管平台這一側。** 平台會關閉連線，但主機上正在等目錄服務回應的 `sudo -l` 可能還會執行一段時間。

**主機會留下哪些紀錄。**

- **同一個帳號多出幾個工作階段。** 每一組都會在這條連線上另開一個工作階段，主機的 SSH 紀錄與指令監控可能看得到。登入殼層的啟動檔每次都會再執行。SSH 設定為這個帳號指定強制指令時，強制指令也會再執行。再執行一次可能造成問題時，請關閉這項查詢。
- **sudo 的紀錄。** 不論查詢開或關，嘗試取得 root 本身就會留下平常的 sudo 紀錄，也可能寄信給管理者。查詢會多留什麼，要看 sudo 的版本與設定。以下是在容器內量到的結果。
  - **`verifypw` 與 `listpw` 為預設值。** 在 Debian 12（sudo 1.9.13p3）與 AlmaLinux 8（sudo 1.9.5p2），查詢沒有增加 sudo 日誌、信件、時間戳檔與鎖定次數。在 Alpine 3.20（sudo 1.9.15p5），sudo 日誌與時間戳檔沒有增加。
  - **CentOS 7（sudo 1.8.23）。** 這個版本連詢問規則也會寫進日誌，所以查詢每台最多多出四筆一般紀錄，例如 `COMMAND=list /bin/su`。開啟 `mail_always` 時，每一筆還會寄一封信。時間戳檔與鎖定次數不變。
  - **`verifypw` 設成 `never`，而帳號需要密碼。** 查詢會在主機日誌多留一次 sudo 失敗紀錄，也可能多寄一封信給管理者，並更新這個帳號的 sudo 時間戳檔。鎖定次數不變（Alpine 沒有量）。
  - **`listpw` 設成 `always`。** 影響與上一項相同，即使這個帳號的規則有 `NOPASSWD` 也一樣。這時偵錯資訊無法判斷規則允許什麼。
  - **還沒有測試：** 其他發行版、x86_64 系統，以及帳號或 sudo 規則來自目錄服務的主機。
- **開啟 `noninteractive_auth` 的主機。** sudo 開啟這個選項，帳號需要密碼而平台只有金鑰時，每次 `sudo -n` 都會記一次驗證失敗。嘗試取得 root 時本來就會用到 `sudo -n`，所以關閉查詢也會發生。主機同時改過 `verifypw` 或 `listpw` 時，查詢可能再多記一次。

**怎麼關閉。** 把這項設定關掉並儲存，從下一台開始生效，已經開始的查詢會做完。關閉後仍會顯示失敗的原因，只是可能比較籠統。

**保存哪些內容。** 在工作中那一台按「展開偵錯資訊」就看得到。

- 不論開或關都保存：平台版本、動作、停下的步驟與原因碼、平台用的是金鑰或密碼、結束碼、提示輸入密碼的次數、耗時，以及 sudo 回應的類別。
- sudo 的回應歸不進已知類別，而且平台還沒開始送密碼時，另存最多 200 字的原文。平台知道的帳號、主機名稱與位址，以及類似金鑰的內容，會先遮蔽。其他內部資訊仍可能留在裡面，貼給別人之前請先看過。
- 查過的主機另存：登入的是不是 root、sudo 是否在標準路徑、各項版本、規則允不允許 `sh` 與 `su`、有沒有設 `noexec`。不保存規則本身與完整的輸出。

偵錯資訊在那一台的工作結束 30 天後清除。只有能管理那一台專用帳號的人看得到。不提供給 API token，也不寫入稽核紀錄與後端日誌。資料庫備份裡的偵錯資訊會隨備份留存，不受 30 天限制。

**匯出整個工作。** 要把多台的偵錯資訊交給協助排查的人時，可以下載成一個 JSON 檔。

1. 等工作結束後打開它。在主機上建立、重新部署與移除的工作才有這個按鈕。
2. 按「匯出偵錯資訊…」。不能按時，原因寫在按鈕旁邊。
3. 核對各原因的台數，再按「匯出」。檔名是 `custodexa-job-<工作編號>-debug.json`。
4. 交給別人之前，先打開檔案看過。先看 `sudo_message_excerpt`，那是主機回報的原文。

- 檔案只含你能管理、而且偵錯資訊還沒清除的主機。`exported_count` 是檔案裡的台數，`excerpt_count` 是其中有主機原文的台數。
- 主機以項目編號（`item_id`）稱呼，順序與工作頁相同。檔案沒有資產名稱、位址與帳號名。要找是哪一台，請對照工作頁上「展開偵錯資訊」旁邊的項目編號。
- 每一台的 `reason_code` 是原因碼，`cause` 是更細的原因（有的話），`debug_info` 是「保存哪些內容」列出的各項。全部欄位見 [API 規格](../../API_SPEC.md)中專用帳號主機工作的「匯出偵錯資訊」。
- 操作日誌會記下誰匯出了哪個工作、幾台。紀錄在送出檔案之前寫入，所以沒收到檔案時也可能已有一筆；寫不進去就不會有檔案。
- API token 不能匯出。
- 已下載的檔案不會在 30 天後清除，用完請自行刪除。

**放行 `sh` 之前。** 能透過 sudo 執行 `sh`，就等於有**完整的 root 權限**，而且任何能使用這個帳號的人都有，不只是平台。規則刻意排除 `sh` 或設了 `noexec` 時，請先向主機管理者確認當初的理由。不能放行時，請改用其他登入帳號。

**規則怎麼寫。** 請主機管理者用 `visudo -f`，在 `/etc/sudoers.d` 下另建一個檔名不含句點的檔案，加入這一行：

```
<登入帳號> ALL=(root) NOPASSWD: /bin/sh
```

`sh` 的路徑以該主機為準。同一個指令符合多條規則時，sudo 採用最後一條，所以後面的規則可能讓這一行失效。這一行也不會解除 `Defaults` 裡設的 `noexec`。要確認結果，請以這個帳號登入主機，執行下面的指令。沒有要求密碼並印出 `0`，就是正確。

```
sudo -n sh -c 'sh -c "id -u"'
```

**設定了 `verifypw` 的主機。** 主機的 sudo 把 `verifypw` 設成 `any` 或 `never` 時，缺少密碼可能顯示成「登得進去，但不能取得 root」。有下列任一情形時，原因多半是缺少密碼：

- 偵錯資訊寫著規則允許 `sh`，又沒有提到 `noexec`。
- `verifypw` 是 `never`，而偵錯資訊的「sudo 規則」顯示「無法判斷」。帳號沒有任何免密碼規則時會這樣。

請到帳號憑證庫為這個帳號補上密碼，或加上前面的規則。

**廠商封裝的設備。** 在這類設備上修改 sudo 規則或新增帳號之前，請先問原廠能不能這樣做，以及會不會影響保固或支援。

##### 還原或退回舊版之前：先保留紀錄

還原資料庫或退回舊版之後，平台可能不再有某些帳號的紀錄。開始之前，請為每一台有專用帳號的主機記下：

- 資產的「堡壘機專用帳號」區塊：帳號名稱。其中「主機上的帳號」一列：來源、狀態，以及有顯示時的最近一次部署時間。工作進行中不會顯示這一列。沒有顯示的項目請留白。
- 主機上：`getent passwd <帳號名稱>` 輸出的整行，以及 `/etc/sudoers.d/custodexa-executor` 的內容。

**這些紀錄只能看出抄錄之後有沒有改變。** 它們不能證明帳號當初是誰建立的。

另外，趁現在的版本還有資料，匯出備份之後的兩份清單。第一份是部署工作的每一台主機。第二份是備份之後建立的資產（包含匯入的），以及設定或更換過專用帳號的資產。請在部署資料夾執行，並把時間換成備份的時間，包含時區。`DB_USER` 與 `DB_NAME` 取自 `.env`。使用外部資料庫時，請用自己的用戶端執行查詢。

```bash
docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -v since='2026-01-31 02:00+00' \
  -U "${DB_USER:?}" -d "${DB_NAME:?}" > host-jobs-since-backup.csv <<'SQL'
COPY (
  SELECT j.id AS job, j.action, j.created_at AS submitted_at, j.initiated_by_name AS submitted_by,
         a.name AS asset, a.host, COALESCE(e.username, j.account_name) AS service_account,
         i.status, i.reason_code, i.started_at, i.ended_at
  FROM executor_host_jobs j
  JOIN executor_host_job_items i ON i.job_id = j.id
  LEFT JOIN assets a ON a.id = i.asset_id
  LEFT JOIN asset_accounts e ON e.id = i.executor_account_id
  WHERE j.created_at >= :'since' OR i.updated_at >= :'since'
  ORDER BY j.id, a.name
) TO STDOUT WITH (FORMAT csv, HEADER);
SQL

docker compose exec -T postgres \
  psql -v ON_ERROR_STOP=1 -v since='2026-01-31 02:00+00' \
  -U "${DB_USER:?}" -d "${DB_NAME:?}" > assets-since-backup.csv <<'SQL'
COPY (
  SELECT a.name AS asset, a.protocol, a.host, a.port, a.created_at AS asset_created_at,
         e.username AS service_account, e.created_at AS service_account_set_at,
         p.origin, p.state, p.deployed_at
  FROM assets a
  LEFT JOIN asset_accounts e ON e.asset_id = a.id AND e.purpose = 'executor' AND e.deleted_at IS NULL
  LEFT JOIN executor_host_provisions p ON p.asset_account_id = e.id
  WHERE a.deleted_at IS NULL AND (a.created_at >= :'since' OR e.updated_at >= :'since')
  ORDER BY a.name
) TO STDOUT WITH (FORMAT csv, HEADER);
SQL
```

在第一份清單的 `action` 欄，`provision` 是建立或接管，`attach` 是掛上共用憑證，`verify` 是只做測試登入與盤點。兩個檔案請放在還原會取代的資料夾之外。它們含有主機名稱、位址與帳號名稱，不含密碼或金鑰。

##### 手動收回存取

平台不能移除帳號、核對後拒絕移除，或資產仍顯示「尚未就緒」時採用。只收回存取，**帳號與家目錄都保留**。

1. 確認管理者另有可用的方式登入主機並取得 root，而且實際試過。如果還有其他自動化使用這個帳號，請先通知負責人，因為他們的作業可能中斷。
2. 在這個帳號的 `authorized_keys` 裡，只刪除能確認是平台公鑰的那幾行。請和資產上「取得公鑰」的內容比對。有限制的那一行，公鑰前面會有 `from=` 之類的選項。金鑰輪替過時，檔案裡可能還有平台先前的公鑰，它和「取得公鑰」的內容不同。無法確認的每一行都先保留，由主機管理者查明。
3. 能確認 `/etc/sudoers.d/custodexa-executor` 是平台為這個帳號寫入時，才刪除這個檔案。此時檔案裡恰好是上面那兩條規則，帳號名也相同。無法確認時先保留，由主機管理者查明來源。手動準備的帳號，只刪除能確認是為這個用途加入的規則。
4. 以 `visudo -c` 檢查設定。資產仍列出這個帳號時，等這項檢查通過，而且第 2、3 步的每一行公鑰與規則都查明歸屬之後，才在資產上用「清除」。清除之後，平台不再保有這台資產上這個帳號的公鑰與部署紀錄可供比對。還有沒查清的項目時，請先保留平台上的設定。

這個帳號的其他金鑰與密碼仍然有效。如果帳號本身也要刪除，請由主機管理者查明歸屬後，依自己的程序處理。

##### 還原資料庫備份之後

主機維持現況，平台則回到備份當時。請依[還原之前匯出的兩份清單](#還原或退回舊版之前先保留紀錄)，逐台核對備份之後部署、移除或重新部署過的主機。結果是失敗、中斷或進行中的主機也要核對，因為可能已經做了一部分：

| 備份之後，這台主機 | 會看到的情形 | 處理方式 |
|---|---|---|
| 部署過 | 平台沒有這個帳號的紀錄。重新建立時，因為已有同名帳號而停下。 | 請主機管理者確認這是誰的帳號。可以給平台使用時，在該台資產選「接管這個帳號」。還原前的公鑰會留在 `authorized_keys`，直到你自行刪除。無法確認時，保留帳號，也不要接管，見[手動收回存取](#手動收回存取)。 |
| 移除過 | 平台仍列出這個帳號，但登入失敗。 | 先到主機上確認現在有沒有同名帳號、是誰的。沒有時，重新部署把它建回來，或用「在主機上移除」清掉紀錄。這時留在主機上的家目錄可能被刪除，請先備份資料。 |
| 只在平台上以匯入或掛上共用憑證設定過專用帳號 | 平台沒有專用帳號的紀錄，匯入的資產也不在。主機沒有改變。 | 先確認還原後執行的版本，以及憑證是否還在憑證庫。不在時請重新建立，**編號可能與原本不同**，使用前請核對名稱、帳號名稱與目前的編號。只匯入缺少的資產。在 1.30.0，把目前的編號填進匯入檔，或選取這筆憑證重新掛上。在 1.29.0，請用舊的匯入範本，再逐台設定專用帳號。 |
| 換過金鑰或來源限定 | 登入可能失敗，或顯示的限定與主機不同。 | 拿主機上的帳號和抄錄的內容比對。有改變時，請主機管理者先查明原因，再重新部署。接管的帳號另外核對 `authorized_keys` 有沒有不再需要的公鑰行。 |

##### 退回 1.29.0 之前的版本

退回舊版時會還原升級前的備份（§4.1）。在那之後設定的專用帳號與為它們產生的金鑰，都會從平台上消失。主機上的帳號、公鑰與免密碼規則仍在，而舊版沒有「在主機上移除」。

退回之前，請先[保留紀錄](#還原或退回舊版之前先保留紀錄)。接著逐台處理升級後部署過的主機：照[從主機上移除帳號](#從主機上移除帳號)確認帳號並備份資料，再執行「在主機上移除」。平台不能移除時，請在退回之前、還能「取得公鑰」時，照[手動收回存取](#手動收回存取)處理。

##### 手動準備帳號

平台無法代為準備時採用。支援的三種帳號與各自的 sudo 規則，見前面「以堡壘機專用帳號代改 Linux／Unix 帳號密碼」。金鑰型帳號的步驟如下：

1. 在資產的「堡壘機專用帳號」區塊按「設定」，設定一個金鑰型帳號，再按「取得公鑰」。
2. 在主機上建立帳號，把這把公鑰加進它的 `authorized_keys`。
3. 把上面兩條規則放進 `/etc/sudoers.d` 底下的一個檔案，改成你的帳號名與該台主機的程式路徑，並以 `visudo -cf /etc/sudoers.d/<檔名>` 檢查這個檔案。
4. 確認主設定會載入這個檔案：`/etc/sudoers` 必須引入 `/etc/sudoers.d`。沒有引入時，這個檔案不會生效，請主機管理者加上引入的設定，或以 `visudo` 把兩條規則寫進 `/etc/sudoers`。然後以 `visudo -c` 檢查整體設定。
5. 在資產上按「測試登入」，結果會說明帳號能不能登入、能不能執行該程式。

照先前範例取名為 `cx-exec` 的帳號不需更動。手動準備的帳號沒有部署紀錄，平台不能從主機上移除它。不再需要時，請照[手動收回存取](#手動收回存取)處理。帳號與家目錄會留在主機上。

想改由平台維護時，這個帳號必須是金鑰型，而且能用「取得公鑰」取得公鑰。請在「主機上的帳號」一列按「部署到主機」，選「接管這個帳號」，按「開始部署」，再按「接管並部署」確認。這項操作一次一台。帳號名稱最多 32 個字元，只能用小寫英文字母、數字、連字號與底線，並以字母或底線開頭。

#### 離機儲存相關的啟動日誌（本版新增）

**功能是否啟動的決議行。** 沒有現行的儲存設定世代時（從未設定，或已在管理介面上停止離機），
日誌只會有這一行，服務啟動時不會拉起上傳 worker。管理員在管理介面完成離機儲存設定後，
worker 隨即啟動，不需重啟：

```
[OffsiteUploader] 目前無現行離機儲存設定世代，暫不啟動上傳 worker（完成設定後即時啟動）
```

看到這行就是「本部署現在不做新的上傳」。它**不代表功能壞了**，也不影響歷史物件的取回。

**初次設定（seed）的判讀。** `.env` 的 `OFFSITE_*` 鍵只在首次啟動時讀一次並寫入資料庫。
它需要加密憑證，所以**排在 KEK 解封之後**執行（模式 B 者要先解封才會走到）。四種終局：

| 日誌 | 意思 | 處置 |
|---|---|---|
| `[OffsiteSeed] 已自 env seed 一列離機儲存設定（…）；其後的變更請於系統設定的離機儲存頁進行，改動 .env 不再生效` | 設定已寫入資料庫 | 之後一律改在管理介面上調整 |
| `[OffsiteSeed] offsite_profiles 已有 N 列，不 seed（標記為已評估）；執行期沿用資料庫中的設定` | 資料庫已有設定，`.env` 被略過 | 無 |
| `[OffsiteSeed] env 的離機儲存設定有矛盾（…）：不寫入設定、不寫標記，下次啟動重試；離機設定亦可直接於管理介面完成` | `.env` 的組態不成立（例如憑證只填一半） | 修正 `.env` 後重啟，或直接在管理介面完成設定。**服務照常啟動**——初次設定是便利功能，不會把主服務綁死在它身上 |
| `[OffsiteSeed] OFFSITE_GCS_CREDENTIALS_FILE 指向的檔案不存在或不可讀（…）` | 憑證檔在容器內讀不到 | 同上 |

**標記的語義是「已完成評估」，不是「已建立資料」**：實際寫入、`.env` 未設定、資料表已非空，
三種終局都會寫下標記；只有基礎設施失敗與組態矛盾不寫（留待下次啟動重試）。
**標記寫入後，`.env` 不再參與任何執行期判定。**

> **標記隨資料庫備份一起還原**，所以「標記在、設定表零列」是真實可能出現的狀態
> （例如還原到某個中間時點）。那個狀態的終局是**未設定**，而且 `.env` 不會回灌
> ——**只能經管理介面重新設定**。不要去改資料庫、也不要試圖清掉標記。
> 反過來「設定表非空、標記缺席」則只會補寫標記、不覆蓋既有設定。見
> [備份與還原 §4.4](./backup-and-restore.md#44-物件儲存憑證的災難復原前提)。

**健檢失敗的判讀。** 啟動時會核對「保管帳冊裡的每一個儲存世代都在設定表裡」。對不上時後端
拒絕啟動，訊息以

```
離機保管帳冊的儲存設定世代對不到設定表（資料損壞，多半是部分還原或手動改資料庫）：…
```

開頭並指名對不上的世代與各自的物件數（**不含端點與憑證資訊**）。
**這是資料損壞的訊號，不是設定問題**：正確處置是**還原一份完整的備份**。
**不要以手動插入資料列去補**——補出來的世代不會有正確的憑證，只會把「取不回」變成
「以為取得回、實際上拿到錯的憑證」。

全新的空資料庫則會看到 baseline 實際執行並印出建立的 DDL 條數與內建告警規則條數。
**若看到的是拒絕啟動訊息，停下來讀 §2.6。**
**若看到的是 `CRITICAL：單實例鎖由另一個資料庫工作階段持有`，停下來讀 §2.6b**——
migration 那幾行不會出現，因為守衛的判定在 migration 之前。

#### 升級後第一件事：確認接到的是原本那份資料

**既有部署的升級，日誌裡不該出現 baseline 實際執行**。看到下面這兩行，就是後端接到了
一個**空的資料目錄**、正把它當新裝建庫：

```
  執行 migration: 20260816_schema_baseline (schema_baseline)
  baseline schema 已建立：<N> 條 DDL、<M> 條內建告警規則
```

**立刻停手**：`docker compose stop`，不要登入、不要讓使用者進來、
不要做任何寫入。成因幾乎都是 §2.2 講的那一格——`.env` 的 `DATA_PATH` 是相對路徑，
而新版原始碼樹在另一個目錄。原本那份資料還在原目錄、一個位元都沒被動到；
把 `DATA_PATH` 指回去（或改成絕對路徑）再重來即可，錯的目錄下那份剛被建出來的空資料直接刪掉。
繼續操作才會開始在錯的目錄上累積新資料。

**這個失敗沒有錯誤訊號**：後端會正常啟動、`/health` 會回 ok、前端也起得來，
只是資料庫裡什麼都沒有。§2.7 的前五項全部會過。
（採介面填鑰（模式 B）者另有一個間接訊號：空庫沒有既有的 KEK，畫面會要求**初始化** KEK
而不是解封。看到這個就不要初始化，先回頭查 `DATA_PATH`。模式 A 與模式 C 連這個訊號都沒有。）

不翻日誌的等價檢查，兩條各做一次：

```bash
# 1. 升級前既有的那些列還在嗎
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
  "SELECT version FROM schema_migrations ORDER BY version"

# 2. 業務列數與 §2.1 備份前記下的數字對得上嗎
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
  "SELECT 'users', count(*) FROM users
   UNION ALL SELECT 'sessions', count(*) FROM sessions
   UNION ALL SELECT 'audit_logs', count(*) FROM audit_logs"
```

判讀：**第 2 條是決定性的**——回「1 個使用者、0 場會話、寥寥數列稽核」就是空庫。
第 1 條輔助：解封過至少一次的部署，`schema_migrations` 內除了 migration 版本之外
還會有**執行期標記列**（本版為四個：`20260804_ldap_env_seeded` 與 `20260825_offsite_env_seeded`，
分別是目錄整合與離機儲存的 env→DB 初次設定的冪等標記；`20260906_credential_secrets_converted`，
§2.5 的一次性憑證秘密轉換的標記；以及 `20261030_approver_scope_management_key`，
啟動時一次性替持有審核範圍管理權限的自訂角色補上申請人型管理權限的標記，**四者都不是 migration**），
全新庫在第一次解封前沒有它們。

> 這個順序不能顛倒：**先確認資料接對了，再做 §2.7 的其餘驗證**。
> §2.7 驗的是「新版跑得對不對」，它不會告訴你「跑的是不是你那份資料」。

#### 委託部署升級後的第一次啟動（`KEK_PROVIDER=kms`）

容器起來了、`/health` 回應正常，而**業務路由一律回 503，因為系統處於已封存**。那是這次升級的預期結果，不是要排查的故障。收尾的做法：

1. **在啟動日誌裡看委託設定的那兩行。** 一行說明有哪些值自 `.env` 讀入資料庫，另一行列出已不再生效的鍵。兩行都不印值。

   ```bash
   docker compose logs backend | grep KEKTopology
   ```

   一行都沒有，代表拓撲本來就已設在資料庫裡，或 `.env` 裡本來就沒有那些非秘密鍵。解封不以「有讀入」為前提；下一步會顯示系統實際持有的是什麼。

2. **開啟解封頁** `https://<位址>/unseal`（設定了獨立監聽時走 `SEAL_UNSEAL_BIND_ADDR`），以本地管理者的帳號與密碼驗證身分。

3. **拿畫面顯示的保管處與部署紀錄逐項核對**：保管處、位址、角色識別、服務區域與金鑰。**不相符就停下來，什麼都不要輸入**；這些值在金鑰管理頁修改，不是你做的變更在那裡的變更紀錄與告警中看得到。若頁面回報讀不到設定，同樣不要往下做，先重新查詢狀態。

4. **提供該服務商的憑證**並送出。系統會先以這組憑證實際試解現行的金鑰，成功才受理；這一步的失敗會回報三種可區分的成因之一：保管處連不上、憑證被拒、金鑰與本部署不符。若得到的是初始化逾時，**不要重送表單**：頁面會改去查詢狀態，只有在後端回報仍為已封存且清理完成時才讓你再送一次。

5. **確認狀態**，然後接著做 §2.7：

   ```bash
   curl -sk https://<位址>/api/v1/seal/status
   ```

憑證不會留到下一次啟動。**下一次讓行程停下的不論是什麼，這套步驟都要再走一遍**，那正是 §2.0 要你事先安排的事。

### 2.5b 升級後的排程改密計畫

排程改密計畫、批次、輪替補跑與候選重試現在都會以一位已記錄的**發起者**身分執行，且**在每個目標、每個輪替成員步驟與每次候選重試開始之前，都會依發起者當下的權限重新檢查**。發起者若已失去權限，該筆工作不會開始、不碰遠端主機，並會嘗試產生告警與稽核紀錄。告警有去重，筆數不等於被停止的工作數；要看哪些被停住，請看計畫、候選與輪替的清單。已經通過檢查的工作不會被中途切斷：它會走完既定的安全步驟，下一個檢查點才擋下新的作業。部分被停住的工作也不必等人工動作：仍在等重試、或已送出但尚未驗證的候選與輪替成員，會依原本的節奏再被檢視，若屆時權限已恢復就會自行繼續；計畫則在下一次排程時重新檢查。若希望這類工作維持停止，請先處理完再恢復權限。

- **升級對既有計畫做什麼。** 對每個已啟用且有排程的計畫，升級會從稽核紀錄找一位仍存在、為啟用狀態且是一般使用者的人：先找該計畫最近幾筆成功的修改（有筆數上限），再依計畫名稱比對建立計畫的紀錄（同樣有上限）。找到的人記為發起者。這不是完整歷史查證，也不檢查該使用者是否具備輪替權限。已記錄發起者的計畫不會因缺發起者而暫停，排程與啟用設定一律不更動；每次執行仍依發起者當下的權限檢查。升級後請核對每個計畫現在以誰的身分執行，並看一次它的首次執行結果。儲存計畫的修改會讓儲存者成為排程的發起者；手動「立即執行」只對該次生效。
- **找不到發起者的計畫會暫停，不會刪除。** 查不到上述使用者的計畫仍留在計畫清單，排程與啟用設定保留，但不會執行。升級本身不執行任何東西；服務啟動時會發出一則高等級告警，列出被暫停的計畫。到改密計畫頁，用頁面上的橫幅按鈕承接：之後這些計畫以您的身分執行，且每次執行仍依您當下的權限檢查。
- **升級前建立的候選憑證與輪替沒有發起者，承接方式依其性質而定。** 背景執行不會為它們送出任何東西：它會停下、發出告警（每個候選去重）並保留候選。沒人重試的候選在建立後 24 小時會標為放棄，之後在平台之外處理。（1）不屬於進行中輪替的一般候選：具有改密權限的人在候選清單使用重試動作。該次重試依這個人當下的權限檢查並記在他名下，之後這個候選就以他為發起者重新檢查；重試同時把目標固定為當下的狀態，若掛載或資產已不存在則被拒絕。（2）升級當時進行中的輪替成員：候選清單的重試動作對它們不起作用，請改到該憑證的輪替頁，對該成員使用「補跑」。狀態為「失敗」或「已改未驗證」的成員會出現這個動作；輪替仍在執行時，「已放棄」與「排隊中」的成員也會出現；已有主機被改動後才放棄的輪替，則是每個尚未換到新秘密、且掛載仍在的成員都會出現（每台各自隨機的輪替裡，只限新秘密仍保留著的成員；放棄前新秘密確定還沒送到的成員除外）。「等待重試」的成員暫時沒有這個動作：到下一次排定的嘗試時，它會因沒有發起者而停止並轉為「失敗」，之後就會出現。平台以憑證的歸屬，檢查這個人當下的憑證輪替權限，與其他改密相同（[更換平台自身的特權憑證 §13.8](./privileged-credential-rotation.md#138-只在部分節點持有權限的管理員所做的改密)）：經涵蓋整個系統的指派持有此權限的人可以通過；只在部分節點持有的人，憑證的歸屬在其範圍內才通過。專用憑證歸屬於它的資產；共用憑證升級後歸屬為全域，直到有人把它改歸到節點下（[升到 1.18.0](#升到-1180權限模型遷移)），在那之前只有在整個系統持有此權限的人能承接它的輪替。這項檢查看的是憑證的歸屬，不是憑證掛載的每一台主機；共用憑證可能掛在這個人範圍外的主機上，所以重試前請自行核對該輪替的主機。通過後，平台在同一步驟內把他記為該輪替的發起者（新增一筆紀錄）並寫一筆稽核。稽核寫不進去時，不會承接、不碰遠端主機：成員以「無法判定發起者的權限」為原因停止，候選保留，並發出告警；待稽核恢復後再補跑一次。沒有權限的人同樣會被拒絕，不會承接，也不送出任何東西。兩種情形下，已送出未驗證的成員都維持該狀態，其他成員顯示為「已放棄」；輪替仍在執行時，或已有主機被改動後才放棄時，具權者之後仍可對它補跑（每台各自隨機的輪替有同樣的例外）。任一成員被承接後，整個輪替都以承接者的身分執行：其他等待重試或等待驗證的成員依原排程繼續，排隊中的成員仍需按「補跑」。若該輪替還沒有任何主機被改動，也可以改用「放棄本輪」：憑證回到閒置，可以重新發起改密。已有主機被改動時，放棄會讓憑證標記為不同步；放棄的那一輪會留在該憑證的頁面上，請在那裡逐台補跑完成。請不要刪除候選或手動改資料庫：候選可能是主機已接受的那個秘密的唯一副本。
- **服務停止時正在改密的輪替主機。** 為了升級或任何其他原因停止服務時，若某台輪替主機正在改密，遠端結果就無從得知。下一次啟動時、任何排程開始之前，這類成員會轉為「已改未驗證」，原因記為服務重啟：候選秘密保留、不對主機送出任何東西，同一步驟內寫一筆稽核，並為它發出告警。輪替仍在執行時，重試排程可能依一般的退避、在照常的權限檢查之後以新秘密登入驗證它；也可以到該憑證的輪替頁對它「補跑」。兩者都只以新秘密登入驗證，不會再送出一次改密。到輪替開始後 24 小時仍驗不過即轉為「失敗」，此後只有補跑會推進它，並再送出一次改密。稽核寫不進去時，該成員維持原狀，告警會說明，下一次啟動再處理。
- **身分與該工作所面對的不再相同時，只停那一個工作。** 候選憑證或輪替成員第一次與其目標交換主機金鑰時（在認證之前），會記下它遇到的主機身分：傳輸方式（SSH 或 WinRM）、主機金鑰記錄、演算法、指紋，以及該記錄的信任世代。WinRM 目標沒有主機金鑰，所以只記傳輸方式。之後每次嘗試之前、連線期間，以及在本地記錄結果的那筆交易內，都會拿這個工作與主機目前的主機金鑰記錄比對。若記錄被替換、再次採用、刪除、或重置（不論之後是否已再記錄），或傳輸方式變了，該工作就停下：其候選憑證保留，且停止絕不會採用新的主機金鑰，採用仍是主機金鑰記錄上的動作。停止可能發生在建立連線之前、連線期間的主機金鑰檢查，或最後的本地提交。在最後一種情形，用新憑證做的驗證登入已在主機上成功，但本地什麼都沒有記錄；稽核紀錄會說明新憑證是否已被用來登入。其他工作各自依自己的比對停下，尚未與目標交換過主機金鑰的工作，則在第一次連線時記下當時有效的身分。
- **停下來的工作是什麼樣子。** 停下的工作沿用原本的重試排程與建立後的 24 小時，停止不會重新計算它們；每次重試都會被同一個比對再次擋下，直到身分相符為止。輪替成員與候選憑證都會顯示「無法確認主機身分」這個原因，候選憑證也保留。每個工作、每種不同的身分狀態寫一筆稽核（操作 `host_identity_stop`，狀態 denied），所以相同狀態下重複重試不會增加紀錄。它帶有該工作所記下的身分、目前的身分、工作停在哪一步，以及新憑證是否已被用來登入；不含任何秘密與公鑰。該筆稽核提交之後，會經既有的停止通知通道送出一則高等級通知，這是盡力而為。停止本身不會產生持久的系統告警。持久的告警是主機金鑰記錄本身被採用或重置時發出的那一則（`host_key_record_changed`）；它涵蓋信任的變更，而停止的稽核紀錄涵蓋受影響的工作，所以並非每個工作都有自己的持久告警。
- **升級前建立的工作沒有記錄身分。** 升級前就存在的候選憑證，以及送出已被標記的輪替成員（見 §2.0 升級說明裡的主機身分那一點），在下一次嘗試時會因沒有記錄身分而停下，方式與寫入的稽核紀錄都與上面相同。沒有送出標記的輪替成員被視為尚未送出的工作，在第一次交換時記下身分。升級不會替既有工作寫入身分，以免記下一個從未被見過的身分。這類工作只有透過下一點所述的確認才會放行；平台絕不會自行替它補上身分。有兩種情形要先走一步。升級前建立的輪替成員，在人第一次確認時，平台以按下確認鈕當時的目標為準固定指紋，記入該次確認的稽核，之後的核對與其他成員相同。升級前建立的候選憑證，先在候選清單按一次一般的重試：平台以該次重試執行當時的目標固定指紋並開出確認，再進行確認。接受的風險：這類工作的目標若在送出秘密之後、上述時點（輪替成員為按下確認鈕、候選憑證為一般重試）之前已被改過，以當時的目標固定時無法察覺；確認前請自行核對位址與帳號就是當初送出新密碼的那個。
- **人工確認停下的工作：一次一個工作，只做驗證。** 具有改密權限的人，在讀過該工作所記下的身分（升級前建立的工作為空）與主機目前的身分並排之後，可以從候選憑證或輪替成員的重試動作確認一個停下的工作。確認會指名目前的主機金鑰記錄（傳輸方式、記錄、演算法、指紋與信任世代），只有當它仍是主機現在的狀態、且沒有等待記錄的重置時才會被接受。這個人依與一般重試相同的基準，用當下的權限檢查；缺少權限、工作的目標在建立之後被改過（升級前建立的工作，則指目標被固定之後；見上一點）、或不是由登入的人所做（背景執行無法確認）時，確認不被接受，也不記錄任何東西。若工作所記的金鑰與正在確認的不同，確認必須明確接受這把不同的金鑰；沒有記錄身分的工作沒有可相異的先前金鑰。確認不會採用或重置任何主機金鑰：它只能指名平台已信任的記錄。確認記錄寫入之後，平台以候選秘密登入一次，作為單次驗證。它不會再次修改密碼、產生秘密、刪除舊金鑰或還原，不碰輪替的其他任何成員，也不改變輪替以誰的身分執行。建立後的 24 小時不會重新計算。驗證失敗時，候選或成員保留，可以再次確認，原因顯示在該項目上。成功時，結果記錄在本地；已經超時（「失敗」或「已放棄」）的輪替成員，會因這樣一次成功的驗證而就位。每次確認在與確認記錄相同的步驟寫一筆稽核（操作 `host_identity_confirm`，狀態 success），帶有該工作所記的身分、被確認的身分、確認者、是否接受了不同的金鑰，以及這只是驗證、期限不重設；該筆稽核寫不進去時，什麼都不會被確認，也不碰遠端主機。從未完成的確認記錄，例如服務在中途停止，會在下一次啟動時收束為未知，不會重放；請再確認一次。有三種停止無法確認：傳輸方式變了（SSH 變 WinRM 或相反）、主機沒有金鑰記錄、或有重置等待記錄。傳輸方式的情形，請把資產的改密通道改回送出秘密當時所用的通道，然後重試。對無法確認的工作，候選憑證要清除後重新發起改密，輪替則要放棄後重新開始，因為只清除某成員的候選副本，它仍會被同一個比對停住。
- **承接暫停計畫時，逐一以您的權限檢查每個計畫。** 承接按鈕會在承接的同一步驟，以您當下對該計畫目標的權限重新檢查每個暫停計畫：以帳號為目標的計畫需要對其資產的帳號輪替權限，以憑證為目標的計畫需要對該憑證的憑證輪替權限。您看得到但沒有權限的計畫不會被承接，維持暫停，回應會把它列在 `skipped_plan_ids`。您在計畫頁看不到的計畫不會被承接，也不會出現在回應中。被承接計畫的稽核紀錄與承接在同一步驟寫入：寫不進去時，該計畫不會被承接、維持暫停、列在 `skipped_plan_ids`，並為它發出告警。被略過計畫的稽核紀錄另外嘗試寫入，所以請以計畫清單與 `skipped_plan_ids` 為準，不要用稽核筆數對帳。其餘計畫不受影響。
- **發起者失去權限時的一個狹窄例外。** 若某次變更已確認送到遠端主機，完全停手會讓帳號停在平台尚未記錄的秘密上。只有這種情況下，平台仍可用候選秘密登入同一個目標並在本地記錄結果；它不會再次修改密碼、產生秘密、增加目標、刪除舊金鑰、還原，也不會用舊值探試。必須同時成立才適用：變更已確認送出；自候選或輪替建立起未滿 24 小時；目標（位址、通道、掛載、帳號與憑證引用）與建立時相同；主機金鑰記錄仍在。任一條件不成立時，候選會保留，改由平台之外處理。它還要求：該工作第一次與目標交換主機金鑰時所記下的主機身分，仍是主機目前主機金鑰記錄的身分（見上面幾點；WinRM 目標沒有主機金鑰，只比對傳輸方式）；沒有記錄身分的工作不適用，主機金鑰自那時起被更換、再次採用、重置或刪除的工作也不適用。稽核紀錄在提交結果之前寫入，寫不進去就不提交。每個候選或輪替成員第一次進入這種驗證時會發一則告警，各只發一次；同一帳號之後的新工作會另發。平台若記不下或讀不到「已發過」，會再發一次而不略過，所以這則告警可能重複。重試沿用既有節奏（5 分鐘起、上限 1 小時、建立後 24 小時截止），重啟或人工重試都不會重新計算這 24 小時。若是 SSH 金鑰變更且舊公鑰仍在主機上，平台不會替您刪除舊金鑰；紀錄會標記，並以告警請具權者清除。升級前建立的候選與輪替成員沒有目標指紋，不適用這個例外。
- 資料庫升級與發起者回填不會把資料複製出系統，也不讀寫任何秘密。之後的執行、人工重試與有限驗證則會解封候選秘密並連到遠端主機，如上所述。

### 2.6 若後端拒絕啟動並指出 `schema_migrations` 有不認識的版本

這是 1.0 刻意的 fail-close，資料庫本身沒有損毀。

**訊息形態**（節錄）：

```
拒絕啟動：資料庫的 schema_migrations 內有 N 筆本版程式碼不認得的 migration 版本：…
  本版本以單一 schema baseline（20260816_schema_baseline）作為 schema 的唯一事實源，壓縮前的逐條 migration 已不存在，因此**不提供既有資料庫的就地升級路徑**。
```

**它的意思**：這個資料庫是 baseline 世代**之前**建立的。本版程式碼看不懂它的 schema 形狀。

**判定發生在任何寫入之前**：走到這一步時資料庫一個位元都沒動。這是刻意的設計：
若讓 baseline 對既有庫跑下去，最好的結果是建表衝突而中止，最壞的結果是種子資料重複寫入
而使告警靜默翻倍。

**處置**：

1. **開發環境**：重建一個空的資料庫即可。
2. **正式環境**：可行的路徑是以新的空資料庫做新裝，既有資料的移轉屬專案性工作。
   請在此停下並與交付方確認，不要自行嘗試繞過。
3. **絕對不要手動刪除 `schema_migrations` 的列來繞過本檢查。**
   baseline 的建表語句是無條件的（無 `IF NOT EXISTS`），第一句 `CREATE TABLE` 就會撞上
   既有表而中止，留下的是一個**既非舊版也非新版**的資料庫，而你已經破壞了唯一能判斷
   它是哪一版的那張表。

> **一個容易誤判的正常情形**：`schema_migrations` 內除了 baseline 之外，還會有模組寫入的
> **執行期冪等標記**（現況唯一一個是 LDAP 的 env→DB seed 標記）。這些**不是** migration，
> fail-close 的判定已把它們扣除，故它們的存在不會觸發拒絕啟動。

### 2.6b 若後端被攔下並指出單實例鎖由另一個資料庫工作階段持有

這是本版的單實例守衛，資料庫本身沒有損毀。守衛的保證是「第二個實例不會在你不知情下運作」，
不是「不會有第二個實例」；本段結尾的「確認的意思」會再說一次。

**訊息形態**（節錄自 2026-08-25 的實走；`pid`、時間與 `code` 隨每次衝突不同）：

```
[InstanceGuard] 等待既有實例釋放單實例鎖（第 1/5 次，2s 後重試）
…
[InstanceGuard] 等待既有實例釋放單實例鎖（第 4/5 次，2s 後重試）
CRITICAL：單實例鎖由另一個資料庫工作階段持有。本版不支援多實例部署，本實例未啟動服務。
  持鎖者：application_name=custodexa-instance-guard pid=8510 backend_start=2026-08-25T10:04:22.2442Z code=55bd875b8d97
  風險：兩個實例同時執行會造成金鑰快取、匯出工作、錄影落地與封存期留痕的資料問題（見 docs/ops/deployment-topology-limits.md）。
  處置 (a)：若確認另一實例仍在執行：先停止它，再重啟本實例（無需任何設定）。
  處置 (b)：若確認無其他實例在執行（例如持鎖者是主機當機後殘留的工作階段）：開啟本實例的守衛攔下頁 /instance-guard，以管理員帳密重打確認碼 55bd875b8d97 後確認，不需重啟；腳本化替代路徑為設定環境變數 INSTANCE_GUARD_ACK=55bd875b8d97 後重啟。兩者都會寫入稽核事件並在管理介面顯示橫幅，直到鎖由本實例取得。
  澄清：這不是資料庫損毀；本次啟動未由本實例執行 migration 或任何資料寫入；INSTANCE_GUARD_ACK 綁定上列指紋，持鎖者變更後失效；確認後兩實例並存造成的資料問題由確認者承擔，守衛只保證此事被記錄。
```

**它的意思**：資料庫裡有另一條工作階段持有本系統的單實例鎖。守衛分不出那是活著的實例
還是殘留的工作階段，所以把判斷交給你。前面的等待行是刻意的：前一個行程剛退出時，資料庫要幾毫秒
才回收它的工作階段，守衛等 5 次、每次 2 秒（約 10 秒），等完仍被持有才印這一段。

**判定發生在任何寫入之前**：本實例未執行 migration、未對資料庫寫入任何東西。行程不退出，
停在守衛的攔下模式：每 15 秒重取一次鎖，並只開放健康檢查、封存狀態與攔下頁的兩條端點；
攔下期間其他路徑一律回 503。

**處置的地方：該主機的 `https://<位址>/instance-guard`。** 攔下頁不需要登入，可達條件與解封頁相同
（`SEAL_UNSEAL_ALLOWED_CIDRS` 設定的來源網段，未設即不限制）。頁面顯示持鎖者指紋、這次衝突的確認碼
與下列兩條處置，並自行跟隨守衛狀態：鎖被釋放時，實例在下一次重試取得它，頁面轉為「已啟動」，不需重啟。

**持鎖者那一行怎麼讀**：

| 欄位 | 意思 |
|---|---|
| `application_name=custodexa-instance-guard` | 持鎖者是守衛版實例的守衛連線。空值或別的名字＝持鎖者不是本系統的守衛連線，不在本段範圍，交資料庫管理者 |
| `pid` | 持鎖工作階段在 postgres 內的行程 id，**不是**容器內的應用行程 id |
| `backend_start` | 該工作階段建立的時間。比現在早很多、又找不到活著的實例，是殘留工作階段的典型樣子 |
| `code` | 確認碼：上面三欄的雜湊前 12 碼。換了持鎖者就換碼 |

若這一行寫的是「無法取得持鎖者細節（pg_stat_activity 查詢失敗或無權限），降級確認碼為 code=…」：
守衛查不到持鎖者。降級碼不綁定特定工作階段，只綁「查不到」這件事；以它啟動後，稽核事件的
`holder.fingerprint_source` 會是 `unavailable`。同時去查應用帳號對 `pg_stat_activity` 的讀取權限是否被動過。

**處置（兩條擇一；全程不需要對資料庫做任何操作）**：

1. **另一個實例還在跑**：停掉它，再重啟本實例。不需要設任何東西——前一個實例一停，鎖就釋放。
   每一台可能起過本系統的主機、每一個指向同一資料庫的 compose project 都要看
   （開發版與正式版 compose 各自是一個 project，同時起就是兩個實例）。
2. **確認沒有其他實例在跑**（上述各處都看過，持鎖者是殘留的工作階段）：在攔下頁確認。勾選「已在主機本身
   確認另一個實例沒有在執行、且不會自行重啟」，重打頁面顯示的確認碼，輸入管理員帳號與密碼，送出。
   三項都必要。確認碼是與送出當下的持鎖者比對，填表期間持鎖者變了，送出即失敗，頁面給出新碼。
   管理員帳密不正確同樣被拒；憑證失敗連續 5 次後，頁面 5 分鐘內不再受理送出，這個計數只存在於攔下中的
   行程裡，過程中沒有任何一部分寫進資料庫。送出被接受後頁面顯示「啟動中」，執行 migration 與其餘啟動
   步驟期間服務埠短暫沒有回應，之後頁面轉為「已啟動」並給出前往登入的入口。不需要重啟，也不必改 `.env`。

   啟動日誌會出現
   `CRITICAL：以守衛攔下頁的確認啟動：單實例鎖仍由 … 持有；本實例將照常執行 migration 與服務；此確認已記錄（actor=… actor_source=page）`，
   接著是正常的 migration 與監聽日誌。`overridden` 稽核列記下那個管理員帳號，守衛的 `reason` 為 `ack_page`。

   **腳本化的替代路徑**，用於腳本驅動的救援、或頁面連不到的主機：把訊息裡的碼設進 `.env` 後重啟。

   ```bash
   # .env 加一行；值取自訊息的 code=，只對這一次衝突有效
   INSTANCE_GUARD_ACK=55bd875b8d97
   ```

   ```bash
   docker compose -f docker-compose.yml up -d backend
   ```

   啟動日誌接著應出現
   `CRITICAL：以 INSTANCE_GUARD_ACK 啟動：單實例鎖仍由 … 持有；本實例將照常執行 migration 與服務；此確認已記錄（actor=operator via env）`，
   接著是正常的 migration 與監聽日誌，`reason` 為 `ack_startup`。**啟動成功後即可把該行自 `.env` 移除**，
   不需要再重啟：它只對這一次衝突有效，留著也是惰性的（下次無衝突啟動只會印一行
   「INSTANCE_GUARD_ACK 已設定但本次未偵測到衝突，未使用；建議自環境移除」）。

**確認的意思（兩條路徑都請先讀完再確認）**：

- 確認綁定訊息裡那一組持鎖者指紋。持鎖者一變（另一個實例起來了、或殘留被回收後又有新的持鎖者），
  這個碼就失效。在頁面上送出即被拒並給出新碼；用環境變數時守衛會再攔一次並印新碼，訊息多一行
  `提供的 INSTANCE_GUARD_ACK 與目前持鎖者指紋不符（持鎖者已變更），請以上列 code 重新確認`，且不寫稽核事件。
  所以兩條路徑都不能常設來關掉守衛。
- 每一次以確認啟動都寫一筆 `audit_logs`：`resource=instance_guard`、`status=failure`、details 含 `event=overridden`、`ack`、
  持鎖者指紋（`holder.*`）、本實例 `instance.hostname`／`pid`／`started_at`，以及確認者。
  採介面填鑰（模式 B）者，這一筆在解封後才落庫，時間戳仍是啟動當下。
- **記下誰，取決於走哪一條**。在攔下頁完成的確認記下通過驗證的管理員帳號、來源記為頁面，
  並帶上送出成功前的憑證失敗次數。`actor="operator via env"` 的意思是**系統不知道是誰設的**：
  環境變數識別不了自然人，那條路徑上誰在何時設了它，由貴方的變更管理承擔，請記進變更單。
- 確認後守衛**不再做任何攔阻**：migration 照跑、服務照開、背景工作照跑。若你的判斷錯了、另一個實例其實還活著，
  兩個實例會同時寫同一個資料庫，訊息「風險」行列的資料問題**會發生，守衛不防止**，由確認者承擔。
- 以確認啟動的實例每個週期（15 秒）重試取鎖。取得前，管理介面對所有登入者顯示常駐橫幅
  「本實例以確認碼啟動，單實例鎖仍由另一個資料庫工作階段持有」，次行是確認者（管理者另看得到指紋與確認碼），
  指標 `custodexa_instance_guard_overridden` 為 1。殘留的工作階段由 postgres 依作業系統的 TCP keepalive 回收
  （postgres 容器未另行設定，走 Linux 預設約 2 小時）；回收後守衛自動取得鎖、橫幅消失、
  `audit_logs` 多一筆 `event=regained`，`reason` 與確認時相同（攔下頁為 `ack_page`，環境變數為 `ack_startup`）。**不需要重啟。**
- 若另一個實例其實在跑而你選了處置 2，那個實例的橫幅會出現「偵測到 1 個其他實例連線到同一資料庫」。
  這是它知情的方式，不是錯誤。

**選配的診斷：持鎖者是活的實例還是殘留？**（不是救援必經；上面兩條處置不需要它）

以鎖鍵連接 `pg_locks` 與 `pg_stat_activity` 是權威查法，`application_name` 只是輔助。以應用帳號執行
（`DB_USER`／`DB_NAME` 自 `.env` 取得，取法見
[備份與還原 §2.3](./backup-and-restore.md#23-本文-shell-指令如何取得部署變數動手前先讀)）：

```bash
docker compose exec -T postgres \
  psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -c "
SELECT a.pid, a.usename, a.application_name, a.backend_start, a.state, a.state_change
FROM pg_locks l
JOIN pg_stat_activity a ON a.pid = l.pid
WHERE l.locktype = 'advisory'
  AND l.classid = 1869900645 AND l.objid = 1795162116 AND l.objsubid = 1
  AND l.granted
  AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database());"
```

- `classid`／`objid` 是守衛鎖鍵 `0x6F746B656B000004` 拆成的兩個 32 位元整數；`objsubid = 1` 是 64 位元 advisory lock 的固定值。
- **`l.database = …` 這一行不可省略。** `pg_locks` 是整個叢集的視圖，advisory lock 卻是每個資料庫各自一套；
  不過濾會把別的資料庫裡持同一鍵的工作階段當成持鎖者（2026-08-25 於 compose 內實測：在維護庫查到的是
  `custodexa` 庫的持鎖者）。
- 判讀：`backend_start` 早於你所知最後一次正常停機、且各主機都找不到活著的實例＝殘留，走處置 2；
  找得到活著的實例＝走處置 1。
- 欄位可見性（**postgres 16.15 實測，不是文件保證**：官方文件只說其他角色的工作階段「許多欄位為 NULL」，未逐欄列出）：
  持鎖者與查詢者是同一個應用帳號時，全欄可見；持鎖者屬別的角色時，`application_name` 可見、
  `backend_start` 為 NULL——這時守衛的指紋以 `-` 代入該欄，確認碼仍由 `pid` 與 `application_name` 綁定。
  `state`／`state_change` 對別的角色的工作階段本文未實測，可能為 NULL。貴方的 postgres 版本若不同，以實際輸出為準。
- 權限：`pg_locks` 所有角色可讀；`pg_stat_activity` 對自己角色的工作階段全欄可讀，對其他角色只看得到存在與一般屬性。
  查詢被拒（`permission denied`）或欄位全空時，改以維運帳號執行或交資料庫管理者，**不要為此擴權**：
  **不得把 `pg_signal_backend`、`pg_read_all_stats` 或超級使用者授予應用帳號**。
- 這段是診斷，不是處置。查完仍回到上面兩條；**不要終止資料庫的工作階段**——守衛的救援路徑不需要，
  而你終止到的可能是另一台主機上活著的實例。

> **一個容易誤判的正常情形**：被攔下的容器不會退出，`docker compose ps` 會顯示 backend 執行中，
> 但沒有任何服務回應。那是攔下模式，不是半啟動的服務：業務路徑一律回 503，只有攔下頁可用。
> 這也是那段訊息只印一次、不再反覆出現的原因。

### 2.7 升級後驗證

跑 `docs/QUICKSTART.md`「部署驗證」段的五步：

1. `docker compose ps` — 全部服務起來且 postgres healthy。
2. `docker compose exec backend wget -qO- http://localhost:8080/health` — 後端健康檢查
   （backend 不對外開埠，且 `/health` 不在 nginx 代理路徑內，故走容器內）。
3. `curl -I http://localhost/` — 前端可達。
4. 登入鏈路通。
5. `docker compose logs backend | tail -30` — 啟動日誌無 fatal；release 的 fail-close
   都會出現在這裡。單實例守衛也在這裡：正常升級應看到一行
   `[InstanceGuard] 單實例鎖狀態=held hostname=… pid=… started_at=… db_session_pid=…`，
   看到 `CRITICAL：單實例鎖由另一個資料庫工作階段持有` 讀 §2.6b。

再補三項升級特有的檢查：

6. **金鑰清冊四個指紋與升級前相同**（升級不應改動任何金鑰；指紋變了代表出了別的事）。
   清冊的 env 側共四項：`ENCRYPTION_KEY (KEK)`、`JWT_SECRET`、`匯出簽章鑰 (Ed25519)`、
   `檢查點簽章鑰 (Ed25519)`。**四項都要比**——只比前三項的話，檢查點簽章鑰換掉了不會被發現。
7. **稽核鏈驗證**通過，且序列未出現非預期斷點。
8. 抽驗一筆升級前的既有會話錄影可播放。**本機來源與離機來源都算通過**：本機副本已依保留設定
   清除的會話會改由物件儲存取回（首次播放有下載等待，取回一律驗過雜湊才交付）。
   啟用離機儲存者另看一眼管理端「離機儲存」頁：設定摘要與世代狀態如預期、失敗清單沒有異常堆積。
9. **實跑一次端到端稽核驗證**：建立一條測試連線（SSH 或資料庫皆可）、執行數條可辨識的
   指令，再到稽核介面確認**該會話的指令確實出現**。
10. **已設 Windows 改密通道的部署**：對一台代表性主機手動觸發一次改密計劃，確認記錄為 success。
    failed 帶「無法建立工作階段」代表指令送出前就連不上，先查目標的 WinRM／SSH 可達性與憑證設定；
    unverified 代表指令送出後遠端狀態不可知、候選會由系統重試，不是升級失敗的訊號。

> **第 9 項不可省略。** 後端啟動成功**不蘊含**稽核仍在運作，兩者是不同的機制：啟動只
> 驗證程式跑得起來與 migration 已套用，而稽核寫入失敗時的既有設計是**不中斷連線**
> （避免稽核故障變成使用者被踢線）。因此若連線正常、操作正常，但稽核紀錄為空，
> 那是稽核寫入層的問題，**不會有任何錯誤訊息告訴你**；實跑是唯一能發現它的方式。

> 開發機驗證正式版時，上列指令一律加顯式 `-f docker-compose.yml`（覆蓋 `.env` 的 `COMPOSE_FILE`）。

#### 升到 1.17.0 之後的每日簽核

自 1.17.0 之前的版本升級的部署做以下兩項確認。

1. **確認業務時區。** 每日簽核改為以業務時區的 00:00 切日，由安全政策 `daily_review_timezone`（安全政策頁「日誌保留與審閱」區的「每日簽核業務時區」）設定。升級時填入當下在伺服器上偵測到的時區：先看環境變數 `TZ`（須是可載入的時區），再看 `/etc/localtime` 指向的時區，都沒有則為 `UTC`。未設 `TZ` 啟動的容器通常得到 `UTC`。若這不是機構實際審閱所用的時區，請改設。改動自下一個日期起生效，不會改到當天；已存在的簽核紀錄保留簽核時的時區與起訖。升級前的日子以偵測值切日，並標示時區為推定；現在改設定不會重切這些日子。
2. **檢視啟用狀態由推定而來的待簽日。** 升級時會由操作日誌中的政策變更紀錄重建每日審閱的開關歷史。無法證明開關狀態的區段（紀錄已依保留設定清除、相鄰兩筆紀錄銜接不上，或重建結果與現值不一致）一律當作啟用，起點不早於這個資料庫首次安裝的日期。已有簽核紀錄的日子一律以該紀錄為依據算作啟用。功能啟用時，到操作日誌的「每日簽核」分頁：推定的日子列在待簽清單並標示為推定。它們計入簽核統計，功能啟用期間也會列在逾期提醒中。這些日子多半已過準時期限，簽核時屬於遲簽，須填延遲原因。請寫明實際情形，例如升級後無法由紀錄確認當天是否啟用、事後補看了當天的事件。推定標示會保留在簽核紀錄上。

### 2.8 發佈時的 GPL 對應源碼記錄（散布映像者適用）

**適用對象：把自建映像交給第三方的人**（本專案的發佈者，以及任何自行建置後再散布的人）。
只在自己機房內部署、不對外交付映像者，本節不適用。

映像內含來自基底映像（Alpine）的 GPL／LGPL 二進位。`THIRD-PARTY-LICENSES.md` §3.2
以**指向上游來源**的方式履行對應源碼義務（GPLv3 §6(d)／GPLv2 §3 末段），
而該方式成立的前提是：**能指出「這一版映像裡的二進位，對應的是哪一份源碼」**。

因此發佈每個版本時記錄以下兩樣即可（各數 KB、耗時數秒）：

```bash
VERSION=<本次發佈的 tag>
mkdir -p "release-archive/$VERSION"

# 1. 本專案自建的兩個映像的完整套件清單（含版本）——「對應源碼」對應的是哪些套件，由這份清單定義
for img in custodexa/backend custodexa/frontend; do
  cid=$(docker create "$img:$VERSION")
  docker cp "$cid":/lib/apk/db/installed - | tar -xO > "release-archive/$VERSION/${img##*/}-apk-installed.txt"
  docker rm "$cid"
done

# 1b. guacd 是未經修改的上游映像。只有你自己連同上面兩個映像一併交付它時才需記錄
#     （例如以映像檔交付離線安裝）；自上游拉取的部署，是從上游取得它，不是從你這裡。
cid=$(docker create guacamole/guacd:1.6.0)
docker cp "$cid":/lib/apk/db/installed - | tar -xO > "release-archive/$VERSION/guacd-apk-installed.txt"
docker rm "$cid"

# 2. 對應的 aports commit（版本鎖定的錨；分支會前進，commit 不會）
#    3.24-stable 對應 backend／frontend 映像的 Alpine 基底，3.18-stable 對應 guacd 的
#    上游基底（見「部署形態限制」），有記 1b 時就要記。漏記一條，
#    該顆映像就沒有可指名的對應源碼。
for br in 3.24-stable 3.18-stable; do
  git ls-remote https://gitlab.alpinelinux.org/alpine/aports.git "refs/heads/$br" \
    >> "release-archive/$VERSION/aports-refs.txt"
done
```

本專案 1.13.0 起發佈的映像，每一版另附 SPDX 格式的 SBOM attestation，列出各映像內的套件與版本
（見 [README](../README.md#預建映像)「預建映像」一節）；上面的清單則是留在你自己存檔裡的那一份。

**為什麼記這兩樣就夠**：

Alpine 的上游源碼可得性相當穩固：aports 保有 2014 年至今的全部 `*-stable` 分支
（命名多年未變），EOL 分支的套件索引仍可存取，distfiles 只累積不修剪
（已 EOL 約五年的分支抽樣實測，套件源碼仍全數可下載）。
因此指出「哪一版對應哪份源碼」即可，不需要自行囤積源碼。

已知的可用性風險（非合規缺口）：Alpine 未就保存期作書面承諾，
且 `distfiles.alpinelinux.org` 目前為單一主機、官方鏡像站不含 distfiles 路徑。
若貴方的風險偏好要求證據自足，見下方說明。

**若貴方的風險偏好要求自持一份**（例如受監理產業要求證據自足），建議的範圍是
**只鏡像 GPL／LGPL 套件的 distfiles tarball ＋ 該版 APKBUILD 快照**，
並將保存期綁在「該映像 tag 仍可下載」而非固定年限。
**但對外不得將其表述為「承諾三年內應要求提供」**；那會把一個較輕的義務
（可隨下架終止）自願升級為較重的義務（自最後散布起三年、且不隨下架終止）。

## 3. 停機對進行中非同步寫入的影響

**送出 SIGTERM 會走優雅關閉路徑，稽核 worker 會 flush 自己手上的批次。**
這一點成立，不是空話。

但有**兩個殘留缺口**，操作者必須知道：

### 3.1 關機時會排空佇列，但有時限

worker 收到關閉訊號時，先排空**佇列裡等待中的列**，分批 flush，再 flush 自己手上的批次。
SIGTERM 到達時已在佇列裡的列，會在行程結束前寫完。

排空在收束預算（§3.2）之內進行。資料庫若沒有在期限內回應，關機**不會**無限等待：
它停止取列，把留在佇列裡的列寫進稽核降級檔案（啟用檔案降級時；未啟用則這些列計為遺失），
按該筆數累加 `custodexa_audit_dropped_total`（標籤 `fallback_file` 或 `discarded`），
在日誌記下未確認落地的確切列數，再以非零離開碼結束。期限到達時 worker 已交給資料庫的列，
另計為「未確認」；資料庫有沒有提交它們，從外部無從得知，查證之前當作沒寫進去。

那行日誌怎麼處理：啟用檔案降級時，那些列在稽核降級路徑下的檔案裡，升級後可以對帳回補；
未啟用時，日誌裡的數字就是遺失的稽核列數，升級紀錄應如此記載。

§2.4 的確認是讓這件事不成為事件的方法：SIGTERM 時佇列讀到 `0`，就沒有東西要排空。

### 3.2 收束預算：監聽 5 秒，其餘至少 4 秒

關閉分兩段進行，各有預算。HTTP 監聽（解封端點的獨立監聽，若有，連同主監聽）最多有 5 秒
把處理中的請求做完。段 2 資源（含 §3.1 的稽核排空）接著拿到**那 5 秒的剩餘時間或 4 秒，
取較長者**。監聽把預算用光，也餓不到稽核排空。

RDP 與 VNC 連線的檔案下載在關閉一開始就會中止，不會等整個檔案傳完。等它們停下並寫入結果，用的是同一段 5 秒。
已經開始的下載通常記為「下載未完成」。還沒開始的可能沒有紀錄；結果來不及寫入的，可能缺少結果，或之後顯示為「下載結果不確定」。使用者要重新下載。

最壞情況合計約 9 秒。容器的停止寬限期維持預設 10 秒或更長；寬限期縮短，先被砍到的是稽核排空。

任一段用完預算，服務**記錄訊息並以非零離開碼結束**（不會跳過後續資源收束，非零碼留到最末端才生效）。
非零離開碼是 supervisor 與 CI 需要知道的事實，**也是操作者需要看的事實**：

```bash
docker compose logs backend | tail -20   # 找「關閉過程有未完成項目」與「稽核佇列排空逾時」
```

「關閉過程有未完成項目」表示某個步驟沒在預算內做完；監聽或背景工作逾時會出現這行，稽核排空逾時也會。
「稽核佇列排空逾時」才是關係到稽核列的那行：它帶著 §3.1 說的各項筆數（未確認落地、已寫降級檔案、
worker 持有中、確定遺失）。只看到第一行，表示稽核排空已完成，用光時間的是監聽
或某一項背景工作，前面的日誌會寫出是哪一項。

### 3.2b 停機對離機上傳的影響（啟用離機儲存時）

離機上傳與稽核佇列同屬非同步寫入，但**它的殘留缺口比 §3.1 溫和**：這裡沒有「停機當下就永久遺失」
這一格，因為狀態在資料庫的保管帳冊裡，不在記憶體佇列裡。

- **停機時正在上傳中的項目**：該次上傳中斷，帳冊列持有的租約到期後**自動回到待上傳**，
  由新版本的 worker 重新取件。重傳就是重傳同一個 key，內容相同，覆寫無害。
- **尚未上傳的項目**：留在待上傳態，**本機副本仍在**（保留政策到期之前不會被清除），
  服務起來後照常上傳。
- **停機期間結束的會話**：其錄影留在本機；下一次啟動後的回填掃描會把這段期間累積的證據整批補上。

**代價與 §3.1 同形**：停機期間本機是這些錄影的唯一副本——暴露窗口在停機期間變長，這是事實，
不是缺陷。真正需要留意的只有一件事：**停機視窗拉得很長時，先確認離機儲存頁的待上傳數不是異常大**，
那通常代表停機之前就已經有一批上傳失敗在累積。

### 3.3 操作建議

- 低流量時段停機。
- 停機前先擋新連線、再等佇列歸零。
- 停機後檢查離開碼與日誌，確認沒有逾時訊息。
- 上述都做了仍可能有極少量遺失，這是本版停機路徑的已知邊界。

### 3.4 執行期失去單實例鎖：日誌、橫幅與稽核事件的判讀

這一段與停機無關，放在這裡是因為它和 §3.2 一樣關乎離開碼：**守衛沒有專屬離開碼，執行期失去鎖不會讓行程退出。**
失鎖的三個訊號是日誌、管理介面橫幅與 `audit_logs`；`/health` 不變、任何請求都不會因此被拒。

守衛每 15 秒在自己的釘選連線上查一次 `pg_locks`，確認鎖仍由本工作階段持有（查詢逾時 5 秒），
故**偵測延遲上界約 20 秒**。查到「未持有」或查詢出錯，守衛進入 `lost`：丟棄舊連線、重釘一條、
`custodexa_instance_guard_held` 轉 0、`custodexa_instance_guard_lost_total` 加 1、寫一筆 `audit_logs`
（`event=lost`、`reason=…`），然後**繼續服務**，每 15 秒重試取鎖，沒有上限。重取成功即回到 `held`：
`held` 轉 1、寫一筆 `event=regained`（含 `unheld_for_ms`），橫幅在介面下一次輪詢（60 秒內）消失。

**日誌行**（`grep '\[InstanceGuard\]'` 即可撈出；`reason=` 有四種）：

```
[InstanceGuard] CRITICAL：單實例鎖已失守（reason=<reason> lost_total=<n>）；本實例繼續服務、每週期重取，不阻擋任何操作
[InstanceGuard] CRITICAL：重取單實例鎖失敗（reason=contention）：鎖由另一個工作階段持有 [<持鎖者指紋>]；本實例繼續服務、下一週期再試
[InstanceGuard] 重取單實例鎖失敗（reason=db_unreachable，可重試；本行每分鐘至多一次）: <錯誤>
[InstanceGuard] CRITICAL：守衛無法驗證或重取單實例鎖（reason=<permanent|unknown>）；本實例繼續服務、下一週期再試: <錯誤>
[InstanceGuard] 已重新取得單實例鎖（自 <前一狀態：lost 或 overridden> 起未持鎖 <n> ms，reason=<失守前的 reason>）；告知解除
```

| `reason` | 意思 | 橫幅文字 | 下一步 |
|---|---|---|---|
| `contention` | 鎖被另一條工作階段拿走了；日誌與事件含它的指紋（`holder.*`）。最常見的來源：另一個實例在本實例失鎖的空檔起來了 | 本實例已失去單實例鎖：鎖由另一個工作階段持有 | 到各主機找出那個實例。它不該存在就停掉它，本實例下一週期取回鎖；它才是該留的，就停掉本實例。兩邊都在寫資料庫的這段期間，資料後果同 §2.6b「確認的意思」 |
| `db_unreachable` | 到資料庫的連線斷了（postgres 重啟、網路事件、查詢逾時）。此時所有需要資料庫的請求本來就會失敗，這一行只是守衛也看到了。重取失敗的日誌每分鐘至多一行；事件寫不進資料庫時落 JSONL 備援檔 | 本實例已失去單實例鎖：資料庫連線中斷 | 處理資料庫連線本身。連線恢復後守衛自動重取，不需要重啟 |
| `permanent` | 資料庫回了權限或物件類錯誤（例如應用帳號對 `pg_locks`／`pg_stat_activity` 的權限被收，SQLSTATE `42501`）。每週期一行 CRITICAL，不節流 | 本實例已失去單實例鎖：守衛無法驗證鎖狀態（權限或物件錯誤） | 查應用帳號在資料庫上的權限是否被動過，看日誌行尾的 SQLSTATE。修好後守衛自動重取 |
| `unknown` | 無法歸類的錯誤，處理方式同 `permanent` | 本實例已失去單實例鎖：原因不明 | 看日誌行尾的錯誤本文，交資料庫管理者或回報。守衛持續重取 |

`reason=ack_page` 與 `reason=ack_startup` 不是失鎖，是 §2.6b 處置 2 的狀態：以確認啟動、尚未取得鎖，前者經攔下頁、後者經環境變數。它們的 `regained` 事件帶同一個 reason。

**`audit_logs` 怎麼查**：稽核頁的資源篩選選「單實例守衛」，或直接查 `resource = 'instance_guard'`。三種事件：

| `details.event` | `status` | 何時 | 專屬欄位 |
|---|---|---|---|
| `overridden` | `failure` | 以確認啟動的當下 | `ack`、`holder.*`，以及確認者：攔下頁路徑為通過驗證的管理員帳號＋來源記為頁面（另帶送出成功前的憑證失敗次數），環境變數路徑為 `actor="operator via env"` |
| `lost` | `failure` | 執行期進入 `lost` | `reason`；`contention` 時另有 `holder.*` |
| `regained` | `success` | 自 `lost` 或 `overridden` 回到 `held` | `unheld_for_ms`、`reason`（失守前的原因） |

每筆都有 `instance.hostname`／`pid`／`started_at`、`db_session_pid`、`lost_total`；不含連線字串、密碼、主機位址、`client_addr`。
`overridden` 與 `lost` 記 `failure` 的意思是「互斥不成立」，不是「行程壞了」：篩 `failure` 就能撈到全部失守時刻。
事件走非同步稽核（at-most-once），資料庫寫不進時落 JSONL 備援檔，不宣稱必達。啟動段 2 稽核服務接上之前發生的事件先暫存在行程內緩衝，**上限 16 筆**，超過時丟最舊——只影響啟動最初幾秒，正常情況不會觸及。

**橫幅**：狀態非 `held`、或持鎖實例偵測到其他守衛版實例連線（`custodexa_instance_guard_peers` 大於 0，
日誌另有一行 `偵測到 <n> 個其他守衛版實例連線至同一資料庫`，每 10 分鐘至多一次）時，
管理介面對所有登入者顯示常駐橫幅，沒有關閉鈕；介面每 60 秒輪詢 `GET /api/v1/seal/status` 更新。
管理者在橫幅內看得到持鎖者指紋、確認碼、本實例主機名／行程 id 與處置說明
（來自 `GET /api/v1/instance-guard`，每次查看留一筆讀取稽核）。狀態回到 `held` 且無對等連線，橫幅自動消失。

**守衛不會做的事**（判讀時別等它做）：不拒絕請求、不暫停背景工作、不退出行程、不終止別的資料庫工作階段。
失鎖到你介入之間的寫入沒有被擋，這是本版刻意的取捨：誤判時自動阻擋會讓你無法救援。

---

## 4. 回退路徑

安裝包部署（包含先前版本已轉換的部署）依[備份與還原 §5.1](./backup-and-restore.md#51-以管理腳本升級後回到升級前的版本)
用腳本所做的備份回退。§4.1 與 §4.3 的考量同樣適用；§4.2 的步驟則是給手動升級的 `git clone` 部署。

**回退前，先讓資料庫自改密碼的未驗證候選收斂。** `20261102_db_account_rotation` 之前的版本不認得改密通道 `db_native`：儲存這類資產會被拒，計畫執行時這些資產記為「未設定改密通道」；它也不認得資料庫自改密碼的主機身分綁定，所以這類資產處於未驗證的候選（紀錄顯示 `unverified`）會被當成傳輸變更而停住，留待人工處理。回退前，請先在目前版本讓每一筆這樣的候選收斂為成功或失敗（交給系統重試，或人工驗證），避免有資料庫帳號停在舊版無法確認的密碼上。

### 4.1 回退的唯一手段是還原備份

升級後若要退回舊版本，走的是「部署回舊版映像，再還原升級前的備份」，程序見 §4.2。

本版的資料庫有 schema baseline（`20260816_schema_baseline`）與其後的七十四條增量。
其中三十二條列在這裡（`20260824_audit_export_jobs`、`20260825_evidence_offsite`、`20260826_source_ip_forensics`、
`20260826_db_query_console`、`20260903_security_policies_value_text`、
`20260903_rotation_evidence_report`、`20260904_windows_local_account_rotation`、`20260905_account_batch_rotation`、`20260906_credential_library`、
`20260906_credential_library_contract`、`20260908_role_state_checkpoint`、
`20260908_group_role_mapping`、`20260909_policy_groups`、`20260913_kek_topology`、
`20260921_alert_rule_direction`、`20260921_agent_audit_actions`、`20260921_identity_agent_principal`、
`20260921_principal_integrity`、`20260921_access_request_items`、`20260921_access_request_item_decisions`、
`20260921_agent_audit_ledger`、`20260921_agent_breaker_alert`、`20260921_agent_visibility_exposures`、
`20260921_agent_subject_rules`、`20260922_agent_session_token_name`、`20260923_agent_lateral_rule_pattern`、
`20260924_agent_tool_call_args_retained`、`20260924_sensitive_reveal_alert`、
`20260929_notification_channel_min_severity`、`20260930_identity_group_mappings`、`20261012_daily_review_signoff`、
`20261115_user_group_name_live_unique`）。

另外四十二條增量不在上面的清單中，因為它們都不提供正式環境的降版路徑：1.18.0 的十八條遷移（`20261016_authz_permission_model`、`20261017_permission_state_attestation`、`20261017_permission_state_event_integrity`、`20261017_role_definitions`、`20261018_system_security_alerts`、`20261019_asset_host_key_address`、`20261020_mapping_observation_times`、`20261018_checkpoint_v4_attestation`、`20261022_credential_job_authorization`、`20261023_credential_recovery_alert`、`20261024_system_alert_delivery_key`、`20261025_host_key_mismatch`、`20261026_security_policy_floor_raises`、`20261027_credential_host_identity`、`20261028_user_release_guidance`、`20261029_credential_ownership`、`20261031_change_secret_scope_columns`、`20261101_scoped_template_builtin_keys`）、1.21.0 的六條遷移（`20261102_db_account_rotation`、`20261102_host_account_inventory`、`20261102_asset_account_purpose`、`20261103_asset_account_executor_source`、`20261103_change_secret_execution_method` 與 `20261103_executor_login_checks`）、1.22.0 的一條遷移（`20261105_keystroke_records`）、1.24.0 的一條遷移（`20261113_api_tokens`）、1.26.0 的一條遷移（`20261118_api_token_role_level`）、1.27.0 的四條遷移（`20261120_notification_delivery_layer`、`20261121_notification_delivery_last_failed`、`20261121_notification_delivery_ended_at` 與 `20261121_targeted_notification`）、1.28.0 的兩條遷移（`20261201_webauthn` 與 `20261201_passkey_admin_alert_mark`）、1.29.0 的六條遷移（`20261221_system_alert_skipped_channels`、`20261222_executor_host_jobs`、`20261224_executor_host_source_mode`、`20261224_executor_host_item_account_origin`、`20261224_executor_host_item_provision_origin` 與 `20261224_executor_host_item_provision_ref`）、1.30.0 的兩條遷移（`20261225_executor_token_access` 與 `20261226_executor_bulk_operations`），以及 1.31.0 的一條遷移（`20261231_executor_host_item_debug_info`）。已套用它們的資料庫不能用管理腳本指回上一版；請還原升級前備份（見 §2.0 的「升到 1.18.0」、「升到 1.21.0」、「升到 1.22.0」、「升到 1.24.0」、「升到 1.26.0」、「升到 1.27.0」、「升到 1.28.0」、「升到 1.29.0」、「升到 1.30.0」與「升到 1.31.0」）。要回到 1.18.0 之前的版本，還須照該處說明更換 `JWT_SECRET` 並撤銷長效登入。

**增量 migration 的 `Down` 不作為生產回退手段**，這是本產品的一貫立場，不隨版本增減而改變：
`Down` 還原的是**結構**，不是資料。它刪掉的欄位與資料表裡有什麼，執行後就沒有第二個來源可補；
再次升級之後那些欄位會以空值重新出現，看起來像「回來了」，實際上是一份空的新結構。
規劃回退方案時，可以列入選項的只有**還原升級前的備份**。逐條的具體代價如下。

baseline 的 `Down` 一律回拒絕錯誤。它建的是**整個資料庫 schema**，執行它的 `Down` 等於
刪掉全部資料表，使用者、資產、授權與稽核證據一併消失，而不是還原到某個較舊的 schema 形狀，
故該路徑一律回錯，把退路指回還原備份。

**`20260824_audit_export_jobs` 的 `Down` 存在且會刪掉該表**（表內只有匯出工作的狀態，
產物與稽核證據都不在其中，故 `DB_SCHEMA.md` 稱它「可棄可逆」——那是說**刪表不會失去證據**，
不是說它能當回退手段）。它同樣**沒有生產入口**：`RollbackMigration` 全樹只有測試呼叫它，
而且刪表不會把任何資料還原成升級前的樣子。

**`20260825_evidence_offsite` 的 `Down` 是「資料追蹤不可逆」。** 它刪掉離機保管帳冊與設定世代表，
於是失去兩件事：「哪一份錄影的遠端副本在哪個儲存桶、哪個 key、上傳當下的雜湊是多少」，
以及「哪個物件要用哪一組憑證才取得回」。**遠端物件不會隨回退消失**（產品從不刪遠端），
所以回退之後那些物件就成了**孤兒**——東西還在，系統卻認不得它。

啟用過離機儲存的部署，**回退前務必先把帳冊清冊匯出，與備份集同處保管**：

```bash
docker compose exec -T postgres \
  pg_dump --data-only -t offsite_objects -U "${DB_USER:?}" -d "${DB_NAME:?}" \
  > "custodexa-offsite-ledger-$(date +%Y%m%d-%H%M).sql"
```

回退還有兩個要先知道的後果：

- **已被本機快取清除的錄影，在舊版上播不出來**：舊版沒有離機取回這條路徑，而本機檔案已經
  依保留設定清掉了。回退前先確認受影響的數量並知會相關人——在管理端「離機儲存」頁上，
  或以一句計數確認：

  ```bash
  docker compose exec -T postgres \
    psql -U "${DB_USER:?}" -d "${DB_NAME:?}" -tAc \
    "SELECT count(*) FROM offsite_objects WHERE state = 'local_purged'"
  ```

- **物件儲存不隨還原回捲**：還原資料庫不會讓遠端多出或少掉任何物件。遠端的清理本來就歸
  部署方的生命週期規則，回退不改變這一點。

**重新升級時的調和**（回退之後又要升上來）：先跑 `Up` 建回兩張表，**在啟動服務之前**把先前匯出的
清冊灌回去，帳冊與遠端物件的對應就整組接回來，**零重傳**。清冊遺失時分兩種：本機檔案還在的，
由回填掃描重新排入並**重傳同一個 key**（內容相同，覆寫無害）而接回；本機檔案已清除的則接不回來，
那些遠端物件就是孤兒——以稽核中的保管鏈事件與儲存桶內的物件清單對帳，不要試圖手動補帳冊列。

**`20260826_source_ip_forensics` 的 `Down` 只還原結構、不還原資料，僅供開發資料庫使用。**
它會刪掉整份帳號來源位址基準（`user_source_ips`）、刪掉每位使用者的允許來源網段
（`users.allowed_cidrs`），並刪除既有的 `new_source_ip` 告警列（不刪就加不回舊的 CHECK 約束）。
再次升級之後，那些清單是空的、基準是空的——**來源限制會靜默消失，全部位址重新被判為新**。
**`20260826_source_ip_forensics` 的生產回退手段是部署回舊版映像並還原升級前的備份**（§4.2），
不是執行這個 `Down`。

**`20260826_db_query_console` 的 `Down` 有損，僅供開發資料庫使用。** 它刪掉的兩類東西性質不同：

- **政策**：資產上的允許資料庫清單。刪了即靜默解除，再次升級之後全部資產回到「不限制」，
  而畫面上不會有任何訊號說明那份清單曾經存在。清單本身重建成本低，
  但**沒有人會知道要重建**——這是它比較危險的地方。
- **稽核證據**：指令稽核表上每一個查詢主控台執行單位的終態、原因碼、目標資料庫、
  列數、耗時與事件識別。刪了**沒有第二個來源可補**：轉錄錄影是自同一批事件派生的閱讀面，
  不是事實來源，而且它的內容也不足以還原這些欄位。語句原文本身留在原有欄位裡，
  但「這句到底生效了沒有」的答案會整批消失。

因此**回退前務必確認升級前的備份含 `session_commands` 全表**——完整的邏輯備份本來就含它
（§2.1 的備份程序即為完整備份），這裡要做的只是在還原前確認一次：

```bash
docker compose exec -T postgres \
  pg_restore --list < "<升級前的備份檔>" | grep 'TABLE DATA public session_commands'
```

**`20260826_db_query_console` 的生產回退手段同樣是部署回舊版映像並還原升級前的備份**（§4.2）。

**`20260903_security_policies_value_text` 的 `Down` 會把值欄位收窄回固定長度，僅供開發資料庫使用。**
存量值若已超過該長度，資料庫會直接報錯並使整個交易回滾。它的生產回退手段同樣是
部署回舊版映像並還原升級前的備份（§4.2）。

**`20260903_rotation_evidence_report` 的 `Down` 有損，僅供開發資料庫使用。** 它刪掉四樣東西：

- **報告排程的定義**（整張表）：名稱、時程、範圍、保留天數與語言，刪了沒有第二個來源可補。
- **帳號群組欄**：本版只剩過渡用途，僅 §2.5 的一次性轉換讀它；共用憑證標示現在來自憑證本身
  （見上方 `20260906_credential_library` 的 `Down`）。刪了即失去「哪些帳號是從其他帳號複製建號」
  的記錄，而且**不回溯補登**——那份關係只在建號當下記得下來。
- **改密計劃的天數覆蓋**：刪了即靜默解除，全部計劃回到沿用全域值，而畫面上不會有任何訊號
  說明那些覆蓋值曾經存在。
- **匯出工作單的種類欄**：刪了之後兩種產物混在同一個列表裡而無從分辨，下載授權的種類分支
  也一併失效。

**它的生產回退手段同樣是部署回舊版映像並還原升級前的備份**（§4.2）。
報告產物本身不必特別保全：它是可重新產出的派生物，事實都在資料庫裡，還原之後再產一份即可。

**`20260904_windows_local_account_rotation` 的 `Down` 有損，僅供開發資料庫使用。** 它刪掉資產表上的六個改密通道欄位，
也就是每台 Windows 主機的改密通道、WinRM 連線方式、埠、憑證驗證模式、上傳的 CA 憑證與改密用 SSH 埠。
再次升級之後這些欄位以空值重新出現，全部資產回到「未設定」而由協定推導：**rdp 資產從此不再改密，而畫面上不會有任何
訊號說明它曾經設過通道**。它的生產回退手段同樣是部署回舊版映像並還原升級前備份（§4.2）。

**`20260905_account_batch_rotation` 的 `Down` 有損，僅供開發資料庫使用。** 它刪掉批次表（每次批次的彙總計數與發起者，刪了就沒有第二份來源）以及改密記錄與候選憑證上的批次參照欄：之後再升級，每筆記錄與候選都回到「來自計劃」，而且**候選原本要歸入的共用憑證群組也一併消失**——還原後才驗證通過的憑證不會再被標為共用，即使同一組密碼仍在該批次的其他主機上生效。生產回退方式同樣是部署回舊版映像並還原升級前備份（§4.2）。升級後跑過的批次會隨備份還原而消失，它們在目標主機上設定的憑證不會；**若需要知道哪些主機共用同一組密碼，回滾前先把批次列表（帳號名、模式、逐台結果）匯出**。

**`20260906_credential_library` 的 `Down` 有損，僅供開發資料庫使用。** 它刪掉四張憑證表與資產
帳號上的兩欄。刪表即失去全部共用憑證關係與整份密文版本歷史；刪欄即失去「這台以哪筆憑證登入、
就位在哪一版」的答案，而那個答案沒有第二份來源。`Up` 做的存量轉換沒有反向。**生產的退路是部署
回舊版映像並還原升級前的備份**（§4.2），不是跑這個 `Down`。升級後建立的憑證與共用關係的更動會
隨備份還原而消失，**那些更動在目標主機上設定的秘密不會**；若需要知道當時哪些主機共用同一組秘密，
回退前先把憑證清單與其掛載匯出。

**`20260906_credential_library_contract` 的 `Down` 有損，僅供開發資料庫使用。** 它把卸下的四個
欄位以空殼加回來、重建群組索引，**不還原任何資料**：那四欄的內容在卸下的當下即已失去，
之後再升級它們會以空值回來。它的生產退路同樣是部署回舊版映像並還原升級前的備份（§4.2）。

**`20260908_role_state_checkpoint` 的 `Down` 有損，僅供開發資料庫使用。** 它刪掉那四個欄位，
一併失去全部檢查點上的角色指派快照；其後所有檢查點回到不涵蓋角色指派，日後再升級也要等到
下一次存證才重新有基準。它的生產退路同樣是部署回舊版映像並還原升級前的備份（§4.2）。

**`20260908_group_role_mapping` 的 `Down` 有損，其中一部分還原不回來，僅供開發資料庫使用。**
它帶走的三樣東西性質不同：

- **管理者輸入的映射規則沒有第二個來源。** 那是在外部群組映射頁逐條設定的，系統裡沒有別的地方
  存著它們。**任何退版之前先把它們匯出**，與備份集同保管：

  ```bash
  docker compose exec -T postgres \
    pg_dump --data-only -t group_role_mappings -U "${DB_USER:?}" -d "${DB_NAME:?}" \
    > "custodexa-group-role-mappings-$(date +%Y%m%d-%H%M).sql"
  ```

- **使用者與角色關聯上的來源欄被刪掉**，於是「哪些角色是管理者指派的、哪些只是外部群組給的」
  不再有記錄。全部角色列回到不分來源的舊語義，而**本地管理員計數會重新把管理員角色只來自
  群組映射的帳號計入**——那種帳號的管理員角色會在群組異動後的下一次登入消失。
- **映射事實也一併消失**，但那是可重建的：各帳號的下一次登入即重新認定。Down 卸除的是結構
  ——來源標記、映射事實與規則——角色列本身仍在。經由映射取得的角色在退版後保留為普通指派，
  不會自動失效；管理者要收回，須自行手動移除。

群組觀測快照三欄與目錄、提供者的設定欄只是回到「未設定」，不損失要緊的東西
——快照是診斷資料，下一次登入即重新寫入。它的生產退路同樣是部署回舊版映像並還原升級前的
備份（§4.2）。**升級後才建立的映射規則會隨備份還原而消失**，若有新增，退版前照上面的方式
先匯出，日後重新升級之後再設回去。

**`20260909_policy_groups` 的 `Down` 有損，其中一部分還原不回來，僅供開發資料庫使用。**
它把政策組的四張表整個刪掉。內建組的內容會在下一次啟動時由種子重新寫入；但
**機構自建的政策組、組內的自建條文、全部備註與人工確認記錄沒有第二個地方存著**，
回退即永久遺失。系統沒有專用的匯出端點，涵蓋它們的是升級前的備份——那是一份完整的
邏輯備份（§2.1），四張表都在其中。**回退到不含政策組的版本之前，先把自建的政策組與備註
匯出來**，與備份集同保管：

```bash
docker compose exec -T postgres \
  pg_dump --data-only -t policy_groups -t policy_clauses -t policy_clause_controls \
    -t policy_clause_annotations -U "${DB_USER:?}" -d "${DB_NAME:?}" \
    > "custodexa-policy-groups-$(date +%Y%m%d-%H%M).sql"
```

**升級後才建立的政策組與才寫的備註同樣會隨備份還原而消失**，理由與其他升級後才產生的
東西相同。它的生產退路同樣是部署回舊版映像並還原升級前的備份（§4.2）。

**`20260921_alert_rule_direction` 的 `Down` 有損，僅供開發資料庫使用。** 它刪掉方向欄與其約束。
規則列仍在，但哪幾條是輸出規則沒有第二個來源：日後再升級，該欄會以「輸入」回到每一條規則上，
兩條內建輸出規則也因名稱已存在而不會重新插入，於是這些規則改去比對鍵入的內容，而不是畫面輸出的內容。
它的生產退路同樣是部署回舊版映像並還原升級前的備份（§4.2）。

**`20260929_notification_channel_min_severity` 的 `Down` 有損。** 它刪掉推送門檻欄與其約束，
每個通道回到推送全部告警；已設定的門檻沒有第二個來源，日後再升級，該欄會以 `low` 回到每個通道上。
它的生產退路同樣是部署回舊版映像並還原升級前的備份（§4.2）。打算日後再升級的話，**先把各通道的門檻抄下來**。

**以下十條增量的 `Down` 拒絕執行並回傳錯誤**：
`20260921_agent_audit_actions`、`20260921_identity_agent_principal`、`20260921_principal_integrity`、
`20260921_access_request_items`、`20260921_access_request_item_decisions`、`20260921_agent_audit_ledger`、
`20260921_agent_breaker_alert`、`20260921_agent_visibility_exposures`、`20260921_agent_subject_rules` 與
`20260924_sensitive_reveal_alert`。它們承載的是證據（自動化操作者主體與其 token、工具呼叫帳本、
任務報告、探測事件、呈現記錄、存取申請項目與其決定、熔斷與調閱告警），刪除它們不列為退路。
它們的生產退路是部署回舊版映像並還原升級前的備份（§4.2）；在那之前，
照下方「Agent 稽核鏈：驗證與回退邊界」另存一份升級後的證據備份。

**`20260922_agent_session_token_name`、`20260923_agent_lateral_rule_pattern` 與
`20260924_agent_tool_call_args_retained` 的 `Down` 什麼都不做**：不動 schema，也不動資料。
token 名稱快照與加密存放的原始引數留在原處，橫向移動規則維持現行樣式，因為改回舊樣式等於把它
當初取代掉的誤判阻斷裝回去。它們的生產退路同樣是部署回舊版映像並還原升級前的備份（§4.2）。

**`20261115_user_group_name_live_unique` 的 `Down` 把舊索引裝回去，僅供開發庫使用。** 它沒有生產入口，
單獨執行也退不了版：服務下次啟動會把這條遷移再套用一次。資料表中有同一個名稱出現在多列（含已刪除的列）時，
舊索引建不起來；這時 `Down` 回傳錯誤並指出重複的名稱，索引、版本紀錄與資料列都維持原狀。
它的生產退路同樣是部署回舊版映像並還原升級前的備份（§4.2）。

**升級後才設定的登入告示，會隨備份還原而遺失**：那份文字是在升級之後寫進去的，
升級前的備份裡沒有它。**要退版就先到安全政策頁把告示的標題與內文抄存下來**
（純文字，抄到工單或交接文件即可），日後重新升級之後照抄回去。

**升級後才建立的報告排程與才設定的政策值，同樣會隨備份還原而遺失**，理由相同：
升級前的備份裡沒有它們。要退版就先把排程的名稱、時程、範圍、保留天數與語言，
以及新設的資產帳號憑證天數政策值抄存下來（抄到工單或交接文件即可），
日後重新升級之後照設回去。改密計劃上的天數覆蓋值一併抄下。

**升級後才設定的改密通道，同樣會隨備份還原而遺失**：每台 Windows 主機的通道、WinRM 連線方式、埠、憑證驗證模式與
改密用 SSH 埠抄到工單，上傳過的 CA 憑證另存一份 PEM，日後重新升級之後照設回去。

程式碼中另有一個內部的 `RollbackMigration` 函式。本版沒有給它任何生產可用的入口，
產品程式碼中也沒有呼叫者（唯一的呼叫者是測試）。

跨越 baseline 世代的資料庫連新版都啟動不了（§2.0、§2.6），該情境在動到資料之前就被擋住，
不會走到回退這一步。

**委託金鑰的部署（`KEK_PROVIDER=kms`）回退前還要多救回一樣東西：它的拓撲。** 自本版起，服務區域、保管處位址、Transit 金鑰名稱與角色識別存在資料庫的 `kek_topologies` 表，而**舊版不讀那張表**。還原升級前的備份也不會把它們放回 `.env`——備份還原的是資料庫，不是部署檔。所以回退之前：

- **自原始保管處或部署紀錄取得拓撲值，並填回 `.env`**，依該服務商所用者填 `KEK_KMS_REGION`、`KEK_KMS_KEY_ID`、`KEK_VAULT_ADDR`、`KEK_VAULT_ROLE_ID`。最省事的來源是回退前的金鑰管理頁，所以**趁新版還在跑的時候抄下來**；之後那一頁屬於主機上已經不存在的版本。若你一直沒把那幾行自 `.env` 移除（§2.0 就是要你別移除），它們本來就在，只需與頁面核對一次。
- **秘密在主機上無處可救**，因為它本來就不在任何檔案裡：Vault 的角色密鑰、AWS 的 access key 組、GCP 服務帳號金鑰的內容，都要向簽發它的人重新取得。舊版會自 `.env` 讀 `KEK_VAULT_SECRET_ID`，所以那一項也要填回去。
- **回退要以完整重啟並實際解封一次來驗證**，不是以「服務起得來」驗證。舊版在啟動時自 `.env` 建構保管處的用戶端，缺值或打錯的表現是「這套部署什麼都解不開」，而值正確的唯一證據是一次走完的解封，加上事後開啟一筆具憑證的資產。

### 4.2 實際的回退程序

**委託部署要在第 2 步之前先做完 §4.1 的 `.env` 工作。** 拓撲值必須在舊版啟動之前就在 `.env` 裡，因為那是它唯一會去找的地方。

**從 1.29.0 或更新版退回更早的版本時，先請使用者把 Shared 裡還需要的檔案存到別處，並確認已經存好。** 這要在步驟 1 之前做。停止服務會結束所有連線，平台接著就會嘗試刪除這些連線的檔案。

**從 1.29.0 或更新版退回時，先匯出備份之後在主機上做過哪些事的清單。** 這也要在步驟 1 之前做，因為還原會讓平台失去這些紀錄。指令見[還原或退回舊版之前：先保留紀錄](#還原或退回舊版之前先保留紀錄)。還原之後，照[還原資料庫備份之後](#還原資料庫備份之後)逐台核對清單上的主機。

1. 停止全部服務。**回退前先確認守衛版已停**：`docker compose ps` 沒有 backend 在跑，
   且 §2.3 步驟 5 的連線數查詢為 0。回退目標若是無守衛版，舊版不持鎖，新舊並存不會被攔下；
   這一步的證據只有這兩項。

   **從 1.29.0 或更新版退回更早的版本時，趁服務停止，清除 RDP 的 Shared 檔案。** 舊版不使用也不清理這個目錄。先列出內容，確認全部都可以刪除。判斷方式見[刪除 Shared 目錄的內容之前](./deployment-topology-limits.md#刪除-shared-目錄的內容之前)。使用預設位置時，在部署資料夾執行：

   ```bash
   sudo find "<DATA_PATH>/rdp-shared" -mindepth 1 -ls | less   # 只會讀取；把 <DATA_PATH> 換成 .env 的值
   ```

   列出的內容全部都可以刪除時，才執行：

   ```bash
   sudo find "<DATA_PATH>/rdp-shared" -mindepth 1 -delete
   ```

   無法確認時，不要執行第二個指令，只刪除已經確認的連線目錄。

   `RDP_SHARED_PATH` 指向其他目錄時，兩個指令都改用那個路徑。設為 `rdp-shared-memory` 時，磁碟上沒有東西要刪。
2. **部署回舊版本的映像／二進位**（先做這一步；還原的資料庫結構要配上對應的程式碼）。

   **自行建置者：把舊版映像掛回 `:latest`。** compose 參照的是 `custodexa/*:latest`，
   而 §2.2 的新版建置已經把這兩個 tag 覆蓋成新版產物——不做這一步，`up -d` 起來的
   會是**新版程式碼配舊版資料庫**，也就是 §2.6 fail-close 要擋的那種組合。
   用 §2.2 事先另存的 tag：

   ```bash
   for img in backend frontend; do
     docker tag "custodexa/${img}:pre-upgrade" "custodexa/${img}:latest"
   done
   docker image inspect custodexa/backend:latest --format '{{.Id}}'   # 與舊版映像 ID 相同才往下做
   ```

   §2.2 沒先存 tag、舊版映像也已經被覆蓋掉的話，回退前得先把舊版重建
   （以舊版原始碼樹重跑一次建置）；**沒有舊版映像就沒有回退**。
   以交付映像部署者：改為重新載入舊版映像檔並確認 compose 參照到它。

   guacd 這裡不必處理：舊版的 compose 檔指名的是舊版所用的 guacd 映像，升級並未把它從主機移除。
   回退到 1.12.x 以前的版本時，那是該版自行建置的 guacd 映像；若之後已被刪除，以舊版原始碼樹重跑一次建置。

   **直接 `up -d` 就會用剛掛回去的映像啟動。** compose 檔對自建的映像標了 `pull_policy: never`：
   compose 使用本機已有的同名映像，只有本機沒有時才從原始碼樹建置，所以即使在放著新版原始碼樹的目錄裡，
   掛回 `:latest` 的舊版映像也不會被重建蓋掉。若想在回退期間確保 compose 一律不建置，可在每一次 `up -d`
   加上 `--no-build`，包括步驟 4 還原程序裡的那兩次（`docker compose up -d --no-build postgres`，
   再 `docker compose up -d --no-build`）。
3. **從 1.4.0 回退到不含內建代理的舊版時，先用新版的 compose 檔停一次**
   （`docker compose -f docker-compose.yml down`）：舊版 compose 檔不認得 `tls-init`
   與 `tls-proxy`，用它 `down` 會把這兩個容器留著，繼續佔住對外的 http 與 https 埠。
   **`tls/` 目錄保留不要刪**——日後再升上來可沿用原 CA，不必向使用者端重新派發。
   對外入口回到舊版的埠，防火牆與 `PUBLIC_BASE_URL` 一併改回。
4. 依[備份與還原 §5](./backup-and-restore.md#5-還原程序)還原升級前的備份。
5. 執行[還原後的驗證清單](./backup-and-restore.md#6-還原後的驗證清單)全部十項
   （第 10 項只在啟用離機儲存時適用）。

### 4.3 回退的代價

**還原備份會遺失備份時點之後產生的全部資料**，包含該期間的會話紀錄、錄影與稽核紀錄。
若升級後系統已經對外服務了一段時間才決定回退，這段時間的稽核軌跡不會回來。

因此：

- 升級前備份的時點要**盡可能貼近停機時點**（§2.1 要求停機備份，正是為此）。
- 升級後的驗證（§2.7）要在恢復對外服務**之前**做完。發現問題的時間越早，回退代價越小。


## 輸出敏感資料偵測：射程與營運判準

偵測只掃 SSH、K8s 與資料庫主控台的解析後文字輸出；RDP/VNC 畫面、加密、壓縮或編碼內容（含 Base64）不在射程。終端控制序列不做渲染或剝除。編碼可繞過比對；命中表示輸出**可能含**敏感資料，未命中不表示不存在。本機制只告警，不阻斷或改變已送達的位元組。

輸出面規則的新增、停用與修改於**新會話**生效；進行中的會話沿用啟動時的規則集。升級、還原或接手後，核對規則方向、啟用狀態與協議，再建立新的文字會話驗證適用規則。安裝終態共有 16 條種子規則：原 12 條輸入規則、兩條 agent 輸入阻斷規則，加卡號與私鑰標頭兩條輸出規則。內建卡號 pattern 原樣時另做 Luhn 校驗；編輯 pattern 後視為一般正則，不再套用卡號校驗。

同（規則、會話）的命中於五秒窗內彙總，會話關閉時結算餘窗。告警列與轉發保留識別值、規則、次數與時間；command 為空，不存命中原文或位元組位移。reason_code 以 `o1:<base36 count>` 編碼次數；webhook 另提供 `possible_sensitive_output.count`。這些是「可能含」的訊號，不是全部輸出皆已掃描的證明。

有界佇列溢出會停用該場掃描，不中斷輸出。透過既有稽核查詢 action=`output_scan_disabled`、resource=`session` 與該會話的 resource_id；details 含 session_id 及 reason=`queue_overflow`，不含輸出原文。伺服端 log 不能代替這筆稽核列。該場後續輸出視為未掃描，依既有權限調閱證據，核對負載後建立新會話。掃描器失敗另留伺服端日誌；沒有告警不保證掃描成功。

共用遮罩原語回傳完整替換的文字與替換次數；**本版未接上任何產品回傳路徑**。遮罩不套用於錄影、指令紀錄或其他證據；原文繼續受既有留存、存取權限及備份／還原程序管理。


### 主體與憑證完整性涵蓋範圍

驗證頁分列角色指派、主體種類／擁有者與憑證狀態。升級後首次包含新項快照的封章前，新兩列為「尚未涵蓋」。偵測非即時：在驗證、封章及核發憑證前對帳；每項不符各開 `principal_state_integrity`／`principal_state_mismatch` 事件並通知，差集僅含識別值。發證不因不符或對帳錯誤中斷；錯誤記日誌並維持未知，不更動業務資料。服務層投影狀態列 actor 記 `system`，操作者由既有 HTTP 稽核列承擔。

回退為單向相容：新版可驗舊章，舊版無法完整驗證新快照鍵。不得刪鍵、重簽檢查點或還原舊的單機制失效唯一索引；回退必須使用升級前的一致備份並遵循還原程序。載荷版本沿用當時最新值（目前 v3）。


### Agent 稽核鏈：驗證與回退邊界

新檢查點採 v3 載荷，既有 v1／v2 依原編碼驗證。工具帳本鏈承諾列數、id 範圍與不可變的第一階段欄位（含擬送內容與記錄時刻）；結果由逐列 HMAC 證明，不進檢查點聚合。pending 表示「已記錄，是否送出與結果皆未知」，封章後仍可完成；持有 HMAC 鑰者可偽造結果，不能把鏈驗證通過說成鏈承諾結果。列級 HMAC 證明受鑰方曾認證該版本，不證明最新或執行真相；能直寫資料庫者可重播舊列。

種子終態為 16 條：原 12 條 input、2 條 output 與 2 條 agent/input/block。既有列主體預設 all，human／agent 規則取認證主體；不可判定仍比對 all。升級後核對兩條 agent 種子；插入採 ON CONFLICT (name) DO NOTHING，保留管理員編輯。文字規則只涵蓋列舉形態，寫檔或其他工具的等效操作仍須任務範圍與報告對照，不代表操作面已受完整控制。舊比對器忽略 subject，可能將 agent 規則套到人類，禁止將舊 binary 指向升級後資料庫。

回退前停止新工作，另保全一份升級後一致證據備份：資料庫、錄影、檢查點簽章及對應版本化 HMAC 鑰。保留含 pending 的帳本、各版報告、探測事件與 exposures；關單後補交不抹除關閉時缺報告事實。新熔斷告警 session_id 可為 NULL，舊讀取器不相容。Down 拒絕破壞性刪證據；停用讀寫不等於 schema 降版。依 §4.2 用舊映像還原升級前備份，升級後證據另以相容 v3 的讀取器驗證；不得刪欄、改快照、重簽鏈或捏造 pending 結果來通過舊版驗證。

exposures 自本次升級起累積，不回推歷史；升級前已獲知、其後未重新列舉或核准的識別字，直到取得 exposure 之前被拒都會記為 never_visible，可能誤觸熔斷；不限首個時間窗。管理員或 owner 可附原因解除，但不自動復活 token。通知只走既有 webhook／Slack 並帶 owner_id，沒有個人收件匣。command coverage 的 incomplete／degraded_count 與保留期分開呈現；零降級列省略兩欄，不代表原始指令從未遺漏。

## Agent MCP 營運程序

建立 agent 主體並指定有效的人類 owner。由 owner 或管理員建立具名稱及期限的 agent token，將僅顯示一次的明文保存於執行者的秘密儲存處。agent 僅有 user 角色，資產與帳號授權須明確限縮。在 agent 所在的機器安裝 stdio 客戶端 `custodexa-mcp`，取自 https://github.com/custodexa/custodexa-mcp：執行 `go install github.com/custodexa/custodexa-mcp@latest`，或下載 release 二進位並以同一 release 發布的 `checksums.txt` 驗證。以環境變數 `CUSTODEXA_AGENT_TOKEN` 提供給 `custodexa-mcp`，`CUSTODEXA_MCP_URL` 指向 HTTPS 的 `/api/v1/mcp`；該入口不接受人類 JWT 或 cookie。stdio 客戶端只轉送，所有判定及證據寫入均在服務端；不要把 token 放入命令參數或報告。

agent 送出的任務要不要等人核准，取決於每個被申請資產的存取政策段位：資產本身設了 `access_policy` 就以它為準，否則取全域 `access_policy_default`。落在 `approval` 段的項目會維持待審，直到範圍涵蓋該資產的審核者做出決定；落在 `open` 與 `reason` 段的項目在建單當下即核准，記為 `auto_approved: true` 並保存政策快照，沒有核准票。自動核准不會超出將要連線的主體所持有的常設帳號範圍：項目指名了範圍之外的帳號時，改為維持待審，由範圍涵蓋該資產的審核者決定。出廠預設下多數資產不在 `approval` 段，因此未調整政策的部署會看到 agent 任務全數自動核准。要讓 agent 任務等人決定，請把相關資產的 `access_policy` 設為 `approval`，或把全域 `access_policy_default` 設為 `approval`；`access_request_min_approvals` 再決定這類申請需要幾張核准票。這個選擇請在給 agent 第一份資產授權之前定案並寫進營運手冊：自動核准仍然全程留痕，但它不是人為控制點。

輪替時先發新具名 token、更新執行者秘密、建立新的 MCP 連線並確認可視資產，再撤銷舊 token。沒有原地換 token 秘密或從備份自動找回明文的能力。撤銷會關閉由舊 token 建立的會話；句柄不能轉給新 token 或新 MCP 連線。還原或備機接管後須新建 MCP 連線，按需要重新申請任務；記憶體句柄與 60 秒冪等快取不跨重啟保存。續作前先核對保留的 token 與任務狀態。

事件處置先撤銷或停用涉事 token，必要時停用 agent，再核對任務、工具帳本與 HTTP 請求稽核。探測熔斷會停用 token 並記錄事件；owner 或管理員須附理由解除。解除不會恢復已停用 token，之後須另發新 token。它的計數只涵蓋一類引用：資產確實存在、且從未對該 agent 曝光過。引用不存在或已刪除的資產 id 歸類為 retired，引用曾經曝光過的資產歸類為 revoked，兩者都會留事件列，但都不計入跳閘門檻。隨機列舉 id 因此多半只產生不計數的事件，不可把這道熔斷說成通用的掃描偵測；它擋的是對範圍外真實資產的反覆探取，更廣的列舉行為請另以告警規則與開單速率政策涵蓋。判斷一次拒絕引用有多少意義之前，先讀熔斷事件列的 `class` 欄。通知沿既有 webhook／Slack 並帶 `owner_id`，不是私人收件匣，也不證明已送達本人。可視 exposure 自 migration 後開始，無法還原先前可視歷史；把拒絕引用認定為濫用前須核對這條邊界。

Token 到期、綁定任務項到期與任務關閉，皆終止存量會話及進行中的工具，不等待當前命令完成。期限每 250ms 現讀取樣，取樣間隔不是完成 SLA。撤銷沿既有收線路徑（目標 ≤3 秒，超時留痕）。僅控制本系統建立的會話，不保證遠端背景程序停止或撤回已做的變更。在途請求取消會關閉其會話；兩次 POST 間無法即時察覺客戶端離開，沿五分鐘 idle lease 到期收束句柄，不得稱為即時離線偵測。

`completed` 只代表再次觀察到提示符，不保證命令已結束或成功；提示符可偽造，背景輸出可交錯。`timed_out` 表示結果未知，重試前先觀察後續輸出。同句柄冪等鍵在 60 秒內避免重複寫入；不帶鍵可能再次執行。`needs_input` 須自行呼叫 `send_keys` 復位，系統不會自動送中斷鍵。`read_screen` 是行緩衝而非虛擬螢幕。agent 回傳文字經遮罩，錄影與指令紀錄保留原文。遮罩是規則驅動、逐條列舉的，不是一套通用的敏感資料防護：套用的是「已啟用、`direction=output`、主體種類涵蓋 agent、協議相符」的告警規則，命中的片段以佔位字串取代。沒有任何啟用規則命中的內容會原樣回到 agent，而出廠規則只涵蓋兩類：卡號 pattern 與私鑰標頭 pattern。請把這份規則清單當成「本部署認定 agent 通道上什麼算敏感」的定義，對照授權資產上實際取得的資料逐項檢視，缺哪一類就補哪一條規則。遮罩不作用於人類終端、錄影與指令紀錄。

保全資料庫、錄影、檢查點與相應版本的完整性鑰匙。pending 帳本列只證明意圖已記錄，不證明送達或完成。無法歸屬任務／句柄的呼叫在工具帳本前拒絕，由該次 MCP HTTP 稽核列保存主體、工具、原因碼與時間。指令完整性 coverage 軸僅在調查工作台及批次匯出入口提供；指定單一 session 匯出沒有 coverage。零 degraded 列不證明沒有遺失指令。保留報告版本及任務關閉時刻，不替 pending 補造結果。

升級前暫停 agent 派工並保全證據；升級後驗證新 MCP 連線及 token 生命週期。
