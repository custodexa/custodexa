# Custodexa 環境變數範本（參考譯本）

<p align="center"><a href="../../.env.example">English</a> | <b>繁體中文</b> | <a href="../ja/env-example.md">日本語</a> | <a href="../README.md">其他語言 →</a></p>

> **本檔是參考譯本，不是可以拿來用的範本——請不要複製本檔。**
>
> 唯一實際被使用的範本是專案根目錄的 `.env.example`（英文）：`cp .env.example .env` 複製的是它，
> `scripts/quickstart.sh` 也只認它。實際設定請編輯由 `.env.example` 複製出來的 `.env`。
>
> 本檔逐節、逐鍵對照英文主檔，只為了讓看不懂英文的部署者讀懂每個變數的意思。
> 變數名、範本值與指令一律保留原文，方便左右對照。**若譯本與英文主檔有出入，以英文主檔為準。**

---

## 檔頭：範本總覽

這份英文檔案是唯一實際被使用的範本：`cp .env.example .env` 複製的就是它。
譯本的存在只是讓你能用另一種語言讀說明，而你複製與編輯的檔案永遠是英文主檔，絕不是譯本：

- 繁體中文：`docs/zh-TW/env-example.md`
- 日本語：`docs/ja/env-example.md`

### 安裝步驟（維運者與開發者相同）

1. `cp .env.example .env`
2. 編輯：更換掉每一個密鑰，然後依需要設定 `DB_SSLMODE` / `LDAP` / `DATA_PATH`
3. `bash scripts/quickstart.sh --up`

第 1 步可省略：`bash scripts/quickstart.sh --up` 會在 `.env` 不存在時建立它、為仍停留在範本值的那些密鑰生成新值，
並啟動整套服務；你已經自己填好的值不會被動到。請從腳本啟動，不要直接跑 `docker compose up -d`：
腳本會判斷你的 `.env` 要求堆疊包含哪些部分（見下面的「部署形態」）。

### 正式版堆疊與開發版堆疊

預設的 `docker-compose.yml` 就是正式版堆疊：nginx 供應編譯好的前端、後端是精簡二進位、
由一層 TLS 代理在 443 埠對外提供 https、沒有測試靶機。
只是要把 Custodexa 部署起來自己用？看到這裡就夠了。

**部署形態**：一份 compose 檔涵蓋所有形態，由本檔的兩個鍵決定：`EXTERNAL_DB_HOST`（資料庫）與
`TLS_MODE`（網頁入口）是僅有的開關，沒有任何 `COMPOSE_FILE` 行負責切換形態（下面的開發版堆疊是唯一例外）。
`quickstart.sh` 讀這兩個鍵、推導出 compose profiles，並把結果寫在本檔最末端的管理區（標記為
「managed by custodexa.sh」）。管理區屬於腳本：維持原樣，要改形態就改那兩個鍵。

開發者：把下面的 `COMPOSE_FILE` 取消註解，之後每一條 `docker compose` 指令
（包含 `exec ... go test`）不必加 `-f` 就會指向開發版堆疊——前後端熱重載、完整的 Go 工具鏈、
六個測試靶機（ssh、rdp、vnc、ldap、mysql、k3s）。顯式寫出的 `-f docker-compose.yml` 仍然會覆蓋它，
所以在開發機上依然驗證得了正式版。
同時也要設 `KEK_PROVIDER=env` 並給一把 `ENCRYPTION_KEY`：熱重載每次重建都會重啟行程，
用 `ui` 的話你每存一次檔就得解封一次。
開發版堆疊有自己的資料庫與入口：填了 `EXTERNAL_DB_HOST` 或設了 `TLS_MODE=external` 時，
`quickstart.sh` 會拒絕執行並說明原因，不會默默忽略。

```env
# COMPOSE_FILE=docker-compose.dev.yml
```

上面那一行必須保持註解狀態。部署者之所以拿到正式版堆疊，靠的就是複製這份範本；
這裡若留下一個有效值，等於默默把開發版堆疊（Vite 開發伺服器、不一樣的對外埠）交到他手上。
`COMPOSE_FILE` 是由 docker compose CLI 消費而不是後端，所以它不在 env 漂移守衛的鍵集合裡。

### 讀取方式與寫法上的注意事項

兩份 compose 檔都經由 `env_file` 讀取本範本，而 compose 用 `${DATA_PATH}` 決定持久化資料的落點。
要小心：`env_file` **不會**把行內註解從一個**空值**上剝除
（`SOME_KEY=  # note` 這一行得到的字面值是 `"# note"`），而這裡多數旋鈕的預設值都是空的
——所以每一段說明都獨立成行，沒有任何一行值後面帶著行內註解。

### 不歸這裡管的常數

拓撲與模式常數（`DB_HOST=postgres`、`GUACD_HOST=guacd`、`DB_DRIVER`、`GIN_MODE`、容器內路徑）
來自 compose 的 `environment:` 區塊，該區塊的優先序高於 `env_file`；在這裡設定它們不會有任何作用。
唯一會改動 `DB_HOST` 的形態是外接資料庫，它取的是本檔後面自己的鍵 `EXTERNAL_DB_HOST`，
不是這裡的某一行 `DB_HOST`。

`DB_DRIVER` 沒有出廠預設值，後端缺了它就拒絕啟動：兩份 compose 檔都會提供它，
但裸二進位或自建的部署形態（k8s manifest、systemd unit）必須自行在那邊提供。
PostgreSQL 是唯一支援的目標——sqlite 分支是給單元測試用的，而版本化的 migration 是 PostgreSQL SQL。

這是唯一的一份環境變數範本，而且 `backend/config/env_drift_test.go` 會在
「後端會消費的某個變數既沒有記載於此、也不是由 compose 提供」時讓建置失敗。

### 標記

- `[secret]`：上正式環境前必須更換。
- `[PCI x.y]`：這把鍵背後的 PCI DSS 條號。
  標記寫成「建議 N」時，N 是那條要求指名的值，而出貨預設值是另一個數字，你可以自行調高或調低；
  其餘的 `[PCI]` 鍵則是系統自行強制的要求，該鍵的說明會寫出要求未被滿足時系統拒絕做什麼。
- `[seed]`：首次啟動時寫入一次，之後改由政策頁管理。

---

## 資料落點（Data location）

### `DATA_PATH`

應用程式資料（稽核日誌、錄影、資料庫）的根目錄，會以 bind mount 掛進容器。
預設是專案內的 `./data`，開發時方便檢視；
正式環境請指向專屬的資料夾或磁碟，例如 `/opt/custodexa/data`。

```env
DATA_PATH=./data
```

### `RDP_SHARED_PATH`

RDP 共用磁碟（遠端桌面裡的 Shared）的檔案位置，存放進行中 RDP 連線的檔案。
每條連線有自己的目錄，平台會在連線結束時嘗試刪除；異常結束時檔案可能留下，稍後會再嘗試。
檔案在磁碟上是明文，不在備份指令的範圍內。

沒有設定時，放在主機的 `${DATA_PATH}/rdp-shared`。
設為絕對路徑可改用其他目錄或磁碟，建議用獨立且加密的分割區。
設為 `rdp-shared-memory`（照字面填寫）則改放主機記憶體。

絕對路徑必須是新建、只給這個用途的目錄，不能與其他資料或備份來源重疊。
後端會改變這個目錄的擁有者與權限，清空共用磁碟時也會刪除其中的全部內容。

```env
# RDP_SHARED_PATH=
```

### `RDP_SHARED_SIZE`

記憶體選項的容量上限，由所有連線共用。可以寫大小（例如 `8g`），或主機記憶體的百分比。沒有設定時為 50%。
檔案放在磁碟時不使用這個鍵。

磁碟區會維持建立時的大小。要改大小，請先請使用者把需要的檔案存到 Shared 以外的地方，並確認已經存好，
再停止服務、移除磁碟區，然後重新啟動。

```env
# RDP_SHARED_SIZE=
```

### `RDP_SHARED_MIN_FREE`

Shared 所在磁碟要保留的可用空間，例如 `5G` 或 `500M`。沒有設定時為 5G，設 `0` 關閉檢查。

低於這個值時，新的 RDP 連線沒有 Shared，並拒絕新的上傳；下載與進行中的上傳會繼續。
可用空間回到這個值的 1.2 倍時恢復上傳；連線時沒有 Shared 的人要重新連線。

記憶體選項不適用。這不是單一檔案的大小上限。

```env
# RDP_SHARED_MIN_FREE=
```

---

## 資料庫

本節是後端所連 PostgreSQL 的名稱與憑證。預設就是 compose 自帶的 postgres 服務，開發版與正式版皆同；
要改把 PostgreSQL 放在另一台伺服器，見後面的「自備資料庫的部署」一節，屆時這四個鍵描述的是那台伺服器上的資料庫與帳號。

### `DB_NAME`

```env
DB_NAME=custodexa
```

### `DB_USER`

```env
DB_USER=postgres
```

### `DB_PASSWORD`

`[secret]` 這是開發用預設值；正式環境請務必換成強密碼。

```env
DB_PASSWORD=postgres
```

### `DB_SSLMODE`

內建的 postgres 是透過同主機的隔離 bridge 網路連上的、不走 TLS，因此設為 `disable`。
若資料庫在外部、需要跨網路連線，則必須用 `require` 或 `verify-full`（PCI Req 4）。

```env
DB_SSLMODE=disable
```

---

## 密鑰（Secrets）

### `JWT_SECRET`

`[secret][PCI 2.2.2]` `JWT_SECRET` 是 HS256 認證的信任根，長度必須至少 32 bytes
（更短則拒絕啟動）。下面的值是出貨預設值：release（正式）建置在它未被更換前**拒絕啟動**
（fail-close，PCI 2.2.2），debug 建置則會接受它。
正式環境的值請用 CSPRNG 生成，例如 `openssl rand -base64 32`。

```env
JWT_SECRET=change-me-in-production-dev-secret
```

### KEK：信封加密的金鑰加密金鑰

KEK 保護資料庫裡每一個加密欄位：資產憑證、SFTP 密碼、TOTP 種子、通知密鑰。
出貨預設值是 `ui`。**在任何模式下，金鑰材料都沒有出廠預設值**，
所以每一套部署都需要一個明確的動作——跑 quickstart 腳本，或者自己生成並宣告材料。
選之前先了解每種模式在維運上的代價：

- **`ui`（出貨預設值）**：材料**只**存在於記憶體中——由瀏覽器在首次啟動的初始化頁面本地生成，
  之後每次都由管理員在解封頁面重新輸入，**永不寫入磁碟**。
  代價是：**每一次**行程重啟（當機、主機重開、容器重建）回來時都是已封存狀態，
  在有人重新把金鑰打進去以前一直處於停止服務的狀態。
  無人值守的部署應該改用 `env` 或 `kms`。

- **`env`**：設 `KEK_PROVIDER=env`，然後把下面的 `ENCRYPTION_KEY` 取消註解並填入生成好的值
  （只要宣告了 `env`，`bash scripts/quickstart.sh` 就會為你生成一次）。
  重啟不需要人介入，這也是熱重載開發之所以還能忍受的原因。
  代價是：材料以明文躺在伺服器磁碟上，所以任何能讀到這個檔案的人
  ——透過備份、快照、或一個設錯的權限位元——就握有你的根金鑰。

- **`kms`**：委託給雲端金鑰服務；見下方的設定項。

- **`hsm`**：硬體模組介面未實作，請勿選用這個值。

#### `KEK_PROVIDER`

`KEK_PROVIDER` **區分大小寫**，任何白名單以外的值（包含 `ENV`）都會拒絕啟動：不猜測、不回落。
把它**留空**代表「未設定」，而**不是** `ui`——空值在 `ENCRYPTION_KEY` 存在時會退回 `env` 模式，
在 `ENCRYPTION_KEY` 不存在時則拒絕啟動。
`ui` 是這份範本明確寫上的出貨值，並不是執行期的預設值。

```env
KEK_PROVIDER=ui
```

#### `ENCRYPTION_KEY`

`[secret][PCI 2.2.2]` KEK 材料：一把 **32 位元組（32-BYTE）**的金鑰。
「32 bytes」講的是金鑰長度，不是你打進去的字串長度，所以下面三種寫法都會被接受：

1. 恰好 32 個字元（`A-Z a-z 0-9`）
2. 64 個十六進位字元
3. 解碼後恰好是 32 位元組的 base64（標準或 URL-safe，有無 padding 皆可）

任何解不出 32 位元組的東西都會被拒絕；過短的材料**不會**被補齊。

下面這把金鑰是**刻意保持註解狀態**的。只有 `KEK_PROVIDER=env` 需要它——
在 `ui`（預設）與 `kms` 之下它**必須**維持註解狀態，
在那些模式下給它一個值屬於自相矛盾的組態，會拒絕啟動。
請用 CSPRNG 生成材料，不要自己發明一個字串：低熵的值一樣能通過長度檢查卻依然脆弱，
而從公開文件複製來的值會讓每一套部署共用同一把 KEK。下列任一皆可：

```sh
openssl rand -hex 32
openssl rand -base64 32
LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32
```

（每種可接受的形態各給一條指令；有一個守衛測試會實際跑過每一條，
檢查它的輸出永遠通得過驗證。）
KEK 材料鍵**只有一把**——沒有別名、沒有備援鍵——而且空字串並不會「停用」它：
空代表沒有材料，此時 `env` 模式就會拒絕啟動。
在 `ui` 之下，讓下面這個佔位鍵保持註解才是正確狀態。

要使用 `env` 模式，就把下一行取消註解，貼上你生成的值：

```env
# ENCRYPTION_KEY=
```

#### 委託模式的設定項（`KEK_PROVIDER=kms`）

啟動時會檢查三把 `KEK_KMS_*` 鍵是否齊備，缺少的會**逐項列出**；
而且每一把本地 KEK 材料鍵都必須維持未設定狀態，否則就是自相矛盾的組態，拒絕啟動。

`KEK_KMS_PROVIDER` 目前只支援 `aws`。
`KEK_KMS_KEY_ID` 接受別名、裸的 key id 或完整 ARN；
啟動時會透過 `DescribeKey` 把它正規化成 key ARN 之後才存起來，所以三種寫法是等價的。
憑證來自 AWS SDK 的預設鏈（IRSA、instance profile、`AWS_*` 變數、SSO）；
Custodexa 既不持有雲端憑證，也不提供 endpoint 覆寫。

Endpoint 覆寫在正式路徑上一律直接拒絕：`AWS_ENDPOINT_URL_KMS` 與 `AWS_ENDPOINT_URL`
是由 SDK 自己解析的，會把 `kms:Encrypt` 請求——那裡面帶著明文 DEK——送到該位址，
而且可能是走明文 HTTP。這兩個只要有一個被設了就 fail-close，
`~/.aws/config` 裡的 `endpoint_url` 也一樣。

`KEK_KMS_KEY_ID` 同時也宣告了這套部署信任哪一個 KMS 帳號：
交給換鑰精靈的重包目標（請求 body 裡的 `key_ref`）必須與這把金鑰位於**同一個 partition
與同一個 AWS 帳號**，否則會被拒絕。光是 region 相符並不夠。

需要的 IAM 動作：`kms:DescribeKey`、`kms:Encrypt`、`kms:Decrypt`；
若要從一把 KMS 金鑰換到另一把，還需要 `kms:ReEncryptFrom` 與 `kms:ReEncryptTo`
（是**兩個**動作，不是單一個 `kms:ReEncrypt`）。
除了 `DescribeKey` 之外，啟動時還會跑一次用完即丟的 Encrypt/Decrypt 往返，
所以權限不足或外部金鑰儲存（XKS）連不上，會在開機時就浮現，而不是等到第一次使用才爆。

多區域金鑰（MRK）可以當 KEK 使用，但這個版本把 primary 與 replica 視為**兩把不同的金鑰**
（存下來的 `kek_id` 含 region），所以切換到 replica 屬於換鑰，必須先經由精靈做一次重包。

從本地模式（`env` 或 `ui`）遷移到 `kms` 的順序：
在仍以本地模式運行時把下面三把鍵填好 → 在換鑰精靈中重包到目標 `key_ref`
→ 然後移除本地 KEK 材料鍵、設 `KEK_PROVIDER=kms` 並重啟。

```env
# KEK_KMS_PROVIDER=
# KEK_KMS_KEY_ID=
# KEK_KMS_REGION=
```

#### `KEK_HSM_*`

未使用，為完整性列出（`hsm` 模式）：

```env
# KEK_HSM_MODULE=
# KEK_HSM_TOKEN_LABEL=
# KEK_HSM_KEY_LABEL=
# KEK_HSM_PIN=
# KEK_HSM_PIN_FILE=
```

### `ADMIN_INITIAL_PASSWORD`

`[secret][PCI 8.3.6/2.2.2]` `ADMIN_INITIAL_PASSWORD` 是全新部署（空資料庫）時所建立的初始管理員帳號的密碼。
**已經不再有公開的預設值**，所以每一套會種入初始資料的部署——包含一個全新的開發資料庫——
都必須自己設定一個值。下面這個佔位值在拒絕清單（denylist）上：
只要值仍是該佔位值、短於 12 個字元、或含有空白字元或換行，
空資料庫的啟動在**任何模式**下都會被拒絕。

請使用高熵值（`openssl rand -base64 24`，並去掉結尾換行）。
它會在首次登入的強制改密時退場，所以進去之後就把這裡的值移除或輪替掉；
若對著一個非空的資料庫啟動而這個值仍然可用，系統會發出警告。
非空的既有資料庫則根本不需要這個值。

```env
ADMIN_INITIAL_PASSWORD=change-me-admin-initial-password-in-env
```

---

## 伺服器（Server）

註：`GIN_MODE` 由 compose 依環境固定（dev=debug、prod=release）。
它不是部署層的旋鈕，所以不列在這裡。

### `CORS_ALLOWED_ORIGINS`

`[PCI 7.3]` 以逗號分隔的允許清單，列出允許**從瀏覽器**呼叫本 API 的來源。
在 release 下，這份清單會照字面強制執行，其他來源的請求一律拒絕；
留空則收斂成只允許供應本站的那一個來源（same origin）。

```env
CORS_ALLOWED_ORIGINS=
```

### `METRICS_TOKEN`

維運指標端點 `/metrics` 的 Bearer token。
留空 = 不做認證，而留空是安全的預設值：`/metrics` 不在 `/api` 之下，
且正式環境的邊緣只代理 `/api` 與 `/ws`，所以外部無從觸及它。
但如果你為了從另一台主機抓取指標而在反向代理上開了一條通往 `/metrics` 的路由，
你就**必須**設定這個值——否則你等於公開了端點清單、各功能的使用量與錯誤率。

```env
METRICS_TOKEN=
```

---

## TLS 與對外埠

正式版堆疊自己終結 TLS：內建的反向代理提供 https，並把明文 http 導向它，
前端只能經由它連到。`docker compose up -d` 起來就是 https。

### `TLS_HTTPS_PORT`、`TLS_HTTP_PORT`

對外埠。https 發布在 443、http 在 80，也就是瀏覽器預設會用的埠，人家打的網址因此不必帶埠號。
主機上這兩個埠已經跑著別的服務時，這裡改成另一組——8443 與 8088 是常見的選擇——
網址就要跟著帶埠，像 `https://bastion.example.com:8443`。

```env
TLS_HTTPS_PORT=443
TLS_HTTP_PORT=80
```

### `DOCKER_SUBNET`

容器之間互相通訊用的位址範圍。之所以固定下來而不交給 Docker 決定，是因為 quickstart 會把它
寫進下面的 `TRUSTED_PROXIES`，內建代理靠這件事才會被認成代理而不是使用者端。
這個範圍與你主機上已有的路由衝突時就改掉它；compose 檔與 `TRUSTED_PROXIES` 都跟著這個鍵走。

```env
DOCKER_SUBNET=172.28.100.0/24
```

### `TLS_DOMAIN`

這套部署對外的主機名，例如 `bastion.example.com`。它會寫進憑證，也會展開進代理的設定，
所以設定檔不需要動手改。與本檔後面的 `PUBLIC_BASE_URL` 用同一個主機名。
內網 DNS 解析得到的名字就夠，不必是公開註冊的網域。留空等同 `localhost`。

```env
TLS_DOMAIN=
```

### `TLS_MODE`

伺服器憑證的來源。

- **`selfsigned`（預設）** — 首次啟動產生一組本地 CA 與伺服器憑證，留在 `tls/`。
  代理把 CA 憑證開在 `/custodexa-ca.crt`，把它派發到會連進來的機器
  （群組原則、MDM，或手動匯入）之後，瀏覽器就不再警告。派發之前瀏覽器會警告，
  外部識別提供者也會拒絕回呼。
- **`provided`** — 用你自己的 `tls/fullchain.pem` 與 `tls/privkey.pem`，
  公開 CA 或機構 CA 簽的都可以。缺檔時啟動會停下並指名缺哪一個。
- **`external`** — 你自己的負載平衡器或反向代理承載 https：內建代理讓開，
  前端發布明文 http 給你的 ingress 連（見下面的「自帶 ingress 的部署」）。

`tls/` 內已有的憑證一律沿用，不會被重新產生。要換就把檔案刪掉再啟動。

```env
TLS_MODE=selfsigned
```

### `TLS_IP_SAN`

要一併寫進憑證的 IP 位址，逗號分隔，讓別人用位址連也能通過驗證。
留空 = 只有主機名。

```env
TLS_IP_SAN=
```

### `TLS_NGINX_TEMPLATE`

指向你自己那份代理設定範本，供內建範本涵蓋不到的需求使用：
複製 `docker/reverse-proxy/nginx-tls.conf.template`、改你的副本、把這個值指過去。
留空 = 用內建的範本。

```env
# TLS_NGINX_TEMPLATE=
```

### 自帶 ingress 的部署

前面已經有負載平衡器或反向代理時，把上面的 `TLS_MODE` 設為 `external`，內建代理就會讓開，
改由前端發布明文 http 給你的 ingress 連。
下面的 `HTTP_PORT` 決定該形態下前端發布的埠。

TLS 由你的 ingress 終結，瀏覽器看到什麼因此也由它決定。轉發的 Host 標頭要帶上使用者實際
連的那個埠（不是 443 就要帶）：後端以 Origin 對 Host 判定同源請求，`Host` 少了埠，
已認證的請求就會被當成跨來源。另外把本檔後面的 `TRUSTED_PROXIES` 設成你的 ingress 位址，
請求才會算在使用者端而不是 ingress 頭上。

```env
# HTTP_PORT=80
```

### 自備資料庫的部署

把 PostgreSQL 放在這台主機以外的地方，不論是機構既有的資料庫伺服器、代管服務，還是你自己的第二台機器，
這台應用主機就不再是資料唯一所在：事先準備好、指向同一個資料庫的備援主機，可以在這台停機時接手。
只要填 `EXTERNAL_DB_HOST` 就行：內建的 postgres 不會啟動，後端改連向下面指定的伺服器；此時上面的
`DB_NAME` / `DB_USER` / `DB_PASSWORD` / `DB_SSLMODE` 描述的是那台伺服器上的資料庫與帳號
（跨網路請用 `require` 或 `verify-full`），內建資料庫的資料目錄不再使用。這個值只能是主機名或 IP 位址：
不含協定、埠、帳號或空白，也不能是指回這台主機或這套堆疊內某個服務的位址（腳本會拒絕並說明原因）。
埠另寫一行。資料庫與帳號要在首次啟動前建好；schema 由後端建立。執行 `scripts/quickstart.sh`
之前先自己填好 `DB_PASSWORD`：設了 `EXTERNAL_DB_HOST` 之後，腳本不會生成這個值，缺值時會停下來要求填入。
它可以與上面的 `TLS_MODE=external` 任意組合。留空就是使用內建資料庫。
內建資料庫已有資料時，填這個值不會搬動資料：腳本會拒絕，並指向 `docs/zh-TW/ops/backup-and-restore.md`
的「換到外接資料庫」一節，先把資料搬過去。
接手程序、備援主機事先要備妥的東西、接手保不住的東西，見 `docs/zh-TW/ops/standby-takeover.md`。

```env
# EXTERNAL_DB_HOST=
# EXTERNAL_DB_PORT=5432
```

---

## 瀏覽器會話（Browser sessions）

### `AUTH_REFRESH_COOKIE_SECURE`

`[seed]` 交給瀏覽器的會話刷新 cookie 是否帶上 `Secure` 屬性。
帶上之後，瀏覽器只會在 HTTPS 連線下保存與送出它。可接受的值是 `true` 與 `false`。
這裡填的值會在**首次啟動**時種進同名的安全政策；此後開關就在
系統設定 → 安全政策 →「連線與帳號」的**「登入狀態僅在 https 連線保存」**，
在那裡儲存後，下一次發放的 cookie 就採用新值，不需重啟。
政策一旦有值，再改本檔不會有任何效果。

留空 = 依 `PUBLIC_BASE_URL` 的協定決定種入的初值：https 位址種入開啟，
http 位址種入關閉，兩者都沒有則政策維持出廠預設的開啟。
TLS 若是在本系統前面一層終結，而 `PUBLIC_BASE_URL` 沒有寫上對外的 https 位址，
請把這個值設成 `true`；本系統以明文 http 對外時，請在首次啟動前設成 `false`。

政策開著而站台走明文 http，系統仍然可用，代價是瀏覽器會丟掉這個 cookie，
每個人隔約 15 分鐘（存取權杖的壽命）就要重新登入一次。這件事使用者看得到：
登入頁會說明現況，安全政策頁也會給管理員同一則提示，在那裡把政策關掉即刻解除。

本機開發用 `http://localhost` 會不會受影響，看瀏覽器：Chromium 與 Firefox 接受來自這個位址的
Secure cookie；Safari 一系的 WebKit 會丟棄，在那些瀏覽器上，政策關掉之前每隔 15 分鐘就會被登出一次，
拿 Safari 開發時把該政策關掉即可。

生效的值與它的來源，都會寫在啟動日誌裡。

```env
AUTH_REFRESH_COOKIE_SECURE=
```

---

## 功能旗標（Feature flags）

註：權限檢查**完全沒有旗標**，它在每一種模式下都無條件生效。

`FEATURE_AUDIT_LOG_ENABLED` 是這裡唯一的 release 安全底線：在 `GIN_MODE=release` 之下
把它設成 `false` 會被忽略，稽核被強制開回來，而被強制的鍵名會列在啟動日誌中
（全操作稽核是一條紅線，部署層不能把它關掉）。
下面另外四把旗標是一般開關——你設什麼就是什麼，在 release 模式下也一樣。

```env
FEATURE_AUDIT_LOG_ENABLED=true
FEATURE_ASYNC_AUDIT_ENABLED=true
FEATURE_AUDIT_FALLBACK_TO_FILE=true
FEATURE_ANOMALY_DETECTION_ENABLED=false
FEATURE_ALERTING_ENABLED=false
```

---

## OIDC 身分提供者整合

提供者本身（issuer、client id、secret、准入規則）是在管理介面中設定、儲存於資料庫；
這裡只有那三項必須由部署層決定的設定。

啟用 SSO 之前有兩個維運上的前提條件（全文見 `docs/zh-TW/QUICKSTART.md`）：

1. **至少保留一個本地管理員帳號。**
   解封（`KEK_PROVIDER=ui`）與初始管理員授權**只接受本地憑證**：
   它們發生在系統尚未完全啟動之前，所以沒有任何外部 IdP 能完成它們。
   如果所有管理員都外部化了，一套被封存的系統就再也沒有人能解封它。
   請給那個帳號一個強密碼並啟用 MFA。（已有一條不變式擋住「移除最後一個本地管理員」。）

2. **在 IdP 端停用一個使用者，並不會切斷正在進行中的協議會話。**
   這個版本沒有 back-channel logout，而一條已經建立的 SSH/RDP/VNC 會話不再碰觸憑證，
   所以它會一直存活到閒置逾時或最長會話時間為止；已簽發的 access token 則在到期前
   （15 分鐘）持續有效。IdP 端的停權只會擋下**下一次**登入。
   要立即切斷存取，請在本系統的管理介面中停用該帳號或整個提供者：
   兩者都會撤銷憑證、終止會話並中斷監看串流。

### `PUBLIC_BASE_URL`

對外的基底 URL，用來組出交給 IdP 的 `redirect_uri` 以及 callback 的返回位址。
它**不是**從請求的 `Host` 推導出來的：在多層反向代理後面，推導注定會出錯，
而錯誤的值會進到 `redirect_uri` 裡、把使用者送到錯誤的主機。
在它未設定期間，已啟用的提供者會被標記為不完整並從登入頁面隱藏（fail-close）。
正式環境必須是 https，例如 `https://bastion.example.com`。

```env
PUBLIC_BASE_URL=
```

### `OIDC_DEDICATED_ISSUERS`

專屬 issuer 宣告（逗號分隔）。
未知的 issuer 會被 fail-close 當成**共享**身分網域，這會強制它的准入規則必須帶有組織條件
（tenant id 或 hosted domain）；而 Okta、自架 IdP 之類並不會簽發這樣的 claim，
所以少了這項宣告，它們的自動佈建就無法設定。
在這裡宣告一個 issuer 意思是「這個 issuer 只服務我們這個組織」
——這是只有部署者才做得了的判斷，所以它不在管理介面中對管理員開放。
內建的共享清單（Google、Microsoft 多租戶端點等等）優先，且無法從這裡覆寫。
改動必須等到每一個副本都滾動重啟之後才生效。

範例：`OIDC_DEDICATED_ISSUERS=https://acme.okta.com,https://idp.internal.example`

```env
OIDC_DEDICATED_ISSUERS=
```

### `OIDC_ALLOWED_INTERNAL_HOSTS`

允許作為對外連線目的地的內部主機名稱（逗號分隔）。
連向 IdP 的對外請求預設拒絕解析到 loopback、link-local（含雲端 metadata 位址）或私有網段，
所以內部 IdP 必須明確列在這裡；**不存在**任何可以把位址檢查整個關掉的布林開關。
在 release 模式之外，列在這裡的主機名稱也可以走 http 連線，開發用的 IdP 靶機需要的正是這一點。

```env
OIDC_ALLOWED_INTERNAL_HOSTS=
```

---

## LDAP 認證（只是種子值，不是執行期設定）

下面從 `LDAP_ENABLED` 到 `LDAP_SKIP_TLS_VERIFY` 這幾把鍵只會寫入資料庫**一次**，
而且只在「首次啟動時發現資料表是空的、且 `LDAP_ENABLED=true`」的情況下才寫入。
在那之後，管理介面的「身分與權限 -> 身分來源」頁面是唯一的事實來源，
編輯這個檔案不會有任何作用（系統會記下一個評估標記，所以把那些資料列刪掉也不會讓它重新種入）。
本節最後一把鍵 `LDAP_ALLOWED_LOOPBACK_ENDPOINTS` 不屬於這一組：
它是執行期的對外連線政策，會持續從這個檔案讀取。

在降版到舊版本之前，請把目前管理介面上的設定抄回這個檔案，**含 bind 密碼**；見 `docs/zh-TW/QUICKSTART.md`。

預設為停用。要在開發環境測試 LDAP，把 `LDAP_ENABLED=true`——
下面的值對應的正是內建的 `ldap-test` 服務。
正式環境請把 `LDAP_URL` 指向真正的目錄伺服器，並填入相對應的 DN 與密碼。

### `LDAP_ENABLED`

```env
LDAP_ENABLED=false
```

### `LDAP_URL`

內建的開發測試服務；正式環境請用真正的伺服器（`ldap://` 或 `ldaps://`）。

```env
LDAP_URL=ldap://ldap-test:1389
```

### `LDAP_BIND_DN`

```env
LDAP_BIND_DN=cn=admin,dc=example,dc=org
```

### `LDAP_BIND_PASSWORD`

`[secret]` 開發測試用的值；正式環境請更換。

```env
LDAP_BIND_PASSWORD=adminpass
```

### `LDAP_BASE_DN`

搜尋的基準 DN；這裡的值對應的是內建的開發用測試服務。

```env
LDAP_BASE_DN=ou=users,dc=example,dc=org
```

### `LDAP_USER_FILTER`

使用者搜尋過濾條件；這裡的值對應的是內建的開發用測試服務。

```env
LDAP_USER_FILTER=(uid=%s)
```

### `LDAP_ATTR_EMAIL`

承載電子郵件位址的屬性；這裡的值對應的是內建的開發用測試服務。

```env
LDAP_ATTR_EMAIL=mail
```

### `LDAP_ATTR_FULLNAME`

承載姓名的屬性；這裡的值對應的是內建的開發用測試服務。

```env
LDAP_ATTR_FULLNAME=cn
```

### `LDAP_SKIP_TLS_VERIFY`

僅供自簽測試憑證使用；正式環境永遠是 `false`。

```env
LDAP_SKIP_TLS_VERIFY=false
```

### `LDAP_ALLOWED_LOOPBACK_ENDPOINTS`

允許作為對外連線目的地的 loopback 端點（逗號分隔，`host:port` 精確比對，不支援萬用字元）。
LDAP 撥號預設拒絕 loopback、link-local（含雲端 metadata 位址）、unspecified 與 multicast 位址，
但**私有網段是允許的**，因為目錄伺服器通常就位於內部網路；
**不存在**任何可以把位址檢查整個關掉的布林開關。
當目錄伺服器跑在同一台主機上時，把端點列在這裡，例如 `127.0.0.1:1389`。

```env
LDAP_ALLOWED_LOOPBACK_ENDPOINTS=
```

---

## 離機證據儲存（只是初次設定）

**本節僅供初次設定**：下面這些鍵會在首次啟動時寫入資料庫，其後的變更請於管理介面的
「系統設定 -> 離機儲存」頁面進行，改動這個檔案不再生效
（系統會記下一個評估標記，所以把設定資料列清空也不會讓它重新種入；
該標記存在資料庫裡，會隨備份一起還原）。

預設為關閉：把你所用 provider 的 bucket 鍵留空，系統的行為就完全不變。
填了之後，Custodexa 會在會話結束後把每一份錄影與證據包的副本上傳到你的物件儲存，
並在本機副本不在時由那裡讀回。

**打開這個功能等於選擇了以下這些**：

- 物件在儲存端是**明文**，除非你的 bucket 自己做了靜態加密。
  證據包裡含解密後的剪貼簿內容；本機的取回暫存區同樣是明文。
- 遠端副本的保留期、版本歷史與防刪由**你在 bucket 上設定**。
  Custodexa 只上傳、記下上傳當下的 SHA-256、取回時驗證；
  它不送保留標頭，也永遠不刪遠端物件。建議參數見 `docs/zh-TW/ops/`。
- 重試就是以同一個 key 重傳。遠端物件若被別的東西覆寫，取回會因為雜湊對不上而拒絕交付
  ——**防護就到這裡為止**；能不能救回原來那一份，取決於你在 bucket 上開的版本化設定。
- 之後要換 provider、端點或 bucket 屬於世代變更，在管理介面上確認；
  先前的物件仍可經其所屬世代讀回。

### `OFFSITE_PROVIDER`

要用哪一個 driver：`s3`（AWS S3、MinIO 與其他 S3 相容端點）或 `gcs`
（Google Cloud Storage，走原生 API——**不需要 HMAC key**）。留空＝`s3`。

```env
OFFSITE_PROVIDER=
```

### `OFFSITE_S3_BUCKET`

s3 driver 的 bucket 名稱。留空＝s3 driver 這一側的離機儲存維持關閉。

```env
OFFSITE_S3_BUCKET=
```

### `OFFSITE_S3_ENDPOINT`

MinIO 或其他 S3 相容服務的自訂端點，例如 `https://minio.example.com`。
留空＝該 region 的 AWS 端點。這裡不接受帳密、query 與 fragment。

```env
OFFSITE_S3_ENDPOINT=
```

### `OFFSITE_S3_REGION`

```env
OFFSITE_S3_REGION=
```

### `OFFSITE_S3_PREFIX`

bucket 內的 key 前綴；留空＝無前綴。

```env
OFFSITE_S3_PREFIX=
```

### `OFFSITE_S3_PATH_STYLE`

MinIO 與多數 S3 相容服務要填 `true`；留空＝`false`。

```env
OFFSITE_S3_PATH_STYLE=
```

### `OFFSITE_S3_ACCESS_KEY_ID`

`[secret]` 兩個鍵都留空＝改用 SDK 的預設憑證鏈（執行個體角色之類）。
**要填就兩個都填**——只填一半會讓 seed 拒絕寫入。

```env
OFFSITE_S3_ACCESS_KEY_ID=
```

### `OFFSITE_S3_SECRET_ACCESS_KEY`

`[secret]`

```env
OFFSITE_S3_SECRET_ACCESS_KEY=
```

### `OFFSITE_GCS_BUCKET`

gcs driver 的 bucket 名稱。留空＝gcs driver 這一側的離機儲存維持關閉。

```env
OFFSITE_GCS_BUCKET=
```

### `OFFSITE_GCS_PREFIX`

bucket 內的 key 前綴；留空＝無前綴。

```env
OFFSITE_GCS_PREFIX=
```

### `OFFSITE_GCS_CREDENTIALS_FILE`

`[secret]` service account JSON 檔的路徑，需在容器內讀得到。留空＝用 application default credentials。
該檔在 seed 當下讀一次、內容加密後入庫；**刻意不去讀全域的 `GOOGLE_APPLICATION_CREDENTIALS`**。

```env
OFFSITE_GCS_CREDENTIALS_FILE=
```

### `OFFSITE_GCS_ENDPOINT`

模擬器或私有連接點的自訂端點；留空＝正式的 Google Cloud Storage。

```env
OFFSITE_GCS_ENDPOINT=
```

---

## 會話逾時（單位：分鐘）

`[seed]` 首次啟動時種入；之後改由安全政策頁面管理。

### `SSH_IDLE_TIMEOUT_MINUTES`

`[PCI 8.2.8 建議 15]`；`0` = 停用。

```env
SSH_IDLE_TIMEOUT_MINUTES=30
```

### `SSH_MAX_SESSION_MINUTES`

`0` = 無上限。

```env
SSH_MAX_SESSION_MINUTES=0
```

---

## 稽核、錄影與維運上限

### `RECORDING_RETENTION_DAYS`

`[PCI 10.5.1 建議 365][seed]` 留空 = 政策預設值 90。

```env
RECORDING_RETENTION_DAYS=
```

### `AUDIT_CHECKPOINT_INTERVAL_SECONDS`

`[seed]` 檢查點封章間隔，單位為秒；留空 = 3600，最大 86400（24 小時）。
零、無效值、或超出範圍的值都會**退回預設值**。
首次啟動之後，「系統設定 -> 安全政策」才是權威來源，這裡只是初始值
（政策頁面一旦被使用過，env 就不再參與）。

```env
AUDIT_CHECKPOINT_INTERVAL_SECONDS=
```

### `AUDIT_CHECKPOINT_ROW_THRESHOLD`

`[seed]` 檢查點封章的資料列門檻；留空、無效或超出範圍 = 10000，最大 1000000。
門檻與間隔**哪一個先到就觸發檢查點**。

```env
AUDIT_CHECKPOINT_ROW_THRESHOLD=
```

### `KEY_ROTATION_MAX_PER_RUN`

`[seed]` 每一次換鑰執行的最大重新加密筆數；留空或無效 = 100000。

```env
KEY_ROTATION_MAX_PER_RUN=
```

### `RETENTION_MAX_PER_RUN`

`[seed]` 每一次保留期清理執行的最大刪除筆數；留空或無效 = 100000。

```env
RETENTION_MAX_PER_RUN=
```

### `K8S_LIST_TIMEOUT_SECONDS`

`[seed]` Kubernetes list 的逾時秒數；留空或無效 = 10。

```env
K8S_LIST_TIMEOUT_SECONDS=
```

---

## 封存狀態機與解封端點（在 `KEK_PROVIDER=ui` 時生效）

這裡每一把鍵都可以留空，留空即套用內建的安全預設值。
KEK 材料只會經由解封 API 進入記憶體，所以整個這一節都是速率、來源與監聽面的旋鈕，
**不承載任何金鑰材料**。

封存期日誌寫在稽核日誌目錄底下：兩份 compose 檔都在容器內設
`AUDIT_LOG_PATH=/var/log/custodexa/audit`，並把它從主機上的 `${DATA_PATH}/audit` bind mount 進去，
所以要找日誌就去主機的那個資料夾。它的落點沒有獨立的鍵。

### 四個 `*_SECONDS` 旋鈕共用的解析規則

下面四個 `*_SECONDS` 旋鈕共用同一條解析規則：
**留空或非數字文字**會退回該鍵上所標示的預設值，
但一個落在 1..86400 之外的**數字**——零、負值或過大的值——
會**拒絕啟動**而不是被夾取（clamp），
因為一個默默忽略掉你設定值的速率限制，比完全沒有速率限制更糟。
同樣地，當封頂低於其基準時也會拒絕啟動。

### `SEAL_UNSEAL_BACKOFF_BASE_SECONDS`

per-source（依來源）退避基準，單位為秒；留空或非數字 = 2。

```env
SEAL_UNSEAL_BACKOFF_BASE_SECONDS=
```

### `SEAL_UNSEAL_BACKOFF_MAX_SECONDS`

per-source 退避封頂，單位為秒；留空或非數字 = 300。
退避的成長需要一個封頂，好讓「等一下就能再試一次」這件事在任何攻擊強度下都成立。

```env
SEAL_UNSEAL_BACKOFF_MAX_SECONDS=
```

### `SEAL_UNSEAL_COOLDOWN_THRESHOLD`

帶著錯誤金鑰的解封嘗試連續累積到這個次數，就會啟動全域冷卻。
這個計數跨所有來源一起累加，而第一次成功解封就會把它歸零。

它算的是**次數**而不是時間長度，跟上面那些 `*_SECONDS` 旋鈕沒有可比性。
取值請設得明顯高於一個管理員可能連續打錯的次數：
這樣打錯金鑰只會讓那個人自己等一段 per-source 退避，
而不是把端點推進冷卻、連帶把其他所有人一起卡住。

留空 = 20。**與上面那四個 `*_SECONDS` 旋鈕不同**：任何其他不是 1..1048576 範圍內整數的值
——**包含非數字文字**——都會**拒絕啟動**，而不是退回預設值。

```env
SEAL_UNSEAL_COOLDOWN_THRESHOLD=
```

### `SEAL_UNSEAL_COOLDOWN_SECONDS`

全域冷卻基準，單位為秒；留空或非數字 = 60。
冷卻一定會自己到期；要從冷卻中恢復，**永遠不需要**重啟行程。

```env
SEAL_UNSEAL_COOLDOWN_SECONDS=
```

### `SEAL_UNSEAL_COOLDOWN_MAX_SECONDS`

全域冷卻封頂，單位為秒；留空或非數字 = 900。

```env
SEAL_UNSEAL_COOLDOWN_MAX_SECONDS=
```

### `TRUSTED_PROXIES`

可信代理清單（IP 或 CIDR，逗號分隔）。
這把鍵的作用範圍超出解封端點：它決定每一筆請求的客戶端 IP 要歸屬給誰，
因此也決定了稽核日誌裡記下的位址，以及登入限速用來計數的那把鍵。
只要 Custodexa 跑在反向代理後面就要設定它，不論你選的是哪一種 `KEK_PROVIDER`。
在它未設定期間，per-IP 退避會降級為全域退避：
沒有一個約定好的代理鏈，限速鍵就可能被轉送標頭污染，
而一道可被繞過的防線比一道笨拙的防線更糟。
預設形態下這套堆疊自帶代理，quickstart 會把上面 `DOCKER_SUBNET` 指定的 Docker 子網填進來。
自己跑 ingress 時（`TLS_MODE=external`），改填你自己的 ingress 位址。

```env
TRUSTED_PROXIES=
```

### `SEAL_UNSEAL_BIND_ADDR`

解封端點的獨立監聽位址，例如 `127.0.0.1:8081`；留空 = 與主服務共用監聽。

```env
SEAL_UNSEAL_BIND_ADDR=
```

### `SEAL_UNSEAL_ALLOWED_CIDRS`

允許連到解封端點的來源網段（CIDR 或裸 IP，逗號分隔）；留空 = 不限制。
請把它與你的管理網路搭配使用：在一個不做認證的端點上，
沒有任何速率限制手段能保證管理員自己進得來。

```env
SEAL_UNSEAL_ALLOWED_CIDRS=
```

---

## 管理區（由 `scripts/quickstart.sh` 寫入）

執行過一次腳本之後，本檔最末端會有一段夾在下面兩行之間的區塊：

```env
# >>> managed by custodexa.sh: derived from EXTERNAL_DB_HOST and TLS_MODE; do not edit
# <<< managed by custodexa.sh
```

區塊內有一行 `COMPOSE_PROFILES`：`EXTERNAL_DB_HOST` 與 `TLS_MODE` 要求堆疊包含的部分。
它不屬於本範本，本範本的任何設定也不需要它。docker compose 會讀它，所以在這個資料夾裡直接跑
`docker compose stop` 或 `docker compose ps`，涵蓋的就是 `quickstart.sh` 啟動的那些服務。
不要手動編輯；要改形態就改 `EXTERNAL_DB_HOST` 或 `TLS_MODE`，再執行一次 `bash scripts/quickstart.sh --up`。
舊版 `.env` 若仍有列出兩個舊疊加檔的 `COMPOSE_FILE` 行，腳本下次執行時會翻譯它，並印出每一項改動。
