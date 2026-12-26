# 快速開始指南

[English](../QUICKSTART.md) | **繁體中文** | [日本語](../ja/QUICKSTART.md) | [其他語言 →](../README.md)

> 相關文件：API 參考見 [API_SPEC.md](../API_SPEC.md)、資料庫參考見 [DB_SCHEMA.md](../DB_SCHEMA.md)、專案總覽見 [README.md](README.md)（英文版在[repo 根目錄](../../README.md)）、貢獻與開發流程見 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 前置需求

不支援把平台安裝在 CentOS 7。管理腳本需要 Bash 4.4 以上，可用 `bash --version` 查詢。CentOS 7 仍可作為被平台管理的主機。

- Docker 20.10+
- Docker Compose 2.0+
- Git（只有從原始碼執行才需要）
- 磁碟：至少 40 GB 可用空間，其中 Docker 資料目錄約需 10 GB（現行版與前一版的映像，加上升級所需的餘裕）。錄影與備份另外計算，增長估算見[容量與儲存規劃](#6-容量與儲存規劃)。升級到 1.23.0 時還會轉換內建資料庫，需要額外約資料庫大小兩倍再加 2 GiB 的可用空間（[升級 SOP](ops/upgrade-sop.md#把內建資料庫轉換到-postgresql-18)）。

驗證安裝：
```bash
docker --version
docker compose version
```

安裝包與 `custodexa.sh` 是受支援的 Linux 安裝、備份與升級路徑。下方原始碼樹的指令僅供開發者及 macOS／Windows 試用，不能管理或升級安裝包部署。

部署有兩條路徑，跑起來的服務相同：

- **安裝包**（Linux 伺服器的主要路徑）：從發行頁下載，解開前先驗證，再由安裝包內的管理腳本
  `custodexa.sh` 安裝與維運。見[用安裝包安裝](#用安裝包安裝)。
- **從原始碼執行**：`git clone` 後用 `scripts/quickstart.sh` 或直接 `docker compose`。
  適合在 macOS、Windows（WSL）上評估，以及參與開發。見[原始碼樹啟動步驟](#原始碼樹的開發與試用啟動步驟)。

## 用安裝包安裝

管理腳本只支援 Linux（x86_64 或 aarch64），一台主機放一套部署。請以 root（`sudo`）執行，
或以 `docker` 群組內、可寫入部署目錄的帳號執行。

從 1.14.0 起，發行附件提供固定檔名的下載引導腳本。在 Linux 主機執行：

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash
```

腳本下載最新版安裝包與 `SHA256SUMS`，解壓前核對安裝包 SHA-256，放入 `/opt/custodexa`，
然後開啟 `custodexa.sh` 選單。要改用其他部署目錄時，加上 `--dir`：

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash -s -- --dir /srv/custodexa
```

不帶 `--version` 時安裝最新版。要安裝指定版本，在 `--` 後面加上 `--version <版本>`。

若要先檢視腳本，可先下載再執行同一檔案：

```bash
curl -fsSLO https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh
sudo bash get-custodexa.sh
```

在 Bash 或 Zsh 終端機先執行 `set -o pipefail`，首次下載失敗時整段管線才會回報非零結束碼。
若使用兩行下載後執行的寫法，請確認第一行成功後再執行第二行。將 `CX_GET_RELEASE_BASE`
設成其他發行端點，表示同時信任該端點提供的安裝包與 `SHA256SUMS`；兩者雜湊相符本身
不證明發行者身分。請使用你信任的端點。

沒有互動終端機時，請在 `--` 後帶入 `install --yes` 等子命令。若目錄已有部署，
腳本不覆寫檔案，會交給現有的 `custodexa.sh`。引導腳本只核對 SHA-256；安裝包簽章仍須依下文手動驗證，
映像簽章由管理腳本處理。

### 1. 下載

每個發行頁都有以下檔案：

| 檔案 | 內容 |
|---|---|
| `custodexa-<版本>.tar.gz` | 安裝包：管理腳本、compose 檔與該版原始碼 |
| `get-custodexa.sh` | 固定檔名的下載引導腳本，從 1.14.0 起提供 |
| `SHA256SUMS` | 本表每個檔案的校驗和 |
| `SHA256SUMS.sigstore.json` | `SHA256SUMS` 的簽章，由本 repo 的發行工作流程簽署 |
| `MANIFEST.json` | 發行清單：安裝包要安裝的映像摘要（安裝包內也有同一份） |
| `custodexa-images-<版本>-amd64.tar`、`custodexa-images-<版本>-arm64.tar` | 單一架構的全部映像，給連不到映像倉庫的主機 |

把安裝包、`SHA256SUMS`、`SHA256SUMS.sigstore.json` 下載到同一個目錄。映像離線包只有離線時
才需要（見[連不到映像倉庫的主機](#連不到映像倉庫的主機)）。下列指令的第一行從發行版的
`MANIFEST.json` 讀出最新版本；要改用其他版本，直接自行設定，例如 `VERSION=X.Y.Z`。
後續步驟請在同一個 shell 執行，`VERSION` 才會沿用：

```bash
VERSION=$(curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/MANIFEST.json | sed -n 's/.*"version": *"\([0-9][0-9.]*\)".*/\1/p')
base=https://github.com/custodexa/custodexa/releases/download/v${VERSION}
curl -fsSL -O "$base/custodexa-${VERSION}.tar.gz" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json"
```

### 2. 解開前先驗證

腳本會驗證它之後取得的每樣東西，但無法替自己擔保：被竄改的安裝包，帶的也是被竄改的腳本。
所以要在解開前先驗安裝包：

```bash
sha256sum --ignore-missing -c SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/custodexa/custodexa/.github/workflows/release-images.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
```

第一個指令要對每個下載的檔案都印出 `OK`。校驗和不符時，檔案可能下載不完整或損壞，請重新下載後再解開。
第二個指令無法執行或簽章不符時，這份安裝包的來源未經證實。這是解包前的人工檢查；`install` 不讀取這項結果，
也不驗證安裝包本身的簽章。`install` 會另行核對映像摘要，並在可行時驗證映像簽章與建置出處。
也可把相同的兩個檔案拿到有 `cosign` 的電腦上執行第二個指令，執行前在那台電腦設定相同的 `VERSION`。

### 3. 解開並安裝

```bash
sudo tar -xzf "custodexa-${VERSION}.tar.gz" -C /opt
sudo /opt/custodexa/custodexa.sh install
```

也可以直接執行 `sudo /opt/custodexa/custodexa.sh`（不帶子命令），用選單操作。
`sudo` 常會重設系統語系，畫面就會是英文；在這些指令（含選單）加上 `--lang zh-TW` 即為繁體中文，
`--lang ja` 為日文。

安裝包解開後是一個 `custodexa/` 目錄，就是部署目錄。它的路徑只能含英文字母、數字與
`. _ / -`。`install` 分七步，每步一行：

1. **檢查這台主機**：Linux、連得到 Docker 與 Compose、支援的架構、有 `openssl`、沒有既有部署、
   HTTPS 與 HTTP 埠沒被占用、磁碟空間足夠、部署目錄可寫入。檢查不通過時會說出原因，此時還沒有寫入任何檔案。
2. **產生 `.env`**（以安裝包內的範本為底）：產生登入簽章金鑰、資料庫密碼與初始管理者密碼
   （`KEK_PROVIDER=env` 時另產生加密金鑰）；已設定的值一律不動。`.env` 只有擁有者可讀。
3. **取得程式映像**，依序嘗試這台主機、離線包、GitHub Container Registry、Docker Hub、用原始碼建置。
   發行映像須與發行清單摘要相符；本機建置映像則須核對安裝包原始碼並記錄 image ID。這台主機有 `cosign` 與 `gh`、且連得到簽章服務時，另驗本專案
   自家映像的發行者簽章與建置出處。無法驗證或驗證不符時，腳本會顯示警告、記錄結果、印出帶完整摘要的驗證指令，然後繼續。
4. **準備錄影目錄**（擁有者 `1000`、群組 `0`、權限 `2770`）。
5. **啟動服務**，並確認每個執行中的容器跑的就是第 3 步核對過的映像。
6. **等待後端回報就緒**且版本為這一版，最多 180 秒。逾時的話服務維持啟動，腳本會印出查看後端紀錄的指令。
7. **記下這個部署**，並印出網址、`admin` 帳號、初始密碼，以及依 `.env` 的主金鑰模式在瀏覽器上的第一步。

腳本產生的初始密碼只在產生它的那次執行結尾顯示一次，不寫進紀錄檔（那次執行中途停下時，下一次執行的結尾改為指向
`.env`）；它留在 `.env` 的 `ADMIN_INITIAL_PASSWORD`。
第一次登入會要求改密碼，改完後請刪除那一行。瀏覽器上的首次使用見
[首次使用：從登入到第一條連線](#首次使用從登入到第一條連線)。

任一步失敗時，腳本停下並保留已完成的部分。再執行一次 `install` 會從第 1 步重來，已就位的東西
不會變動：`.env` 裡的值、已取得的映像、已在執行的服務。

在 `install` 加上 `--images-from source`，可先核對安裝包原始碼校驗和，再於本機建置 backend 與 frontend。這較慢；上游映像、基底映像與建置依賴仍須取得，因此並非完全離線安裝。預設 `auto` 依上述順序尋找。選單也會詢問，按 Enter 選 `auto`。`--images-from source` 不可與 `--images <映像包>` 同用。

### 連不到映像倉庫的主機

另外下載這台主機架構的映像離線包（`uname -m` 為 `x86_64` 對應 `amd64`、`aarch64` 對應 `arm64`），
和 `SHA256SUMS` 放在同一個目錄；解開安裝包後，先載入再安裝：

```bash
sudo /opt/custodexa/custodexa.sh load /path/to/custodexa-images-${VERSION}-amd64.tar
sudo /opt/custodexa/custodexa.sh install
```

`load` 在載入前以 `SHA256SUMS` 與發行清單核對離線包，載入後再逐一比對每個映像與發行清單，不啟動
任何服務。沒有網路時無法驗證發行者簽章，`install` 會顯示第 3 步所述警告並繼續。

### 查看部署狀態

```bash
sudo /opt/custodexa/custodexa.sh status
```

`status` 列出版本、服務、系統是否仍封存、映像來源與通過了哪些驗證、最近一次備份、上次升級、磁碟
用量與提醒，不做任何變更。結束碼：一切正常為 `0`；任一行是警告為 `4`（可供監控使用）；部署的
狀態檔損壞為 `5`，此時會指出第幾行與前一份副本的位置。剛安裝的部署還沒有備份紀錄，這一行是警告，
所以在第一次備份記錄下來之前，`status` 都回傳 `4`。`custodexa.sh --help` 列出全部子命令。

要停止或啟動整組服務，執行 `sudo /opt/custodexa/custodexa.sh stop` 或 `start`。`stop` 會先要求確認
（自動化執行時加 `--yes`），等稽核紀錄寫入完成後才停止全部服務，使用者現有的連線會中斷。`start`
啟動全部服務並等待後端就緒，最多 180 秒；系統若處於封存狀態，啟動後仍需解封。

部署目錄的結構與管理腳本支援的範圍，見
[部署形態限制](ops/deployment-topology-limits.md#安裝包部署與管理腳本)。

## 升級安裝包部署

`sudo /opt/custodexa/custodexa.sh upgrade` 只查詢新版，不變更部署；唯讀查詢不接受 `--images-from`。要升級，請在選單選目標，或執行 `sudo /opt/custodexa/custodexa.sh upgrade <版本>`；也可指定下載好的安裝包路徑。已安裝的腳本為 1.14.0 或更新版時，選單可對目標版選 `auto` 或 `source`；指令可加 `--images-from source`，讓新版安裝包的 backend 與 frontend 在本機建置。使用 `auto` 時可先載入離線映像包，或以 `--images <映像包>` 指定。

從 1.13.x 安裝包部署第一次升到 1.14.0 時，由已安裝的 1.13.x 腳本啟動升級；該腳本不接受 `--images-from`，選單也沒有映像來源選項。不帶此旗標執行，1.14.0 目標版會使用 `auto`。安裝 1.14.0 後，後續升級才可選原始碼建置。升級會預覽停機、停止應用服務並製作升級前備份，外接資料庫也包含在備份內。腳本不會自動回退。要回到舊版，執行 `rollback`：新版沒有改動過資料庫時，它會切回前一版並保留資料；改動過時，它不做任何變更，並印出還原升級前備份的 `restore` 指令或手動程序。開始前請閱讀[升級 SOP](ops/upgrade-sop.md#以管理腳本升級)與[備份與還原](ops/backup-and-restore.md#51-以管理腳本升級後回到升級前的版本)。舊 git clone 部署會被拒絕；請依[人工遷移規劃段](ops/upgrade-sop.md#舊原始碼部署的手動遷移)處理。

## 原始碼樹的開發與試用啟動步驟

以下是原始碼樹本機試用或開發的步驟。預設的 `docker-compose.yml` 啟動一般應用服務
（nginx 供編譯後前端、backend 為精簡二進位、不含測試靶機）。參與開發者可多做一步：
在 `.env` 取消 `COMPOSE_FILE=docker-compose.dev.yml` 的註解，之後所有 `docker compose`
指令自動指向開發版（前端 Vite HMR、後端 Air 熱重載，並帶起各協議的測試靶機），無須每次打 `-f`。

**部署形態由 `.env` 的兩行決定。** 一份 `docker-compose.yml` 涵蓋正式版的所有形態：
`EXTERNAL_DB_HOST` 留空是內建資料庫，填值就是你自己的資料庫伺服器（第 7 節）；
`TLS_MODE` 選擇憑證來源（`selfsigned`、`provided`），或把 HTTPS 交給你自己的 ingress
（`external`，見「交給自家 ingress」）。`bash scripts/quickstart.sh` 讀這兩行、推導出堆疊要包含哪些部分，
並把結果記在 `.env` 末端的管理區；請用 `bash scripts/quickstart.sh --up` 啟動，不要直接跑
`docker compose up -d`。開發版不屬於這些形態：它固定使用 `docker-compose.dev.yml` 內的資料庫與入口，
填了 `EXTERNAL_DB_HOST` 或設了 `TLS_MODE=external` 時，腳本會拒絕執行並說明，不會默默忽略。

### 1. 取得原始碼

```bash
git clone https://github.com/custodexa/custodexa.git
cd custodexa
```

### 2. 設定環境變數（必需）

> **快速路徑**：`bash scripts/quickstart.sh` 會自動完成本節：檢查 `.env`（沒有就從
> 範本建立）、缺的機密用 CSPRNG 生成；已填的值一律不動，重跑安全。加 `--up` 連啟動
> 一起做：分階段回報進度、等後端健康，最後輸出連線網址與 admin 登入資訊
> （輸出為英文）。Linux 主機請以 sudo 執行（`sudo bash scripts/quickstart.sh --up`），
> `.env` 會因此歸 root 所有，之後的 `docker compose` 指令也以 sudo 執行。
> Windows 請在 WSL 內執行。
> 想了解各值的語義或手動設定，繼續往下讀。

先複製範本再依環境編輯。

```bash
cp .env.example .env
# 所有全新（空 DB）部署：務必設 ADMIN_INITIAL_PASSWORD（初始 admin 密碼，已無公開預設）
# 正式部署：務必改 JWT_SECRET（release 未改即拒啟動）＋ DB_PASSWORD，並依需求設 DB_SSLMODE / LDAP / DATA_PATH
#   （ENCRYPTION_KEY 僅 KEK_PROVIDER=env 需要；出貨預設 ui＝金鑰不落地，見範本 KEK 段）
# 參與開發：取消 COMPOSE_FILE=docker-compose.dev.yml 的註解，並建議改 KEK_PROVIDER=env＋
#   填 ENCRYPTION_KEY——熱重載每次重編譯即重啟行程，ui 模式會每次要求重新解封
#   （開發版另需 VAULT_DEV_ROOT_TOKEN_ID，即測試用 Vault 的初始化 token：quickstart.sh 會代填；
#   手動準備 .env 時請自行填一個測試用的值）
```

> **初始管理員密碼（`ADMIN_INITIAL_PASSWORD`）**：沒有出廠預設密碼。全新（空 DB）部署都要自己設一個
> 合格值：至少 12 字元、前後不帶空白、不能照抄範本的佔位字串，否則服務會拒絕啟動並在日誌說明原因。
> 建議用 `openssl rand -base64 24` 產生（去掉尾端的換行）。
> 這個值只會用一次：首次登入會強制改密，之後請把它從 `.env` 移除或輪替。
> 既有資料庫（非空 DB）不需要此值。

> **離機證據儲存（`OFFSITE_*`）是初次設定**：這一組鍵在**首次啟動時**寫入資料庫，
> 其後改由管理端「系統設定 → 離機儲存」頁管理，改 `.env` 不再生效
> （目錄整合的 `LDAP_*` 是同一形態）。自動化部署因此不打折：`.env` 填好、首次啟動即生效。
> 預設留空＝不啟用，系統行為完全不變。

`.env.example` 為**唯一環境變數範本**（dev 與 prod 的 compose 皆以 `env_file` 消費它）。
後端消費變數的完備性由 `backend/config/env_drift_test.go` 守衛：掃描程式碼實際消費的變數，
對照本範本 ＋ compose 提供的拓撲變數，漂移即測試失敗。
拓撲/模式常數（`DB_HOST=postgres`、`GUACD_HOST=guacd`、`GIN_MODE` 等）由 compose 檔提供，不在範本內。

> **注意**：`env_file` 對「空值」的行內 `#` 註解不剝除（`KEY=  # 說明` 的值會變成 `# 說明`），
> 而範本多數旋鈕預設為空值，故 `.env`（與範本）的說明一律置於獨立行、值行不帶行內註解，
> 否則值會含註解導致服務啟動失敗。

**資料存放位置（`DATA_PATH`）**：主體應用資料（稽核 / 錄影 / 資料庫）落在單一資料夾根，
由 `DATA_PATH` 決定，預設為專案內 `./data`（開發可直接檢視）。生產部署可覆寫為指定資料夾或磁碟：

```bash
# 生產：將資料集中到指定路徑
DATA_PATH=/opt/custodexa/data
```

> **資料持久化與重置**：資料以 bind mount 落在 `${DATA_PATH}` 目錄，`docker compose down -v`
> **不會**清除（`-v` 僅清 named volume）；如需完全重置資料，停服務後刪除 `DATA_PATH` 指向的目錄
> 內容（預設 `./data`，自訂路徑則改為該路徑；`.env` 內的 `DATA_PATH` 不會自動帶入手動 shell 指令）：
> `rm -rf ./data/*`。`./data/` 已列入 `.gitignore`，不會誤入版控。

### 3. 啟動服務

首次啟動前先準備錄影目錄（`bash scripts/quickstart.sh --up` 會代為完成）。guacd 以 uid 1000
寫入 RDP 與 VNC 錄影，後端經由群組 0 讀取、改名與依保留期刪除這些檔案，所以目錄的擁有者為
`1000:0`、模式為 `2770`；開頭的 2 是 setgid，讓新檔沿用群組 0。少了這一步，Linux 主機只錄得到
SSH，錄不到 RDP 與 VNC。指令在一次性容器內以 root 執行，docker 群組的成員不需要 sudo；
可以重複執行，對執行中的服務立即生效，不必重啟。`DATA_PATH` 改過的話，把 `$PWD/data`
換成該路徑。

```bash
docker run --rm --network none -v "$PWD/data/recordings:/r" --entrypoint /bin/sh alpine/openssl:3.5.4 -c \
  'chown 1000:0 /r && chmod 2770 /r && find /r -mindepth 1 -maxdepth 1 -type f -group 1000 -exec chgrp 0 {} +'
```

```bash
# 背景執行（無既存映像時會先自動建置——正式版建置就是部署流程的第一步）
bash scripts/quickstart.sh --up

# 前台執行（可看到日誌）：第一行只準備 .env 與它的管理區，不啟動任何東西
bash scripts/quickstart.sh
docker compose up
```

首次啟動需建置映像與下載依賴，約需 5-10 分鐘。

### 4. 驗證服務

**檢查容器狀態**：
```bash
docker compose ps
# 正式版（預設）：backend, frontend, postgres, guacd, tls-proxy
#   （tls-init 準備憑證後即結束，所以 ps 不會列出它；用 ps -a 會看到 exited(0)，這是正常的）
# 開發版（已啟用 COMPOSE_FILE）另有測試靶機：
#   ssh-test, ssh-multi-test, mssql-test, mysql-test, rdp-test, vnc-test, k3s-test
#   （另有 ldap-test / dex / localstack 三個服務供 LDAP、OIDC、S3 相關功能使用）
```

**存取入口（兩版不同）**：

| | 正式版（預設） | 開發版 |
|---|---|---|
| 前端 | https://localhost （TLS 代理；http://localhost 會 301 導過去） | http://localhost:3000 （Vite dev server） |
| 後端 | 不對外開埠（經代理與 nginx 轉發 `/api`） | http://localhost:8080 |

正式版對外只有 TLS 代理的兩個埠，`443`（https）與 `80`（http，只做導向），
瀏覽器預設就是這兩個埠，網址不必帶埠號。主機上這兩個埠已經被別的服務占用時，
在 `.env` 改設另一組——`TLS_HTTPS_PORT=8443` 與 `TLS_HTTP_PORT=8088` 是常見的選擇——
網址就要跟著帶埠，像 `https://localhost:8443`。以下各段一律以預設埠為準。
憑證來源預設是產品自己產生的本地 CA（`TLS_MODE=selfsigned`），故瀏覽器在你把 CA
派發到使用者端之前會顯示警告；自備憑證與派發 CA 的做法見「對外傳輸加密（TLS）」。

**測試後端 API**：
```bash
# 正式版：backend 不對外開埠，且 /health 不在 nginx 代理路徑內，走容器內
docker compose exec backend wget -qO- http://localhost:8080/health
# 開發版：直連
curl http://localhost:8080/health
# {"status":"ok","service":"custodexa-backend"}
```

**已封存狀態（出貨預設 `KEK_PROVIDER=ui`）**：全新安裝啟動後系統處於**已封存待初始化**態，
`/health` 正常但業務端點尚未開放，首次造訪前端會進入初始化解封頁。查詢狀態：

```bash
curl -k https://localhost/api/v1/seal/status
```

- 初始帳號: `admin`；初始密碼為你在 `.env` 設定的 `ADMIN_INITIAL_PASSWORD`

> **首次登入須改密**：初始 admin 首次登入後會被導向強制改密頁，設定新密碼
> （依畫面顯示的政策：長度、字母＋數字、不可重用近幾筆）後直接進入系統，不需重新登入。
> 改密後 `ADMIN_INITIAL_PASSWORD` 即退役，請自 `.env` 移除或輪替。

登入之後怎麼建第一筆資產、發起第一條連線，見下方「首次使用」一節。
生產環境的必設項集中在「正式部署補充」；對外 TLS、時間同步、稽核完整性邊界與日誌保留
這些部署方責任與行為說明，見「生產環境的部署方責任與行為邊界」；admin 密碼遺失、
啟動被弱憑證掃描擋下，或管理者被來源限定鎖在外時的離線重設，見「故障排除」。

### 5. 查看日誌

```bash
# 所有服務
docker compose logs -f

# 特定服務
docker compose logs -f backend
docker compose logs -f frontend
```

## 首次使用：從登入到第一條連線

以下流程正式版與開發版通用。開發版可以拿內建的測試靶機當連線目標（見「測試連線功能」）；
正式版請換成你自己要納管的主機。

### 1. 初始化解封、登入與改密

開 `https://localhost/`（開發版為 `http://localhost:3000`）。

**出貨預設（`KEK_PROVIDER=ui`）第一次會先進入初始化解封頁**：主金鑰在你的瀏覽器
**本地生成、只存在伺服器記憶體**，頁面會要求你確認已妥善保存（之後每一次行程重啟
都停在已封存狀態，需要用它解封）；以 `admin`＋`ADMIN_INITIAL_PASSWORD` 授權初始化。
（env／kms 模式沒有這一步，直接到登入頁。）

接著登入：帳號 `admin`、密碼為 `.env` 的 `ADMIN_INITIAL_PASSWORD`。首次登入會先進
強制改密頁，設定新密碼後直接進入儀表板。

### 2. 建立第一筆資產

「資產管理」→「新增資產」。欄位說明：

| 欄位 | 說明 |
|---|---|
| 名稱、協議、主機、埠號 | 必填。主機填 IP 或主機名（容器化部署要連宿主機上的服務時，可用 `host.docker.internal`） |
| 使用者名稱、密碼、SSH 私鑰 | 連線用憑證，儲存時可留空。實際連線時**私鑰優先、密碼次之**；兩者皆空的資產可以存檔，但發起連線會失敗（「資產未設定可用憑證」） |
| 掛載節點 | 資產在資產樹上的歸屬節點，可多選（一筆資產可同時掛在多個節點下）；留空則列於「未分組」 |
| 連線政策 | 逐資產的連線管控。預設「跟隨全域設定」並回顯目前的全域值，需要對這筆資產特別放寬或收緊時才改 |
| 描述 | 選填，供列表辨識 |

資產列表的「狀態」欄是連通性撥測資訊（新建資產尚未撥測時顯示「-」）。
SSH 資產的撥測與實際連線採用相同的認證方式，私鑰優先、密碼次之；
私鑰無法解析（格式不符或設有 passphrase）時，撥測會明確指出是私鑰的問題。

資產較多時，可從「批次新增」以「線上填寫」一次輸入多台，或「上傳 CSV」；頁面提供「下載 CSV 範本」與「欄位說明」。
登入憑證請填憑證庫中的「編號」，只接受共用憑證；留空可先建立資產，列表會標示「待配憑證」，之後可在「編輯 → 帳號」指定。
CSV 檔案不可含密碼或私鑰欄位。先按「檢查」，全部通過才會整批建立。

### 3. 發起連線

在資產列表找到該筆資產，點該列的「**連線**」，會開啟工作區分頁；
網頁終端出現遠端主機的提示符即代表連上了。試跑幾個指令（`whoami`、`ls`），
輸入 `exit` 或關閉分頁即結束會話。

### 4. 回看稽核

會話結束後，到「連線管理」可看到這筆歷史會話，點進詳情就有**錄影回放**
（可拖進度、調倍速）與該次會話的**指令記錄**；要跨會話搜尋指令，用「指令稽核」頁。
這條「操作必留痕」的鏈路就是本產品的核心，首次部署建議實際走一遍確認錄影可回放。

### 5. 接上第一個 agent 宿主

不導入 AI agent 的話，跳過這一步。agent 能做什麼、會留下什麼，
見 README 的 [AI agent 接入](README.md#ai-agent-接入)。

**建立 agent 與它的 token。** 以管理員身分開「身分與權限」→「AI agent 主體」→「新增使用者」，
「主體類型」選 AI agent，再挑一個啟用中的人類帳號當「負責人」。在該 agent 那一列按「鑰匙」→
「發新鑰匙」建立 token（介面上稱為鑰匙），填名稱與到期時間。關閉面板前先複製 token，
之後不會再顯示。負責人也可以從「我的 agent」發 token。走 API 的話，同樣兩步是
帶 `"kind":"agent"` 與 `owner_user_id` 的 `POST /api/v1/users`，再來是 `POST /api/v1/users/:id/agent-tokens`。

**讓宿主指向 Custodexa。** 支援 streamable HTTP 的宿主直連。各宿主的設定鍵名不同，以下是一例：

```json
{
  "mcpServers": {
    "custodexa": {
      "type": "http",
      "url": "https://<你的 Custodexa>/api/v1/mcp",
      "headers": { "Authorization": "Bearer cxa_..." }
    }
  }
}
```

只支援 stdio 的宿主改為啟動轉接頭。以 `go install github.com/custodexa/custodexa-mcp@latest`
安裝後，把它的絕對路徑交給宿主，端點與 token 經環境變數傳入：

```json
{
  "mcpServers": {
    "custodexa": {
      "command": "/absolute/path/to/custodexa-mcp",
      "env": {
        "CUSTODEXA_MCP_URL": "https://<你的 Custodexa>/api/v1/mcp",
        "CUSTODEXA_AGENT_TOKEN": "cxa_..."
      }
    }
  }
}
```

各宿主的設定範例見 [custodexa-mcp 的 README](https://github.com/custodexa/custodexa-mcp#readme)。

## 原始碼樹的開發與試用設定補充

正式版就是預設 compose（見上方啟動步驟），本節補充 release 特有的必設項與部署驗證。
正式版特性：不對外開放 DB／guacd 埠、`restart: always`、後端走編譯後的二進位（無原始碼掛載、
`GIN_MODE=release`），對外只有 TLS 代理的 `443`（https）與 `80`（http 導向）。

### 1. `.env` 的 release 必設項

release 模式對這些值 **fail-close**（不合格即拒絕啟動，非警告）：

| 變數 | 要求 |
|---|---|
| `JWT_SECRET` | 必須改掉出廠預設值（PCI 2.2.2） |
| `ENCRYPTION_KEY` | 僅 `KEK_PROVIDER=env` 需要；出貨預設 `ui`（金鑰不落地）下必須維持註解，有值即組態矛盾拒啟動 |
| `DB_PASSWORD` | 必填——prod compose 未給預設值 |
| `ADMIN_INITIAL_PASSWORD` | 全新空 DB 必填（>=12 bytes、非 placeholder、無前後空白／換行）；既有 DB 不需要 |
| `CORS_ALLOWED_ORIGINS` | 跨來源部署必設；未設時僅允許同源 |
| `DATA_PATH` | 建議指向專用資料夾或磁碟（預設 `./data`） |
| `TLS_DOMAIN` | 對外主機名，會寫進憑證；留空等同 `localhost` |
| `PUBLIC_BASE_URL` | 對外 https 位址（OIDC 的 `redirect_uri` 吃這個值），與 `TLS_DOMAIN` 同網域 |

### 2. 啟動

```bash
# 先準備錄影目錄（指令見上方「3. 啟動服務」）。
# 無既存映像時 up 會先建置正式版映像（建置就是部署流程的第一步）。
bash scripts/quickstart.sh --up
```

> 正式版與開發版 image 已分離命名（`custodexa/*:latest` 與 `custodexa/*:dev`），
> 同一台機器可同時保有兩者，建置任一方都不會覆蓋另一方。

### 3. 部署驗證（每次正式部署都應跑過）

```bash
# (1) 全部服務起來且 postgres healthy
docker compose ps

# (2) 後端健康檢查——backend 不對外開埠，且 /health 不在 nginx 代理路徑內，故走容器內
docker compose exec backend wget -qO- http://localhost:8080/health

# (3) 前端可達，且 http 會導向 https（自簽憑證時 curl 加 -k）
curl -skI https://localhost/
curl -sI http://localhost/ | head -1     # 301

# (4) 登入鏈路通（帳號 admin，密碼為 .env 的 ADMIN_INITIAL_PASSWORD）
curl -sk -X POST https://localhost/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<ADMIN_INITIAL_PASSWORD>"}'

# (5) 啟動日誌無 fatal（release 的 fail-close 都會出現在這裡）
docker compose logs backend | tail -30
```

> 開發機驗證正式版時，上列指令一律加顯式 `-f docker-compose.yml`（覆蓋 `.env` 的 `COMPOSE_FILE`）。
> 正式版堆疊包含哪些部分，來自 `.env` 末端由 `scripts/quickstart.sh` 寫入的管理區；
> 在腳本從未跑過的資料夾裡直接 `docker compose up -d`，不會啟動資料庫與代理。

出貨預設 `ui` 模式下，(4) 在**初始化解封完成前**會被封存閘擋下；先於瀏覽器完成
初始化（見「首次使用」），或以 `curl -k https://localhost/api/v1/seal/status` 確認狀態。

(4) 於**全新部署**回傳的是 `{"change_token": "...", "password_change_required": true, "policy_hint": {...}}`
而非一般 token；這是首登強制改密流程（PCI 8.3.5），拿到它就代表認證鏈路正常。改密後才換發正式會話。

若任一步失敗，先看 (5) 的日誌：release 的拒絕啟動一律有明確訊息（哪個變數、為什麼不合格）。

> **對外連線預設就是 TLS**：正式版內建反向代理，`443` 走 https、`80` 一律導向它。
> 憑證預設由產品自己簽（本地 CA），把 CA 派發到使用者端後瀏覽器即顯示為受信任；
> 有機構憑證或自家 ingress 的部署走另外兩條路，三者都在下方「對外傳輸加密（TLS）」。

### 4. OIDC／SSO 部署注意

provider 本身的設定（issuer／client_id／secret／准入規則）由管理端存入資料庫；
部署層只決定下列三個環境變數，以及一項**必須在啟用 SSO 前就確認的運維前提**。

| 變數 | 說明 |
|---|---|
| `PUBLIC_BASE_URL` | 對外基準網址，用於組出交給 IdP 的 `redirect_uri`（`${PUBLIC_BASE_URL}/api/v1/auth/oidc/callback`）與 callback 導回位址。**不從請求 Host 推導**：反向代理多層轉發下推導必然出錯，而該值會被寫進 `redirect_uri`，錯誤時使用者會被導向錯誤主機。未設定時已啟用的 provider 會被標記「設定不完整」並自登入頁隱藏（fail-close）。正式環境須為 https。 |
| `OIDC_DEDICATED_ISSUERS` | 專屬 issuer 宣告（逗號分隔）。系統對「未知 issuer」一律 fail-close 視為**共用身分域**，並要求其准入規則包含組織歸屬條件（租戶識別或 hosted domain）；但 Okta、自架 IdP 等**不發**這類 claim，若無本宣告，它們的自動供應將無法組態。宣告的語義是「此 issuer 只服務本組織」，該判斷只有部署方能做，故置於部署層而非管理端 API（admin 帳號自身不得放寬安全規則）。內建共用清單（Google、Microsoft 多租戶端點等）優先，不可經此宣告推翻。**變更後須滾動重啟全部副本才算生效**（宣告在啟動時載入；只重啟一個副本會使各副本判定分歧，管理端 provider 詳情顯示的是「本副本」的判定來源）。 |
| `OIDC_ALLOWED_INTERNAL_HOSTS` | 允許出站的內部主機名（逗號分隔）。對 IdP 的出站預設拒絕解析至 loopback／link-local（含雲端 metadata 位址）／私有網段，**內網 IdP 須於此顯式放行**；不提供「關閉位址檢查」的布林開關。非 release 模式下，列於此的主機名同時允許 http（供 dev IdP 靶機使用）。內網 IdP 若用自簽憑證，須把 CA 加進容器的信任存放區；系統**不提供跳過 TLS 驗證的開關**。 |

**必須保留至少一個本地 admin 帳號**（啟用 SSO 前先確認）：

- 系統維持不變式「本地 admin 數量不得自一以上降為零」：把最後一個本地 admin 改為僅外部登入、
  停用、移除 admin 角色或刪除，皆會被拒絕。
- 理由不只是「IdP 掛了就進不去」：**封存後的解封（`KEK_PROVIDER=ui`）與初始管理員驗證只認本地憑證**，
  該路徑發生在系統尚未完全啟動的階段，不可能經由外部 IdP 完成。全體 admin 都外部化＝
  一旦進入已封存狀態即無人能解封。
- 該本地 admin 應設強密碼並啟用 MFA，作為 break-glass 帳號使用。

**IdP 端停權不會自動終斷進行中的協議連線**：

- 使用者於 IdP 端被停權／刪除，本系統**不會**即時得知（OIDC 無反向通知，除非另接
  back-channel logout，本版未實作）。既有的 SSH／RDP／VNC 等協議連線建立後不再使用憑證，
  因此會**繼續存活**，由閒置逾時（`SSH_IDLE_TIMEOUT_MINUTES`）與最大連線時長治理；
  已簽發的 access token 亦會存活至到期（固定 15 分鐘）。IdP 端停權的實際效果是「下次登入被拒」。
- 登出只結束本系統的登入，不會導向身分提供者登出，IdP 端的登入狀態維持不變。

**多副本部署的已知邊界**（單實例部署不受影響）：

- 本版起，對同一資料庫啟動的第二個應用實例會被守衛**攔下並要求確認**；守衛防的是不知情的
  並存，不是並存本身——確認後的執行留有稽核證據，其資料後果由確認者承擔
  （見 [部署形態限制](ops/deployment-topology-limits.md)）。
- 錄影播放存取憑證（recording token）的授權為 **per-process**：token 由哪個後端副本簽發，
  就只有該副本能兌換與撤銷。多副本下若停用帳號／provider 的請求落在其他副本，
  簽發副本上既有的 token 會存活至 TTL 到期；殘窗 **≤120 秒、唯讀能力**（只能取得
  已錄製內容，不能建立新連線）。此邊界屬多副本部署的前置缺口（見
  [部署形態限制](ops/deployment-topology-limits.md)），上 HA 前須以跨副本通知機制一併解決。
- **需要即時切斷者，必須在本系統的管理端操作**：停用該使用者帳號（推進使用者憑證世代）
  或停用整個 provider（推進 provider 世代）。兩者皆會撤銷 refresh、拒絕既簽 access、
  終斷該範圍的協議連線並收線監看／分享訂閱。
- **離機證據儲存的上傳 worker 沒有跨副本互斥**：多副本下同一份錄影或證據包會被重複領件並
  **重傳同一個 key**。內容相同，覆寫無害、記帳結果也一致，所以這不是正確性問題；
  代價是白白多花的頻寬與競態重傳。單實例部署不會發生。
- provider 的 **secret 輪替與刪除比照停用**走同一套完整失效流程；`auth_epoch` 只增不減，
  故「停用後短時間重新啟用」不會復活攻擊者手上的既簽憑證。副作用是該 provider 的全體使用者
  被強制重新登入；這是刻意取捨（輪替動機通常是舊 secret 可能已洩漏）。

**可信代理設定的重要性**：SSO 的 callback 與 exchange 端點為公開端點並掛 per-IP 限流；
未設定 `TRUSTED_PROXIES` 時，限速鍵一律採 socket peer IP 並忽略轉送標頭
（無可信代理鏈約定時，標頭可被任意偽造，寧可影響可用性也不提供可繞過的假防線）。
於反向代理後方部署時務必正確設定 `TRUSTED_PROXIES`，否則全部請求會被視為來自代理的同一個 IP。

### 5. LDAP 目錄設定

LDAP 目錄設定（位址／bind 帳密／搜尋參數／屬性映射）由管理端存入資料庫，
於「身分與權限 → 身分來源」頁維護；**資料庫是唯一事實源**，
`.env` 的 `LDAP_*` 九個鍵只是**首次啟動的 seed 來源**。

| 情境 | 行為 |
|---|---|
| 首次啟動時 `.env` 已設 `LDAP_ENABLED=true` | 解封後將 env 值一次性寫入資料庫，之後一律以資料庫為準 |
| 首次啟動時未啟用（範本預設 `LDAP_ENABLED=false`） | 不 seed，資料表維持空白；於管理端 UI 建立設定即可 |
| seed 完成後修改 `.env` 的 `LDAP_*` | **不生效**——改設定請走 UI |
| 於 UI 刪除設定後重啟 | 不會被 env 重新灌回（系統記錄「已完成評估」標記，不因資料列消失而重跑） |

出站限制：對目錄的連線一律拒絕解析至 loopback／link-local（含雲端 metadata 位址）／未指定位址／
multicast；**私有網段預設放行**（目錄服務的常態位置即內網，此處與 OIDC 的公網 IdP 前提相反）。
需要以 loopback 位址連線的特殊場景，於 `LDAP_ALLOWED_LOOPBACK_ENDPOINTS` 以 `host:port`
精確列舉放行，不支援萬用字元，亦不提供關閉檢查的開關。

**`.env` 不會被回寫**：seed 之後於管理端所做的任何變更都不會反映到 `.env`；
產品不修改部署方管理的檔案。故 `.env` 內的 `LDAP_*` 值只是首次啟動當下的快照，
不可當作現行設定的參考來源；要看現行值請開管理端頁面。

### 6. 容量與儲存規劃

容量規劃的主軸是**錄影儲存增長**；後端行程本身不會是先飽和的資源（見文末）。
下列數字是開發環境的參考觀測、非承諾值，對你的硬體沒有預測力；能跨環境轉移的是**換算方法**。

#### 錄影儲存增長率（文字與圖形分開，差約兩個數量級，不可平均）

| 協議 | 觀測 | 性質 |
|---|---|---|
| 文字終端 SSH（`.cast`） | 閒置約 30 B/s ≈ 105 KB/會話小時；滿載放大係數約 1.32x | 文字 |
| 圖形 RDP／VNC（`.guac`） | 靜態桌面約 10.4 MB/會話小時起算 | 圖形 |

> 兩筆都是**閒置下界**（量自無輸入的終端／無畫面變化的靜態桌面）。真實操作（捲動輸出、
> 拖曳視窗、切換畫面）會高出數倍到一個數量級；下界只能確認「至少要準備這麼多」，不可當規劃值。

**換算方法（可跨硬體轉移的部分）**

- **文字**：錄影磁碟 ≈ 終端輸出位元組 × 1.32（asciicast 的 JSON 框架與時戳開銷），
  用你自己環境的「每人每日終端輸出量」代入。
- **圖形**：以 10.4 MB/會話小時**起算**，依實際操作強度往上乘；磁碟需求 ≈
  同時圖形會話數 × 平均會話時長 × 增長率 × 保留天數，並保留餘裕。
- 保留期由安全政策頁管理（見下方「生產環境的部署方責任與行為邊界 → 日誌與錄影保留」），
  磁碟需求 ≈ 每日增長量 × 保留天數。

#### 並發容量

**Custodexa 不設並發會話上限，也不會因為會話數而拒絕建線。**實際會先飽和的資源，依應檢查的順序：

1. **guacd 容器（圖形協議）**：每條 RDP/VNC 會話對應一條 guacd 連線，CPU 與記憶體都由它承擔，
   是圖形場景的真正上限，須依你的圖形會話比例單獨壓測。
2. **錄影磁碟的寫入頻寬與容量**：以上表圖形增長率 × 同時圖形會話數估算。
3. **資料庫連線池上限**。
4. **目標主機自身的限制**：例如 sshd 的 `MaxSessions`／`MaxStartups`，與本系統無關但會先擋住你。

後端 Go 行程本身不是瓶頸：每會話約 +16 goroutine、記憶體增量小到量測雜訊底之下
（上界約 148 KB/會話），1 GB 可用記憶體約當數千條文字會話。
**文字會話的容量幾乎只受磁碟限制，圖形會話的容量由 guacd 決定。**

#### 儲存監控

- 錄影佔用量在產品內可見（具稽核檢視權限者的主控頁「錄影佔用」卡）；採集端可讀
  `custodexa_recording_storage_bytes`（`/metrics`，每 30 秒刷新，其值最多落後一個刷新週期）。
  預設部署不對外開放 `/metrics`，取用方式見[取用營運指標](ops/deployment-topology-limits.md#取用營運指標metrics)。
- **系統不設儲存上限**：稽核系統的可用性不應被儲存量挾持，而「照常建線但不錄影」會產生
  無錄影的特權會話，兩者都不可接受。故磁碟總容量與耗盡風險由你的基礎設施監控承擔；
  請對 `custodexa_recording_storage_bytes` 設成長率或容量門檻告警。
- 需要縮減佔用時走**保留期**（系統設定→安全政策），依時間刪除過期錄影。

### 7. 資料庫放在另一台伺服器（外接資料庫）

預設的堆疊自帶 postgres，與應用跑在同一台主機。要把 PostgreSQL 放到別處（機構既有的
資料庫伺服器、代管服務，或你自己的第二台機器），填 `EXTERNAL_DB_HOST` 即可：
堆疊不起自帶的 postgres，後端改連向那台伺服器：

```bash
# .env：把「自備資料庫的部署」一段的 EXTERNAL_DB_HOST 取消註解並填值
#   EXTERNAL_DB_HOST=db.example.internal
#   EXTERNAL_DB_PORT=5432          （獨立一行；只有埠不是 5432 時才需要）
# DB_NAME / DB_USER / DB_PASSWORD / DB_SSLMODE 此時描述的是那台伺服器（跨網路請用 require 或 verify-full）
bash scripts/quickstart.sh --up
docker compose ps        # backend、frontend、guacd、tls-proxy；沒有 postgres
```

執行 `scripts/quickstart.sh` 之前先自己填好 `DB_PASSWORD`：設了 `EXTERNAL_DB_HOST` 之後，腳本不會生成這個值，缺值時會停下來要求填入。
那台伺服器上的資料庫與帳號要在首次啟動前建好；schema 由後端建立。`EXTERNAL_DB_HOST` 只能是主機名或
IP 位址（不含協定、埠、帳號或空白），也不能是指回這台主機或這套堆疊內某個服務的名稱；
腳本會拒絕這類值、說明原因，並且不改動任何東西。它可以與 `TLS_MODE=external` 併用。

有兩種情況腳本會停下來，而不是自己猜：

- **內建資料庫已有資料，而你填了 `EXTERNAL_DB_HOST`。** 填值不會搬動資料，堆疊會連到一個沒有任何資料的資料庫。
  腳本會印出它找到的資料目錄，並指向
  [換到外接資料庫](ops/backup-and-restore.md#54-換到外接資料庫)，那一節會先把資料搬過去。
- **這套部署上次是以外接資料庫啟動的，而你清空了 `EXTERNAL_DB_HOST`。** 腳本會啟動一個沒有資料的內建資料庫，
  所以拒絕。把原本的值填回去，或照同一節的退回步驟刻意回到內建資料庫。

**1.22 以前的 `.env`** 可能有一行 `COMPOSE_FILE`，列出外接資料庫疊加檔、外部入口疊加檔，或兩者都有；
這兩個檔案已不再隨附。腳本下次執行時會翻譯那一行：移除該 `COMPOSE_FILE` 行、列有外部入口疊加檔時把
`TLS_MODE` 設為 `external`、寫入管理區，並印出每一項改動。`.env` 的其他部分不會被動到，再跑一次也不會有任何變化。

這個形態換到的是一台可替換的應用主機：以同一套檔案準備、指向同一個資料庫的第二台主機，
在第一台停機時接手。接手程序、備援主機事先要備妥的東西、接手保不住的東西、以及此形態下備份對象的變化，
見[應用主機備援接手](ops/standby-takeover.md)。

### 8. 原始碼部署換到 PostgreSQL 18 (Moving a source deployment to PostgreSQL 18)

自 1.23.0 起，原始碼樹的內建資料庫是 PostgreSQL 18，資料放在 `${DATA_PATH:-./data}/postgresql`。更早的原始碼樹在 `${DATA_PATH:-./data}/postgres` 執行 PostgreSQL 16。新映像打不開舊資料夾，所以 `postgres` 有資料而 `postgresql` 是空的時候，`scripts/quickstart.sh` 會在啟動任何東西之前停下。它不轉換資料；本節就是它的訊息所指向的手動程序。適用於使用內建資料庫的正式形態（`docker-compose.yml`）。開發堆疊改在全新的資料庫上啟動（見 [CONTRIBUTING](CONTRIBUTING.md)），由安裝包安裝的部署則由 `upgrade` 轉換（[升級 SOP](ops/upgrade-sop.md#把內建資料庫轉換到-postgresql-18)）。

做法：用一個暫時的 PostgreSQL 16 容器打開舊資料夾，只開到把它匯出為止；再建立空的新資料庫，把匯出檔載入進去。舊資料夾不會被刪除，裡面也不會被改寫，除了任何一次 PostgreSQL 16 啟動都會動到的部分。開始之前，先做一份你確定能還原的備份（[備份與還原 §3](ops/backup-and-restore.md#3-備份程序)），挑沒有人連線的時段，並確認磁碟有約資料庫大小兩倍再加 2 GiB 的可用空間。下列指令讀取 `.env` 的方式如[備份與還原 §2.3](ops/backup-and-restore.md#23-本文-shell-指令如何取得部署變數動手前先讀)所說明：逐字讀取，缺值時直接失敗。

**1. 停止整組服務並讀取設定。** 在原始碼樹內操作。重新打開舊資料夾之前，服務必須已停止。

```bash
docker compose --profile bundled-db down
ENV_FILE="${ENV_FILE:-./.env}"
env_get() { sed -n "s/^[[:space:]]*$1=//p" "$ENV_FILE" | tail -n 1; }
DATA_PATH="${DATA_PATH:-$(env_get DATA_PATH)}"
DB_USER="${DB_USER:-$(env_get DB_USER)}"
DB_NAME="${DB_NAME:-$(env_get DB_NAME)}"
DATA_PATH="$(cd "${DATA_PATH:?DATA_PATH is empty in .env}" && pwd)"
printf 'DATA_PATH=%s\nDB_USER=%s\nDB_NAME=%s\n' "$DATA_PATH" "${DB_USER:?}" "${DB_NAME:?}"   # 親眼看這三行
ls "${DATA_PATH}/postgres/PG_VERSION" && cat "${DATA_PATH}/postgres/PG_VERSION"          # 舊資料夾裡是 PostgreSQL 16
```

**2. 用暫時的 PostgreSQL 16 打開舊資料夾，並記下裡面有什麼。** 使用先前版本執行的映像，1.22.x 是 `postgres:16.15-alpine3.24`。

```bash
docker run -d --name custodexa-pg16-export -v "${DATA_PATH}/postgres:/var/lib/postgresql/data" postgres:16.15-alpine3.24
for i in $(seq 1 60); do docker exec custodexa-pg16-export pg_isready -U "${DB_USER}" && break; sleep 2; done
q16() { docker exec -i custodexa-pg16-export psql -U "${DB_USER}" -d "${DB_NAME}" -Atq -c "$1"; }
ENC_Q="select pg_encoding_to_char(encoding) || ' ' || datcollate || ' ' || datctype from pg_database where datname = current_database()"
COUNT_Q="select table_name || ' ' || (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE' order by 1"
MIG_Q="select * from schema_migrations order by 1"
SEQ_Q="select sequencename || ' ' || coalesce(last_value::text, '') from pg_sequences order by 1"
q16 "${ENC_Q}" | tee "${DATA_PATH}/pg16-encoding.txt"          # 例如：UTF8 en_US.utf8 en_US.utf8
q16 "${COUNT_Q}" >"${DATA_PATH}/pg16-counts.txt"
q16 "${MIG_Q}" >"${DATA_PATH}/pg16-migrations.txt"
q16 "${SEQ_Q}" >"${DATA_PATH}/pg16-sequences.txt"
```

**3. 匯出，然後停掉暫時容器。** 匯出檔以明文形式包含整個資料庫：只放在這台主機上，並在第 6 步刪除。

```bash
( umask 077; docker exec custodexa-pg16-export pg_dump -U "${DB_USER}" -Fc "${DB_NAME}" >"${DATA_PATH}/pg16-export.dump" ) && echo exported
ls -l "${DATA_PATH}/pg16-export.dump"
docker stop custodexa-pg16-export && docker rm custodexa-pg16-export
```

**4. 建立新資料庫並核對它的設定。** 新的 compose 檔會在 `postgresql/18/docker` 建立空的 PostgreSQL 18 資料庫，使用者、資料庫名稱與密碼取自 `.env`。

```bash
docker compose --profile bundled-db up -d postgres
for i in $(seq 1 60); do docker compose exec -T postgres pg_isready -U "${DB_USER}" && break; sleep 2; done
dq() { docker compose exec -T postgres psql -U "${DB_USER}" -d "${DB_NAME}" -Atq -c "$1"; }
dq "${ENC_Q}" | diff "${DATA_PATH}/pg16-encoding.txt" - && echo "encoding and collation equal"   # 必須印出這一行
dq "show data_checksums"                                                                       # 必須印出 on
```

編碼那一行不同時不要繼續：用 `docker compose --profile bundled-db down` 停止，刪除資料夾 `${DATA_PATH}/postgresql`（這個程序建立的），並在再試之前先求助。兩個版本出貨的映像預設值相同，所以不同代表舊資料庫是用其他設定建立的，本節不涵蓋那種情形。

**5. 載入匯出檔並比對。** 載入是單一交易，遇到第一個錯誤就中止，所以失敗時新資料庫仍是空的。失敗後要重試，執行 `docker compose --profile bundled-db down`，刪除 `${DATA_PATH}/postgresql`，再從第 4 步開始。

```bash
docker compose exec -T postgres pg_restore -U "${DB_USER}" -d "${DB_NAME}" --single-transaction --exit-on-error <"${DATA_PATH}/pg16-export.dump" && echo loaded
dq "${COUNT_Q}" | diff "${DATA_PATH}/pg16-counts.txt" - && echo "row counts equal"
dq "${MIG_Q}" | diff "${DATA_PATH}/pg16-migrations.txt" - && echo "migrations equal"
dq "${SEQ_Q}" | diff "${DATA_PATH}/pg16-sequences.txt" - && echo "sequences equal"
docker compose exec -T postgres vacuumdb -U "${DB_USER}" --all --analyze-in-stages
```

除非每一項比對都印出它的 "equal" 那一行，否則不要繼續。

**6. 刪除暫時檔並啟動整組服務。** 刪除匯出檔與記錄檔，停掉單獨運行的資料庫，再用腳本啟動全部。腳本會看到新資料夾已有資料，啟動整組服務，並告訴你舊資料夾還在。

```bash
rm -f "${DATA_PATH}/pg16-export.dump" "${DATA_PATH}/pg16-encoding.txt" "${DATA_PATH}/pg16-counts.txt" "${DATA_PATH}/pg16-migrations.txt" "${DATA_PATH}/pg16-sequences.txt"
docker compose --profile bundled-db down
bash scripts/quickstart.sh --up
```

接著依[4. 驗證服務](#4-驗證服務)操作，並登入確認你的資料。在你確定之前，請保留 `${DATA_PATH}/postgres`。它是你的退路：停止整組服務並重新啟動先前的原始碼樹會用到它，但搬移之後寫入的資料不在其中。不再需要這條退路時，請手動刪除它。

## 原始碼樹部署方的責任與行為邊界

正式對外服務前，下列事項屬於**部署方責任**，本產品刻意不代勞，也不假裝有做；
連同兩項行為說明一併集中在此，部署上線前逐項過一遍。

### 對外傳輸加密（TLS）

正式版的對外連線由內建的反向代理終結 TLS：`443` 提供 https，`80` 一律 301 導向它，
frontend 與 backend 都不發布 host 埠。代理提供 TLS 1.2+、HSTS 與 **WebSocket upgrade 轉發（wss）**，
設定檔不必動手改——網域取自 `.env` 的 `TLS_DOMAIN`，啟動時展開進設定。
`bash scripts/quickstart.sh` 另會把 `TRUSTED_PROXIES` 填成這套堆疊所在的 Docker 子網，
後端因此讀得到代理轉送過來的使用者端位址，而不是把每一筆請求都算到代理頭上。

憑證來源由 `.env` 的 `TLS_MODE` 決定，兩個值對應下面前兩個小節：`selfsigned`（預設，
產品自簽的本地 CA）與 `provided`（你自己的憑證）。已經有自家 ingress 的部署走第三條路，
用 `TLS_MODE=external` 關掉內建代理。

不論走哪一條，這兩件事不變：對外的 edge 須提供 TLS 1.2+、HTTP→HTTPS 導向、HSTS 與
WebSocket upgrade 轉發；edge 到本主機的 hop 若跨越不可信網段，該 hop 亦須加密（re-encrypt）。
應用本身已 TLS-ready：前端依頁面協定自動 `ws`↔`wss`、access token 走 Authorization header，
唯一要對齊的是 `PUBLIC_BASE_URL`（見「會話刷新 cookie 的 Secure 旗標」）。

**會話刷新 cookie 的 Secure 旗標**：Web 會話刷新憑證以 `HttpOnly` cookie
（`custodexa_refresh`）下發，其 `Secure` 旗標由安全政策
**「登入狀態僅在 https 連線保存」**決定（系統設定 → 安全政策 →「連線與帳號」）。
在該頁改值並儲存後，下一次發放的 cookie 就採用新值，不需重啟。

首次啟動時，這個政策的初值取自 `.env`：

| 首次啟動時的設定 | 播種的初值 |
|---|---|
| `AUTH_REFRESH_COOKIE_SECURE=true` 或 `false` | 直接採用（最高優先） |
| 未設，`PUBLIC_BASE_URL` 為 `https://…` | 開啟 |
| 未設，`PUBLIC_BASE_URL` 為 `http://…` | 關閉 |
| 未設，`PUBLIC_BASE_URL` 也留空 | 開啟（出廠預設） |

這兩個環境變數只在政策還沒有值的時候起作用。政策一旦有值（首啟播種過，或有人在
安全政策頁存過），之後改 `.env` 不會有任何效果，要調整請回到那一頁。

**HTTPS 對外部署請把 `PUBLIC_BASE_URL` 設成 https 位址**（即使沒用 OIDC）；
TLS 在更前面的一層終結而 `PUBLIC_BASE_URL` 無法反映對外位址時，
以 `AUTH_REFRESH_COOKIE_SECURE=true` 播種。

**走明文 HTTP 對外的部署**，請在首次啟動前把 `AUTH_REFRESH_COOKIE_SECURE` 設成 `false`，
或啟動後到安全政策頁把該項關掉。政策開著的話系統仍然可用，代價是瀏覽器不保存這個
cookie，每個人隔約 15 分鐘（存取權杖的壽命）就要重新登入一次。這件事使用者看得到：
登入頁告知使用者此 http 連線不保存登入狀態，管理員以同一個 http 位址登入後，安全政策頁
上方也會出現對應的提示與兩條處理路徑。**系統不會自行改動這個設定。**

本機開發用 `http://localhost` 不受影響：Chromium 145 與 Firefox 146 實測都接受來自
這個位址的 Secure cookie；Safari 一系的 WebKit 會丟棄，拿 Safari 開發時把該政策關掉即可。

啟動日誌一律印出目前生效值與其來源（安全政策頁設定／env 播種／出廠預設），
**上線後請先看一眼**：

```bash
docker compose logs backend | grep "refresh cookie"
```

值為關閉時，日誌會提醒「refresh 憑證將經明文 HTTP 傳輸」——若本站其實走 https，
那就是設定該收緊了，到安全政策頁把它開啟。

#### 預設：產品自簽的本地 CA（`TLS_MODE=selfsigned`）

沒有機構 PKI 也能一條指令拿到 https。首次啟動時，系統在 `tls/` 產生一組本地 CA 與
伺服器憑證（憑證 825 天、CA 10 年），之後每次啟動沿用；連線全程加密，信任鏈由你把 CA
派發到使用者端建立。

1. `.env` 設對外主機名與基準網址（`bash scripts/quickstart.sh` 會依本機主機名與 IP 自動填好）：

   ```bash
   TLS_DOMAIN=jumper.example.internal
   # 也要能用 IP 連時填，逗號分隔；不需要就留空
   TLS_IP_SAN=10.0.0.5
   PUBLIC_BASE_URL=https://jumper.example.internal
   ```

2. `bash scripts/quickstart.sh --up`。憑證在第一次啟動時產生。

3. 下載 CA 憑證並派發到會連進來的機器：

   ```bash
   curl -sk https://jumper.example.internal/custodexa-ca.crt -o custodexa-ca.crt
   ```

   Windows 網域環境用群組原則（電腦設定 → Windows 設定 → 安全性設定 → 公開金鑰原則 →
   受信任的根憑證授權單位）派發，macOS／行動裝置用 MDM 設定描述檔，單機則手動匯入
   系統的受信任根憑證存放區。派發完成後瀏覽器即顯示為受信任的連線。
   CA 憑證是公開資料；CA 私鑰留在主機的 `tls/ca-private/` 下，不進代理容器。

4. 之後想換主機名，或換成機構或公開 CA 簽發的憑證：照下方「改用自己的網域或憑證」操作。

未派發 CA 之前，瀏覽器會顯示憑證警告，走 OIDC 的外部識別提供者也會拒絕回呼——
此時的自簽葉憑證只適合測試用途。

#### 內部網域與機構 CA

`TLS_DOMAIN` 只是這套系統對外的主機名，內網 DNS 或使用者端 hosts 解析得到就夠，
不必是公開註冊的網域（例如 `jumper.bnc.prod`）；`PUBLIC_BASE_URL` 設成同一個主機名的
https 位址即可。

機構有自己的 CA 時，在本機產私鑰與憑證簽發請求（SAN 要含該主機名），送交簽發：

```bash
openssl req -newkey rsa:2048 -nodes -keyout tls/privkey.pem \
  -out custodexa.csr -subj "/CN=jumper.bnc.prod" \
  -addext "subjectAltName=DNS:jumper.bnc.prod"
```

簽回來之後，把伺服器憑證與中繼憑證依序串成 `tls/fullchain.pem`（葉憑證在最前面），
私鑰留在 `tls/privkey.pem`，`TLS_MODE` 設 `provided` 後重啟。使用者端要信任該 CA，
通常由 AD 群組原則或 MDM 派發。SSO 用的識別提供者若也在內網、走 https 且用同一把 CA，
把 CA 憑證加進後端容器的信任存放區（見「OIDC／SSO 部署注意」的
`OIDC_ALLOWED_INTERNAL_HOSTS` 段）。

#### 自備憑證（`TLS_MODE=provided`）

已經有公開 CA 或機構 CA 簽發的憑證時：

1. 把憑證鏈與私鑰放到 `tls/fullchain.pem` 與 `tls/privkey.pem`。
2. `.env` 設 `TLS_MODE=provided`、`TLS_DOMAIN`（與憑證上的主機名一致）與
   `PUBLIC_BASE_URL=https://<主機名>`。
3. `bash scripts/quickstart.sh --up`。

缺任何一個檔案時啟動會停在憑證準備步驟並指名缺哪一個，代理不會帶著半套設定起來：

```bash
docker compose logs tls-init
```

#### 改用自己的網域或憑證

`bash scripts/quickstart.sh` 會依本機主機名與 IP 填好 `TLS_DOMAIN`、`TLS_IP_SAN` 與
`PUBLIC_BASE_URL`，首次啟動就在 `tls/` 簽出對應的憑證。之後要改用自己的主機名時：

1. 改 `.env`。`TLS_DOMAIN` 會寫進憑證，啟動時也成為代理的 `server_name`，代理設定檔不必動手改。
   `PUBLIC_BASE_URL` 用同一個主機名，因為 OIDC 的 redirect_uri 由它組成；已設定 SSO 的話，
   識別提供者那邊登記的 redirect_uri 也要跟著改（見「OIDC／SSO 部署注意」）。
   使用者不會用那些 IP 連線時，`TLS_IP_SAN` 一併改掉或清空。

   ```bash
   TLS_DOMAIN=bastion.example.com
   PUBLIC_BASE_URL=https://bastion.example.com
   ```

2. 換憑證。`tls/` 內已有的憑證會原樣沿用，所以只改 `TLS_DOMAIN` 時，上線的仍是舊憑證。
   - 繼續用 `TLS_MODE=selfsigned`：刪掉 `tls/fullchain.pem` 與 `tls/privkey.pem`，下次啟動會替
     新主機名簽一張新憑證。`tls/ca-public/` 與 `tls/ca-private/` 保留：新憑證由同一把 CA 簽發，
     已經信任它的機器不必重新派發。
   - 用自己的憑證：設 `TLS_MODE=provided`，以你的檔案覆蓋 `tls/fullchain.pem`（葉憑證在前，
     接著中繼憑證）與 `tls/privkey.pem`。憑證上的主機名要與 `TLS_DOMAIN` 一致。

3. 套用：

   ```bash
   bash scripts/quickstart.sh --up                            # 套用 .env 的變更
   docker compose up -d --force-recreate tls-init tls-proxy   # 重跑憑證步驟，代理以新檔重新啟動
   ```

   之後只更新憑證檔時，同樣用第二條指令。代理是逐一掛載這兩個檔案，檔案若被換成新檔
   （`mv`，或另存新檔的編輯器），執行中的容器仍讀到啟動時那一份；nginx 也只在啟動時載入憑證。
   第一條指令也會重建讀取整份 `.env` 的後端；預設金鑰模式下它會回到封存狀態，
   要再輸入主金鑰解封，和任何一次重啟相同。

4. 確認上線的是哪張憑證（改過 `TLS_HTTPS_PORT` 的話，把 `443` 換成那個值）：

   ```bash
   docker compose logs tls-init
   openssl s_client -connect bastion.example.com:443 -servername bastion.example.com </dev/null 2>/dev/null \
     | openssl x509 -noout -text | grep -E 'Subject:|Issuer:|Not After|DNS:|IP Address:'
   ```

   `tls-init` 的日誌只留最近一次執行，也就是第二條指令那一次：自簽模式通常顯示沿用 `tls/` 內已有的
   憑證（新憑證在第一條指令時已簽好），provided 模式則顯示憑證與私鑰就位。以 `openssl` 的輸出為準：
   `Subject:` 與 `DNS:` 那一行應為新主機名，自簽模式下 `Issuer:` 是 `Custodexa Internal CA`。
   `curl -vI https://bastion.example.com` 在交握輸出中也會列出同樣的憑證資訊
   （自簽模式加 `--cacert tls/ca-public/custodexa-ca.crt`）。

#### 交給自家 ingress（`TLS_MODE=external`）

前面已經有雲端 LB、既有 nginx／Traefik 之類的 ingress 時，設 `TLS_MODE=external` 關掉內建代理，
由前端自己發布 HTTP 埠給你的 ingress 連：

```bash
# .env
#   TLS_MODE=external
#   HTTP_PORT=80              （選填；前端發布的埠，預設 80）
bash scripts/quickstart.sh --up
```

之後在這個資料夾裡的日常 `docker compose ps`／`down` 涵蓋的是同一批服務，因為 `docker compose`
會讀 `quickstart.sh` 寫入的管理區。此形態下腳本結尾畫面給的是在本機開啟的位址
`http://localhost:<HTTP_PORT>/`。前端發布 `80`（`.env` 的 `HTTP_PORT` 可改），對外 TLS 由你的 ingress 承載，
契約如本節開頭所列；`PUBLIC_BASE_URL` 請填使用者實際看到的 https 位址。

有兩件事屬於你的 ingress 而不是這套堆疊。**轉發的 Host 標頭要帶上使用者實際連的那個埠**
——不是 `443` 就要帶：後端以 `Origin` 對 `Host` 判定同源請求，`Host` 少了埠，已認證的請求
就會被當成跨來源，回應是 403 且 body 為空（登入與解封最先撞到）。nginx 在 HTTP/1.1 下寫
`proxy_set_header Host $http_host;`；監聽走 HTTP/2 時協定本身沒有 Host 標頭，改以 `$host`
與對外埠組出該值。另外**在 `.env` 把 `TRUSTED_PROXIES` 設成你的 ingress 位址或其網段**：
這個值決定每筆請求算在哪個位址上，也就決定了稽核記到什麼、登入限流又算在誰頭上。

#### 自訂反向代理設定

內建範本涵蓋一般需求。要改動時複製一份，指過去，原檔不動：

```bash
cp docker/reverse-proxy/nginx-tls.conf.template tls/custodexa.conf.template
# .env
TLS_NGINX_TEMPLATE=./tls/custodexa.conf.template
```

該檔可改的位置：`server_name`（預設由 `TLS_DOMAIN` 帶入）、憑證路徑、額外標頭
（HSTS 的 `max-age`、`includeSubDomains`／`preload` 依你的網域策略），以及 upstream
（同一 docker 網路用服務名 `frontend:80`）。改完 `docker compose up -d tls-proxy` 套用。

#### 主機安裝 nginx 的變體

不想跑代理容器、要用主機上既有 nginx 時：設 `TLS_MODE=external` 讓前端發布 HTTP 埠
（建議綁 loopback：`HTTP_PORT` 選不了介面，把 `docker-compose.yml` 中 `frontend-published`
服務的 `ports` 那一行改成 `127.0.0.1:8088:80`），設定沿用同一份範本，
upstream 改指 `127.0.0.1:8088`，`server_name` 與憑證路徑換成你的。
nginx 低於 1.25.1 不支援 `http2 on;` 指令，改寫成 `listen 443 ssl http2;` 即可。
其他反向代理（Caddy、Traefik、雲端 LB）滿足本節開頭那組契約即可，
`docker/reverse-proxy/Caddyfile.example` 是等效的 Caddy 版本。

#### 驗證 TLS 生效

```bash
docker compose ps -a                               # tls-proxy 為 Up（tls-init 為 exited(0)）
curl -sI http://localhost/ | head -1          # 301，導向 https
curl -skI https://localhost/ | head -1        # 200
curl --cacert tls/ca-public/custodexa-ca.crt -sI https://<TLS_DOMAIN>/ | head -1   # 自簽模式：200
```

再登入開一條 SSH 連線，瀏覽器 DevTools 的 Network 應看到 `wss://` 串流——
終端開不起來而頁面正常時，多半是 WebSocket upgrade 轉發沒生效。

### 時間同步（PCI 10.6）

容器時鐘繼承宿主，本產品不內建 NTP client。生產宿主必須啟用時間同步
（chrony / systemd-timesyncd / 雲平台預設 NTP），時間源採 UTC 並指向業界公認的時間伺服器（10.6.2）；
宿主系統時間變更的存取控制與稽核屬 OS 層責任（10.6.3）。
稽核日誌時戳的可比性完全依賴宿主時鐘正確。

### 稽核完整性的能力邊界（PCI 10.3.4）

audit_logs 逐列 HMAC＋匯出 manifest Ed25519 簽章＋syslog 即時離機轉發三者合為補償控制，
可偵測「既有列被修改」與「基準時間後被竄改並清空 HMAC」（首次啟動記錄啟用基準，
之後所有**入庫**路徑經 `BeforeCreate` 蓋章，基準後仍空 HMAC 即判不符；檔案降級與
佇列滿載丟棄的事件不入庫、不經蓋章，故措辭為「入庫路徑」而非「寫入路徑」）；
「整列連同 HMAC 一併刪除」**由檢查點鏈偵測**（區間聚合＋鏈接＋Ed25519 簽章，
合法清除以簽章 tombstone 與竊取區分），其證明力邊界 R0-R6 見驗證頁與
`openspec/specs/audit-checkpoint-chain/spec.md`。
完整性蓋章鑰為系統生成之版本化鑰（KEK 包裹落庫，自 v1 起），與 `JWT_SECRET` 無派生關係、不需任何環境變數設定。

### 登入前告示

登入頁可在使用者輸入帳號密碼之前顯示一段存取聲明（系統設定 → 安全政策 → 登入告示）。
**出廠是空的，空的就不顯示**——聲明的措辭屬部署方的法務範疇，產品不預設任何內容。
新裝交付時請照[部署與升級 SOP §1.7](ops/upgrade-sop.md#17-設定登入告示) 設定，該節寫明做法與不設定的後果。

### 日誌與錄影保留

保留天數由安全政策頁管理，`0 = 永久保留`。`RECORDING_RETENTION_DAYS` 僅在**首次啟動**
（政策表無此列時）播種，之後改 env 重啟不再生效，一律以政策頁為準。
到期清除為每日 02:00 硬刪且不可還原，縮短保留期限時 UI 會先確認。
單次執行刪除上限預設 10 萬筆／表，高流量部署可用 `RETENTION_MAX_PER_RUN` 調高以免每日到期量追不上。

## 常用命令

### 重啟服務
```bash
docker compose restart backend
```

### 重新建置（修改 Dockerfile 或依賴後）
```bash
docker compose up --build
```

### 停止服務
```bash
# 停止服務（應用資料保留於 ${DATA_PATH:-./data}）
docker compose down

# 停止並清除 named volume（go_modules / k3s 等）
# 注意：audit / recordings / postgres 為 bind mount，不受 -v 影響，仍留在 ${DATA_PATH:-./data}
docker compose down -v

# 完全清除應用資料（稽核 / 錄影 / 資料庫）：停止後手動刪除 DATA_PATH 目錄內容
# 預設 ./data；若已自訂 DATA_PATH，改刪該實際路徑（.env 的值不會帶入此手動指令）
docker compose down && rm -rf ./data/*
```

## 開發工作流程

> 本節與以下測試段落皆需**開發版**（`.env` 已啟用 `COMPOSE_FILE=docker-compose.dev.yml`）：
> 熱重載、8080/3000 直連埠與測試靶機皆為開發版特性。

### 後端開發
1. 修改 `backend/` 下的程式碼
2. Air 自動重新編譯（熱重載）
3. 查看日誌確認變更生效

### 前端開發
1. 修改 `frontend/` 下的程式碼
2. Vite 自動重新載入（HMR）
3. 瀏覽器自動更新

### 資料庫管理
```bash
# 連線至 PostgreSQL
docker compose exec postgres psql -U postgres -d custodexa

# 常用 SQL 命令
\dt          # 列出所有表
\d users     # 查看 users 表結構
SELECT * FROM users;
\q           # 退出
```

## 故障排除

### 埠號被佔用
```bash
lsof -i :443   # 正式版 https（TLS 代理）
lsof -i :80    # 正式版 http 導向
lsof -i :3000  # 開發版前端
lsof -i :8080  # 開發版後端
# 停止佔用的程序，或在 .env 把 TLS_HTTPS_PORT 與 TLS_HTTP_PORT 改成沒被占用的一組
# （8443 與 8088 是常見的選擇）；`bash scripts/quickstart.sh --up` 會在啟動任何東西之前
# 指名擋路的程式
```

### 容器無法啟動
```bash
# 查看錯誤訊息
docker compose logs backend

# 重新建置
docker compose up --build
```

### admin 密碼遺失、啟動被弱憑證掃描擋下，或管理者被來源限定鎖在外（離線重設）

三種情況走同一條離線重設路徑，共通點是人已經進不了系統，只能從資料庫改：

- **唯一 admin 尚未首登且初始密碼遺失**（進不了系統）。
- **啟動被弱憑證掃描擋下**：release 啟動時會掃描所有具 admin 角色的帳號，若任一仍在使用
  公開已知的弱憑證（例如 `admin123`），服務會**拒絕啟動**，要求先重設。
- **管理者把自己鎖在允許來源網段外**：帳號設了允許來源網段（`users.allowed_cidrs`）之後，
  從清單外的位址登入、續期與建立連線都會被擋。**還有其他管理者時不要走這條路**——請對方
  在介面上把清單改回來就好，那條路徑會留下欄位級的稽核差異。系統沒有其他管理者時，才用
  下面的離線清除。

密碼遺失與弱憑證掃描這兩類，要換掉的是密碼。做法是以 DB 直連在**單一交易**內同時更新
密碼雜湊、`must_change_password=true` 與寫入 `password_histories`
（三者同一交易，避免留下不一致狀態）。
範例（PostgreSQL，`$1`＝新 bcrypt 雜湊、`$2`＝admin 使用者 id）。
**`$1`／`$2` 是佔位符，直接貼進 `psql` 會回 `ERROR: there is no parameter $1`——請先手動代換成實際值**：

```sql
BEGIN;
UPDATE users SET password = $1, must_change_password = true, password_changed_at = now() WHERE id = $2;
INSERT INTO password_histories (user_id, password_hash, created_at) VALUES ($2, $1, now());
COMMIT;
```

bcrypt 雜湊須以**外部工具**產生，例如：

```bash
htpasswd -bnBC 10 "" '你的新密碼' | tr -d ':\n'
```

或任一語言的 bcrypt 函式庫（cost 取 10，與產品預設一致）。

**正式版映像內沒有產生雜湊的工具，也沒有 Go 工具鏈**，請在你自己的機器上產生後貼進 SQL。
（`backend/scripts/generate_hash.go` 帶 `//go:build ignore`，不編入任何二進位，
只能在有 Go 環境的開發機上以 `go run` 執行。）

**第三種情況（被來源限定鎖在外）不要動密碼**：密碼本身沒有問題，換掉它只會讓自己多走一次
強制改密，`password_histories` 也不必寫。只要把該帳號的允許來源網段清成空字串——空字串就是
不限來源。範例（PostgreSQL）：

```sql
-- 先確認要清哪一列（allowed_cidrs 為空字串即代表不限來源）
SELECT id, username, allowed_cidrs FROM users WHERE username = 'admin';
-- 清除該帳號的允許來源網段（$1＝上一行查到的 id）
UPDATE users SET allowed_cidrs = '' WHERE id = $1;
```

清完不必重啟服務：登入、續期與建立連線每次都是現讀這一欄，下一次登入就不再受來源限定。
登入之後請立刻在介面把清單設回你要的範圍——停在清空狀態，等於這個帳號從任何位址都進得來。

本產品**不提供**線上救援 API（具 DB 寫入權者本可直接重設，不另開遠端權限面）。

上面三種情況的離線重設都**不經產品稽核**：這條路徑繞過應用程式，`audit_logs` 不會有對應的列。
該次改動由部署方自己的變更管理留痕（誰、什麼時候、為什麼連進資料庫）。產品側事後看得到的，
是復原之後的登入稽核列（含來源位址），以及回到介面重設清單時的欄位級差異。

### 清除並重新開始
```bash
docker compose down -v
rm -rf ./data/*          # bind mount 資料 down -v 不清，須手動刪（預設 ./data；自訂 DATA_PATH 改該路徑）
docker image prune -a
docker compose up --build
```

### macOS：改前端後畫面沒更新（HMR 未觸發）
macOS Docker volume 的 fsnotify 不可靠，Vite 可能沒偵測到檔案變更。
不要用 `docker compose restart frontend`（會撞 bind-mount race 導致 ENOENT 崩潰），改用：
```bash
docker compose up -d --force-recreate frontend
```


### macOS：postgres 因 `wrong ownership` 起不來（Docker Desktop 檔案共享）
症狀：postgres 日誌出現 `data directory ... has wrong ownership`，且這個資料目錄從未成功啟動過。資料庫目錄是 bind mount（1.23.0 起是 `${DATA_PATH:-./data}/postgresql`，之前是 `postgres`）。在 macOS 上，這可能與 Docker Desktop 選用的檔案共享實作有關。

1. 開啟 Docker Desktop 設定（Docker 選單，再選 Settings），General 分頁，把 "Choose file sharing implementation for your containers" 改為 VirtioFS。套用後重啟 Docker Desktop。
2. 只有在兩個條件同時成立時，才清空這個半初始化的資料目錄：這個資料目錄從未成功啟動過，而且目錄內沒有需要保留的資料。若不確定目錄的來源或內容，不要清空；先備份或另尋協助。
3. 兩個條件都成立時，先確認實際路徑：它是 `.env` 內 `DATA_PATH` 底下的 `postgresql` 目錄（1.23.0 之前是 `postgres`；未設定 `DATA_PATH` 時為 `./data/postgresql`）。刪除該目錄後，重新執行 `bash scripts/quickstart.sh --up`。

開發版首次啟動時，Docker 在建立單檔掛載的過程中也可能報 `outside of rootfs`。重跑 `docker compose up -d` 即可；`scripts/quickstart.sh --up` 會事先建立這些掛載點。

### 後端改動疑似沒生效（Air 熱重載跑舊二進位）
多檔交叉編輯的中途破碎狀態會讓 Air build 失敗並繼續跑舊二進位。改完後：
```bash
docker compose restart backend
# 驗證運行中的二進位含新符號
docker compose exec -T backend sh -c "strings /app/tmp/main | grep <新函式名>"
```

## 測試連線功能

> 流程與上方「首次使用」相同；本節的測試靶機只存在於**開發版**
> （正式版請把主機換成你自己的目標機）。

### SSH 連線測試

1. 登入系統（帳號 admin；首次以 .env 的 ADMIN_INITIAL_PASSWORD 登入並改密，其後用新密碼）
2. 前往「資產管理」頁面，以「新增資產」建立 SSH 資產（欄位說明見「首次使用」）
3. 在資產列表點該列的「連線」
4. 工作區開啟網頁終端、出現遠端主機的提示符即成功
5. 執行命令測試：`ls`, `pwd`, `whoami`

**測試容器資訊**：
- 主機: ssh-test
- 埠號: 2222
- 帳號: testuser / testpass123

### RDP 連線測試

1. 登入系統（帳號 admin；首次以 .env 的 ADMIN_INITIAL_PASSWORD 登入並改密，其後用新密碼）
2. 前往「資產管理」頁面
3. 創建 RDP 資產
4. 點擊「連線」按鈕
5. 應看到 Xfce 桌面環境

**測試容器資訊**：
- 主機: rdp-test
- 埠號: 3389
- 帳號: testuser / testpass123

### SSO（OIDC）登入測試——dex 靶機（僅開發版）

開發版內建 dex（CNCF 輕量 OIDC provider）作為 IdP 靶機，組態見 `docker/dex/config.yaml`。

**靶機資訊**：
- issuer: `http://dex.localhost:5556/dex`（**後端容器內與瀏覽器共用同一字串**，見下方說明）
- client_id / client_secret: `custodexa-dev` / `custodexa-dev-secret`
- redirect URI: `http://localhost:3000/api/v1/auth/oidc/callback`
- 測試帳號：`oidcuser@dex.localhost` / `oidcpass123`（一般使用者）；
  `conflict@dex.localhost` / `conflictpass123`（`preferred_username` 刻意為 `admin`，測同名衝突拒絕）

**設定步驟**：
1. `.env` 設 `PUBLIC_BASE_URL=http://localhost:3000`、
   `OIDC_ALLOWED_INTERNAL_HOSTS=dex.localhost`（非 release 模式下，列於此的主機名同時允許 http），
   並視需要把 `http://dex.localhost:5556/dex` 加入 `OIDC_DEDICATED_ISSUERS`（否則視為共用身分域，
   准入規則必須帶組織歸屬條件）。改後 `docker compose up -d --force-recreate backend`。
2. 以 admin 登入 →「身分來源」頁建立 provider（issuer / client_id / secret 如上）。
3. 登出後登入頁應出現該 provider 的 SSO 按鈕。

**驗證 discovery（設定 provider 前先做，可省下大量誤判）**：
```bash
# 後端容器內（go-oidc 實際走的路徑）——回應的 issuer 必須與設定值逐字相同
docker compose exec backend wget -qO- http://dex.localhost:5556/dex/.well-known/openid-configuration
# 瀏覽器側（host 端）
curl -s http://dex.localhost:5556/dex/.well-known/openid-configuration
```

> **為什麼 hostname 必須是 `dex.localhost`**：go-oidc 對 discovery 回應的 issuer 做**完整字串比對**，
> 故後端（容器內解析）與瀏覽器（host 端解析）必須用同一個字串。IP 字面值不可行：backend 容器內的
> `127.0.0.1` 指向 backend 自己，而 `extra_hosts` 只能改 hostname 解析、改不了 IP 字面值的 loopback 語義。
> `dex.localhost` 則兩端皆可達：compose 的 network alias 使容器內 DNS 解析至 dex 容器，
> 瀏覽器端依 RFC 6761 解析至 loopback 再經 `127.0.0.1:5556` port mapping 到同一個 dex。
> 改 alias、改埠或改 `docker/dex/config.yaml` 的 issuer，三者必須同步。

> dex 只存在於 `docker-compose.dev.yml`，正式版不含此服務；埠綁 `127.0.0.1` 不暴露到 LAN。

## 測試錄製與回放功能

### SSH 錄製回放

1. 建立 SSH 連線並執行一些命令
2. 斷開連線
3. 前往「連線管理」的歷史會話列表
4. 點該筆會話查看詳情
5. 應看到 asciinema 播放器，可播放終端操作

### RDP 錄製回放

1. 建立 RDP 連線並操作桌面
2. 斷開連線
3. 前往「連線管理」的歷史會話列表
4. 點該筆會話查看詳情
5. 應看到 Guacamole 播放器，可回放圖形操作

## 營運程序

本文件涵蓋的是**把系統跑起來**。實際營運需要的程序另見 `docs/ops/`：

| 文件 | 何時需要 |
|---|---|
| [備份與還原](ops/backup-and-restore.md) | 部署完成後立即建立備份機制；**KEK 材料的保管前提務必在部署前讀過**，某些模式下材料遺失即資料永久不可解 |
| [部署與升級 SOP](ops/upgrade-sop.md) | 每次版本升級前。**本版不提供 migration 回滾**，升級失敗時唯一退路是還原備份，故備份時點須先決定 |
| [部署形態限制](ops/deployment-topology-limits.md) | 規劃架構時。1.0 為單實例部署，多副本與滾動更新皆不支援 |
| [平台自身特權憑證輪替](ops/privileged-credential-rotation.md) | 定期輪替，或人員異動時。含 LDAP bind、通知通道 secret、KEK／DEK 與 env 側鑰 |

## 下一步

- 查看 [README.md](README.md)（繁中）或 [README.md](../../README.md)（英文）了解專案架構與文檔地圖
- 開發流程（OpenSpec、commit 規範、驗證慣例）見 [CONTRIBUTING.md](CONTRIBUTING.md)
- 架構不變式與測試紀律見 [dev/conventions.md](../dev/conventions.md)、[dev/testing.md](../dev/testing.md)

## API 文檔

API 文檔的唯一事實源是 [API_SPEC.md](../API_SPEC.md)；本專案不維護由註解生成的第二份
API 產物。

其中的**端點索引**由測試自實際路由註冊生成，並由 `TestAPIIndex` 守衛雙向相等：
索引缺路由或含幽靈條目都會使測試變紅。動到路由後重新生成（在**開發版**下執行；
`.env` 已啟用 `COMPOSE_FILE=docker-compose.dev.yml` 時不需帶 `-f`）：

```bash
docker compose run --rm --no-deps -v ./docs:/app/cmd/server/testdata/docs-rw backend \
  go test ./cmd/server -run '^TestAPIIndex$' -update
```

平時執行測試的容器只有唯讀的 `docs/` 掛載（守衛不得竄改其驗證對象），故重新生成
必須用上述額外加掛可寫點的一次性容器。索引以外的散文章節仍為人工維護。

路由本身另有 golden baseline 保護（`cmd/server/testdata/route-golden`）。刻意變更
路由後同樣需重新生成，且**其 diff 須在 commit 中逐條審視**：

```bash
docker compose exec backend go test ./cmd/server -run '^TestRoutesMatchGolden$' -update
```
