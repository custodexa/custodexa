<div align="center">
  <img src="../assets/brand/logo.png" alt="Custodexa — Guard Access. Preserve Evidence." width="440">
</div>

<p align="center"><a href="../../README.md">English</a> | <b>繁體中文</b> | <a href="../ja/README.md">日本語</a> | <a href="../README.md">其他語言 →</a></p>
<p align="center"><a href="#快速開始">快速開始</a> · <a href="https://custodexa.org/">官方網站</a> · <a href="https://custodexa.org/docs/quickstart/">線上文件</a></p>
<p align="center">
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=alert_status" alt="Quality Gate"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=security_rating" alt="Security Rating"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=sqale_rating" alt="Maintainability Rating"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=custodexa_custodexa"><img src="https://sonarcloud.io/api/project_badges/measure?project=custodexa_custodexa&metric=reliability_rating" alt="Reliability Rating"></a>
  <a href="https://github.com/custodexa/custodexa/releases"><img src="https://img.shields.io/github/v/release/custodexa/custodexa" alt="Latest release"></a>
  <a href="https://github.com/custodexa/custodexa/commits"><img src="https://img.shields.io/github/last-commit/custodexa/custodexa" alt="Last commit"></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-blue" alt="License: AGPL-3.0-only"></a>
</p>

**誰連了什麼、做了什麼，錄影說了算。**

開源特權存取閘道。瀏覽器就是入口，靶機零安裝，每一次連線先過政策再開通。
會話留下錄影；文字終端另留下指令或語句紀錄。證據包附有可供稽核人員離線驗證的簽章。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/architecture-dark.svg">
    <img alt="架構圖：操作者用瀏覽器經 Custodexa 閘道（認證閘、政策引擎、協議代理、稽核、證據出口）連向 SSH、RDP/VNC、資料庫與 Kubernetes 靶機，靶機零安裝；全協議支援會話錄影，文字終端另有指令或語句紀錄，稽核區間由 Ed25519 檢查點鏈存證。" src="../assets/architecture-light.svg" width="920">
  </picture>
</p>

## 快速開始

受支援的 Linux 伺服器以安裝包與 `custodexa.sh` 安裝、備份及升級；`scripts/quickstart.sh` 用於開發和 macOS／Windows 試用。

不支援把平台安裝在 CentOS 7。管理腳本需要 Bash 4.4 以上，可用 `bash --version` 查詢。CentOS 7 仍可作為被平台管理的主機。

磁碟：至少 40 GB 可用空間，其中 Docker 資料目錄約需 10 GB。錄影與備份另外計算，增長估算見[容量與儲存規劃](./QUICKSTART.md#6-容量與儲存規劃)。升級到 1.23.0 需要額外的可用空間來轉換資料庫：約資料庫大小的兩倍，再加 2 GiB（[細節](./ops/upgrade-sop.md#把內建資料庫轉換到-postgresql-18)）。

從 1.14.0 起，發行版的下載引導腳本會取得最新版安裝包與 `SHA256SUMS`、核對安裝包 SHA-256、解壓到 `/opt/custodexa`，再開啟管理選單：

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash
```

要改用其他部署目錄時，加上 `--dir`：

```bash
set -o pipefail
curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh | sudo bash -s -- --dir /srv/custodexa
```

不帶 `--version` 時安裝最新版。要安裝指定版本，在 `--` 後面加上 `--version <版本>`。

若要先檢視引導腳本，先執行 `curl -fsSLO https://github.com/custodexa/custodexa/releases/latest/download/get-custodexa.sh`，再執行 `sudo bash get-custodexa.sh`。已有部署時不會覆寫，會交給現有的 `custodexa.sh`。引導腳本只核對 SHA-256；安裝包簽章請依下方步驟手動驗證，映像簽章由 `custodexa.sh` 處理。

在 Bash 或 Zsh 先執行 `set -o pipefail`，引導腳本下載失敗時整段管線才會回報非零結束碼。先下載再執行時，請確認下載成功後才執行第二行。將 `CX_GET_RELEASE_BASE` 指向其他發行端點，表示同時信任該來源的安裝包與 `SHA256SUMS`；雜湊相符本身不證明發行者身分。

若要手動驗證安裝包簽章，把 `custodexa-<版本>.tar.gz`、`SHA256SUMS`、
`SHA256SUMS.sigstore.json` 下載到同一個目錄，先驗證，再解開並安裝。第一行從發行版的
`MANIFEST.json` 讀出最新版本；要改用其他版本，直接自行設定，例如 `VERSION=X.Y.Z`：

```bash
VERSION=$(curl -fsSL https://github.com/custodexa/custodexa/releases/latest/download/MANIFEST.json | sed -n 's/.*"version": *"\([0-9][0-9.]*\)".*/\1/p')
base=https://github.com/custodexa/custodexa/releases/download/v${VERSION}
curl -fsSL -O "$base/custodexa-${VERSION}.tar.gz" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json"
sha256sum --ignore-missing -c SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/custodexa/custodexa/.github/workflows/release-images.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
sudo tar -xzf "custodexa-${VERSION}.tar.gz" -C /opt
sudo /opt/custodexa/custodexa.sh install
```

`install` 會在寫入任何檔案前先檢查主機，產生 `.env` 與其中的機密，取得發行映像並與發行清單摘要核對（本機建置時則先核對安裝包原始碼），
啟動服務並等待後端回報就緒，最後輸出連線網址與 admin 登入資訊；你已經填好的值一律不動。
`custodexa.sh status` 可查看部署狀態，不做任何變更。離線主機、每一步的檢查與目錄結構，
見[用安裝包安裝](QUICKSTART.md#用安裝包安裝)。

其他指令：`backup` 寫出單一備份檔，可加密、可含錄影；`restore <備份檔>` 還原備份檔；`rollback` 回到上次升級前的版本；`start`、`stop` 啟動或停止整個部署。見[管理腳本做的備份](ops/backup-and-restore.md#38-管理腳本做的備份安裝包部署)。

腳本畫面依系統語系顯示，而 `sudo` 常會重設語系，畫面就會是英文。要繁體中文或日文畫面，
在任何 `custodexa.sh` 指令加上 `--lang zh-TW` 或 `--lang ja`；要用選單則執行
`sudo /opt/custodexa/custodexa.sh --lang zh-TW`。

`install --images-from source` 先核對安裝包內原始碼校驗和，再於本機建置 backend 與 frontend；速度較慢，上游映像、基底映像與建置依賴仍須取得，並非完全離線。預設 `auto` 依序嘗試本機、離線包、GHCR、Docker Hub、最後本機建置。無法連到映像倉庫的主機請用對應架構的映像包與 `custodexa.sh load`。

已安裝的部署可用 `sudo /opt/custodexa/custodexa.sh upgrade` 只查詢新版，不變更部署；用 `sudo /opt/custodexa/custodexa.sh upgrade <版本>` 或選單中的升級開始升級。腳本會預覽停機、停止服務並先備份，外接資料庫也包含在備份內。升級成功後，腳本會移除更舊版本的 backend 與 frontend 映像，只保留新版與前一版；加上 `--keep-images`（1.17.6 起）可略過這項清理。要還原映像已移除的舊版備份時，須重新取得該版映像，來源可以是映像倉庫或該版的離線映像包。升級不會自動回退。要回到舊版，執行 `sudo /opt/custodexa/custodexa.sh rollback`：新版沒有改動過資料庫時，它會切回前一版並保留資料；改動過時，它不做任何變更，並印出還原該次升級備份的 `restore` 指令或手動程序。見[升級 SOP](ops/upgrade-sop.md#以管理腳本升級)與[備份與還原 §5.1](ops/backup-and-restore.md#51-以管理腳本升級後回到升級前的版本)。舊版 git clone 部署會被 `custodexa.sh` 拒絕；請依[人工遷移段](ops/upgrade-sop.md#舊原始碼部署的手動遷移)規劃。

從 1.13.x 安裝包部署第一次升到 1.14.0 時，已安裝的 1.13.x 腳本不接受 `--images-from`；不帶此旗標執行，目標版會使用 `auto`。安裝 1.14.0 後，後續升級才可選原始碼建置。

要在 macOS、Windows 上評估，或參與開發，改從原始碼執行：

```bash
git clone https://github.com/custodexa/custodexa.git
cd custodexa
bash scripts/quickstart.sh --up
```

腳本會檢查 `.env`（沒有就從範本建立）、用 CSPRNG 生成缺少的機密、啟動服務並等待
後端健康，最後輸出連線網址與 admin 登入資訊；你已經填好的值一律不動。

出貨預設下，平台自身的根金鑰**永不落地**。首次造訪會先進入**主金鑰初始化頁**，
金鑰在你的瀏覽器本地生成。務必保存好：之後每次重啟都停在已封存狀態，要再輸入才解封。
接著才是登入與強制改密。無人值守的部署可在 `.env` 改用 env 或 KMS 金鑰模式。想手動設定？照
`.env.example` 內的逐項說明複製編輯後，用 `bash scripts/quickstart.sh --up` 啟動即可。
Linux 主機在第一次啟動之前要先準備錄影目錄，做法見[啟動服務](QUICKSTART.md#3-啟動服務)。
Windows 請在 WSL 內執行腳本。

服務對外走 https，埠為 443（80 會導向它），網址不必帶埠號；主機上這兩個埠已經有別的
服務時，在 `.env` 以 `TLS_HTTPS_PORT` 與 `TLS_HTTP_PORT` 改成另一組。出貨預設用產品自己產生的憑證，
故在你安裝隨附的憑證授權單位之前，瀏覽器會顯示警告：從 `/custodexa-ca.crt` 下載它，
派發到會連進來的機器即可。要把 TLS 交給既有的負載平衡器，做法見 [docs/QUICKSTART.md](../QUICKSTART.md)：在 `.env` 設 `TLS_MODE=external`。同樣地，
PostgreSQL 放在你自己的伺服器上只要一行 `EXTERNAL_DB_HOST`，其餘由腳本推導，細節見同一份指南。

要改用自己的主機名，把它寫進 `.env`，代理設定會在啟動時帶入。首次啟動產生的憑證會留在 `tls/`，
直到你刪除或換掉它；做法與套用指令見[改用自己的網域或憑證](QUICKSTART.md#改用自己的網域或憑證)。

```bash
TLS_DOMAIN=bastion.example.com
PUBLIC_BASE_URL=https://bastion.example.com
# 僅在自備 tls/fullchain.pem 與 tls/privkey.pem 時：
TLS_MODE=provided
```

以 `admin` 加上初始密碼登入（安裝時畫面印出的那組，或你在 `.env` 設定的值），首次登入會先引導你改密，
之後就能開始加資產、發起連線。

沒有出廠預設的密碼或金鑰。`.env` 的 `JWT_SECRET`、`DB_PASSWORD` 與 `ADMIN_INITIAL_PASSWORD`
都必須是你自己的值（缺的由兩支腳本生成）；主金鑰在預設模式下來自初始化頁，其他金鑰模式則來自
`ENCRYPTION_KEY` 或 KMS。這是刻意的：堡壘機不該帶著預設憑證上線。
完整設定選項、開發模式與故障排除見 [docs/QUICKSTART.md](../QUICKSTART.md)。

**想參與開發？** 在 `.env` 取消 `COMPOSE_FILE=docker-compose.dev.yml` 的註解即切到開發版
（前後端熱重載，並附可供連線測試的靶機）。開發版有自己的資料庫與入口，所以腳本會拒絕它與
`EXTERNAL_DB_HOST` 或 `TLS_MODE=external` 並用。入口見 [CONTRIBUTING.md](../../CONTRIBUTING.md)。

## 為什麼需要它

管理一群伺服器與資料庫的團隊，遲早會撞上同一批問題：

- **出事之後查不到。** 誰在什麼時候連過哪台機器、做了什麼？只剩 shell history 和猜測。
- **憑證滿天飛。** root 密碼與資料庫帳密在筆記軟體和聊天視窗裡傳來傳去，離職一個人就要全面換密。
- **稽核要證據。** 口頭說「我們有管控」過不了關，要拿得出完整的操作紀錄與錄影。

## 一次連線，五道關卡

每一場會話都走這條路，證據在路上就做好了。

| | 做什麼 |
|---|---|
| **01 認證閘** | 本機帳號、LDAP 與 Active Directory、OIDC 單一登入、TOTP 雙因子，以及目錄服務中斷那天的破窗路徑。 |
| **02 政策引擎** | 每台資產設直連、填事由、須核准三段。核准通過的當下就發出限時授權，中間沒有空窗，「這個人為什麼能連」有答案。角色權限控到誰能用哪個帳號連哪台機器。 |
| **03 協議代理** | SSH、RDP、VNC、MySQL、PostgreSQL、SQL Server、Redis、Kubernetes exec，各自在瀏覽器開一個分頁。憑證在這一層終結，不進瀏覽器，配一次性 connect token 與 host key 驗證。危險指令與資料庫語句可告警、可當場阻斷，剪貼簿與檔案傳輸內容留痕。 |
| **04 憑證輪替** | Linux 與 Windows 本機帳號排程改密，新密碼在靶機端自驗，失敗在靶機端回滾。輪替證據報告逐帳號列出多久沒換過。 |
| **05 錄影與稽核** | 全協議錄影回放（可快轉、拖進度條），指令與語句軌跡經虛擬螢幕重組，能處理 vim 這類全螢幕程式；webhook 告警；檢查點鏈定期存證；證據包內含清單檔與簽章，異地副本存到物件儲存。 |

告警、待核准申請與緊急連線事後審閱可批次處理，並逐筆顯示結果。
儀表板可連到操作日誌，查看歷次每日安全簽核。
每個通知通道可選擇推送全部告警、中高等級告警或僅高等級告警，預設推送全部告警。
合規對照頁可產生簽章報告，並於選定的保存期限內從下載中心取得。

**真正開源，單一版本。** 沒有企業版，也沒有付費解鎖的功能。
你看到的就是全部，授權為 AGPL-3.0-only。

**部署簡單。** docker compose 一條指令，出廠即走 https。
後端須能連線至目標主機，以及已設定的外部身分提供者、金鑰託管服務、
通知通道或離機儲存服務。

## 怎麼跟現有做法比

比的是做法，不是廠牌。每一欄描述的是常見形態，你的環境可能不同；
每一格的判讀標準與查證日期在[對照頁](https://custodexa.org/docs/compare/)。

| | SSH 跳板機 | VPN | 開源堡壘機 | 商用 PAM | Custodexa |
|---|---|---|---|---|---|
| **存取邊界** | 放行整台登入主機 | 放行一整段網路 | 以單台目標為授權單位 | 以單台目標或帳號為授權單位 | 每台資產可設直連、填事由、須核准 |
| **連線前核准** | 沒有核准環節 | 通道建立時一次性授權 | 依實作，逐次核准少見 | 具備申請與核准流程 | 核准當下發出限時授權，中間沒有空窗 |
| **資料庫語句稽核** | 不在管轄內 | 以網路層為界，不解析語句 | 依實作，涵蓋部分協定 | 依版本，部分具備 | 語句先留痕再執行，危險語句可即時阻斷 |
| **證據封裝** | 自行從日誌彙整 | 連線日誌自行彙整 | 提供紀錄與錄影匯出 | 提供報表與匯出 | 單一 ZIP 內含清單檔與簽章，逐檔雜湊可離線驗證 |
| **憑證輪替** | 人工維護 | 交由目錄服務維護 | 依實作，以人工維護 | 具備排程輪替 | Linux 與 Windows 排程改密，附輪替證據報告 |
| **授權條款** | 沿用作業系統既有元件的授權 | 依實作，開源與商用並存 | 開源授權為主 | 商用訂閱或永久授權 | 開源，AGPL-3.0-only，程式碼可自行查核 |

## 畫面

| | |
|---|---|
| ![儀表板總覽](../../screenshots/dashboard-overview.png) | ![工作區網頁終端](../../screenshots/workspace-terminal.png) |
| ![會話錄影回放與指令記錄](../../screenshots/session-playback.png) | ![指令稽核](../../screenshots/command-audit.png) |

左上起：儀表板總覽、工作區網頁終端（含使用者浮水印）、會話錄影回放與指令記錄、指令稽核搜尋。

## 技術架構

**後端** Go · Gin · GORM · PostgreSQL 18　**前端** Vue 3 · Element Plus · Vite
**文字終端** xterm.js ＋ 後端原生代理　**圖形協議** Apache Guacamole（guacd，僅 RDP/VNC）

兩個貫穿全系統的架構決策：

- **握手全部在後端完成**，瀏覽器只是顯示器與鍵盤。這就是「前端拿不到明文憑證」的由來。
  實作見 `backend/internal/proxy/`。
- **SSH、資料庫 CLI、K8s exec 共用同一條文字終端鏈路**，錄影、指令稽核、阻斷、監看
  四件事只實作一次，六種文字協議（SSH、MySQL、PostgreSQL、SQL Server、Redis、K8s exec）
  一致生效。RDP、VNC 會話經 guacd 處理，同樣錄影。

## AI agent 接入

MCP 服務端由 Custodexa 後端直接提供，以 streamable HTTP 開在 `POST /api/v1/mcp`，
不必另外部署。

支援 streamable HTTP 的宿主直接連到 `https://<你的 Custodexa>/api/v1/mcp`，
以 `Authorization: Bearer` 帶上 agent token。只能用 stdio 啟動本機服務的宿主，改跑
[`custodexa-mcp`](https://github.com/custodexa/custodexa-mcp) 轉接頭：它把每一次呼叫轉送到
同一個端點，自己不做任何判定。安裝用 `go install github.com/custodexa/custodexa-mcp@latest`，
或從它的 [Releases](https://github.com/custodexa/custodexa-mcp/releases) 下載二進位檔。

agent 通道開放到哪裡：

- **agent 的自助建立出廠為關閉。** 由管理員建立 agent，並為每一個指定一位人類負責人；
  安全政策開放自助建立之後，任何啟用中的人類使用者都能建立自己名下的 agent。
- **每一把 agent token 都必須設到期時間。** 明文只在發出當下顯示一次。
- **agent 只能連線經 `request_access` 申請並核准的資產。** 設為「需審核人核准」的資產，申請會等人類審核者決定；
  設為「不需申請」或「填寫理由即可連線」的資產在建單當下即核准，出廠預設是「不需申請」。
- **每一次工具呼叫都留紀錄。** 工具帳本保存參數與判定結果，被拒絕的呼叫也在內；
  無法歸屬到該 agent 自己的任務或會話的呼叫會被拒絕，記在 HTTP 請求稽核。
- **回傳給 agent 的內容經遮罩，錄影保留原始畫面。** 遮罩只取代已啟用的輸出規則命中的片段，
  出廠規則涵蓋卡號與私鑰標頭。

十項工具與其行為見 [docs/API_SPEC.md](../API_SPEC.md) 的 MCP 章；token 輪替、事件處置與
agent 的核准設定見 [ops/deployment-topology-limits.md](ops/deployment-topology-limits.md)。

## 預建映像

自 1.13.0 起，每個版本 tag 都由 CI 建置 backend 與 frontend 映像並發佈，
架構為 `linux/amd64` 與 `linux/arm64`：

| Registry | 映像 |
|---|---|
| GitHub Container Registry（主） | `ghcr.io/custodexa/backend`、`ghcr.io/custodexa/frontend` |
| Docker Hub（鏡像，digest 相同） | `docker.io/custodexa/backend`、`docker.io/custodexa/frontend` |

tag 跟著版本號走：

- 正式版 `vX.Y.Z` 的 tag 為 `X.Y.Z`。它是該 minor 線最高的版本時一併取得 `X.Y`；
  在 GitHub Container Registry 上，它是全部正式版中最高的版本時再取得 `latest`。
- Docker Hub 只有 `X.Y.Z` 與 `X.Y`，永遠沒有 `latest` tag。
- 預發版只以完整版號發佈在 GitHub Container Registry，不鏡像到 Docker Hub。
- 已發佈的 `X.Y.Z` 不會被覆寫；修正一律以新的修訂版發出。

每顆映像都由本 repo 的發佈 workflow 簽章，並附建置出處證明（provenance）與 SPDX 格式的
SBOM attestation。驗證前先把 `VERSION` 設成你拉取的版本，例如 `VERSION=X.Y.Z`：

```bash
cosign verify ghcr.io/custodexa/backend:${VERSION} \
  --certificate-identity "https://github.com/custodexa/custodexa/.github/workflows/release-images.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
gh attestation verify oci://ghcr.io/custodexa/backend:${VERSION} --repo custodexa/custodexa
gh attestation verify oci://ghcr.io/custodexa/backend:${VERSION} --repo custodexa/custodexa \
  --predicate-type https://spdx.dev/Document/v2.3
```

第一條驗簽章，第二條驗建置出處證明，第三條驗 SBOM，SBOM 列出映像內的套件與版本。
同樣的指令也適用於 `frontend`，以及 `docker.io/custodexa/` 下的 Docker Hub 鏡像。

每顆映像在 `/usr/share/doc/custodexa/` 內附本專案的 `LICENSE`、`NOTICE`、
`THIRD-PARTY-LICENSES.md` 與 `licenses/`，並標註 `org.opencontainers.image.licenses=AGPL-3.0-only`。
本專案不發佈 guacd 映像：編排檔直接使用官方的 `guacamole/guacd:1.6.0`，以 digest 釘定。

預設 `auto` 模式先用發行清單摘要核對發行映像，只有其他來源失敗時才從已核對的安裝包原始碼建置自家映像。
`--images-from source` 會直接建置自家映像，上游映像仍另行取得。啟動後逐一核對執行中容器與記錄的 image ID。從原始碼執行的方式不變。repo 內的編排檔不引用這些已發佈的映像：`scripts/quickstart.sh`
仍從原始碼樹建置 `custodexa/backend:latest` 與 `custodexa/frontend:latest`，且永不拉取（`pull_policy: never`）。

## 文檔地圖

快速入門、維運指南、安全說明與貢獻指南均提供英文、繁體中文及日文版本；API 與資料庫參考文件維持單一語言。所有文件的索引見[文件索引](../README.md)。

| 你想做什麼 | 讀這些 |
|------|------|
| 部署與日常維運 | [QUICKSTART.md](QUICKSTART.md)（啟動、設定、故障排除）；[ops/](ops/)（備份還原、升級、部署形態、平台憑證輪替、備援接手）；英文正本在 [docs/](../) |
| 參與開發 | [CONTRIBUTING.md](../../CONTRIBUTING.md)（DCO、工作流程）；[docs/dev/](../dev/)（架構與測試紀律）；[openspec/specs/](../../openspec/specs/)（行為規格，細節以此為準） |
| 查 API 與資料庫 | [docs/API_SPEC.md](../API_SPEC.md)、[docs/DB_SCHEMA.md](../DB_SCHEMA.md) |
| 回報安全問題 | [SECURITY.md](SECURITY.md)（私密回報管道與處置方式；英文版在[repo 根目錄](../../SECURITY.md)） |

## 設計邊界

部署前值得知道的界線：

- **它管的是「經過它的連線」**。若目標主機仍開放直連，那些流量不在它的視野內。
  請用網路層（防火牆／安全群組）把直連封掉，讓堡壘機成為唯一入口。
- **文字指令稽核有先天極限**（例如某些全螢幕程式的邊角行為、無回顯輸入）。
  有爭議時，以**連線錄影回放**為事實來源，錄影記的是實際畫面，不經任何重組推斷。
- **稽核寫入失敗不會中斷你的連線**，但介面會明確提示降級狀態，不會假裝一切正常。

## 參考專案

- [Apache Guacamole](https://guacamole.apache.org/) - 無客戶端遠端桌面閘道

## 授權

本專案以 **GNU Affero General Public License 第 3 版（僅此版本，AGPL-3.0-only）** 授權發佈，全文見 [LICENSE](../../LICENSE)。

AGPL 的網路服務條款（第 13 條）要求：若你修改本軟體並透過網路提供服務給使用者，
須同時向這些使用者提供修改後的完整原始碼。

**單一版本，不分級。** 沒有企業版、沒有付費解鎖的功能、也沒有另行授權的模組。
貢獻採 DCO 而非 CLA（見 [CONTRIBUTING.md](../../CONTRIBUTING.md)），
專案不要求、也不持有把外部貢獻改以閉源授權散布的權利。

### 第三方元件

散布物另含 297 個第三方元件，各自保留其原授權，清單見
[THIRD-PARTY-LICENSES.md](../../THIRD-PARTY-LICENSES.md)；
Apache License 2.0 元件的歸屬聲明見 [NOTICE](../../NOTICE)；授權正文副本在 [`licenses/`](../../licenses/)。

容器映像以 Alpine Linux 為基礎系統，內含以獨立行程執行的 GPL／LGPL 元件。
其版本表與對應源碼的取得方式（依 GPL-3.0 §6(d)／GPL-2.0 §3 末段，以指向公開源碼庫的方式提供，
取不到時可開 issue 由我們協助取得），見
[THIRD-PARTY-LICENSES.md](../../THIRD-PARTY-LICENSES.md) 第 3 節。
