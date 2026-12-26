# 第三方元件與授權

> 第 1 節表格為機器生成；獨立複核方式見第 4 節。

本產品以 GNU Affero General Public License 第 3 版（僅此版本，SPDX：`AGPL-3.0-only`）授權
（全文見 [LICENSE](LICENSE)）。散布物中另含下列第三方元件，
各自保留其原授權。Apache License 2.0 元件的歸屬聲明（該授權第 4(d) 條）見 [NOTICE](NOTICE)。

授權正文副本置於 [`licenses/`](licenses/)，來源與雜湊見第 2.1 節。

## 致謝

本產品建立在下列 352 個開源元件之上。

瀏覽器能操作 RDP 與 VNC，來自 Apache Guacamole；
SSH 連線與密碼雜湊來自 `golang.org/x/crypto`，
即時會話由 `gorilla/websocket` 承接。
資料層有 GORM 與各家資料庫驅動，
介面是 Vue、Element Plus 與 Vite，介面上的 icon 出自 Lucide，
執行環境則是 Alpine Linux 與其上的系統套件。

謝謝這些專案的維護者。下列清單是授權合規的記錄，也是我們用了哪些人的成果的說明。

清單若有遺漏或錯誤，歡迎依 [SECURITY.md](SECURITY.md) 的管道告知，我們會盡快更正。

---

## 1. 編入產品的第三方元件

範圍：**編入後端二進位的 Go 模組**（`go list -deps ./...` 的 build 範圍）、
**編入前端產物的 npm 套件**（`package-lock.json` 非 dev 範圍）、
以及**繞過套件管理員、隨版控直接出貨的前端資產**（`vendored-js`）。

不含：僅在建置或測試時使用而未進入產物的依賴（dev／test／graph 範圍）；
映像內其他獨立行程的元件見第 3 節。

本表也列入後端映像另行建置的 `sqlcmd`（`github.com/microsoft/go-sqlcmd` v1.10.0）
與其 Go 相依。兩個執行檔使用同一模組的不同版本時分列，同版本則合併計入兩者編入的套件。

共 **352** 個相異元件，包含 Go 模組 228、npm 套件 123、vendored-js 1。
npm 鎖檔的 125 列中，`emoji-regex@8.0.0` 與 `string-width@4.2.3` 各出現於兩條安裝路徑。

授權欄依元件隨附的授權檔正文判定；npm 套件沒有附授權檔時，採用它宣告的授權。
Go 模組除了根目錄的授權檔，也計入編入的子目錄自帶的授權檔。
以 `AND` 連接表示元件的不同部分各有授權，全部都適用。

授權分佈：

- 只有一種授權的 325 個，包含 MIT 175、Apache-2.0 96、BSD-3-Clause 36、ISC 10、BSD-2-Clause 5、MPL-2.0 3。
- 多種授權並存的 27 個，包含 Apache-2.0 AND BSD-3-Clause 17、Apache-2.0 AND MIT 5、BSD-3-Clause AND MIT 2，
  另有三種組合各 1 個（Apache-2.0 AND BSD-3-Clause AND MIT、BSD-2-Clause AND BSD-3-Clause AND ISC、ISC AND MIT）。

兩類合計，適用 Apache-2.0 的元件共 119 個。

<!-- BEGIN GENERATED: shipped-components -->
| 生態 | 元件 | 版本 | 授權 |
|---|---|---|---|
| go | cel.dev/expr | v0.25.2 | Apache-2.0 |
| go | cloud.google.com/go | v0.123.0 | Apache-2.0 |
| go | cloud.google.com/go/auth | v0.23.2 | Apache-2.0 |
| go | cloud.google.com/go/auth/oauth2adapt | v0.2.8 | Apache-2.0 |
| go | cloud.google.com/go/compute/metadata | v0.9.0 | Apache-2.0 |
| go | cloud.google.com/go/iam | v1.12.0 | Apache-2.0 |
| go | cloud.google.com/go/kms | v1.33.0 | Apache-2.0 |
| go | cloud.google.com/go/longrunning | v1.2.0 | Apache-2.0 |
| go | cloud.google.com/go/monitoring | v1.30.0 | Apache-2.0 |
| go | cloud.google.com/go/storage | v1.66.0 | Apache-2.0 |
| go | filippo.io/edwards25519 | v1.2.0 | BSD-3-Clause |
| go | github.com/Azure/azure-sdk-for-go/sdk/azcore | v1.21.0 | MIT |
| go | github.com/Azure/azure-sdk-for-go/sdk/azidentity | v1.13.1 | MIT |
| go | github.com/Azure/azure-sdk-for-go/sdk/internal | v1.11.2 | MIT |
| go | github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys | v1.4.0 | MIT |
| go | github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/internal | v1.2.0 | MIT |
| go | github.com/Azure/go-ntlmssp | v0.1.1 | MIT |
| go | github.com/AzureAD/microsoft-authentication-library-for-go | v1.6.0 | MIT |
| go | github.com/ChrisTrenkamp/goxpath | v0.0.0-20210404020558-97928f7e12b6 | MIT |
| go | github.com/GoogleCloudPlatform/opentelemetry-operations-go/detectors/gcp | v1.33.0 | Apache-2.0 |
| go | github.com/GoogleCloudPlatform/opentelemetry-operations-go/exporter/metric | v0.57.0 | Apache-2.0 |
| go | github.com/GoogleCloudPlatform/opentelemetry-operations-go/internal/resourcemapping | v0.57.0 | Apache-2.0 |
| go | github.com/alecthomas/chroma/v2 | v2.23.1 | MIT |
| go | github.com/aws/aws-sdk-go-v2 | v1.45.1 | Apache-2.0 AND BSD-3-Clause |
| go | github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream | v1.7.20 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/config | v1.33.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/credentials | v1.20.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/feature/ec2/imds | v1.19.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/feature/s3/manager | v1.23.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/internal/configsources | v1.5.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 | v2.8.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/internal/v4a | v1.5.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding | v1.13.19 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/internal/checksum | v1.11.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/internal/presigned-url | v1.14.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/internal/s3shared | v1.20.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/kms | v1.55.3 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/s3 | v1.109.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/signin | v1.7.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/sso | v1.35.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/ssooidc | v1.40.1 | Apache-2.0 |
| go | github.com/aws/aws-sdk-go-v2/service/sts | v1.47.1 | Apache-2.0 |
| go | github.com/aws/smithy-go | v1.28.1 | Apache-2.0 AND BSD-3-Clause |
| go | github.com/beorn7/perks | v1.0.1 | MIT |
| go | github.com/bodgit/ntlmssp | v0.0.0-20240506230425-31973bb52d9b | BSD-3-Clause |
| go | github.com/bodgit/windows | v1.0.1 | BSD-3-Clause |
| go | github.com/boombuler/barcode | v1.0.1 | MIT |
| go | github.com/cespare/xxhash/v2 | v2.3.0 | MIT |
| go | github.com/cncf/xds/go | v0.0.0-20260202195803-dba9d589def2 | Apache-2.0 |
| go | github.com/containerd/errdefs | v1.0.0 | Apache-2.0 |
| go | github.com/containerd/errdefs/pkg | v0.3.0 | Apache-2.0 |
| go | github.com/coreos/go-oidc/v3 | v3.14.1 | Apache-2.0 |
| go | github.com/creack/pty | v1.1.21 | MIT |
| go | github.com/davecgh/go-spew | v1.1.2-0.20180830191138-d8f796af33cc | ISC |
| go | github.com/distribution/reference | v0.6.0 | Apache-2.0 |
| go | github.com/dlclark/regexp2 | v1.11.5 | MIT |
| go | github.com/docker/distribution | v2.8.3+incompatible | Apache-2.0 |
| go | github.com/docker/docker | v28.5.2+incompatible | Apache-2.0 |
| go | github.com/docker/go-connections | v0.6.0 | Apache-2.0 |
| go | github.com/docker/go-metrics | v0.0.1 | Apache-2.0 |
| go | github.com/docker/go-units | v0.5.0 | Apache-2.0 |
| go | github.com/emicklei/go-restful/v3 | v3.11.0 | MIT |
| go | github.com/envoyproxy/go-control-plane/envoy | v1.37.0 | Apache-2.0 |
| go | github.com/envoyproxy/protoc-gen-validate | v1.3.3 | Apache-2.0 |
| go | github.com/felixge/httpsnoop | v1.0.4 | MIT |
| go | github.com/fsnotify/fsnotify | v1.9.0 | BSD-3-Clause |
| go | github.com/fxamacker/cbor/v2 | v2.9.4 | MIT |
| go | github.com/gabriel-vasile/mimetype | v1.4.3 | MIT |
| go | github.com/gin-contrib/cors | v1.7.1 | MIT |
| go | github.com/gin-contrib/sse | v1.1.0 | MIT |
| go | github.com/gin-gonic/gin | v1.9.1 | MIT |
| go | github.com/go-asn1-ber/asn1-ber | v1.5.8-0.20250403174932-29230038a667 | MIT |
| go | github.com/go-jose/go-jose/v4 | v4.1.6 | Apache-2.0 AND BSD-3-Clause |
| go | github.com/go-ldap/ldap/v3 | v3.4.13 | MIT |
| go | github.com/go-logr/logr | v1.4.2 | Apache-2.0 |
| go | github.com/go-logr/logr | v1.4.4 | Apache-2.0 |
| go | github.com/go-logr/stdr | v1.2.2 | Apache-2.0 |
| go | github.com/go-openapi/jsonpointer | v0.19.6 | Apache-2.0 |
| go | github.com/go-openapi/jsonreference | v0.20.2 | Apache-2.0 |
| go | github.com/go-openapi/swag | v0.22.4 | Apache-2.0 |
| go | github.com/go-pdf/fpdf | v0.9.0 | MIT |
| go | github.com/go-playground/locales | v0.14.1 | MIT |
| go | github.com/go-playground/universal-translator | v0.18.1 | MIT |
| go | github.com/go-playground/validator/v10 | v10.23.0 | MIT |
| go | github.com/go-sql-driver/mysql | v1.10.0 | MPL-2.0 |
| go | github.com/go-viper/mapstructure/v2 | v2.4.0 | MIT |
| go | github.com/go-viper/mapstructure/v2 | v2.5.0 | MIT |
| go | github.com/go-webauthn/webauthn | v0.18.2 | BSD-3-Clause |
| go | github.com/go-webauthn/x | v0.3.1 | BSD-2-Clause AND BSD-3-Clause AND ISC |
| go | github.com/gofrs/uuid | v4.4.0+incompatible | MIT |
| go | github.com/gogo/protobuf | v1.3.2 | BSD-3-Clause |
| go | github.com/golang-jwt/jwt/v5 | v5.3.1 | MIT |
| go | github.com/golang-sql/civil | v0.0.0-20220223132316-b832511892a9 | Apache-2.0 |
| go | github.com/golang-sql/sqlexp | v0.1.0 | BSD-3-Clause |
| go | github.com/golang/protobuf | v1.5.4 | BSD-3-Clause |
| go | github.com/google/gnostic-models | v0.6.8 | Apache-2.0 |
| go | github.com/google/go-cmp | v0.7.0 | BSD-3-Clause |
| go | github.com/google/go-tpm | v0.9.8 | Apache-2.0 |
| go | github.com/google/gofuzz | v1.2.0 | Apache-2.0 |
| go | github.com/google/jsonschema-go | v0.4.3 | MIT |
| go | github.com/google/s2a-go | v0.1.9 | Apache-2.0 |
| go | github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| go | github.com/googleapis/enterprise-certificate-proxy | v0.3.20 | Apache-2.0 |
| go | github.com/googleapis/gax-go/v2 | v2.24.0 | BSD-3-Clause |
| go | github.com/gorilla/mux | v1.8.1 | BSD-3-Clause |
| go | github.com/gorilla/websocket | v1.5.3 | BSD-2-Clause |
| go | github.com/hashicorp/go-cleanhttp | v0.5.2 | MPL-2.0 |
| go | github.com/hashicorp/go-uuid | v1.0.3 | MPL-2.0 |
| go | github.com/jackc/pgpassfile | v1.0.0 | MIT |
| go | github.com/jackc/pgservicefile | v0.0.0-20240606120523-5a60cdf6a761 | MIT |
| go | github.com/jackc/pgx/v5 | v5.9.2 | MIT |
| go | github.com/jackc/puddle/v2 | v2.2.2 | MIT |
| go | github.com/jcmturner/aescts/v2 | v2.0.0 | Apache-2.0 |
| go | github.com/jcmturner/dnsutils/v2 | v2.0.0 | Apache-2.0 |
| go | github.com/jcmturner/gofork | v1.7.6 | BSD-3-Clause |
| go | github.com/jcmturner/goidentity/v6 | v6.0.1 | Apache-2.0 |
| go | github.com/jcmturner/gokrb5/v8 | v8.4.4 | Apache-2.0 |
| go | github.com/jcmturner/rpc/v2 | v2.0.3 | Apache-2.0 |
| go | github.com/jinzhu/inflection | v1.0.0 | MIT |
| go | github.com/jinzhu/now | v1.1.5 | MIT |
| go | github.com/josharian/intern | v1.0.0 | MIT |
| go | github.com/json-iterator/go | v1.1.12 | MIT |
| go | github.com/kr/fs | v0.1.0 | BSD-3-Clause |
| go | github.com/kylelemons/godebug | v1.1.0 | Apache-2.0 |
| go | github.com/leodido/go-urn | v1.4.0 | MIT |
| go | github.com/mailru/easyjson | v0.7.7 | MIT |
| go | github.com/masterzen/simplexml | v0.0.0-20190410153822-31eea3082786 | Apache-2.0 |
| go | github.com/masterzen/winrm | v0.0.0-20260407182533-5570be7f80cf | Apache-2.0 |
| go | github.com/mattn/go-isatty | v0.0.20 | MIT |
| go | github.com/mattn/go-runewidth | v0.0.3 | MIT |
| go | github.com/mattn/go-runewidth | v0.0.9 | MIT |
| go | github.com/mattn/go-sqlite3 | v1.14.22 | MIT |
| go | github.com/matttproud/golang_protobuf_extensions | v1.0.1 | Apache-2.0 |
| go | github.com/microsoft/go-mssqldb | v1.9.7 | BSD-3-Clause AND MIT |
| go | github.com/microsoft/go-mssqldb | v1.9.8 | BSD-3-Clause AND MIT |
| go | github.com/microsoft/go-sqlcmd | v1.10.0 | MIT |
| go | github.com/moby/docker-image-spec | v1.3.1 | Apache-2.0 |
| go | github.com/modelcontextprotocol/go-sdk | v1.8.0 | Apache-2.0 AND MIT |
| go | github.com/modern-go/concurrent | v0.0.0-20180306012644-bacd9c7ef1dd | Apache-2.0 |
| go | github.com/modern-go/reflect2 | v1.0.2 | Apache-2.0 |
| go | github.com/munnerz/goautoneg | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause |
| go | github.com/opencontainers/go-digest | v1.0.0 | Apache-2.0 |
| go | github.com/opencontainers/image-spec | v1.1.1 | Apache-2.0 |
| go | github.com/pelletier/go-toml/v2 | v2.2.4 | MIT |
| go | github.com/peterh/liner | v1.2.2 | MIT |
| go | github.com/philhofer/fwd | v1.2.0 | MIT |
| go | github.com/pkg/browser | v0.0.0-20240102092130-5ac0b6a4141c | BSD-2-Clause |
| go | github.com/pkg/errors | v0.9.1 | BSD-2-Clause |
| go | github.com/pkg/sftp | v1.13.10 | BSD-2-Clause |
| go | github.com/pquerna/otp | v1.5.0 | Apache-2.0 |
| go | github.com/prometheus/client_golang | v1.11.1 | Apache-2.0 |
| go | github.com/prometheus/client_golang | v1.23.2 | Apache-2.0 AND BSD-3-Clause |
| go | github.com/prometheus/client_model | v0.2.0 | Apache-2.0 |
| go | github.com/prometheus/client_model | v0.6.2 | Apache-2.0 |
| go | github.com/prometheus/common | v0.26.0 | Apache-2.0 |
| go | github.com/prometheus/common | v0.66.1 | Apache-2.0 |
| go | github.com/prometheus/procfs | v0.16.1 | Apache-2.0 |
| go | github.com/prometheus/procfs | v0.6.0 | Apache-2.0 |
| go | github.com/robfig/cron/v3 | v3.0.1 | MIT |
| go | github.com/sagikazarmark/locafero | v0.11.0 | MIT |
| go | github.com/segmentio/asm | v1.1.3 | MIT |
| go | github.com/segmentio/encoding | v0.5.4 | MIT |
| go | github.com/shopspring/decimal | v1.4.0 | MIT |
| go | github.com/sourcegraph/conc | v0.3.1-0.20240121214520-5f936abd7ae8 | MIT |
| go | github.com/spf13/afero | v1.15.0 | Apache-2.0 |
| go | github.com/spf13/cast | v1.10.0 | MIT |
| go | github.com/spf13/cobra | v1.10.2 | Apache-2.0 |
| go | github.com/spf13/pflag | v1.0.10 | BSD-3-Clause |
| go | github.com/spf13/viper | v1.21.0 | MIT |
| go | github.com/spiffe/go-spiffe/v2 | v2.7.0 | Apache-2.0 |
| go | github.com/subosito/gotenv | v1.6.0 | MIT |
| go | github.com/tidwall/transform | v0.0.0-20201103190739-32f242e2dbde | ISC |
| go | github.com/tinylib/msgp | v1.6.4 | MIT |
| go | github.com/ugorji/go/codec | v1.3.0 | MIT |
| go | github.com/x448/float16 | v0.8.4 | MIT |
| go | github.com/yosida95/uritemplate/v3 | v3.0.2 | BSD-3-Clause |
| go | go.opentelemetry.io/auto/sdk | v1.1.0 | Apache-2.0 |
| go | go.opentelemetry.io/auto/sdk | v1.2.1 | Apache-2.0 |
| go | go.opentelemetry.io/contrib/detectors/gcp | v1.44.0 | Apache-2.0 AND BSD-3-Clause |
| go | go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc | v0.68.0 | Apache-2.0 AND BSD-3-Clause |
| go | go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp | v0.60.0 | Apache-2.0 |
| go | go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp | v0.67.0 | Apache-2.0 AND BSD-3-Clause |
| go | go.opentelemetry.io/otel | v1.35.0 | Apache-2.0 |
| go | go.opentelemetry.io/otel | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| go | go.opentelemetry.io/otel/log | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| go | go.opentelemetry.io/otel/metric | v1.35.0 | Apache-2.0 |
| go | go.opentelemetry.io/otel/metric | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| go | go.opentelemetry.io/otel/sdk | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| go | go.opentelemetry.io/otel/sdk/metric | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| go | go.opentelemetry.io/otel/trace | v1.35.0 | Apache-2.0 |
| go | go.opentelemetry.io/otel/trace | v1.47.0 | Apache-2.0 AND BSD-3-Clause |
| go | go.yaml.in/yaml/v2 | v2.4.2 | Apache-2.0 AND MIT |
| go | go.yaml.in/yaml/v3 | v3.0.4 | Apache-2.0 AND MIT |
| go | golang.org/x/crypto | v0.48.0 | BSD-3-Clause |
| go | golang.org/x/crypto | v0.58.0 | BSD-3-Clause |
| go | golang.org/x/net | v0.51.0 | BSD-3-Clause |
| go | golang.org/x/net | v0.60.0 | BSD-3-Clause |
| go | golang.org/x/oauth2 | v0.36.0 | BSD-3-Clause |
| go | golang.org/x/sync | v0.24.0 | BSD-3-Clause |
| go | golang.org/x/sys | v0.41.0 | BSD-3-Clause |
| go | golang.org/x/sys | v0.49.0 | BSD-3-Clause |
| go | golang.org/x/term | v0.40.0 | BSD-3-Clause |
| go | golang.org/x/term | v0.47.0 | BSD-3-Clause |
| go | golang.org/x/text | v0.34.0 | BSD-3-Clause |
| go | golang.org/x/text | v0.43.0 | BSD-3-Clause |
| go | golang.org/x/time | v0.15.0 | BSD-3-Clause |
| go | google.golang.org/api | v0.295.0 | BSD-3-Clause |
| go | google.golang.org/genproto | v0.0.0-20260715232425-e75dac1f907d | Apache-2.0 |
| go | google.golang.org/genproto/googleapis/api | v0.0.0-20260715232425-e75dac1f907d | Apache-2.0 |
| go | google.golang.org/genproto/googleapis/rpc | v0.0.0-20260819154853-08b0e4226688 | Apache-2.0 |
| go | google.golang.org/grpc | v1.83.2 | Apache-2.0 |
| go | google.golang.org/protobuf | v1.36.12 | BSD-3-Clause |
| go | google.golang.org/protobuf | v1.36.6 | BSD-3-Clause |
| go | gopkg.in/inf.v0 | v0.9.1 | BSD-3-Clause |
| go | gopkg.in/yaml.v2 | v2.4.0 | Apache-2.0 AND MIT |
| go | gopkg.in/yaml.v3 | v3.0.1 | Apache-2.0 AND MIT |
| go | gorm.io/driver/postgres | v1.5.11 | MIT |
| go | gorm.io/driver/sqlite | v1.5.7 | MIT |
| go | gorm.io/gorm | v1.25.12 | MIT |
| go | k8s.io/api | v0.31.3 | Apache-2.0 |
| go | k8s.io/apimachinery | v0.31.3 | Apache-2.0 AND BSD-3-Clause |
| go | k8s.io/client-go | v0.31.3 | Apache-2.0 |
| go | k8s.io/klog/v2 | v2.130.1 | Apache-2.0 |
| go | k8s.io/kube-openapi | v0.0.0-20240228011516-70dd3763d340 | Apache-2.0 AND BSD-3-Clause |
| go | k8s.io/utils | v0.0.0-20240711033017-18e509b52bc8 | Apache-2.0 AND BSD-3-Clause |
| go | sigs.k8s.io/json | v0.0.0-20221116044647-bc3834ca7abd | Apache-2.0 AND BSD-3-Clause |
| go | sigs.k8s.io/structured-merge-diff/v4 | v4.4.1 | Apache-2.0 |
| go | sigs.k8s.io/yaml | v1.4.0 | Apache-2.0 AND BSD-3-Clause AND MIT |
| npm | @babel/helper-string-parser | 7.29.11 | MIT |
| npm | @babel/helper-validator-identifier | 7.29.7 | MIT |
| npm | @babel/parser | 7.29.11 | MIT |
| npm | @babel/runtime | 7.28.4 | MIT |
| npm | @babel/types | 7.29.11 | MIT |
| npm | @ctrl/tinycolor | 3.6.1 | MIT |
| npm | @element-plus/icons-vue | 2.3.2 | MIT |
| npm | @floating-ui/core | 1.7.3 | MIT |
| npm | @floating-ui/dom | 1.7.4 | MIT |
| npm | @floating-ui/utils | 0.2.10 | MIT |
| npm | @intlify/core-base | 11.4.22 | MIT |
| npm | @intlify/devtools-types | 11.4.22 | MIT |
| npm | @intlify/message-compiler | 11.4.22 | MIT |
| npm | @intlify/shared | 11.4.22 | MIT |
| npm | @jridgewell/sourcemap-codec | 1.6.0 | MIT |
| npm | @solid-primitives/refs | 1.1.2 | MIT |
| npm | @solid-primitives/transition-group | 1.1.2 | MIT |
| npm | @solid-primitives/utils | 6.3.2 | MIT |
| npm | @sxzz/popperjs-es | 2.11.7 | MIT |
| npm | @types/lodash | 4.17.20 | MIT |
| npm | @types/lodash-es | 4.17.12 | MIT |
| npm | @types/web-bluetooth | 0.0.16 | MIT |
| npm | @vue/compiler-core | 3.5.44 | MIT |
| npm | @vue/compiler-dom | 3.5.44 | MIT |
| npm | @vue/compiler-sfc | 3.5.44 | MIT |
| npm | @vue/compiler-ssr | 3.5.44 | MIT |
| npm | @vue/devtools-api | 6.6.4 | MIT |
| npm | @vue/reactivity | 3.5.44 | MIT |
| npm | @vue/runtime-core | 3.5.44 | MIT |
| npm | @vue/runtime-dom | 3.5.44 | MIT |
| npm | @vue/server-renderer | 3.5.44 | MIT |
| npm | @vue/shared | 3.5.44 | MIT |
| npm | @vueuse/core | 9.13.0 | MIT |
| npm | @vueuse/metadata | 9.13.0 | MIT |
| npm | @vueuse/shared | 9.13.0 | MIT |
| npm | @xterm/addon-fit | 0.10.0 | MIT |
| npm | @xterm/addon-search | 0.16.0 | MIT |
| npm | @xterm/addon-web-links | 0.11.0 | MIT |
| npm | @xterm/xterm | 5.5.0 | MIT |
| npm | agent-base | 6.0.2 | MIT |
| npm | ansi-regex | 5.0.1 | MIT |
| npm | ansi-styles | 4.3.0 | MIT |
| npm | asciinema-player | 3.12.1 | Apache-2.0 |
| npm | async-validator | 4.2.5 | MIT |
| npm | asynckit | 0.4.0 | MIT |
| npm | axios | 1.22.0 | MIT |
| npm | call-bind-apply-helpers | 1.0.2 | MIT |
| npm | camelcase | 5.3.1 | MIT |
| npm | cliui | 6.0.0 | ISC |
| npm | color-convert | 2.0.1 | MIT |
| npm | color-name | 1.1.4 | MIT |
| npm | combined-stream | 1.0.8 | MIT |
| npm | csstype | 3.2.3 | MIT |
| npm | dayjs | 1.11.18 | MIT |
| npm | debug | 4.4.3 | MIT |
| npm | decamelize | 1.2.0 | MIT |
| npm | delayed-stream | 1.0.0 | MIT |
| npm | dijkstrajs | 1.0.3 | MIT |
| npm | dunder-proto | 1.0.1 | MIT |
| npm | element-plus | 2.11.4 | MIT |
| npm | emoji-regex | 8.0.0 | MIT |
| npm | entities | 7.0.1 | BSD-2-Clause |
| npm | es-define-property | 1.0.1 | MIT |
| npm | es-errors | 1.3.0 | MIT |
| npm | es-object-atoms | 1.1.2 | MIT |
| npm | es-set-tostringtag | 2.1.0 | MIT |
| npm | escape-html | 1.0.3 | MIT |
| npm | estree-walker | 2.0.2 | MIT |
| npm | find-up | 4.1.0 | MIT |
| npm | follow-redirects | 1.16.2 | MIT |
| npm | form-data | 4.0.6 | MIT |
| npm | function-bind | 1.1.2 | MIT |
| npm | get-caller-file | 2.0.5 | ISC |
| npm | get-intrinsic | 1.3.0 | MIT |
| npm | get-proto | 1.0.1 | MIT |
| npm | gopd | 1.2.0 | MIT |
| npm | has-symbols | 1.1.0 | MIT |
| npm | has-tostringtag | 1.0.2 | MIT |
| npm | hasown | 2.0.4 | MIT |
| npm | https-proxy-agent | 5.0.1 | MIT |
| npm | is-fullwidth-code-point | 3.0.0 | MIT |
| npm | locate-path | 5.0.0 | MIT |
| npm | lodash | 4.18.1 | MIT |
| npm | lodash-es | 4.18.1 | MIT |
| npm | lodash-unified | 1.0.3 | MIT |
| npm | lucide-vue-next | 1.0.0 | ISC AND MIT |
| npm | magic-string | 0.30.21 | MIT |
| npm | math-intrinsics | 1.1.0 | MIT |
| npm | memoize-one | 6.0.0 | MIT |
| npm | mime-db | 1.52.0 | MIT |
| npm | mime-types | 2.1.35 | MIT |
| npm | ms | 2.1.3 | MIT |
| npm | nanoid | 3.3.20 | MIT |
| npm | normalize-wheel-es | 1.2.0 | BSD-3-Clause |
| npm | p-limit | 2.3.0 | MIT |
| npm | p-locate | 4.1.0 | MIT |
| npm | p-try | 2.2.0 | MIT |
| npm | path-exists | 4.0.0 | MIT |
| npm | picocolors | 1.1.1 | ISC |
| npm | pinia | 2.3.1 | MIT |
| npm | pngjs | 5.0.0 | MIT |
| npm | postcss | 8.5.31 | MIT |
| npm | qrcode | 1.5.4 | MIT |
| npm | require-directory | 2.1.1 | MIT |
| npm | require-main-filename | 2.0.0 | ISC |
| npm | seroval | 1.6.12 | MIT |
| npm | seroval-plugins | 1.6.12 | MIT |
| npm | set-blocking | 2.0.0 | ISC |
| npm | solid-js | 1.9.17 | MIT |
| npm | solid-transition-group | 0.2.3 | MIT |
| npm | sortablejs | 1.15.7 | MIT |
| npm | source-map-js | 1.2.2 | BSD-3-Clause |
| npm | string-width | 4.2.3 | MIT |
| npm | strip-ansi | 6.0.1 | MIT |
| npm | vue | 3.5.44 | MIT |
| npm | vue-demi | 0.14.10 | MIT |
| npm | vue-i18n | 11.4.22 | MIT |
| npm | vue-router | 4.5.1 | MIT |
| npm | which-module | 2.0.1 | ISC |
| npm | wrap-ansi | 6.2.0 | MIT |
| npm | y18n | 4.0.3 | ISC |
| npm | yargs | 15.4.1 | MIT |
| npm | yargs-parser | 18.1.3 | ISC |
| vendored-js | guacamole-1.5.5.min.js | - | Apache-2.0 |
<!-- END GENERATED: shipped-components -->

---

## 2. 授權正文與著作權聲明的載體（誠實界定）

### 2.1 `licenses/` 內的授權正文

| 檔案 | 適用於 | 取得來源 | sha256 |
|---|---|---|---|
| `licenses/Apache-2.0.txt` | 第 1 節適用 Apache-2.0 的 119 個元件、第 3 節映像內的 Apache-2.0 元件 | `https://www.apache.org/licenses/LICENSE-2.0.txt` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `licenses/GPL-2.0.txt` | 第 3 節映像內的 GPL-2.0-only／GPL-2.0-or-later 元件 | `https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt` | `edaef632cbb643e4e7a221717a6c441a4c1a7c918e6e4d56debc3d8739b233f6` |
| `licenses/GPL-3.0.txt` | 第 3 節映像內的 GPL-3.0-or-later 元件 | `https://www.gnu.org/licenses/gpl-3.0.txt` | `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986` |
| `licenses/LGPL-2.1.txt` | 第 3 節映像內的 LGPL-2.0-or-later／LGPL-2.1-or-later 元件 | Debian 12 `/usr/share/common-licenses/LGPL-2.1`（FSF 原文） | `dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551` |
| `licenses/LGPL-3.0.txt` | 第 3 節映像內的 LGPL-3.0-or-later 元件 | Debian 12 `/usr/share/common-licenses/LGPL-3`（FSF 原文） | `e3a994d82e644b03a792a930f574002658412f62407f5fee083f2555c5f23118` |
| `licenses/MPL-2.0.txt` | 第 1 節的 3 個 MPL-2.0 元件（對應源碼見 2.4） | `github.com/hashicorp/go-cleanhttp` v0.5.2 模組根目錄的 `LICENSE` | `60222c28c1a7f6a92c7df98e5c5f4459e624e6e285e0b9b94467af5f6ab3343d` |
| `licenses/modelcontextprotocol-go-sdk-LICENSE.txt` | 第 1 節的 `github.com/modelcontextprotocol/go-sdk` | 該模組 v1.8.0 根目錄的 `LICENSE` | `af679003d933f045393a6a029f43da113f9ae364eac651d9ae268392985580f5` |
| `licenses/OFL-1.1.txt` | 隨後端程式編入的 Noto Sans CJK TC 字型（OFL-1.1） | `backend/assets/fonts/OFL.txt`（字型專案隨附的 OFL 1.1 正文） | `6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2` |

隨產品散布的字型檔不在第 1 節的掃描範圍內，另列如下：

| 元件 | 授權 | 來源 | 授權正文位置 |
|---|---|---|---|
| Noto Sans CJK TC（`backend/assets/fonts/NotoSansCJKtc-Regular.ttf`） | OFL-1.1 | `https://github.com/notofonts/noto-cjk` | `licenses/OFL-1.1.txt` |

字型以 `go:embed` 編入後端程式，OFL 要求授權正文隨字型一併散布，故 OFL 正文以 `licenses/OFL-1.1.txt` 隨映像散布。

`AGPL-3.0-only` 的正文即本專案自身的 [LICENSE](LICENSE)，不另置副本。

交叉查核：`Apache-2.0.txt` 與 Debian 12 的
`/usr/share/common-licenses/Apache-2.0` 位元組相同；`GPL-3.0.txt` 與 Debian 12 的
`/usr/share/common-licenses/GPL-3` 位元組相同——兩份正文各有兩個獨立來源互證。
`GPL-2.0.txt` 取自 gnu.org 現行版本，與 Debian 副本的差異僅在 FSF 通訊地址與附錄
範例署名（條款本文相同）。

### 2.2 MIT／BSD／ISC 的逐套件著作權聲明——現況與缺口

MIT、BSD-2-Clause、BSD-3-Clause、ISC 都要求再散布時**保留原著作權聲明**，
而這些聲明內嵌各自的著作權人姓名，因此**一份共用正文無法替代逐套件的聲明**。
本檔不放這幾種授權的模板正文，正是為了不製造「已經涵蓋」的錯覺。

現況分兩種散布形態，誠實界定如下：

- **原始碼形態（本 repository 與公開快照）**：逐套件的授權檔隨依賴取得而取得——
  Go 模組在模組快取的各模組根（部分模組的子目錄另有授權檔）、npm 套件在 `node_modules/<套件>/`。
  第 1 節的表格提供「有哪些、各是什麼授權」的索引。
- **容器映像形態**：後端二進位是 `CGO_ENABLED=0` 靜態編譯的單一執行檔
  （`docker/backend/Dockerfile:88`），**映像內不含**這些套件的授權檔；
  前端產物同理。映像內附有本檔（見 2.3），但本檔只是第 1 節的索引，
  不含逐套件的著作權聲明。**這是一個尚未關閉的缺口**，不是已履行的義務。
  關閉它的作法是在發佈流程把全部 build／prod 套件的授權全文匯出成單一檔案
  並複製進映像；本版本尚未實作，列為已知缺口，後續版本關閉。

### 2.3 本檔、`NOTICE` 與 `licenses/` 隨映像散布（已關閉）

自 1.13.0 起，本專案建置的兩顆映像（`custodexa/backend`、`custodexa/frontend`）在
`/usr/share/doc/custodexa/` 內附 `LICENSE`、`NOTICE`、`THIRD-PARTY-LICENSES.md` 與
`licenses/`，內容取自建置時的原始碼樹；映像並標註
`org.opencontainers.image.licenses=AGPL-3.0-only`。發佈流程在映像上 tag 之前，
逐一比對這些檔案與該 commit 原始檔的 sha256，不一致即不發佈。
只拿到映像的人，因此也取得與原始碼樹相同的一份。

可自行從映像取出查看，不需要 shell：

    cid=$(docker create ghcr.io/custodexa/backend:1.13.0)
    docker cp "$cid":/usr/share/doc/custodexa - | tar -t
    docker rm "$cid"

guacd 服務使用的是上游映像原樣（見第 3 節），不含上述檔案。

### 2.4 MPL-2.0 元件的對應源碼

後端二進位編入下列三個以 Mozilla Public License 2.0 授權的 Go 模組，皆為**未經本專案修改**的上游發佈版本。
依該授權第 3.2(a) 條，其源碼可自下列公開位置取得：

| 元件 | 版本 | 上游原始碼 | 模組壓縮檔 |
|---|---|---|---|
| `github.com/go-sql-driver/mysql` | v1.10.0 | `https://github.com/go-sql-driver/mysql/tree/v1.10.0` | `https://proxy.golang.org/github.com/go-sql-driver/mysql/@v/v1.10.0.zip` |
| `github.com/hashicorp/go-cleanhttp` | v0.5.2 | `https://github.com/hashicorp/go-cleanhttp/tree/v0.5.2` | `https://proxy.golang.org/github.com/hashicorp/go-cleanhttp/@v/v0.5.2.zip` |
| `github.com/hashicorp/go-uuid` | v1.0.3 | `https://github.com/hashicorp/go-uuid/tree/v1.0.3` | `https://proxy.golang.org/github.com/hashicorp/go-uuid/@v/v1.0.3.zip` |

也可以用 Go 工具鏈取得同一份內容，例如 `go mod download github.com/hashicorp/go-uuid@v1.0.3`；
`backend/go.sum` 記有各版本的雜湊，可核對取得的內容。

這三個模組都沒有標示「Incompatible With Secondary Licenses」，依該授權第 3.3 條，
可與本產品以 `AGPL-3.0-only` 授權的程式合併散布；三個模組自身的檔案仍適用 MPL-2.0。
若依上述位置無法取得源碼，可使用 3.3 的協助管道。

---

## 3. 容器映像內的 GPL／LGPL 元件與對應源碼

本專案建置並散布的容器映像（`custodexa/backend`、`custodexa/frontend`；發佈於
`ghcr.io/custodexa/*`，並鏡像至 `docker.io/custodexa/*`），以及 RDP／VNC 所用、
直接引用上游的 guacd 映像（`guacamole/guacd:1.6.0`，散布形態見 3.1），皆以
Alpine Linux 為基礎系統，映像內含若干以 GNU General Public License（GPL）或
GNU Lesser General Public License（LGPL）授權的元件。

**這些元件不與本產品連結成單一作品。** 後端為靜態編譯的 Go 執行檔（`CGO_ENABLED=0`），
映像內其餘元件皆為獨立可執行檔或共用函式庫，由本產品以子行程呼叫（資料庫 CLI、`kubectl`）
或以獨立行程經 TCP 通訊（guacd）。就 GPL 而言，這屬於 mere aggregation：
各元件保留自身授權，不因同處一個映像而併入本產品以 `AGPL-3.0-only` 授權的作品。

**但散布映像即散布這些二進位，因此本專案承擔 GPL-2.0 第 3 條／GPL-3.0 第 6 條的
源碼提供義務。** 以下為履行方式。

### 3.1 基礎系統與版本

下表版本號皆自建置定義與映像本體讀出。

| 映像 | 基礎映像（釘定值） | 映像內 `/etc/alpine-release` | 含 GPL／LGPL 的 apk 套件數 |
|---|---|---|---|
| `custodexa/backend` | `alpine:3.24.1`（Dockerfile） | 3.24.1 | 19 |
| `custodexa/frontend` | `nginx:1.31.3-alpine3.24`（Dockerfile） | 3.24.1 | 19 |
| guacd 服務 | `guacamole/guacd:1.6.0`（編排檔以 tag 加 digest 釘定，上游原樣） | 3.18.12 | 43 |

**guacd 映像的散布形態**：編排檔直接引用 Apache Guacamole 官方映像
`guacamole/guacd:1.6.0`（無 `build:`），本專案不修改其內容。線上部署由部署端自上游直接拉取，
本專案不重新散布，這種情形與下方的 postgres 相同；**若本專案連同映像檔一併交付這顆映像
（例如隨離線包交付），本節與 3.4 的義務即適用**。表中列出它的版本與套件數，
是為了讓後一種情形的對應源碼可以指名。

`postgres:18.6-alpine3.24` 由使用者自 Docker Hub 直接拉取，不經本專案重新散布，
故不在本節義務範圍內（見 `docker-compose.yml` 的 `postgres` 服務：只有 `image:`，沒有 `build:`）。

自 1.13.0 起，本專案發佈的每一版 backend／frontend 映像另附 SBOM attestation（SPDX 格式），
列出映像內確切的套件與版本，可作為每版套件清單；驗證指令見 [README](README.md#prebuilt-images)
的「Prebuilt images」一節。

各映像實際安裝的套件與版本可由映像自身查得，**不需要信任本文件**：

    cid=$(docker create custodexa/backend:latest)
    docker cp "$cid":/lib/apk/db/installed - | tar -xO \
      | awk '/^P:/{p=substr($0,3)} /^V:/{v=substr($0,3)} /^L:/{printf "%s %s %s\n", p, v, substr($0,3)}'
    docker rm "$cid"

**關於 guacd 映像的兩點揭露：**

1. 其基礎系統為 **Alpine 3.18**（上游 `guacamole-server` 1.6.0 的 Dockerfile 以
   `ARG ALPINE_BASE_IMAGE=3.18` 建置），該分支已停止安全維護。本專案直接引用該映像、
   未修改其內容，亦無較新基底的上游 tag 可換。
2. guacd 的協議函式庫**不在 apk 套件資料庫內**，因此上面的 apk 查詢看不到它們——
   上游是從原始碼建置後安裝到 `/opt/guacamole`。實測該目錄內含：

   | 元件 | 映像內版本證據 | 授權 | 授權判定依據 |
   |---|---|---|---|
   | Apache Guacamole（`libguac`、各協議 client） | `guacd -v` 回報 `1.6.0` | Apache-2.0 | `https://github.com/apache/guacamole-server` |
   | LibVNCServer／LibVNCClient | `libvncserver.so.0.9.15`、`libvncclient.so.0.9.15` | **GPL-2.0-or-later** | 映像內 `/opt/guacamole/include/rfb/rfb.h` 檔頭：「either version 2 of the License, or (at your option) any later version」 |
   | FreeRDP | `libfreerdp2.so.2.11.7` | Apache-2.0 | `https://raw.githubusercontent.com/FreeRDP/FreeRDP/2.11.7/LICENSE`（Apache License 2.0 正文） |
   | libssh2 | `libssh2.so.1.0.1` | BSD-3-Clause | `https://github.com/libssh2/libssh2` 的 `COPYING` |
   | libtelnet | `libtelnet.so.2.0.0` | 公眾領域奉獻（非 copyleft） | `https://raw.githubusercontent.com/seanmiddleditch/libtelnet/master/COPYING`：「libtelnet is released to the public domain」 |
   | libwebsockets | `libwebsockets.so.19` | MIT（含少數檔案為 BSD／ZLIB／CC0，見其 LICENSE） | `https://github.com/warmcat/libwebsockets` 的 `LICENSE` |

   **LibVNCServer 是本映像內最實質的 GPL 元件**，其源碼取得見 3.4。

### 3.2 Alpine 套件的對應源碼

映像內全部 Alpine 套件皆為**未經本專案修改**的上游發佈版本。其對應源碼由 Alpine
專案公開提供：

- **建置腳本（APKBUILD）與 patch**：`https://gitlab.alpinelinux.org/alpine/aports`
  - `custodexa/backend`、`custodexa/frontend` → 分支 `3.24-stable`
  - `guacamole/guacd:1.6.0`（guacd 服務）→ 分支 `3.18-stable`
  - 每個套件位於該分支的 `main/<套件名>/` 或 `community/<套件名>/`
- **上游原始碼壓縮檔**：`https://distfiles.alpinelinux.org/distfiles/`
  （分版目錄 `.../distfiles/v3.24/`、`.../distfiles/v3.18/`）
- **二進位套件索引**：`https://dl-cdn.alpinelinux.org/alpine/v3.24/main/`、
  `https://dl-cdn.alpinelinux.org/alpine/v3.18/main/`（`community/` 同構）

本版本發行時，上列 URL 以 `curl` 實測全數回應 HTTP 200。

**「對應」的可驗證性**（實跑抽驗，非推論）：

| 映像內套件 | aports 分支 / 路徑 | APKBUILD 的 `pkgver`-`pkgrel` |
|---|---|---|
| `busybox 1.37.0-r31`（backend／frontend） | `3.24-stable` `main/busybox/` | `1.37.0`-`31` ✔ 相符 |
| `mariadb-client 11.8.8-r0`（backend） | `3.24-stable` `main/mariadb/` | `11.8.8`-`0` ✔ 相符 |
| `busybox 1.36.1-r7`（guacd） | `3.18-stable` `main/busybox/` | `1.36.1`-`7` ✔ 相符 |
| `ghostscript 10.05.1-r0`（guacd） | `3.18-stable` `main/ghostscript/` | 路徑存在（在 `main/`，不在 `community/`） |

亦即：apk 資料庫的 `<版本>-r<修訂>` 直接對應該分支 APKBUILD 的 `pkgver`-`pkgrel`，
任何第三方可循此自行取得每一個套件的完整對應源碼。

### 3.3 對應源碼的取得方式（GPL-3.0 §6(d)／GPL-2.0 §3 末段）

**中文：**

上節（§3.2）列出的資訊，足以讓任何第三方取得本產品各版本映像內全部 GPL／LGPL 元件
的完整對應源碼：套件清單可由映像自身查得，其 `<版本>-r<修訂>` 直接對應
Alpine aports 相應 `*-stable` 分支的 `pkgver`-`pkgrel`，源碼與建置腳本皆於該處公開。

**若您依上述方式仍無法取得某個元件的對應源碼**（例如上游來源暫時無法連線、
或版本對應有疑義），請於本專案 repository 開立 issue，註明映像名稱與 tag
（例如 `custodexa/backend:1.0.0`）及所需的套件名稱。我們會協助取得或直接提供。

**English:**

The information in §3.2 above is sufficient for any third party to obtain the complete
corresponding source code for all GPL- and LGPL-licensed components in the container
images of any version of this product: the package list can be queried from the image
itself, and its `<version>-r<revision>` maps directly to `pkgver`-`pkgrel` of the
corresponding `*-stable` branch of Alpine aports, where both the sources and the build
scripts are publicly available.

**If you are nonetheless unable to obtain the corresponding source for a component**
(for example, the upstream source is temporarily unreachable, or the version mapping is
unclear), please open an issue on this project's repository, stating the image name
and tag (for example `custodexa/backend:1.0.0`) and the package concerned. We will
assist in obtaining it or provide it directly.

---

**為什麼採指向式**：

GPLv3 §6 列有數種履行對應源碼義務的方式。本產品經容器 registry 散布
（GitHub Container Registry 的 `ghcr.io/custodexa/*`，並鏡像至 Docker Hub 的 `docker.io/custodexa/*`），
適用的是 **§6(d)**——自指定地點提供目標碼存取，且對應源碼可自同一地點以同樣方式取得；
GPLv2 則對應其 §3 末段的同址提供。
（§6(b) 的書面 offer 其構成要件為「隨實體產品或實體媒介交付目標碼」，
與本產品的散布形態不符。）

§3.2 的對應資訊與上方的協助管道，即為此種履行方式的內容。

### 3.4 guacd 映像內非 apk 元件的對應源碼

guacd 服務直接使用 Apache Guacamole 官方映像 `guacamole/guacd:1.6.0`，
本專案未對其內容做任何修改。本節適用於本專案連同映像檔一併交付這顆映像的情形
（例如隨離線包交付）；線上部署由部署端自上游拉取時，本專案不重新散布（見 3.1）。
3.1 表列的 `/opt/guacamole` 元件由上游自原始碼建置，
其對應源碼取得管道如下（本版本發行時實測均回應 HTTP 200）：

- **Apache Guacamole 1.6.0 源碼發佈物**：
  `https://archive.apache.org/dist/guacamole/1.6.0/source/guacamole-server-1.6.0.tar.gz`
- **建置定義（記載每個相依函式庫取自哪個 repository、以什麼版本規則挑選）**：
  `https://raw.githubusercontent.com/apache/guacamole-server/1.6.0/Dockerfile`
- **LibVNCServer（GPL-2.0-or-later，本映像內版本 0.9.15）**：
  `https://github.com/LibVNC/libvncserver`，
  tag `https://github.com/LibVNC/libvncserver/releases/tag/LibVNCServer-0.9.15`
- **FreeRDP（Apache-2.0，2.11.7）**：`https://github.com/FreeRDP/FreeRDP`
- **libssh2**：`https://github.com/libssh2/libssh2`
- **libtelnet**：`https://github.com/seanmiddleditch/libtelnet`
- **libwebsockets**：`https://github.com/warmcat/libwebsockets`

3.3 的協助管道同樣涵蓋本節元件。

---

## 4. 如何獨立複核本清單

**本清單的每一項都可用公開工具獨立驗證**，不需要信任本專案的產出：

    # Go 相依（於 backend/ 執行）
    go install github.com/google/go-licenses@latest
    go-licenses report ./... 2>/dev/null

    # sqlcmd（版本見 docker/backend/Dockerfile，兩種架構取聯集）
    go mod download github.com/microsoft/go-sqlcmd@v1.10.0
    (cd "$(go env GOMODCACHE)/github.com/microsoft/go-sqlcmd@v1.10.0" &&
      for arch in amd64 arm64; do
        GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go-licenses report ./cmd/modern
      done)

    # 前端相依（於 frontend/ 執行）
    npx --yes license-checker --production --summary

    # 映像層（任一 SBOM 工具，對 backend、frontend 與 guacd 三個映像各跑一次）
    syft custodexa/backend:latest -o spdx-json | jq -r '.packages[].licenseConcluded' | sort -u

判準與本清單相同：**每個套件至少有一個 OSI 認可的授權選項**。
第 1 節會列出同一元件並存的多種授權；只回報單一授權的工具，結果會是其中一種。
若您的掃描結果與第 1 節表格有其他出入，請依 `SECURITY.md` 的管道回報——
授權盤點的錯誤與程式碼缺陷同樣需要修正。

第 3 節的 apk 套件清單取自映像內 `/lib/apk/db/installed` 的 `P:`／`V:`／`L:` 欄，
指令見 3.1；`/opt/guacamole` 的元件版本取自該目錄的 `so` 檔名與 `guacd -v`。
