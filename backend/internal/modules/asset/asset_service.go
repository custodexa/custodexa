package asset

import (
	"context"
	"errors"
	"fmt"
	"github.com/custodexa/backend/internal/modules/policy"
	"log"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/k8sproxy"
	"github.com/custodexa/backend/internal/kernel"
	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/modules/keyvault"
	"github.com/custodexa/backend/internal/sshmaterial"
	"github.com/custodexa/backend/pkg/crypto"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	// ErrAssetNotFound 資產不存在
	ErrAssetNotFound = errors.New("資產不存在")
	// ErrAssetNameExists 資產名稱已存在
	ErrAssetNameExists = errors.New("資產名稱已存在")
	// ErrUsernameRequired SSH/RDP 需要使用者名稱
	ErrUsernameRequired = errors.New("此協議需要使用者名稱")
	// ErrSftpUsernameRequired VNC SFTP 啟用時須提供 SSH 帳號（vnc-file-transfer）
	ErrSftpUsernameRequired = errors.New("啟用 SFTP 檔案傳輸需要目標主機的 SSH 使用者名稱")
	// ErrInvalidRDPSecurity RDP 安全模式白名單
	ErrInvalidRDPSecurity = errors.New("rdp_security 僅允許空值（沿現狀）、nla 或 tls")
	// ErrInvalidAccessPolicy 存取政策段位白名單
	ErrInvalidAccessPolicy = errors.New("access_policy 僅允許空值（跟隨全域預設）、open、reason 或 approval")
	// ErrInvalidDBTLSMode DB TLS 模式白名單：未定義值在 dbproxy 不加任何 TLS 旗標
	// （postgres 落回可降級的 prefer、redis 落回明文），且會騙過傳輸風險判定，必須擋
	ErrInvalidDBTLSMode = errors.New("db_tls_mode 僅允許空值（沿現狀）、disable、require、verify-ca 或 verify-full")
	// ErrInvalidProtocol 無效的協議
	ErrInvalidProtocol = errors.New("無效的協議，僅支援 ssh, rdp, vnc, mysql, postgres, redis, mssql, k8s")
	// ErrInvalidAllowedDatabases 允許資料庫清單的格式或適用協議不合。
	// 儲存時**不連線目標端驗證名稱是否存在**——那會開出一條非會話的憑證解封路徑，
	// 與唯一解封點的紀律衝突；名稱寫錯的後果是主控台樹呈現交集為空的專屬空態
	ErrInvalidAllowedDatabases = errors.New("allowed_databases 僅資料庫協議（mysql、postgres、mssql）可為非空；每項須為 1 至 128 字元、不含控制字元且不重複，至多 64 項")
	// ErrMSSQLHostComma mssql 主機含逗號：sqlcmd 的 -S host,port
	// 以逗號分隔埠，host 內含逗號會被解讀成埠。只擋 mssql，不動 localpty.SafeArg
	// 的通用語義（逗號對其餘協議合法）
	ErrMSSQLHostComma = errors.New("mssql 主機不得含逗號（與連線字串的埠分隔語義衝突）")
	// ErrK8sTargetRequired K8s 資產缺目標
	ErrK8sTargetRequired = errors.New("K8s 資產需要 namespace")
	// ErrAssetPortOutOfRange 資產連線埠不在 1 至 65535（建立時由請求綁定擋下，更新時由服務檢核）
	ErrAssetPortOutOfRange = errors.New("埠須為 1 至 65535 的整數")
)

// 連線測試錯誤碼（ConnectionTestResult.ErrorCode 的粗分類值域，前端徽章沿用）
const (
	ErrorCodeConnectionRefused = "connection_refused"
	ErrorCodeAuthFailed        = "authentication_failed"
	ErrorCodeTimeout           = "timeout"
	ErrorCodeProtocolError     = "protocol_error"
	ErrorCodeUnknown           = "unknown"
	// 以下四支為新增／既有字面量收編
	ErrorCodeConnectionFailed  = "connection_failed"
	ErrorCodeProtocolUnsupport = "protocol_unsupported"
	ErrorCodeExecForbidden     = "exec_forbidden"
	ErrorCodeNamespaceNotFound = "namespace_not_found"
	ErrorCodeTLSFailed         = "tls_failed"
	ErrorCodeNoUsableAccount   = "no_usable_account"
)

// AssetService 資產管理服務
type AssetService struct {
	importExecutor *AssetExecutorService
	// crypto 憑證加解密。**ColumnCodec**：
	// 介面上**沒有** Encrypt(plaintext)，故持有者在**建構上**不可能寫出無 AAD 的
	// enc:v 密文——「cutover 後只產 enc:a1」是結構保證而非執行期政策判斷。
	// 建構時注入（三職拆解）：不再於建構期由 env 材料自建 codec、
	// 也不再有 SetCodec 事後覆寫，使無本地 KEK 材料的模式（ui／kms／hsm）可建構
	crypto      crypto.ColumnCodec
	bytesCrypto material.BytesColumnCodec
	// resolver 憑證取密的單一入口（見 credential_resolver.go）。與 crypto 同一個
	// codec 實例：兩份 codec 會讓寫入與讀取走不同的加密路徑而無人察覺
	resolver *CredentialResolver
	// mgmt 內嵌宣告秘密（資產表單的密碼／私鑰）的管理授權關卡；未注入 fail closed
	mgmt credentialManagementGate
	// alerts 內嵌宣告秘密的系統告警落地面；未注入時內嵌宣告回 port.ErrSystemAlertSinkMissing 並回滾
	alerts    port.SystemAlertSink
	guacdHost string
	guacdPort int
	// hostKeys SSH 直連測試的 host key 驗證（setter 注入避免改建構簽名）
	hostKeys *HostKeyService
	// transmission 傳輸風險徽章判定；nil＝列表不附風險
	transmission *policy.TransmissionPolicyService
	// auditTx 交易內審計落地面（T-2 收口）。
	// **nil 即 fail-close**：`port.WriteInTx` 對 nil sink 回 ErrTxSinkMissing，
	// 使業務交易回滾——「沒接線」與「寫失敗」落在同一格，不會靜默 no-op。
	auditTx port.TxSink
	// authzRevoker 資產刪除時的 authz 級聯撤銷（tx-taking 窄 port）。
	// **nil 即 fail-close**：Delete 拒絕在不撤銷授權的情況下完成
	authzRevoker assetAuthorizationRevoker
	// topologyPort 拓撲寫入的權限版本窄 port（見 topology_permission.go）。
	// **nil 即 fail-close**：單筆建立、批次匯入與帶節點的更新回 ErrTopologyPermissionPortMissing 並回滾
	topologyPort TopologyPermissionPort
	// sessions 資產停用時的收線面。
	// 介面而非直接依賴 SessionService，避免 service 相互耦合（沿 identity.SessionTerminator 形狀）。
	// **nil 即不收線**：測試建構路徑可略，生產組裝一律注入
	sessions SessionTerminator
	// systemAlerts 交易內系統告警落地面（位址與傳輸放寬事件）。
	// **nil 即 fail-close**：更新命中事件類別時 `port.RaiseInTx` 回 ErrSystemAlertSinkMissing，
	// 整筆回滾；沒有命中事件的更新不經過它。
	systemAlerts port.SystemAlertSink
	// accessDefaults 存取政策全域預設讀取面（單台覆寫降級判定用）；
	// nil 時覆寫值要變更的更新回 ErrAccessPolicyDefaultMissing 並回滾
	accessDefaults AccessPolicyDefaultReader
	// overrideScope 單台覆寫清單的範圍投影（存取政策權限點）；nil 時清單查詢 fail-close
	overrideScope AccessPolicyOverrideScopePort
	// writeScope 建立、更新、停用與刪除的交易內範圍判定（見 asset_write_scope_port.go）。
	// **nil 即 fail-close**：非系統呼叫者的寫入回 ErrAssetWriteScopePortMissing 並回滾
	writeScope AssetWriteScopePort
	// tagReference 標籤書寫歸一的參照可視集合（見 asset_tag_reference.go）；未注入取全表。
	tagReference TagReferencePort
	// coverage 掛載變更審計的涵蓋快照。**nil 即 fail-close**：非系統呼叫者的掛載變更回
	// ErrCoverageSnapshotPortMissing 並回滾；系統呼叫者略過、審計列不帶涵蓋
	coverage CoverageSnapshotPort
	// importPreTxHook 測試用接縫（見 SetImportPreTxHookForTest）；正式組裝恆為 nil
	importPreTxHook func()
	// importTxStartHook 測試用接縫（見 SetImportTxStartHookForTest）；正式組裝恆為 nil
	importTxStartHook func(tx *gorm.DB)
}

// SessionTerminator 停用資產時強制終斷該資產上全部進行中協議會話。
// 介面而非直接依賴 SessionService，
// 沿 identity.SessionTerminator 的既有形狀
type SessionTerminator interface {
	TerminateByAsset(assetID uint, reason string) (int, error)
}

// assetAuthorizationRevoker 資產刪除時對 authz 表的級聯撤銷。
//
// **消費者側窄介面**：asset 不得 import authz（矩陣 asset→authz ✗），
// 故在此宣告意圖、由組裝根注入 authz 的實作。形狀與
// `assetGroupAuthorizationRevoker` 對稱——節點刪除與資產刪除是同一類問題的兩個粒度。
//
// **誠實邊界**：本介面把整個 `*gorm.DB` 交出去，**編譯器管不到對方寫哪張表**
// （白名單見 `cmd/server/tx_taking_whitelist_test.go`）。
type assetAuthorizationRevoker interface {
	RevokeByAsset(tx *gorm.DB, assetID uint) (revokedAuthorizations, revokedApproverScopes int64, err error)
}

// SetAuthorizationRevoker 注入 authz 級聯撤銷面（main 組裝時）
func (s *AssetService) SetAuthorizationRevoker(r assetAuthorizationRevoker) {
	s.authzRevoker = r
}

// SetSecurityChangeAlertSink 注入交易內系統告警落地面（main 組裝時；必須晚於落地面建構與自檢）
func (s *AssetService) SetSecurityChangeAlertSink(sink port.SystemAlertSink) {
	s.systemAlerts = sink
}

// WithManagementAuthorizer 注入憑證管理授權判定器：資產表單內嵌的密碼／私鑰宣告
// 屬於 SetSecret 的同義入口，與憑證庫同一道關卡。未注入時此類宣告 fail closed。
func (s *AssetService) WithManagementAuthorizer(a CredentialManagementAuthorizer) *AssetService {
	s.mgmt = credentialManagementGate{authorizer: a}
	return s
}

// WithSystemAlertSink 注入交易內系統告警落地面（組裝根）。
func (s *AssetService) WithSystemAlertSink(sink port.SystemAlertSink) *AssetService {
	s.alerts = sink
	return s
}

// requireSemanticAccountFields 資產更新經語義能力通過的帳號名稱、SFTP 帳號與 SFTP 密碼：帳號名稱類判
// 更新憑證、SFTP 密碼判更換憑證秘密，目標＝這台資產。經相容能力通過者不在集合內，維持只經欄位層；
// 登入密碼與私鑰另由 requireDeclaredSecret 判定，不在此處。
func (s *AssetService) requireSemanticAccountFields(ctx context.Context, tx *gorm.DB, assetID uint, semantic semanticFields) error {
	if semantic.any("username", "sftp_username") {
		if err := requireCredentialFieldOn(s.mgmt, ctx, tx, CredOpUpdate, CredCapUpdate, assetID); err != nil {
			return err
		}
	}
	if semantic.any("sftp_password") {
		return requireCredentialFieldOn(s.mgmt, ctx, tx, CredOpSetSecret, CredCapSetSecret, assetID)
	}
	return nil
}

// requireDeclaredSecret 內嵌宣告秘密的授權：影響集合是這一台資產（共用憑證在寫入面另行拒絕）。
func (s *AssetService) requireDeclaredSecret(ctx context.Context, tx *gorm.DB, assetID uint) error {
	return requireDeclaredSecretOn(s.mgmt, ctx, tx, assetID)
}

// SetSessionTerminator 注入會話收線面（main 組裝時）
func (s *AssetService) SetSessionTerminator(t SessionTerminator) {
	s.sessions = t
}

// SetTransmissionPolicy 注入傳輸政策服務（main 組裝時）
func (s *AssetService) SetTransmissionPolicy(tp *policy.TransmissionPolicyService) {
	s.transmission = tp
}

// SetHostKeyService 注入 host key 服務（main 啟動時）
func (s *AssetService) SetHostKeyService(h *HostKeyService) {
	s.hostKeys = h
}

// NewAssetService 創建資產服務；codec 為必要參數（建構期零 env 依賴）。
// auditTx 為交易內審計落地面——刻意以建構子注入而非 setter，
// 使「忘記接線」在組裝期就看得見，而不是在某條稀有路徑上才回 ErrTxSinkMissing。
func NewAssetService(codec crypto.ColumnCodec, guacdHost string, guacdPort int, auditTx port.TxSink) (*AssetService, error) {
	if codec == nil {
		return nil, fmt.Errorf("初始化資產服務失敗: codec 為必要參數（不得於建構期自 env 材料自建）")
	}
	bytesCodec, ok := codec.(material.BytesColumnCodec)
	if !ok {
		return nil, fmt.Errorf("asset service requires bytes column codec")
	}
	return &AssetService{
		bytesCrypto: bytesCodec,
		crypto:      codec,
		resolver:    NewCredentialResolver(bytesCodec),
		guacdHost:   guacdHost,
		guacdPort:   guacdPort,
		auditTx:     auditTx,
	}, nil
}

// AssetFilter 資產過濾條件
type AssetFilter struct {
	Search   string             // 搜尋關鍵字（名稱、主機）
	Protocol model.ProtocolType // 協議過濾
	Active   *bool              // 啟用狀態過濾
	Page     int                // 頁碼（從 1 開始）
	PageSize int                // 每頁大小

	// 節點過濾：NodeID 非 nil＝僅列掛該節點的資產；
	// IncludeSubtree 含子樹（預設開，顯式 toggle 關）；Ungrouped＝僅列零掛載資產
	NodeID         *uint
	IncludeSubtree bool
	Ungrouped      bool

	// 標籤篩選：整詞比對、多標籤 AND；
	// 僅 admin/auditor 全量分支使用（一般 user 帶參數由 handler 拒 400）
	Tags []string

	// CredentialPending 只列待配憑證（沒有任何未刪除登入帳號掛載）的資產；
	// 僅 admin/auditor 全量分支使用（一般 user 帶參數由 handler 拒 400）
	CredentialPending bool

	// RestrictIDs 非 nil＝只列這些資產（範圍化檢視者的可視聯集；空集合即無資產）；
	// 與其餘條件同 query，COUNT 與分頁前生效
	RestrictIDs []uint

	// ExactName 非 nil＝只列名稱與其完全相同的資產（原樣等值，與建立時的名稱判重同一比對）
	ExactName *string
}

// AssetListResponse 資產列表回應
type AssetListResponse struct {
	Data     []model.Asset `json:"data"`
	Total    int64         `json:"total"`
	Page     int           `json:"page"`
	PageSize int           `json:"page_size"`
}

// CreateAssetRequest 創建資產請求
type CreateAssetRequest struct {
	Name string `json:"name" binding:"required"`
	// binding 的 oneof 清單必須與 assetProtocols 逐項對齊（順序無關）——
	// gin 的 binding 在 service 的 validateProtocol 之前先擋，清單漏一項就等於該協議
	// 整條建資產路徑不可用（mssql 曾漏在此處，服務層清單有但 API 回 VALIDATION_BAD_REQUEST）。
	// 由 TestCreateAssetProtocolBindingMatchesTable 釘住兩者一致。
	Protocol    model.ProtocolType `json:"protocol" binding:"required,oneof=ssh rdp vnc mysql postgres redis mssql k8s"`
	Host        string             `json:"host" binding:"required"`
	Port        int                `json:"port" binding:"required,min=1,max=65535"`
	Username    string             `json:"username"`    // VNC 無 username，於 Create 中按協議驗證
	Password    string             `json:"password"`    // 選填
	PrivateKey  string             `json:"private_key"` // 選填（SSH only）
	Description string             `json:"description"`
	Tags        string             `json:"tags"`
	CreatedBy   uint               `json:"-"` // 從 JWT token 取得，不從請求接收
	// CreatedByName 操作者顯示名（同樣自 JWT context 取，不從請求接收）：
	// 建資產時連帶建 default 帳號，該筆帳號審計的 username 欄不該是空白
	CreatedByName string `json:"-"`

	// 掛載節點集（多歸屬）：空＝未分組；節點須存在
	NodeIDs []uint `json:"node_ids"`

	// Active 建立時的啟用狀態：省略為啟用；false 時資產自建立起即為停用
	Active *bool `json:"active"`

	// 存取政策段位：''＝跟隨全域預設（NULL）
	AccessPolicy string `json:"access_policy"`

	// RDP 傳輸安全（僅 protocol=rdp）：
	// ''＝沿現狀 any；驗證白名單擋未定義值
	RDPSecurity   string `json:"rdp_security" binding:"omitempty,oneof=nla tls"`
	RDPVerifyCert bool   `json:"rdp_verify_cert"`

	// DB CLI 目標資料庫（database-protocol；僅 mysql/postgres/redis，空＝連預設庫）
	DBName    string `json:"db_name"`
	DBTLSMode string `json:"db_tls_mode"` // ''/disable/require/verify-ca
	DBCACert  string `json:"db_ca_cert"`  // verify-ca 用 CA（PEM，選填）

	// AllowedDatabases 查詢主控台的執行目標限制（空＝不限制；僅三個 SQL 協議可非空）
	AllowedDatabases model.StringList `json:"allowed_databases"`

	// K8s exec 目標（k8s-exec；僅 protocol=k8s，Token 走 Password 欄加密儲存）
	// 連線時選 pod：namespace 必填，pod/container 選填（保留以相容舊資料）
	K8sNamespace       string `json:"k8s_namespace"`
	K8sPod             string `json:"k8s_pod"`
	K8sContainer       string `json:"k8s_container"`
	K8sCACert          string `json:"k8s_ca_cert"`
	K8sInsecureSkipTLS bool   `json:"k8s_insecure_skip_tls"`

	// VNC SFTP 側車（vnc-file-transfer；僅 protocol=vnc）
	SftpEnabled  bool   `json:"sftp_enabled"`
	SftpPort     int    `json:"sftp_port"`
	SftpUsername string `json:"sftp_username"`
	SftpPassword string `json:"sftp_password"` // 選填；僅後端加密存放

	// 改密通道側車（windows-account-rotation）：''＝依協定推導
	RotationChannel string `json:"rotation_channel"`
	WinrmScheme     string `json:"winrm_scheme"`
	WinrmPort       int    `json:"winrm_port"`
	WinrmTLSMode    string `json:"winrm_tls_mode"`
	WinrmCACert     string `json:"winrm_ca_cert"`
	RotationSSHPort int    `json:"rotation_ssh_port"`

	// CredentialID 掛既有共用憑證：與頂層的 Username／Password／PrivateKey、
	// 與 Credential 內嵌物件皆二擇一。建資產時同一交易產生指向該憑證的預設掛載，
	// 其就位版本為該憑證當下的現行版本
	CredentialID uint `json:"credential_id"`
	// Credential 這台專用：內嵌物件，同一交易建立一筆專用憑證與其 v1 版本。
	// 頂層的 Username／Password／PrivateKey 是它的簡寫形式，語義相同
	Credential *InlineCredential `json:"credential"`

	// RetiredCopyFromAccountID 已退場的「從其他資產帳號複製憑證」參數；
	// 帶值即拒絕（理由見 CreateAssetAccountRequest 的同名欄位）
	RetiredCopyFromAccountID uint `json:"copy_from_account_id"`
}

// UpdateAssetRequest 更新資產請求
type UpdateAssetRequest struct {
	Name        *string             `json:"name"`
	Protocol    *model.ProtocolType `json:"protocol"`
	Host        *string             `json:"host"`
	Port        *int                `json:"port"`
	Username    *string             `json:"username"`
	Password    *string             `json:"password"` // 如果為空字串則不更新
	PrivateKey  *string             `json:"private_key"`
	Description *string             `json:"description"`
	Tags        *string             `json:"tags"`
	Active      *bool               `json:"active"`

	// 掛載節點集：nil＝不動、空陣列＝清空全部掛載（未分組）
	NodeIDs *[]uint `json:"node_ids"`

	// 存取政策段位：nil＝不動、''＝清回跟隨全域（NULL）。
	// 白名單在 service 驗（指標欄位 omitempty 不放行顯式空字串）
	AccessPolicy *string `json:"access_policy"`
	// accessPolicyKey 本文帶 access_policy 鍵（含值為 null，AccessPolicy 此時為 nil）；由 UnmarshalJSON 設定。
	// 範圍與欄位能力以「有鍵」判定，與欄位閘同一判準；null 不改覆寫值
	accessPolicyKey bool

	// RDP 傳輸安全：顯式 ''＝重設回沿現狀。
	// 不用 binding oneof——指標欄位的 omitempty 不放行顯式空字串，白名單在 service 驗
	RDPSecurity   *string `json:"rdp_security"`
	RDPVerifyCert *bool   `json:"rdp_verify_cert"`

	// DB CLI 目標資料庫（database-protocol）
	DBName    *string `json:"db_name"`
	DBTLSMode *string `json:"db_tls_mode"`
	DBCACert  *string `json:"db_ca_cert"`

	// AllowedDatabases nil＝不動、空陣列＝清空。
	// **協議改離三個 SQL 協議時本欄不論給不給，伺服端一律清空**（見 Update）
	AllowedDatabases *model.StringList `json:"allowed_databases"`

	// K8s exec 目標（k8s-exec）
	K8sNamespace       *string `json:"k8s_namespace"`
	K8sPod             *string `json:"k8s_pod"`
	K8sContainer       *string `json:"k8s_container"`
	K8sCACert          *string `json:"k8s_ca_cert"`
	K8sInsecureSkipTLS *bool   `json:"k8s_insecure_skip_tls"`

	// VNC SFTP 側車（vnc-file-transfer）：SftpPassword 空字串＝沿用既有（比照 Password）
	SftpEnabled  *bool   `json:"sftp_enabled"`
	SftpPort     *int    `json:"sftp_port"`
	SftpUsername *string `json:"sftp_username"`
	SftpPassword *string `json:"sftp_password"`

	// 改密通道側車：nil＝不動、''＝清回依協定推導。
	// 指標語義同其餘列舉欄——omitempty 不放行顯式空字串，白名單在 service 驗
	RotationChannel *string `json:"rotation_channel"`
	WinrmScheme     *string `json:"winrm_scheme"`
	WinrmPort       *int    `json:"winrm_port"`
	WinrmTLSMode    *string `json:"winrm_tls_mode"`
	WinrmCACert     *string `json:"winrm_ca_cert"`
	RotationSSHPort *int    `json:"rotation_ssh_port"`
}

// validateRDPSecurity RDP 安全模式白名單：
// 空值＝沿現狀 any；service 層驗證使繞 HTTP binding 的內部呼叫同受約束
func validateRDPSecurity(v string) error {
	switch v {
	case "", model.RDPSecurityNLA, model.RDPSecurityTLS:
		return nil
	default:
		return ErrInvalidRDPSecurity
	}
}

// validateAccessPolicy 存取政策段位白名單：
// 空值＝清為 NULL（跟隨全域預設鍵）；service 層驗證使內部呼叫同受約束
func validateAccessPolicy(v string) error {
	switch v {
	case "", model.AccessPolicyOpen, model.AccessPolicyReason, model.AccessPolicyApproval:
		return nil
	default:
		return ErrInvalidAccessPolicy
	}
}

// validateDBTLSMode DB TLS 模式白名單，值集合與 dbproxy/command.go 的檔位
// switch 一致；大小寫、前後空白一律不寬容——寬容會讓判定與 dbproxy 行為分岔
func validateDBTLSMode(v string) error {
	switch v {
	case "", "disable", "require", "verify-ca", "verify-full":
		return nil
	default:
		return ErrInvalidDBTLSMode
	}
}

// 允許資料庫清單的上限（單一定義點；DB 欄為 text 無長度約束，
// 上限的目的是讓管理面與查詢主控台的交集運算有可預期的規模）。
const (
	// maxAllowedDatabases 清單項數上限
	maxAllowedDatabases = 64
	// maxAllowedDatabaseNameLen 單項字元數上限，取資產 db_name 欄的同一寬度
	maxAllowedDatabaseNameLen = 128
)

// validateAllowedDatabases 允許資料庫清單的格式與適用協議。
//
// **不做任何正規化**（不 trim、不折大小寫、不排序）：本清單的比對對象是目標端
// 目錄回傳的名稱，而資料庫名稱在各方言的大小寫語義不同，也允許前後空白。
// 在我方任一側動手都會製造只在某些方言上出現的誤判——寫進去什麼就存什麼，
// 不符的後果由主控台的空態文案負責解釋。
func validateAllowedDatabases(protocol model.ProtocolType, list model.StringList) error {
	if len(list) == 0 {
		return nil
	}
	if !protocol.SupportsQueryConsole() {
		return ErrInvalidAllowedDatabases
	}
	if len(list) > maxAllowedDatabases {
		return ErrInvalidAllowedDatabases
	}
	seen := make(map[string]bool, len(list))
	for _, name := range list {
		if name == "" || utf8.RuneCountInString(name) > maxAllowedDatabaseNameLen {
			return ErrInvalidAllowedDatabases
		}
		for _, r := range name {
			// 控制字元進了清單就只能靠 DB 直查才看得出來，而它永遠比對不上任何
			// 目標端回傳的名稱——症狀是一個看起來設好了卻永遠空的樹
			if unicode.IsControl(r) {
				return ErrInvalidAllowedDatabases
			}
		}
		if seen[name] {
			return ErrInvalidAllowedDatabases
		}
		seen[name] = true
	}
	return nil
}

// validateMSSQLHost mssql 資產主機欄的協議專屬驗證。非 mssql 一律放行。
func validateMSSQLHost(protocol model.ProtocolType, host string) error {
	if protocol == model.ProtocolMSSQL && strings.Contains(host, ",") {
		return ErrMSSQLHostComma
	}
	return nil
}

// assetNameMu 資產名稱互斥鎖：單筆建立、改名、批次匯入在「查名稱＋寫入」期間
// 持同一把鎖，交易內再查一次。`assets.name` 沒有唯一鍵，交易外的無鎖檢查擋不住
// 並發的同名建立；只有主節點服務寫入，程序內鎖足以涵蓋。
//
// **固定鎖序**：名稱鎖 → treeStructMu → 交易內憑證列鎖（依憑證 id 遞增），
// 三者皆持有至交易結束。單筆建立、改名、匯入一律照此順序取鎖，不得倒置
var assetNameMu sync.Mutex

// preparedAsset 交易外驗證與組裝完成、待交易內寫入的一台資產。
// 單筆建立與批次匯入共用：交易外的驗證只供提早回報，交易內以鎖住的當下狀態重驗
type preparedAsset struct {
	executorCredentialID uint
	asset                *model.Asset
	nodeIDs              []uint
	sharedCredentialID   uint
	passwordEnc          string
	privateKeyEnc        string
	// privateKeyPublic 私鑰對應的公鑰（隨私鑰密文寫入版本列；無私鑰時為空）
	privateKeyPublic string
	createdBy        uint
	createdByName    string
	// coverageAudit 初始掛載審計附拓撲涵蓋（單筆建立；批次匯入不經此）
	coverageAudit bool
	// attachCorrelationID 引用既有憑證時寫入預設帳號建立稽核的關聯識別（由外層的告警決定；空＝不寫）
	attachCorrelationID string
}

// preparedCreateResult createPreparedTx 回報的事實：外層據此決定待配憑證與是否產生掛載告警。
type preparedCreateResult struct {
	// accountCreated 建立了預設帳號（false＝待配憑證）
	accountCreated bool
	// attached 這一列引用並掛上的既有共用憑證（鎖住當下的列）；內嵌秘密新建的專用憑證不算，為 nil
	attached *model.Credential
}

// operatorContext 確保交易 context 帶操作者身分（GORM hook 由此取操作者）。
// 呼叫端已放入的值優先；缺者以請求上的建立者補上
func operatorContext(ctx context.Context, userID uint, username string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value("userID").(uint); !ok && userID != 0 {
		ctx = context.WithValue(ctx, "userID", userID) //nolint:staticcheck // 沿用既有審計 context 慣例
	}
	if _, ok := ctx.Value("username").(string); !ok && username != "" {
		ctx = context.WithValue(ctx, "username", username) //nolint:staticcheck // 同上
	}
	return ctx
}

// requiresUsername 協定是否以帳號名登入（VNC／Redis／K8s 僅密碼或 Token）
func requiresUsername(protocol model.ProtocolType) bool {
	return protocol != model.ProtocolVNC && protocol != model.ProtocolRedis && protocol != model.ProtocolK8s
}

// Create 創建資產。ctx 須帶已驗證的操作者（userID／username），交易以該 ctx
// 開啟，使 AfterCreate 稽核列記到操作者而非 system
func (s *AssetService) Create(ctx context.Context, req *CreateAssetRequest) (*model.Asset, error) {
	ctx = operatorContext(ctx, req.CreatedBy, req.CreatedByName)
	// 欄位級能力：載入任何東西、寫入任何東西之前判定。經建立憑證能力（非相容能力）通過的
	// 帳號與秘密欄位，交易內另以送出的節點為目標判定；結果帶入交易閉包，交易內不重算欄位層
	semantic, err := requireFieldCapabilities(ctx, createRestrictedFields(req))
	if err != nil {
		return nil, err
	}
	namedViaSemantic := createNamedViaSemantic(semantic)
	// 憑證語義能力：掛既有共用憑證需 bind、內嵌秘密（新建專用憑證）需 create。
	// 先驗能力再載入憑證：無權者不得靠「憑證不存在」與「無權」的差別探測存在性
	if err := requireCreateCredentialCaps(s.mgmt, ctx, nil, nonZeroIDs(req.CredentialID), 0,
		createDeclaresSecret(req), false, s.writeScope != nil); err != nil {
		return nil, err
	}
	p, err := s.prepareCreate(ctx, req, prepareOptions{})
	if err != nil {
		return nil, err
	}
	p.coverageAudit = true

	// 固定鎖序：名稱鎖 → treeStructMu → 交易內憑證列鎖
	assetNameMu.Lock()
	defer assetNameMu.Unlock()
	// 節點驗證在交易內＋treeStructMu 互斥（驗證後節點被並發刪除會留下懸掛成員，無 FK 兜底）
	treeStructMu.Lock()
	defer treeStructMu.Unlock()
	attach, err := newCredentialAttachRequest(ctx)
	if err != nil {
		return nil, err
	}
	if p.sharedCredentialID != 0 {
		p.attachCorrelationID = attach.auditCorrelation()
	}
	var resp *model.Asset
	err = database.DB.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		// 拓撲序列化鎖：交易第一個動作，早於能力判定的讀取與任何憑證列鎖
		if err := s.lockTopologyTx(tx); err != nil {
			return err
		}
		// 鎖後同交易判定初始歸屬（範圍外、不存在同形；零歸屬限全域持有者），早於憑證列鎖
		if err := s.authorizeCreateScopeTx(ctx, tx, p.nodeIDs); err != nil {
			return err
		}
		// 帶非空存取政策覆寫：目的節點至少一個在存取政策範圍內，否則與不持該權限點同形整筆拒絕
		if err := s.authorizeCreateAccessPolicyTx(ctx, tx, p.asset.AccessPolicy, p.nodeIDs); err != nil {
			return err
		}
		// 交易內以實際組裝出的憑證來源再判一次（寫入之前）：掛載判 bind；建立專用憑證以送出的
		// 節點為目標判 create，每個節點都須涵蓋（不依賴初始歸屬判定的範圍收斂）
		if err := requireCreateCredentialCaps(s.mgmt, ctx, tx, nonZeroIDs(p.sharedCredentialID), 0,
			false, false, s.writeScope != nil); err != nil {
			return err
		}
		if p.passwordEnc != "" || p.privateKeyEnc != "" || namedViaSemantic {
			if err := requireCreateCredentialOnNodes(s.mgmt, ctx, tx, p.nodeIDs); err != nil {
				return err
			}
		}
		creds, lerr := lockCredentialRowsOrdered(tx, p.sharedCredentialID)
		if lerr != nil {
			return lerr
		}
		// 掛載到節點才改變拓撲；零掛載的資產不在任何節點範圍內，不推進版本
		mounted := len(p.nodeIDs) > 0
		if mounted {
			if err := s.beginTopologyChangeTx(tx); err != nil {
				return err
			}
		}
		created, cerr := s.createPreparedTx(ctx, tx, p, creds)
		if cerr != nil {
			return cerr
		}
		// 以 API token 引用既有憑證：同交易產生告警，落地失敗整筆回滾
		if created.attached != nil {
			if err := attach.raiseSingle(s.alerts, tx, attachEntryAssetCreate,
				p.createdBy, p.createdByName, p.asset.ID, p.asset.Name, created.attached); err != nil {
				return err
			}
		}
		// 回應的節點歸屬與路徑在同一交易內讀出（與讀取同一個填值函式）；待配憑證由本交易是否建立
		// 掛載確定。讀不到即整筆回滾
		p.asset.CredentialPending = !created.accountCreated
		filled, ferr := fillWriteResponseTx(tx, p.asset, false)
		if ferr != nil {
			return ferr
		}
		resp = filled
		if mounted {
			return s.advanceTopologyVersionTx(tx)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// 回應與列表同形：帶推導欄位、抹去 CA 憑證本體。建立方剛送出 PEM，回聲沒有用處；
	// 本體只在編輯回填（單筆讀取）時回傳
	fillRotationProjection(resp, true)
	return resp, nil
}

// prepareOptions 交易外準備的可略步驟（批次匯入已於整批驗證時做過者）
type prepareOptions struct {
	// skipNameCheck 名稱已由整批驗證查過（交易內仍會再查）
	skipNameCheck bool
	// tagsNormalized Tags 已是整批正規化後的落庫寫法，不再逐列掃全庫標籤
	tagsNormalized bool
}

// prepareCreate 交易外驗證與組裝：協定與各欄值域、憑證來源、名稱（提早回報）、
// 標籤、改密通道、秘密加密。不寫任何資料
func (s *AssetService) prepareCreate(ctx context.Context, req *CreateAssetRequest, opts prepareOptions) (*preparedAsset, error) {
	// 驗證協議
	if err := s.validateProtocol(req.Protocol); err != nil {
		return nil, err
	}
	if err := validateRDPSecurity(req.RDPSecurity); err != nil {
		return nil, err
	}
	if err := validateDBTLSMode(req.DBTLSMode); err != nil {
		return nil, err
	}
	if err := validateAllowedDatabases(req.Protocol, req.AllowedDatabases); err != nil {
		return nil, err
	}
	if err := validateMSSQLHost(req.Protocol, req.Host); err != nil {
		return nil, err
	}
	if err := validateAccessPolicy(req.AccessPolicy); err != nil {
		return nil, err
	}
	nodeIDs := kernel.DedupeUint(req.NodeIDs)

	// 登入憑證來源二擇一：既有共用憑證，或這台專用（內嵌物件／頂層簡寫）。
	// 兩者同時出現一律拒絕——它們表達的意圖相反，靜默擇一會讓操作者以為建出來的
	// 是另一種，而共用關係正是憑證庫要回答的問題
	if req.RetiredCopyFromAccountID != 0 {
		return nil, ErrAccountCopyFromRemoved
	}
	username, password, privateKey := req.Username, req.Password, req.PrivateKey
	if req.Credential != nil {
		if req.CredentialID != 0 || username != "" || password != "" || privateKey != "" {
			return nil, ErrCredentialSourceAmbiguous
		}
		username = req.Credential.Username
		password = req.Credential.Password
		privateKey = req.Credential.PrivateKey
	}
	var sharedCredential *model.Credential
	if req.CredentialID != 0 {
		if username != "" || password != "" || privateKey != "" {
			return nil, ErrCredentialSourceAmbiguous
		}
		cred, cerr := loadCredential(database.DB, req.CredentialID)
		if cerr != nil {
			return nil, cerr
		}
		if cred.Scope != model.CredentialScopeShared {
			return nil, ErrCredentialDedicatedSingleBinding
		}
		if aerr := assertNoActiveRotation(cred); aerr != nil {
			return nil, aerr
		}
		sharedCredential = cred
		username = cred.Username
	}

	// 以帳號名登入的協定：**有登入秘密卻沒有帳號名**是填寫錯誤，拒絕。
	// 完全沒有憑證來源（共用憑證、內嵌物件、頂層帳號名／密碼／私鑰皆無）時任何協定
	// 都允許建立，結果為零掛載（待配憑證）——連線、撥測、改密皆由既有零帳號閘 fail-close
	noCredentialSource := req.CredentialID == 0 && req.Credential == nil &&
		username == "" && password == "" && privateKey == ""
	if requiresUsername(req.Protocol) && username == "" && !noCredentialSource {
		return nil, ErrUsernameRequired
	}

	// 人工輸入的私鑰在任何寫入之前先以連線用的同一個解析函式檢查（並取得其公鑰）
	privateKeyPublic, err := ValidatePrivateKey(privateKey)
	if err != nil {
		return nil, err
	}

	// K8s 綁 namespace（連線時選 pod，故 pod/container 不在此強制）
	if req.Protocol == model.ProtocolK8s && req.K8sNamespace == "" {
		return nil, ErrK8sTargetRequired
	}

	// 名稱重複的提早回報（權威檢查在交易內、持名稱鎖時）
	if !opts.skipNameCheck {
		var existing model.Asset
		result := database.DB.Where("name = ?", req.Name).First(&existing)
		if result.Error == nil {
			return nil, ErrAssetNameExists
		}
	}

	// 標籤正規化：trim/去空/canonical 去重/
	// 歸一至既有書寫形＋文法驗證
	normalizedTags := req.Tags
	if !opts.tagsNormalized {
		var err error
		normalizedTags, err = s.NormalizeTagsForWriteTx(ctx, database.DB, req.Tags)
		if err != nil {
			return nil, err
		}
	}

	// 創建資產
	asset := &model.Asset{
		Name:               req.Name,
		Protocol:           req.Protocol,
		Host:               req.Host,
		Port:               req.Port,
		Username:           username,
		Description:        req.Description,
		Tags:               normalizedTags,
		Active:             true,
		AccessPolicy:       normalizeAccessPolicy(req.AccessPolicy),
		CreatedBy:          req.CreatedBy,
		RDPSecurity:        req.RDPSecurity,
		RDPVerifyCert:      req.RDPVerifyCert,
		DBName:             req.DBName,
		DBTLSMode:          req.DBTLSMode,
		DBCACert:           req.DBCACert,
		AllowedDatabases:   req.AllowedDatabases,
		K8sNamespace:       req.K8sNamespace,
		K8sPod:             req.K8sPod,
		K8sContainer:       req.K8sContainer,
		K8sCACert:          req.K8sCACert,
		K8sInsecureSkipTLS: req.K8sInsecureSkipTLS,
		RotationChannel:    req.RotationChannel,
		WinrmScheme:        req.WinrmScheme,
		WinrmPort:          req.WinrmPort,
		WinrmTLSMode:       req.WinrmTLSMode,
		WinrmCACert:        req.WinrmCACert,
		RotationSSHPort:    req.RotationSSHPort,
	}
	if req.Active != nil {
		asset.Active = *req.Active
	}
	// 改密通道以組裝後的資產驗證：通道與協定的相容性、附屬欄位的必填與值域
	if err := validateRotationChannel(asset); err != nil {
		return nil, err
	}

	// 憑證加密：密文只落**憑證的密文版本列**，掛載列（asset_accounts）與 assets
	// 的內嵌憑證欄位都不再寫入。assets 上仍維護 HasPassword/HasPrivateKey 顯示
	// 旗標——它們不是憑證本體，而是列表與表單的「已設定憑證」標記，不同步會讓
	// 既有畫面說謊。
	var passwordEnc, privateKeyEnc, versionPublicKey string
	if password != "" {
		encryptedPassword, err := s.crypto.EncryptFor(ctx, keyvault.RefCredentialVersionPassword, password)
		if err != nil {
			return nil, fmt.Errorf("加密密碼失敗: %w", err)
		}
		passwordEnc = encryptedPassword
		asset.HasPassword = true
	}

	// 加密私鑰（SSH only）
	if privateKey != "" && req.Protocol == model.ProtocolSSH {
		encryptedKey, err := s.crypto.EncryptFor(ctx, keyvault.RefCredentialVersionPrivateKey, privateKey)
		if err != nil {
			return nil, fmt.Errorf("加密私鑰失敗: %w", err)
		}
		privateKeyEnc = encryptedKey
		versionPublicKey = privateKeyPublic
		asset.HasPrivateKey = true
	}

	// 掛既有共用憑證：協定族相容性以組裝後的資產提早判定（交易內鎖列後完整重驗）
	if sharedCredential != nil {
		if err := assertProtocolFamilyMatch(sharedCredential, asset); err != nil {
			return nil, err
		}
	}

	// VNC SFTP 側車（vnc-file-transfer；僅 protocol=vnc 生效）
	if req.Protocol == model.ProtocolVNC && req.SftpEnabled {
		if req.SftpUsername == "" {
			return nil, ErrSftpUsernameRequired
		}
		asset.SftpEnabled = true
		asset.SftpUsername = req.SftpUsername
		asset.SftpPort = req.SftpPort
		if asset.SftpPort <= 0 || asset.SftpPort > 65535 {
			asset.SftpPort = 22
		}
		if req.SftpPassword != "" {
			enc, err := s.crypto.EncryptFor(ctx, keyvault.RefAssetsSftpPassword, req.SftpPassword)
			if err != nil {
				return nil, fmt.Errorf("加密 SFTP 密碼失敗: %w", err)
			}
			asset.SftpPasswordEnc = enc
			asset.HasSftpPassword = true
		}
	}

	p := &preparedAsset{
		asset:            asset,
		nodeIDs:          nodeIDs,
		passwordEnc:      passwordEnc,
		privateKeyEnc:    privateKeyEnc,
		privateKeyPublic: versionPublicKey,
		createdBy:        req.CreatedBy,
		createdByName:    req.CreatedByName,
	}
	if sharedCredential != nil {
		p.sharedCredentialID = sharedCredential.ID
	}
	return p, nil
}

// assertAssetNameFreeTx 交易內的名稱唯一檢查（持名稱鎖時呼叫）。
// excludeID 非零＝改名路徑排除自己
func assertAssetNameFreeTx(tx *gorm.DB, name string, excludeID uint) error {
	q := tx.Model(&model.Asset{}).Where("name = ?", name)
	if excludeID != 0 {
		q = q.Where("id <> ?", excludeID)
	}
	var n int64
	if err := q.Count(&n).Error; err != nil {
		return fmt.Errorf("檢查資產名稱失敗: %w", err)
	}
	if n > 0 {
		return ErrAssetNameExists
	}
	return nil
}

// assertSharedCredentialBindable 共用憑證可否掛到這台資產的完整判定：存在、
// 範圍為共用、協定族相容、未在改密、上一輪已收斂。交易外呼叫只供提早回報；
// 交易內以**鎖住的當下列**再呼叫一次才是權威判定
func assertSharedCredentialBindable(db *gorm.DB, cred *model.Credential, asset *model.Asset) error {
	if cred == nil {
		return ErrCredentialNotFound
	}
	if cred.Scope != model.CredentialScopeShared {
		return ErrCredentialDedicatedSingleBinding
	}
	if err := assertProtocolFamilyMatch(cred, asset); err != nil {
		return err
	}
	if err := assertNoActiveRotation(cred); err != nil {
		return err
	}
	// 上一輪未收斂時同樣不得掛上（判準與 CredentialService.Bind 一致）：
	// 此刻掛上去的新機器會取到現行版本，而那正是上一輪沒換成功的舊秘密，
	// 且它不在任何一輪的成員清單裡——補跑補不到它
	return assertCredentialConverged(db, cred)
}

// assetInsertRow 寫入資產列的形狀：與 model.Asset 同表同欄，只把 active 換成沒有 ORM 預設值的欄位。
//
// model.Asset 的 active 帶 ORM 預設值（啟用）：以模型直接寫入時，ORM 把 false 當成未給值，寫入預設值
// 並把記憶體中的值改成 true，停用建立只能先寫成啟用再改回。外層同名欄位的對應優先於內嵌欄位，
// false 原樣寫入；建立 hook 由內嵌的 model.Asset 承接，看到的是同一個值。
type assetInsertRow struct {
	model.Asset
	Active bool `gorm:"column:active"`
}

// insertAssetRowTx 以 assetInsertRow 寫入 a，寫入後把 ORM 回填的識別、時間戳與預設值帶回 a。
func insertAssetRowTx(tx *gorm.DB, a *model.Asset) error {
	row := assetInsertRow{Asset: *a, Active: a.Active}
	if err := tx.Create(&row).Error; err != nil {
		return err
	}
	*a = row.Asset
	a.Active = row.Active
	return nil
}

// createPreparedTx 交易內寫入一台已準備好的資產（單筆建立與批次匯入共用）：
// 驗節點、再查名稱、以鎖住的憑證列完整重驗後寫資產、預設掛載、帳號稽核、
// 節點掛載與節點稽核。creds 為呼叫端已依 id 遞增鎖住的憑證列。
// 回報是否建立了掛載（false＝待配憑證）與這一列是否引用了既有憑證；是否因此產生告警由外層決定。
// 任一稽核寫入失敗即回錯使交易回滾
func (s *AssetService) createPreparedTx(ctx context.Context, tx *gorm.DB, p *preparedAsset,
	creds map[uint]*model.Credential) (preparedCreateResult, error) {

	asset := p.asset
	if err := validateNodeIDsTx(tx, p.nodeIDs); err != nil {
		return preparedCreateResult{}, err
	}
	if err := assertAssetNameFreeTx(tx, asset.Name, 0); err != nil {
		return preparedCreateResult{}, err
	}
	var cred *model.Credential
	if p.sharedCredentialID != 0 {
		cred = creds[p.sharedCredentialID]
		if err := assertSharedCredentialBindable(tx, cred, asset); err != nil {
			return preparedCreateResult{}, err
		}
		if err := assertCredentialPurpose(tx, cred.ID, model.AccountPurposeLogin); err != nil {
			return preparedCreateResult{}, err
		}
		// 顯示旗標取自鎖住當下的現行版本（與掛載的就位版本同一版）
		asset.HasPassword, asset.HasPrivateKey = false, false
		if cred.CurrentVersionID != nil {
			flags, ferr := versionSecretFlags(tx, []uint{*cred.CurrentVersionID})
			if ferr != nil {
				return preparedCreateResult{}, ferr
			}
			f := flags[*cred.CurrentVersionID]
			asset.HasPassword, asset.HasPrivateKey = f.HasPassword, f.HasPrivateKey
		}
	}

	// 交易以帶操作者的 ctx 寫入：AfterCreate hook 由此取操作者。以 assetInsertRow 寫入，
	// 停用建立時資料列一寫入即為停用，hook 看到的也是停用（見該型別）
	stampCreatedAddress(ctx, asset)
	if err := insertAssetRowTx(tx.WithContext(ctx), asset); err != nil {
		return preparedCreateResult{}, fmt.Errorf("建立資產失敗: %w", err)
	}
	// 建立表單的單帳號快速欄位透明成為 default 帳號：與資產同交易——
	// 建了資產卻沒建帳號，該資產自階段 2 起即為「無身分可連」的死資產。
	// 建帳判準與階段 1 migration 一致：username／密碼／私鑰三者全空才算
	// 零帳號資產（靠 SSH agent 等免密路徑者仍需帳號承載 username）
	accountCreated := false
	if cred != nil || asset.Username != "" || p.passwordEnc != "" || p.privateKeyEnc != "" {
		// 直填的登入憑證＝操作者宣告的密文：同一交易建專用憑證與其 v1 版本，
		// 並把憑證的現行版本與該掛載的就位版本一併指向它。
		// 少了這一步，掛載建得起來卻連不上——就位版本為空即無密文可取
		account := &model.AssetAccount{
			AssetID:   asset.ID,
			Username:  asset.Username,
			IsDefault: true,
		}
		if cred != nil {
			// 掛既有共用憑證：不建新密文版本，就位版本設為鎖住當下的現行版本
			account.AuthMethod = cred.AuthMethod
			account.CredentialID = cred.ID
			account.EffectiveVersionID = cred.CurrentVersionID
		} else if err := bindNewDedicatedCredential(tx, account, asset, "",
			p.passwordEnc, p.privateKeyEnc, model.CredentialVersionReasonManual,
			withVersionPublicKey(p.privateKeyPublic)); err != nil {
			return preparedCreateResult{}, err
		}
		if err := tx.Create(account).Error; err != nil {
			return preparedCreateResult{}, fmt.Errorf("建立預設帳號失敗: %w", err)
		}
		accountCreated = true
		credID, credScope := credentialAuditRef(tx, account.CredentialID)
		if err := writeAssetAccountAudit(s.auditTx, tx, model.AssetAccountAudit{
			AssetID:         asset.ID,
			AccountID:       account.ID,
			Username:        account.Username,
			Operation:       model.AccountOpCreate,
			Fields:          changedSecretFields(p.passwordEnc != "", p.privateKeyEnc != "", true),
			CredentialID:    credID,
			CredentialScope: credScope,
			CorrelationID:   p.attachCorrelationID,
		}, p.createdBy, p.createdByName); err != nil {
			return preparedCreateResult{}, fmt.Errorf("記錄預設帳號建立稽核失敗: %w", err)
		}
	}
	var mc *mountCoverage
	if p.coverageAudit && len(p.nodeIDs) > 0 {
		m, err := s.beginMountCoverageTx(ctx, tx, asset.ID)
		if err != nil {
			return preparedCreateResult{}, err
		}
		mc = m
	}
	for _, nodeID := range p.nodeIDs {
		if err := tx.Create(&model.AssetNode{AssetID: asset.ID, NodeID: nodeID}).Error; err != nil {
			return preparedCreateResult{}, fmt.Errorf("掛載節點失敗: %w", err)
		}
	}
	cov, err := mc.finishTx(s, tx, asset.ID)
	if err != nil {
		return preparedCreateResult{}, err
	}
	// 初始掛載留痕（AfterCreate hook 只記建立事件無 node_ids 明細）。
	// 寫不了稽核就不做：失敗回錯使整筆回滾
	if len(p.nodeIDs) > 0 && p.createdBy != 0 {
		if err := writeAssetNodeChangeAudit(s.auditTx, tx, asset.ID, nil, p.nodeIDs, cov, p.createdBy, p.createdByName); err != nil {
			return preparedCreateResult{}, fmt.Errorf("記錄初始節點掛載稽核失敗: %w", err)
		}
	}
	return preparedCreateResult{accountCreated: accountCreated, attached: cred}, nil
}

// List 列出資產（支援分頁與過濾）
func (s *AssetService) List(filter *AssetFilter) (*AssetListResponse, error) {
	query := database.DB.Model(&model.Asset{})

	// 搜尋過濾
	if filter.Search != "" {
		searchPattern := "%" + strings.ToLower(filter.Search) + "%"
		query = query.Where("LOWER(name) LIKE ? OR LOWER(host) LIKE ?", searchPattern, searchPattern)
	}

	// 協議過濾
	if filter.Protocol != "" {
		query = query.Where("protocol = ?", filter.Protocol)
	}
	if filter.ExactName != nil {
		query = query.Where("assets.name = ?", *filter.ExactName)
	}

	// 啟用狀態過濾
	if filter.Active != nil {
		query = query.Where("active = ?", *filter.Active)
	}

	// 標籤篩選：補逗號整詞比對＋萬用字元跳脫，
	// 多標籤疊 AND；與其餘條件同 query，COUNT 與分頁前生效
	for _, tag := range filter.Tags {
		query = query.Where(tagWholeWordCondition, tagWholeWordPattern(tag))
	}

	// 待配憑證：沒有任何未刪除的登入帳號掛載（與零帳號閘同一判準；執行身分不算）
	if filter.CredentialPending {
		query = query.Where("NOT EXISTS (SELECT 1 FROM asset_accounts aa WHERE aa.asset_id = assets.id AND aa.deleted_at IS NULL AND aa.purpose = ?)", model.AccountPurposeLogin)
	}

	// 可視聯集限制：先於計數與分頁
	if filter.RestrictIDs != nil {
		if len(filter.RestrictIDs) == 0 {
			query = query.Where("1 = 0")
		} else {
			query = query.Where("assets.id IN ?", filter.RestrictIDs)
		}
	}

	// 節點過濾：含子樹＝節點自身＋全部後代的掛載聯集
	if filter.Ungrouped {
		query = query.Where("NOT EXISTS (SELECT 1 FROM asset_nodes an WHERE an.asset_id = assets.id)")
	} else if filter.NodeID != nil {
		if filter.IncludeSubtree {
			query = query.Where(`id IN (SELECT an.asset_id FROM asset_nodes an WHERE an.node_id IN (
				WITH RECURSIVE sub(id) AS (
					SELECT id FROM asset_groups WHERE id = ? AND deleted_at IS NULL
					UNION
					SELECT g.id FROM asset_groups g JOIN sub ON g.parent_id = sub.id
					WHERE g.deleted_at IS NULL
				) SELECT id FROM sub
			))`, *filter.NodeID)
		} else {
			query = query.Where("id IN (SELECT an.asset_id FROM asset_nodes an WHERE an.node_id = ?)", *filter.NodeID)
		}
	}

	// 計算總數
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, fmt.Errorf("查詢資產總數失敗: %w", err)
	}

	// 分頁
	page := filter.Page
	if page < 1 {
		page = 1
	}
	pageSize := filter.PageSize
	if pageSize < 1 {
		pageSize = 20
	}
	offset := (page - 1) * pageSize

	// 查詢資料
	var assets []model.Asset
	if err := query.
		Order("created_at DESC").
		Limit(pageSize).
		Offset(offset).
		Find(&assets).Error; err != nil {
		return nil, fmt.Errorf("查詢資產列表失敗: %w", err)
	}

	// 節點掛載資訊：批次填 NodeIDs 與全路徑
	if err := FillNodeInfo(database.DB, assets); err != nil {
		return nil, err
	}
	// 待配憑證旗標：一次批次存在查詢
	if err := FillCredentialPending(database.DB, assets); err != nil {
		return nil, err
	}

	// 改密通道推導欄位；列表不回 CA 憑證本體（見 fillRotationProjection）
	for i := range assets {
		fillRotationProjection(&assets[i], true)
	}

	// 傳輸風險徽章：不分政策等級恆填——
	// 政策管「攔不攔」，徽章管「看不看得見」；未注入（既有測試路徑）不填。
	// 改密通道的風險併入徽章（管理員在同一列看到這台機器全部的傳輸偏離），
	// 但不進 AssetRisks——那是連線前同意閘的依據，改密屬系統路徑
	if s.transmission != nil {
		for i := range assets {
			assets[i].TransmissionRisks = append(
				s.transmission.AssetRisks(&assets[i]),
				s.transmission.AssetRotationRisks(&assets[i])...)
		}
	}

	return &AssetListResponse{
		Data:     assets,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

// UpdatePassword 更新**指定帳號**的密碼憑證（change-secret；記憶體內加密，明文不落日誌）。
//
// 簽名帶 accountID 是硬性要求：改密 runner 必須在執行開頭釘住帳號、
// 讀憑證與寫回全程作用於同一 AccountID。若此處仍以 assetID 重解析 default，
// 執行期間管理員切換 default 就會把新密寫進另一個帳號（遠端已改密的那台反而
// 留著舊密＝鎖死，另一台的憑證則被無聲覆蓋）。
//
// **驗證與寫入同一交易，且以 RowsAffected 判成敗**：舊寫法在交易外
// 驗完帳號才進交易寫，中間帳號被軟刪時 UPDATE 影響零列卻回 nil——runner 會據此
// 記 success，但遠端密碼已經改掉、庫內沒有任何地方存著新密＝該機器永久鎖死且
// 審計說一切正常。零列一律回錯，runner 走既有「憑證提交失敗，需人工介入」路徑。
//
// pinnedUsername 為 runner 開頭釘住的 username：帳號在執行期間被改名時，該列
// 已代表另一個系統身分，把新密寫進去等於改錯對象。以 WHERE 條件
// 帶入，改名即零列＝失敗，同樣走人工介入路徑。
//
// accountID 必須為該資產的有效帳號（fail-close）；零帳號資產無處可寫，回錯。
func (s *AssetService) UpdatePassword(assetID, accountID uint, pinnedUsername, newPassword string) error {
	if accountID == 0 {
		return ErrAssetAccountNotFound
	}
	encrypted, err := s.crypto.EncryptFor(context.Background(), keyvault.RefCredentialVersionPassword, newPassword)
	if err != nil {
		return fmt.Errorf("加密密碼失敗: %w", err)
	}
	return s.commitBindingSecret(assetID, accountID, pinnedUsername,
		model.ChangeSecretTypePassword, versionSecret{PasswordEnc: encrypted}, "password", "更新帳號密碼失敗")
}

// UpdatePrivateKey 系統路徑更新帳號私鑰（金鑰輪替）。
//
// 不變式與 UpdatePassword 逐條相同：釘住的 accountID ＋ pinnedUsername 為 WHERE
// 條件（執行期間改名即零列＝失敗，不改錯對象）、驗證與寫入同一交易、RowsAffected
// 零列一律回錯（遠端已換鑰而庫內沒存新私鑰＝該機器鎖死，絕不記成功）。
//
// 新版本只帶新私鑰，密碼欄自就位版本原樣帶過來（見 carryOverVersionCiphertext）：
// 密碼不在金鑰輪替的範圍內，順手清掉它會讓原本密碼可登入的帳號在金鑰失效時
// 失去唯一的備援入口。
func (s *AssetService) UpdatePrivateKey(assetID, accountID uint, pinnedUsername, newPrivateKey string) error {
	if accountID == 0 {
		return ErrAssetAccountNotFound
	}
	encrypted, err := s.crypto.EncryptFor(context.Background(), keyvault.RefCredentialVersionPrivateKey, newPrivateKey)
	if err != nil {
		return fmt.Errorf("加密私鑰失敗: %w", err)
	}
	// 公鑰由呼叫端交來的同一份明文取得；取不到即留空（未知）
	return s.commitBindingSecret(assetID, accountID, pinnedUsername, model.ChangeSecretTypeSSHKey,
		versionSecret{PrivateKeyEnc: encrypted, PublicKey: versionPublicKeyFromPlaintext([]byte(newPrivateKey))},
		"private_key", "更新帳號私鑰失敗")
}

// commitBindingSecret 系統路徑寫入面的共同實作：建新版本 → 就位。
//
// 兩支公開方法（密碼與私鑰）逐條共用同一組不變式，故實作收在這裡，
// 差異只有加密用的 CipherRef、秘密型別與審計欄位名。
//
// # 五條不變式（逐條對應，改動時逐條看）
//
//  1. **釘住 accountID**：以呼叫端在執行開頭釘住的帳號為目標，
//     絕不在寫入時重新解析預設帳號——執行期間管理員切換 default 就會把新密
//     寫進另一個帳號（遠端已改密的那台反而留著舊密＝鎖死）。
//  2. **交易內取列鎖**：資產列鎖（帳號集合的互斥點）＋憑證列鎖（同一組秘密
//     可能同時被另一次輪替動到）。次序固定「先資產、後憑證」，避免交錯死鎖。
//  3. **RowsAffected 零列一律回錯**：驗證與寫入同一交易，就位指標的 UPDATE
//     影響零列即代表該掛載在本交易可見範圍內已消失或已改綁（由
//     setBindingEffectiveVersion 承擔）。零列回 nil 的舊形態會讓 runner 記
//     success，而遠端密碼已經改掉、庫內沒有新密＝永久鎖死。
//  4. **pinnedUsername 在鎖內比對**：帳號在執行期間被改名時該列已代表另一個
//     系統身分。比對對象是**憑證**的帳號名（帳號名的真相在憑證），掛載列的
//     同名欄位一併比對，兩者任一不符即失敗。比對讀的是不變式 2 的資產列鎖之後
//     重讀到的值，而全部改名路徑都取同一把鎖（asset_account_service.go 的
//     Update 與追趕同步），故它與把名字寫進 UPDATE 的 WHERE 等效。
//  5. **審計不落密文**：只記被更動的欄位名，操作者記為系統身分。
//
// 就位版本的寫入本身**不在本函式內下 UPDATE**：它走
// setBindingEffectiveVersion 這個單一掛載的既有入口，使全庫的就位版本寫入
// 收斂在具名入口上（整組宣告走 setAllBindingsEffectiveVersion，逐台走這一支）。
//
// 秘密本體以**新增一筆密文版本**落地，既有版本列不被就地覆寫——就位指標之所
// 以能表達「這台用舊版、那台用新版」，前提正是舊版列的密文原封不動。
func (s *AssetService) commitBindingSecret(assetID, accountID uint, pinnedUsername, secretType string,
	secret versionSecret, auditField, failMsg string) error {

	return database.DB.Transaction(func(tx *gorm.DB) error {
		return s.commitBindingSecretTx(tx, assetID, accountID, pinnedUsername,
			secretType, secret, auditField, failMsg)
	})
}

// commitBindingSecretTx 是 commitBindingSecret 在呼叫端已開啟的交易內的實作：版本新增、就位、
// 預設帳號鏡像與審計全部寫進 tx，不自開交易。呼叫端須自行保證交易內只有這一條提交鏈
// （候選轉正在同一交易內接著刪候選，並在取憑證列之前先做主機身分比對）。
func (s *AssetService) commitBindingSecretTx(tx *gorm.DB, assetID, accountID uint, pinnedUsername, secretType string,
	secret versionSecret, auditField, failMsg string) error {

	if err := lockAssetForAccountMutation(tx, assetID); err != nil {
		return err
	}
	// 交易內重讀（軟刪 scope 由 GORM 自動套用），取得 IsDefault 與現況 username
	account, err := resolveAssetAccount(tx, assetID, accountID)
	if err != nil {
		return err
	}
	if account == nil || account.Username != pinnedUsername {
		return ErrAssetAccountNotFound
	}
	cred, err := lockCredentialRow(tx, account.CredentialID)
	if err != nil {
		if errors.Is(err, ErrCredentialNotFound) {
			return ErrAssetAccountNotFound
		}
		return err
	}
	if cred.Username != pinnedUsername {
		return ErrAssetAccountNotFound
	}

	// 未被本次更動的那一欄自就位版本原樣帶過來（密文原樣搬、不解密）：
	// 金鑰輪替只動私鑰，把密碼一併清掉會讓原本密碼可登入的帳號在金鑰失效時
	// 失去唯一的備援入口；密碼輪替對私鑰同理（私鑰搬過來時公鑰跟著同一版搬）
	if account.EffectiveVersionID != nil {
		var cerr error
		secret, cerr = carryOverVersionSecret(tx, cred.ID, *account.EffectiveVersionID, secret)
		if cerr != nil {
			return cerr
		}
	}

	version, err := appendCredentialVersion(tx, cred.ID, secretType,
		secret.PasswordEnc, secret.PrivateKeyEnc, model.CredentialVersionReasonRotation,
		withVersionPublicKey(secret.PublicKey))
	if err != nil {
		return fmt.Errorf("%s: %w", failMsg, err)
	}
	// 就位：系統路徑呼叫本函式的時機已在遠端驗證通過之後，故同交易改寫。
	// **走單一掛載的既有入口**，不自己下 UPDATE——該入口另外強制「版本必須
	// 屬於本掛載的憑證」，且零列一律回 ErrAssetAccountNotFound（掛載於本交易
	// 可見範圍內被移除或改綁），絕不記成功審計。
	// **不得改走整組入口**：本函式的密文是系統產生的，遠端是否收下只有這一台
	// 驗證過；把全部掛載一併推到新版會讓其他主機拿著沒換過的舊密去連新版
	if err := setBindingEffectiveVersion(tx, account, version.ID); err != nil {
		if errors.Is(err, ErrCredentialVersionNotFound) {
			return fmt.Errorf("%s: %w", failMsg, err)
		}
		return err
	}
	if err := setCredentialCurrentVersion(tx, cred.ID, version.ID); err != nil {
		return err
	}
	if account.IsDefault {
		if err := mirrorDefaultAccountToAsset(tx, account); err != nil {
			return err
		}
	}
	credID, credScope := credentialAuditRef(tx, account.CredentialID)
	return writeAssetAccountAudit(s.auditTx, tx, model.AssetAccountAudit{
		AssetID:         assetID,
		AccountID:       account.ID,
		Username:        account.Username,
		Operation:       model.AccountOpUpdate,
		Fields:          []string{auditField},
		CredentialID:    credID,
		CredentialScope: credScope,
	}, 0, "system")
}

// GetByID 根據 ID 取得資產

func (s *AssetService) GetByID(id uint) (*model.Asset, error) {
	var asset model.Asset
	result := database.DB.First(&asset, id)

	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			return nil, ErrAssetNotFound
		}
		return nil, result.Error
	}

	single := []model.Asset{asset}
	if err := FillNodeInfo(database.DB, single); err != nil {
		return nil, err
	}
	// 單筆讀取是編輯路徑，CA 憑證本體保留供表單回填
	fillRotationProjection(&single[0], false)

	return &single[0], nil
}

// GetDetail 資產單筆讀取（詳情端點）：GetByID 再填待配憑證，填值與列表同一個函式
// （只計未刪除的登入用途帳號）。GetByID 另供連線與更新等內部路徑使用，不帶這個推導欄位。
func (s *AssetService) GetDetail(id uint) (*model.Asset, error) {
	a, err := s.GetByID(id)
	if err != nil {
		return nil, err
	}
	single := []model.Asset{*a}
	if err := FillCredentialPending(database.DB, single); err != nil {
		return nil, err
	}
	return &single[0], nil
}

// GetWithCredentialsForAccount 取得資產與**指定帳號**的 username／解密憑證（用於連線）。
//
// accountID = 0 代表預設帳號（系統路徑與未指定帳號的連線）。找不到帳號、帳號已軟刪、
// 或帳號屬於別的資產一律回 ErrAssetAccountNotFound——**不靜默退回預設帳號**
// （fail-close：靜默退回會讓跨資產 account id 注入拿到目標資產的預設憑證）。
//
// 階段 2 起 username 與憑證皆自帳號取得（兩者必須同帳號），Asset 內嵌憑證
// 欄位不再被讀取。零帳號資產（原本即無 username 與憑證者）回空憑證束，合法。
//
// 憑證庫化之後本函式是**薄殼**：帳號歸屬的 fail-close 判定留在這裡（它是連線
// 入口的客體綁定，與取密是兩件事），取密整段委派 CredentialResolver——
// 掛載的就位版本是唯一來源，不退回憑證的現行版本、不試兩個版本。
//
// 掛載存在但尚無就位版本時回**空憑證束而非錯誤**：這與憑證化之前
// 「帳號有 username、密文欄為空」的既有語義逐字相同，零帳號 fail-close
// 由各連線入口自己的閘負責（它們判的是 AccountID 與空憑證，不是本函式的錯誤）。
func (s *AssetService) GetWithCredentialsForAccount(assetID, accountID uint) (*AssetCredentials, error) {
	// ctx 僅供 codec 的取消／逾時語義：AAD 綁定維度為 (table, column)（不綁自增主鍵），
	// 不需由 ctx 攜帶列身分，故此處不為加密而擾動 13 個呼叫端簽名。
	// 日後若要傳遞 request context，逐函式加參數即可，AAD 語義不受影響
	ctx := context.Background()
	asset, err := s.GetByID(assetID)
	if err != nil {
		return nil, err
	}
	creds := &AssetCredentials{Asset: asset}

	// 連線出口：執行身分掛載與不存在同形，且在任何解封之前判定
	if accountID != 0 {
		if _, err := resolveLoginAccount(database.DB, assetID, accountID); err != nil {
			return nil, err
		}
	}

	// 解析器內部即以 resolveAssetAccount 作帳號歸屬的 fail-close 判定
	// （與本函式同源），故一般路徑一次解析即完成歸屬判定與取密。
	// 只有「掛載存在但尚無就位版本」與「零帳號資產」兩種情形才回頭再查一次
	// ——它們要回的是帶帳號身分的空憑證束，而那需要掛載列本身
	resolved, rerr := s.resolver.ResolveForBinding(ctx, assetID, accountID)
	if rerr == nil {
		creds.AccountID = resolved.AccountID
		creds.Username = resolved.Username
		defer resolved.Destroy()
		var err error
		creds.Password, err = material.Move(resolved.Password)
		if err != nil {
			return nil, err
		}
		creds.PrivateKey, err = material.Move(resolved.PrivateKey)
		if err != nil {
			creds.Destroy()
			return nil, err
		}
		return creds, nil
	}
	if !errors.Is(rerr, ErrAssetNoUsableAccount) {
		return nil, rerr
	}
	var noSecret *BindingWithoutSecretError
	if errors.As(rerr, &noSecret) {
		// 掛載在、尚無就位版本：回帶帳號身分的空憑證束（憑證化之前
		// 「帳號有 username、密文欄為空」的語義逐字相同）
		creds.AccountID = noSecret.AccountID
		creds.Username = noSecret.Username
	}
	// 其餘＝零帳號資產（原本即無 username 與憑證者），回空憑證束，合法
	return creds, nil
}

// GetWithCredentialsDefault 取資產的預設帳號憑證（系統路徑：改密 runner、
// k8s、SFTP 側車、連測；連線鏈於階段 3 帶入 account 前亦暫走此路徑）
func (s *AssetService) GetWithCredentialsDefault(assetID uint) (*AssetCredentials, error) {
	return s.GetWithCredentialsForAccount(assetID, 0)
}

// ListK8sPods 列 K8s 資產 namespace 內的活 pod（連線時選 pod 用）。
// 走 in-memory client（免落檔）；錯誤已分類為五類人話（*k8sproxy.K8sError）。
// K8s 固定單一 default account：不帶 account 參數，語義維持不變。
func (s *AssetService) ListK8sPods(ctx context.Context, id uint) ([]k8sproxy.PodInfo, error) {
	creds, err := s.GetWithCredentialsDefault(id)
	if err != nil {
		return nil, err
	}
	defer creds.Destroy()
	asset, token := creds.Asset, creds.Password
	if asset.Protocol != model.ProtocolK8s {
		return nil, ErrInvalidProtocol
	}
	// 零帳號＝空 token：kubernetes client 會以匿名身分打叢集
	if creds.AccountID == 0 || token.IsEmpty() {
		return nil, ErrAssetNoUsableAccount
	}
	return material.Use(token, func(raw []byte) ([]k8sproxy.PodInfo, error) {
		// The Kubernetes SDK requires an immutable token; its copies are not erased.
		target := k8sproxy.Target{
			Server:    fmt.Sprintf("https://%s:%d", asset.Host, asset.Port),
			Token:     string(raw),
			Namespace: asset.K8sNamespace,
			CACert:    asset.K8sCACert,
			Insecure:  asset.K8sInsecureSkipTLS,
		}
		return k8sproxy.ListPods(ctx, target)
	})
}

// k8sTarget 組 K8s 資產的連線目標（含選定 pod/container）。
// 同 ListK8sPods：k8s 固定 default account。
func (s *AssetService) k8sTarget(id uint, pod, container string) (k8sproxy.Target, error) {
	creds, err := s.GetWithCredentialsDefault(id)
	if err != nil {
		return k8sproxy.Target{}, err
	}
	defer creds.Destroy()
	asset, token := creds.Asset, creds.Password
	if asset.Protocol != model.ProtocolK8s {
		return k8sproxy.Target{}, ErrInvalidProtocol
	}
	// 同 ListK8sPods：空 token 一律拒，不以匿名身分做 exec／kubectl cp
	if creds.AccountID == 0 || token.IsEmpty() {
		return k8sproxy.Target{}, ErrAssetNoUsableAccount
	}
	return material.Use(token, func(raw []byte) (k8sproxy.Target, error) {
		// The Kubernetes SDK retains an immutable token beyond this owner.
		return k8sproxy.Target{
			Server:    fmt.Sprintf("https://%s:%d", asset.Host, asset.Port),
			Token:     string(raw),
			Namespace: asset.K8sNamespace,
			Pod:       pod,
			Container: container,
			CACert:    asset.K8sCACert,
			Insecure:  asset.K8sInsecureSkipTLS,
		}, nil
	})
}

// K8sCopyToPod 上傳本地檔到 K8s 資產的指定 pod/container（kubectl cp）
func (s *AssetService) K8sCopyToPod(ctx context.Context, id uint, pod, container, destPath, localPath string) error {
	target, err := s.k8sTarget(id, pod, container)
	if err != nil {
		return err
	}
	return k8sproxy.CopyToPod(ctx, target, localPath, destPath)
}

// K8sCopyFromPod 從 K8s 資產的指定 pod/container 下載檔到本地（kubectl cp）
func (s *AssetService) K8sCopyFromPod(ctx context.Context, id uint, pod, container, srcPath, localPath string) error {
	target, err := s.k8sTarget(id, pod, container)
	if err != nil {
		return err
	}
	return k8sproxy.CopyFromPod(ctx, target, srcPath, localPath)
}

// GetSftpPassword 解密 VNC SFTP 側車密碼（vnc-file-transfer；僅後端記憶體內使用）
func (s *AssetService) GetSftpPassword(asset *model.Asset) (*material.Secret, error) {
	if asset == nil || !asset.SftpEnabled || asset.SftpPasswordEnc == "" {
		return material.Adopt(nil), nil
	}
	pwd, err := s.bytesCrypto.DecryptBytesFor(context.Background(), keyvault.RefAssetsSftpPassword, asset.SftpPasswordEnc)
	if err != nil {
		return nil, fmt.Errorf("解密 SFTP 密碼失敗: %w", err)
	}
	return pwd, nil
}

// Update 更新資產
func (s *AssetService) Update(ctx context.Context, id uint, req *UpdateAssetRequest) (*model.Asset, error) {
	// 查詢原始資產（用於 diff）
	oldAsset, err := s.GetByID(id)
	if err != nil {
		return nil, err
	}
	// 範圍外與不存在同形：先於欄位能力與值驗證（以交易內判定為準）
	if err := s.earlyUpdateScopeCheck(ctx, id, req); err != nil {
		return nil, err
	}
	// 欄位級能力：目標已載入、尚未寫入任何東西；以「實際會變更」判定，交易內以重讀的列再判一次
	if _, err := requireFieldCapabilities(ctx, updateRestrictedFields(oldAsset.Username, oldAsset.SftpUsername, req)); err != nil {
		return nil, err
	}

	out, err := s.applyUpdate(ctx, id, oldAsset, req, nil)
	if err != nil {
		// 帶存取政策覆寫者：範圍判定先於值驗證（範圍外與不存在同形，判定在取鎖的交易內）
		if updateNeedsAccessPolicyScope(ctx, req) {
			if serr := s.accessPolicyScopeBeforeValidation(ctx, id, req); serr != nil {
				return nil, serr
			}
		}
		return nil, err
	}
	asset := out.asset
	passwordEnc, privateKeyEnc, newNodeIDs := out.passwordEnc, out.privateKeyEnc, out.newNodeIDs
	privateKeyPublic := out.privateKeyPublic

	// 提取用戶資訊並儲存到 context（供 GORM Hooks 使用）
	userID, _ := ctx.Value("userID").(uint)
	username, _ := ctx.Value("username").(string)

	// 固定鎖序：名稱鎖 → treeStructMu → 交易。改名時持名稱鎖至交易結束，
	// 與單筆建立、批次匯入序列化「查名稱＋寫入」
	if req.Name != nil {
		assetNameMu.Lock()
		defer assetNameMu.Unlock()
	}
	// 使用事務來記錄變更（涉節點掛載時以 treeStructMu 與樹結構變更互斥）
	if req.NodeIDs != nil {
		treeStructMu.Lock()
		defer treeStructMu.Unlock()
	}
	var resp *model.Asset
	err = database.DB.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		// 拓撲序列化鎖：涉節點掛載、停用候選（請求帶 active=false）或需範圍判定的更新時是交易第一個動作，
		// 早於資產列鎖。條件取較寬者（可能多取，不可漏取）；只有集合改變才推進版本
		mountChanged := false
		var scopeCurrent []uint
		if updateTakesTopologyLock(ctx, req) {
			if err := s.lockTopologyTx(tx); err != nil {
				return err
			}
			// 鎖後同交易重讀歸屬並判定（資產列鎖之前）；停用候選另套刪停規則
			cur, err := s.authorizeUpdateScopeTx(ctx, tx, id, req)
			if err != nil {
				return err
			}
			scopeCurrent = cur
		}
		// 交易內重讀舊列（PostgreSQL 以列鎖，SQLite 由交易序列化）：diff 與後續的告警判定
		// 一律以交易內舊值計算；交易外的 GetByID 只作提早 404 與提早驗證。
		fresh, err := lockAssetForUpdateTx(tx, id)
		if err != nil {
			return err
		}
		// 一律以交易內舊列為基底重新套用請求：交易外讀取之後列可能已被他人改過，且不一定推進
		// 更新時間（帳號端點把預設帳號鏡射到資產的帳號名稱與秘密旗標時刻意不推進）。檢核與整列
		// Save 都依據鎖內現況加上本次請求，不把他人的變更靜默蓋回舊值，審計 diff 也對得上實際的前後值。
		// 加密與標籤正規化沿用交易外已做的結果，不在鎖內重做。
		rebased, aerr := s.applyUpdate(ctx, id, fresh, req, out)
		if aerr != nil {
			return aerr
		}
		asset = rebased.asset
		passwordEnc, privateKeyEnc, newNodeIDs = rebased.passwordEnc, rebased.privateKeyEnc, rebased.newNodeIDs
		privateKeyPublic = rebased.privateKeyPublic
		oldAsset = fresh
		semantic, err := requireFieldCapabilities(ctx, updateRestrictedFields(fresh.Username, fresh.SftpUsername, req))
		if err != nil {
			return err
		}
		// 經語義能力通過的帳號名稱與 SFTP 側車欄位：以這台資產為目標判定（任何寫入之前）
		if err := s.requireSemanticAccountFields(ctx, tx, id, semantic); err != nil {
			return err
		}
		// 建立時的欄位規則：以交易內舊列與以它為基底重套後的新列判定，任何寫入之前
		if err := validateUpdateFieldRules(tx, fresh, asset, passwordEnc != "" || privateKeyEnc != ""); err != nil {
			return err
		}
		// 範圍化合併：只替換主體看得到且在編輯能力範圍內的既有歸屬（系統呼叫者照現行整組取代）
		if req.NodeIDs != nil {
			merged, err := s.mergeNodesScopeTx(ctx, tx, id, scopeCurrent, newNodeIDs)
			if err != nil {
				return err
			}
			newNodeIDs = merged
		}

		// 改名：持名稱鎖時再查一次（交易外的檢查只供提早回報）
		if req.Name != nil {
			if err := assertAssetNameFreeTx(tx, asset.Name, id); err != nil {
				return err
			}
		}
		// 在 context 中傳遞用戶資訊
		txCtx := context.WithValue(ctx, "userID", userID)
		txCtx = context.WithValue(txCtx, "username", username)

		// 儲存到資料庫（會觸發 AfterUpdate Hook；hook 與本交易同一連線，失敗即整筆回滾）
		stampUpdatedAddress(ctx, fresh, asset)
		if err := tx.WithContext(txCtx).Save(asset).Error; err != nil {
			return fmt.Errorf("更新資產失敗: %w", err)
		}

		// 憑證／username 透明轉寫 default 帳號，與資產更新同交易
		if req.Username != nil || passwordEnc != "" || privateKeyEnc != "" {
			if passwordEnc != "" || privateKeyEnc != "" {
				if err := s.requireDeclaredSecret(txCtx, tx, asset.ID); err != nil {
					return err
				}
			}
			if err := syncDefaultAccountFromAsset(s.auditTx, s.alerts, tx, asset,
				versionSecret{PasswordEnc: passwordEnc, PrivateKeyEnc: privateKeyEnc, PublicKey: privateKeyPublic},
				userID, username); err != nil {
				return err
			}
		}

		// 節點掛載同步：M2M 不經 hook diff，
		// 成員變更在此顯式審計（node_ids 舊→新）；驗證在交易內。審計寫不進去即整筆回滾
		if req.NodeIDs != nil {
			if err := validateNodeIDsTx(tx, newNodeIDs); err != nil {
				return err
			}
			oldNodeIDs, err := assetNodeIDs(tx, asset.ID)
			if err != nil {
				return err
			}
			mountChanged = !uintSetEqual(oldNodeIDs, newNodeIDs)
			var mc *mountCoverage
			if mountChanged {
				if err := s.beginTopologyChangeTx(tx); err != nil {
					return err
				}
				m, err := s.beginMountCoverageTx(ctx, tx, asset.ID)
				if err != nil {
					return err
				}
				mc = m
			}
			if err := replaceAssetNodes(tx, asset.ID, newNodeIDs); err != nil {
				return err
			}
			cov, err := mc.finishTx(s, tx, asset.ID)
			if err != nil {
				return err
			}
			if userID != 0 && mountChanged {
				if err := writeAssetNodeChangeAudit(s.auditTx, tx, asset.ID, oldNodeIDs, newNodeIDs, cov, userID, username); err != nil {
					return fmt.Errorf("記錄節點掛載變更失敗: %w", err)
				}
			}
		}
		// 交易內重判目標範圍（以本交易已寫入的掛載為準）：判出拒絕即整筆回滾、拒絕值原樣交回
		if err := recheckTargetScopeTx(ctx, tx); err != nil {
			return err
		}

		// 記錄詳細變更（使用 DiffAsset）。審計寫不進去即整筆回滾
		if userID != 0 {
			// 位址與傳輸放寬事件：以交易內舊值與套用後新值判定；命中時審計明細帶同一個關聯識別
			events := ClassifyAssetSecurityChange(oldAsset, asset)
			// 單台覆寫降級：全域預設在此只讀一次，覆寫值與有效段位的前後比較共用
			tierChange, terr := s.classifyAccessPolicyUpdate(req, oldAsset, asset)
			if terr != nil {
				return terr
			}
			relaxed := tierChange != nil && tierChange.Result == policy.TierChangeDowngraded
			corr := ""
			if len(events) > 0 || relaxed {
				c, cerr := newAssetCorrelationID()
				if cerr != nil {
					return cerr
				}
				corr = c
			}
			if err := writeAssetChangeAudit(s.auditTx, tx, oldAsset, asset, userID, username, model.ActionUpdate, corr); err != nil {
				return fmt.Errorf("記錄資產變更失敗: %w", err)
			}
			if err := raiseAssetSecurityEvents(s.systemAlerts, tx, asset, events, userID, username, corr); err != nil {
				return err
			}
			// 交易次序：覆寫值（Save）→ 資產變更審計 → 告警事件；任一失敗整筆回滾
			if err := raiseAccessPolicyRelaxed(s.systemAlerts, tx, asset, tierChange, userID, username, corr); err != nil {
				return err
			}
		}

		// 回應帶寫入後的節點歸屬與待配憑證，在同一交易內讀出：讀不到即整筆回滾，不以舊值或
		// 未填的預設值回成功，也不在寫入已提交後才回失敗
		filled, err := fillWriteResponseTx(tx, asset, true)
		if err != nil {
			return err
		}
		resp = filled

		// 權限版本推進放在交易最後（授權狀態表恆在最後才第一次觸碰）
		if mountChanged {
			return s.advanceTopologyVersionTx(tx)
		}
		return nil
	})

	if err != nil {
		return nil, err
	}

	// 停用即收線：只在 true→false 的**躍遷**觸發。
	// 對已停用資產的其他編輯不重複收線——否則審計上會出現一連串「因停用而斷線」
	// 而其實沒有停用動作發生。收線失敗**不回滾停用**（停用的主要目標是阻斷後續
	// 存取，收線是縱深；沿 access_request_service 撤銷收線的既有裁決）
	if oldAsset.Active && !asset.Active && s.sessions != nil {
		if n, terr := s.sessions.TerminateByAsset(id, model.EndReasonAssetDisabled); terr != nil {
			log.Printf("[AssetService] 資產停用收線失敗 (asset=%d): %v", id, terr)
		} else if n > 0 {
			log.Printf("[AssetService] 資產停用收線 %d 個會話 (asset=%d)", n, id)
		}
	}

	// 推導欄位以套用後的值重算（清了 CA 憑證不得仍回「持有」）。與建立回應同形，抹去 CA 憑證本體
	fillRotationProjection(resp, true)
	return resp, nil
}

// fillWriteResponseTx 寫入回應的節點歸屬（含路徑）與待配憑證，在寫入的同一交易內讀出；與讀取端點
// 同一組填值函式。withPending 為假時不查待配憑證（呼叫端已由同一交易的寫入結果確定）。任一讀取失敗
// 即回錯，由呼叫端回滾整筆寫入。
func fillWriteResponseTx(tx *gorm.DB, a *model.Asset, withPending bool) (*model.Asset, error) {
	single := []model.Asset{*a}
	if err := FillNodeInfo(tx, single); err != nil {
		return nil, fmt.Errorf("讀取寫入後的節點歸屬失敗: %w", err)
	}
	if withPending {
		if err := FillCredentialPending(tx, single); err != nil {
			return nil, fmt.Errorf("讀取寫入後的待配憑證失敗: %w", err)
		}
	}
	return &single[0], nil
}

// lockAssetForUpdateTx 交易內重讀資產列並加列鎖（SQLite 無列鎖語法，由交易序列化）。
// 列不存在（含已軟刪）回 ErrAssetNotFound，與 GetByID 一致。
func lockAssetForUpdateTx(tx *gorm.DB, id uint) (*model.Asset, error) {
	var row model.Asset
	q := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", id).Limit(1).Find(&row)
	if q.Error != nil {
		return nil, fmt.Errorf("重讀資產失敗: %w", q.Error)
	}
	if q.RowsAffected == 0 {
		return nil, ErrAssetNotFound
	}
	return &row, nil
}

// updateOutcome 套用更新請求到某個基底列後的結果。
type updateOutcome struct {
	asset         *model.Asset
	passwordEnc   string
	privateKeyEnc string
	// privateKeyPublic 本次帶入私鑰的公鑰（隨私鑰密文寫入版本列；沒有帶私鑰時為空）
	privateKeyPublic string
	sftpPasswordEnc  string
	tags             string
	newNodeIDs       []uint
}

// applyUpdate 把更新請求套用到 base 的副本上（驗證、加密、清殘值），不碰資料庫寫入。
// prior 為 nil 時是交易外的第一次套用：以交易外查詢提早回報名稱重複，並做秘密加密與標籤正規化。
// 交易內以鎖內重讀的列重套時傳入第一次的結果：沿用其密文與正規化後的標籤（不重做加密、
// 不在交易內另開連線查標籤），名稱重複交由交易內的鎖下檢查。
func (s *AssetService) applyUpdate(ctx context.Context, id uint, base *model.Asset, req *UpdateAssetRequest, prior *updateOutcome) (*updateOutcome, error) {
	checkName := prior == nil
	// 複製一份作為套用基底
	asset := &model.Asset{}
	*asset = *base

	// 更新欄位
	if req.Name != nil {
		// 檢查名稱是否重複（排除自己）
		if checkName {
			var existing model.Asset
			result := database.DB.Where("name = ? AND id != ?", *req.Name, id).First(&existing)
			if result.Error == nil {
				return nil, ErrAssetNameExists
			}
		}
		asset.Name = *req.Name
	}

	if req.Protocol != nil {
		if err := s.validateProtocol(*req.Protocol); err != nil {
			return nil, err
		}
		asset.Protocol = *req.Protocol
	}

	if req.Host != nil {
		asset.Host = *req.Host
	}

	// 協議與主機皆可能在本次更新中變動，故以套用後的最終值驗證，
	// 而非各自在自己的分支內驗（只改協議或只改主機都可能造出違規組合）
	if err := validateMSSQLHost(asset.Protocol, asset.Host); err != nil {
		return nil, err
	}

	if req.Port != nil {
		asset.Port = *req.Port
	}

	if req.Username != nil {
		asset.Username = *req.Username
	}

	// 憑證欄位透明轉寫 default 帳號：舊前端／腳本仍打 PUT /assets/:id 帶
	// password/private_key，語義不變，但密文只落**憑證的密文版本列**，
	// assets 與掛載列的內嵌憑證欄位都不再寫入。
	// 只在本次帶了非空私鑰時驗證；未帶或空字串＝沿用現行私鑰，不重驗庫內既有的
	var privateKeyPublic string
	if req.PrivateKey != nil {
		pub, err := ValidatePrivateKey(*req.PrivateKey)
		if err != nil {
			return nil, err
		}
		privateKeyPublic = pub
	}
	var passwordEnc, privateKeyEnc string
	if req.Password != nil && *req.Password != "" {
		if prior != nil {
			passwordEnc = prior.passwordEnc
		} else {
			encryptedPassword, err := s.crypto.EncryptFor(ctx, keyvault.RefCredentialVersionPassword, *req.Password)
			if err != nil {
				return nil, fmt.Errorf("加密密碼失敗: %w", err)
			}
			passwordEnc = encryptedPassword
		}
		asset.HasPassword = true
	}

	if req.PrivateKey != nil && *req.PrivateKey != "" {
		if prior != nil {
			privateKeyEnc = prior.privateKeyEnc
			privateKeyPublic = prior.privateKeyPublic
		} else {
			encryptedKey, err := s.crypto.EncryptFor(ctx, keyvault.RefCredentialVersionPrivateKey, *req.PrivateKey)
			if err != nil {
				return nil, fmt.Errorf("加密私鑰失敗: %w", err)
			}
			privateKeyEnc = encryptedKey
		}
		asset.HasPrivateKey = true
	}

	if req.Description != nil {
		asset.Description = *req.Description
	}

	var tags string
	if req.Tags != nil {
		if prior != nil {
			tags = prior.tags
		} else {
			normalizedTags, err := s.NormalizeTagsForWriteTx(ctx, database.DB, *req.Tags)
			if err != nil {
				return nil, err
			}
			tags = normalizedTags
		}
		asset.Tags = tags
	}

	if req.Active != nil {
		asset.Active = *req.Active
	}

	// 掛載節點集：nil＝不動；驗證/差集同步/成員審計
	// 皆在下方交易內（treeStructMu 互斥消除驗證後節點被刪窗口）
	var newNodeIDs []uint
	if req.NodeIDs != nil {
		newNodeIDs = kernel.DedupeUint(*req.NodeIDs)
	}

	if req.AccessPolicy != nil {
		if err := validateAccessPolicy(*req.AccessPolicy); err != nil {
			return nil, err
		}
		asset.AccessPolicy = normalizeAccessPolicy(*req.AccessPolicy)
	}

	if req.RDPSecurity != nil {
		if err := validateRDPSecurity(*req.RDPSecurity); err != nil {
			return nil, err
		}
		asset.RDPSecurity = *req.RDPSecurity
	}
	if req.RDPVerifyCert != nil {
		asset.RDPVerifyCert = *req.RDPVerifyCert
	}

	if req.DBName != nil {
		asset.DBName = *req.DBName
	}
	if req.DBTLSMode != nil {
		if err := validateDBTLSMode(*req.DBTLSMode); err != nil {
			return nil, err
		}
		asset.DBTLSMode = *req.DBTLSMode
	}
	if req.DBCACert != nil {
		asset.DBCACert = *req.DBCACert
	}

	// 允許資料庫清單。**顯式提供的值以套用後的最終協議驗證**：協議與清單可能在
	// 同一次更新中一起變動，各自在自己的分支內驗會放行「協議改成 ssh、清單照樣送
	// 非空」這種組合。驗不過即整筆更新失敗，資產不動
	if req.AllowedDatabases != nil {
		if err := validateAllowedDatabases(asset.Protocol, *req.AllowedDatabases); err != nil {
			return nil, err
		}
		asset.AllowedDatabases = *req.AllowedDatabases
	}
	// **協議改離三個 SQL 協議時清空殘值**，不論本次請求有沒有帶這個欄位。
	// 保留休眠態是把缺口制度化：殘值在協議改回時靜默恢復一份沒人記得設過的限制，
	// 症狀是使用者只看到空樹而無從解釋。清單重建成本至多 64 個名稱，
	// 靜默恢復的排查成本沒有上界。清空是事實，故寫進該次更新的審計
	// （判定與留痕同在 writeAssetChangeAudit，見該函式）
	if !asset.Protocol.SupportsQueryConsole() && len(asset.AllowedDatabases) > 0 {
		asset.AllowedDatabases = model.StringList{}
	}

	if req.K8sNamespace != nil {
		asset.K8sNamespace = *req.K8sNamespace
	}
	if req.K8sPod != nil {
		asset.K8sPod = *req.K8sPod
	}
	if req.K8sContainer != nil {
		asset.K8sContainer = *req.K8sContainer
	}
	if req.K8sCACert != nil {
		asset.K8sCACert = *req.K8sCACert
	}
	if req.K8sInsecureSkipTLS != nil {
		asset.K8sInsecureSkipTLS = *req.K8sInsecureSkipTLS
	}

	// VNC SFTP 側車（vnc-file-transfer）：密碼空值＝沿用既有，不靜默清空
	if req.SftpEnabled != nil {
		asset.SftpEnabled = *req.SftpEnabled
	}
	if req.SftpUsername != nil {
		asset.SftpUsername = *req.SftpUsername
	}
	if req.SftpPort != nil && *req.SftpPort > 0 && *req.SftpPort <= 65535 {
		asset.SftpPort = *req.SftpPort
	}
	var sftpPasswordEnc string
	if req.SftpPassword != nil && *req.SftpPassword != "" {
		if prior != nil {
			sftpPasswordEnc = prior.sftpPasswordEnc
		} else {
			enc, err := s.crypto.EncryptFor(ctx, keyvault.RefAssetsSftpPassword, *req.SftpPassword)
			if err != nil {
				return nil, fmt.Errorf("加密 SFTP 密碼失敗: %w", err)
			}
			sftpPasswordEnc = enc
		}
		asset.SftpPasswordEnc = sftpPasswordEnc
		asset.HasSftpPassword = true
	}
	if asset.SftpEnabled && asset.Protocol == model.ProtocolVNC && asset.SftpUsername == "" {
		return nil, ErrSftpUsernameRequired
	}

	// 改密通道側車。顯式提供的值以**套用後的最終協定**驗證（協定與通道可能在同一次
	// 更新中一起變動），驗不過即整筆更新失敗、資產不動
	rotationTouched := req.RotationChannel != nil || req.WinrmScheme != nil ||
		req.WinrmPort != nil || req.WinrmTLSMode != nil || req.WinrmCACert != nil ||
		req.RotationSSHPort != nil
	if req.RotationChannel != nil {
		asset.RotationChannel = *req.RotationChannel
	}
	if req.WinrmScheme != nil {
		asset.WinrmScheme = *req.WinrmScheme
	}
	if req.WinrmPort != nil {
		asset.WinrmPort = *req.WinrmPort
	}
	if req.WinrmTLSMode != nil {
		asset.WinrmTLSMode = *req.WinrmTLSMode
	}
	if req.WinrmCACert != nil {
		asset.WinrmCACert = *req.WinrmCACert
	}
	if req.RotationSSHPort != nil {
		asset.RotationSSHPort = *req.RotationSSHPort
	}
	if rotationTouched {
		if err := validateRotationChannel(asset); err != nil {
			return nil, err
		}
	}
	// **協定改為與通道不相容時清空殘值**，不論本次請求有沒有帶這些欄位。
	// 顯式送來的不相容組合在上一段就被擋掉了，故走到這裡的必然是留在庫裡的舊值。
	// 清空是事實，寫進該次更新的審計（判定與留痕同在 writeAssetChangeAudit）
	if !model.RotationChannelCompatibleWith(asset.Protocol, asset.RotationChannel) {
		clearRotationChannel(asset)
	}

	if privateKeyEnc == "" {
		privateKeyPublic = ""
	}
	return &updateOutcome{asset: asset, passwordEnc: passwordEnc, privateKeyEnc: privateKeyEnc,
		privateKeyPublic: privateKeyPublic, sftpPasswordEnc: sftpPasswordEnc, tags: tags, newNodeIDs: newNodeIDs}, nil
}

// validateUpdateFieldRules 資產更新套用建立時的欄位規則。每條規則有自己的依賴欄位：本次更新使任一
// 依賴欄位的有效值改變，且更新後的資產違反該規則，才拒絕。請求帶了鍵但值與現值相同不算改變，
// 依賴欄位都沒變的規則不因既有的值而擋下更新（畫面編輯其他欄位時原樣重送協定與埠號）。
//
//   - 埠號：依賴埠號，須為 1 至 65535。
//   - 帳號名稱：依賴協定、帳號名稱、登入秘密的有無（更新後的有無含本次帶入的新秘密；已有秘密時
//     換一組新的，有無不變）。以帳號名登入的協定，有登入秘密時帳號名稱不得為空；預設帳號引用
//     共用憑證時帳號名稱取自憑證，本規則不適用。
//
// before 為交易內重讀的舊列，after 為套用請求後的新列；newSecret 表示本次帶入新的密碼或私鑰。
func validateUpdateFieldRules(tx *gorm.DB, before, after *model.Asset, newSecret bool) error {
	if before.Port != after.Port && (after.Port < 1 || after.Port > 65535) {
		return ErrAssetPortOutOfRange
	}
	secretBefore := before.HasPassword || before.HasPrivateKey
	secretAfter := after.HasPassword || after.HasPrivateKey || newSecret
	usernameDepsChanged := before.Protocol != after.Protocol || before.Username != after.Username ||
		secretBefore != secretAfter
	if !usernameDepsChanged || !requiresUsername(after.Protocol) || after.Username != "" || !secretAfter {
		return nil
	}
	shared, err := defaultAccountUsesSharedCredential(tx, after.ID)
	if err != nil {
		return err
	}
	if shared {
		return nil
	}
	return ErrUsernameRequired
}

// defaultAccountUsesSharedCredential 資產的預設登入帳號是否引用共用憑證。
func defaultAccountUsesSharedCredential(tx *gorm.DB, assetID uint) (bool, error) {
	var n int64
	err := tx.Table("asset_accounts").
		Joins("JOIN credentials ON credentials.id = asset_accounts.credential_id").
		Where("asset_accounts.asset_id = ? AND asset_accounts.is_default = ? AND asset_accounts.purpose = ? AND asset_accounts.deleted_at IS NULL",
			assetID, true, model.AccountPurposeLogin).
		Where("credentials.scope = ?", model.CredentialScopeShared).
		Count(&n).Error
	if err != nil {
		return false, fmt.Errorf("查詢預設帳號的憑證範圍失敗: %w", err)
	}
	return n > 0, nil
}

// Delete 刪除資產（軟刪除）；節點成員同交易硬刪（
// 成員殘留會讓「空節點」永遠數到幽靈成員而不可刪）。treeStructMu 與節點
// Delete 的空節點判定互斥
//
// 掛載與其專用憑證同交易一併移除（removeAssetBindings）：這台機器不在了，
// 以它為唯一掛載的專用憑證就沒有主體，留著只會在憑證庫裡累積刪不掉的無主列。
func (s *AssetService) Delete(ctx context.Context, id uint) error {
	treeStructMu.Lock()
	defer treeStructMu.Unlock()

	// 檢查資產是否存在（提早 404；交易內再查一次為準）
	_, err := s.GetByID(id)
	if err != nil {
		return err
	}

	return database.DB.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		// 拓撲序列化鎖：交易第一個動作，早於範圍判定的讀取、removeAssetBindings 的憑證列鎖與資產列鎖
		if err := s.lockTopologyTx(tx); err != nil {
			return err
		}
		changed, err := s.DeleteTx(ctx, tx, id)
		if err != nil {
			return err
		}
		// 有掛載的資產被刪等於一組節點少了一個成員；零掛載只取鎖、不推進（與建立同口徑）
		if changed {
			return s.advanceTopologyVersionTx(tx)
		}
		return nil
	})
}

// normalizeAccessPolicy ”＝跟隨全域預設，正規化為 nil（NULL 落庫）
func normalizeAccessPolicy(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

// ErrNodeNotFound 掛載節點不存在
var ErrNodeNotFound = errors.New("掛載節點不存在")

// validateNodeIDsTx 節點集存在性驗證（軟刪節點視同不存在）。吃 tx——
// 與掛載寫入同交易＋treeStructMu 互斥，消除「驗證後節點被刪」窗口（
// asset_nodes 無 FK 可兜底）
func validateNodeIDsTx(tx *gorm.DB, nodeIDs []uint) error {
	if len(nodeIDs) == 0 {
		return nil
	}
	var count int64
	if err := tx.Model(&model.AssetGroup{}).Where("id IN ?", nodeIDs).Count(&count).Error; err != nil {
		return fmt.Errorf("驗證節點失敗: %w", err)
	}
	if count != int64(len(nodeIDs)) {
		return ErrNodeNotFound
	}
	return nil
}

// assetNodeIDs 資產目前掛載節點 id 集
func assetNodeIDs(db *gorm.DB, assetID uint) ([]uint, error) {
	var ids []uint
	if err := db.Model(&model.AssetNode{}).Where("asset_id = ?", assetID).
		Order("node_id").Pluck("node_id", &ids).Error; err != nil {
		return nil, fmt.Errorf("查詢資產節點失敗: %w", err)
	}
	return ids, nil
}

// replaceAssetNodes 以真差集同步資產掛載：僅刪多餘、
// 補缺少——保留未變動成員的 created_at（掛載時間是稽核時間線的一部分，
// 整刪重建會改寫）
func replaceAssetNodes(db *gorm.DB, assetID uint, nodeIDs []uint) error {
	current, err := assetNodeIDs(db, assetID)
	if err != nil {
		return err
	}
	want := make(map[uint]bool, len(nodeIDs))
	for _, id := range nodeIDs {
		want[id] = true
	}
	have := make(map[uint]bool, len(current))
	for _, id := range current {
		have[id] = true
	}

	toRemove := make([]uint, 0)
	for _, id := range current {
		if !want[id] {
			toRemove = append(toRemove, id)
		}
	}
	if len(toRemove) > 0 {
		if err := db.Where("asset_id = ? AND node_id IN ?", assetID, toRemove).
			Delete(&model.AssetNode{}).Error; err != nil {
			return fmt.Errorf("清除資產節點失敗: %w", err)
		}
	}
	for _, nodeID := range nodeIDs {
		if have[nodeID] {
			continue
		}
		if err := db.Create(&model.AssetNode{AssetID: assetID, NodeID: nodeID}).Error; err != nil {
			return fmt.Errorf("掛載節點失敗: %w", err)
		}
	}
	return nil
}

// uintSetEqual 集合等值（輸入已去重）
func uintSetEqual(a, b []uint) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[uint]bool, len(a))
	for _, v := range a {
		set[v] = true
	}
	for _, v := range b {
		if !set[v] {
			return false
		}
	}
	return true
}

// FillNodeInfo 批次填資產的 NodeIDs 與 NodePaths：
// 全節點單查組路徑 map（百級節點規模，無需快取），成員單查分組
func FillNodeInfo(db *gorm.DB, assets []model.Asset) error {
	if len(assets) == 0 {
		return nil
	}
	assetIDs := make([]uint, 0, len(assets))
	for i := range assets {
		assetIDs = append(assetIDs, assets[i].ID)
	}
	var members []model.AssetNode
	if err := db.Where("asset_id IN ?", assetIDs).Order("node_id").Find(&members).Error; err != nil {
		return fmt.Errorf("查詢節點成員失敗: %w", err)
	}
	// 一律以本次查詢覆寫：傳入的資產可能帶著先前填過的歸屬（更新回應以更新前的副本為底），
	// 沒有掛載者要清成未分組，不能留下舊值
	for i := range assets {
		assets[i].NodeIDs, assets[i].NodePaths = nil, nil
	}
	// 全部未掛載時免查路徑（常見於未分組清單與 sqlmock 測試路徑）
	if len(members) == 0 {
		return nil
	}
	paths, err := NodePathMap(db)
	if err != nil {
		return err
	}
	byAsset := make(map[uint][]uint, len(assets))
	for _, m := range members {
		byAsset[m.AssetID] = append(byAsset[m.AssetID], m.NodeID)
	}
	for i := range assets {
		ids := byAsset[assets[i].ID]
		assets[i].NodeIDs = ids
		nodePaths := make([]string, 0, len(ids))
		for _, id := range ids {
			if p, ok := paths[id]; ok {
				nodePaths = append(nodePaths, p)
			}
		}
		assets[i].NodePaths = nodePaths
	}
	return nil
}

// FillCredentialPending 批次填資產的待配憑證旗標：以一次 `asset_id IN (…)` 查出
// 有未刪除登入帳號掛載的資產，其餘即待配憑證。判準與連線的零帳號閘一致
// （沒有任何登入帳號；只有執行身分的資產仍算待配憑證）
func FillCredentialPending(db *gorm.DB, assets []model.Asset) error {
	if len(assets) == 0 {
		return nil
	}
	ids := make([]uint, 0, len(assets))
	for i := range assets {
		ids = append(ids, assets[i].ID)
	}
	var mounted []uint
	if err := db.Model(&model.AssetAccount{}).Where("asset_id IN ? AND purpose = ?", ids, model.AccountPurposeLogin).
		Distinct("asset_id").Pluck("asset_id", &mounted).Error; err != nil {
		return fmt.Errorf("查詢資產掛載失敗: %w", err)
	}
	has := make(map[uint]bool, len(mounted))
	for _, id := range mounted {
		has[id] = true
	}
	for i := range assets {
		assets[i].CredentialPending = !has[assets[i].ID]
	}
	return nil
}

// AssetIDsForNodeFilter 節點過濾的資產 id 集：
// ungrouped＝零掛載資產集；nodeID＝該節點（含子樹時含全部後代）掛載資產集。
// 授權分支在記憶體集合過濾用（admin 分支走 List 的 SQL 過濾）
func (s *AssetService) AssetIDsForNodeFilter(nodeID *uint, includeSubtree, ungrouped bool) (map[uint]bool, error) {
	var ids []uint
	var err error
	switch {
	case ungrouped:
		err = database.DB.Model(&model.Asset{}).
			Where("NOT EXISTS (SELECT 1 FROM asset_nodes an WHERE an.asset_id = assets.id)").
			Pluck("id", &ids).Error
	case nodeID != nil && includeSubtree:
		err = database.DB.Raw(`SELECT DISTINCT an.asset_id FROM asset_nodes an WHERE an.node_id IN (
			WITH RECURSIVE sub(id) AS (
				SELECT id FROM asset_groups WHERE id = ? AND deleted_at IS NULL
				UNION
				SELECT g.id FROM asset_groups g JOIN sub ON g.parent_id = sub.id
				WHERE g.deleted_at IS NULL
			) SELECT id FROM sub
		)`, *nodeID).Scan(&ids).Error
	case nodeID != nil:
		err = database.DB.Model(&model.AssetNode{}).Where("node_id = ?", *nodeID).
			Distinct("asset_id").Pluck("asset_id", &ids).Error
	default:
		return map[uint]bool{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("節點過濾查詢失敗: %w", err)
	}
	set := make(map[uint]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set, nil
}

// NodePathMap 全節點 id→全路徑（如 prod / kafka）映射：單查全表記憶體組裝，
// 樹深上限 10、節點百級——O(n·深度) 可忽略。孤環防禦：走訪逾深度上限即截斷
func NodePathMap(db *gorm.DB) (map[uint]string, error) {
	var nodes []model.AssetGroup
	if err := db.Find(&nodes).Error; err != nil {
		return nil, fmt.Errorf("查詢節點失敗: %w", err)
	}
	byID := make(map[uint]*model.AssetGroup, len(nodes))
	for i := range nodes {
		byID[nodes[i].ID] = &nodes[i]
	}
	paths := make(map[uint]string, len(nodes))
	for _, n := range nodes {
		path := n.Name
		cur := n.ParentID
		for depth := 0; cur != nil && depth < 10; depth++ {
			parent, ok := byID[*cur]
			if !ok {
				break
			}
			path = parent.Name + " / " + path
			cur = parent.ParentID
		}
		paths[n.ID] = path
	}
	return paths, nil
}

// assetProtocols 可建立資產的協議清單——**撥測對照表與協議驗證的單一事實源**。
//
// 新增協議時只改這裡與 connection_probe.go 的 connectionProbes 兩處；
// 兩者的雙向完備性由 TestConnectionProbeTableComplete 釘住：
// 清單有而對照表沒登記＝紅，對照表有而清單沒有（如把 k8s 誤寫成 kubernetes）＝紅。
// 這取代了原本「白名單 SSH、其餘一律送 guacd」的否定式分派——後者讓
// mysql/postgres/redis/k8s 四種協議被 else 靜默吞進 guacd 而永不返回。
var assetProtocols = []model.ProtocolType{
	model.ProtocolSSH,
	model.ProtocolRDP,
	model.ProtocolVNC,
	model.ProtocolMySQL,
	model.ProtocolPostgres,
	model.ProtocolRedis,
	model.ProtocolMSSQL,
	model.ProtocolK8s,
}

// validateProtocol 驗證協議類型（查 assetProtocols 清單）
func (s *AssetService) validateProtocol(protocol model.ProtocolType) error {
	if !IsAssetProtocol(protocol) {
		return ErrInvalidProtocol
	}
	return nil
}

// IsAssetProtocol 回報字串是否為可建立資產的協議。
//
// 供不持有服務實例的呼叫端（查詢參數驗證）取用同一份清單：另抄一份值域的那一刻，
// 新增協議就會變成「資產建得起來、但用它篩不到東西」，而篩不到不會有錯誤。
func IsAssetProtocol(protocol model.ProtocolType) bool {
	for _, p := range assetProtocols {
		if p == protocol {
			return true
		}
	}
	return false
}

// ConnectionTestResult 連線測試結果。
//
// 失敗原因改以 Code（apierror 機器碼）承載，前端查譯；
// Message 過渡期保留，值一律取同一支碼的 ZhFallback（不再有獨立中文字面量，也不
// 再回填 guacd 原始訊息——原始訊息只落伺服端日誌）。前端 Assets.vue 直顯 message
// 的讀點改查譯後，本欄即可移除（F 段）。
type ConnectionTestResult struct {
	Success bool `json:"success"`
	// Message 過渡 fallback：Code 的 zh-TW 文案；成功時為空
	Message string `json:"message"`
	// Code 失敗原因機器碼（apierror registry），成功時為空
	Code      apierror.ErrCode `json:"code,omitempty"`
	LatencyMs int64            `json:"latency_ms,omitempty"`
	ErrorCode string           `json:"error_code,omitempty"`
	// WarningCode 成功但附帶的警示碼（apierror registry）：目前只有主機金鑰與記錄不符
	//（連線測試屬互動路徑，不符時已留痕並放行）
	WarningCode apierror.ErrCode `json:"warning_code,omitempty"`
	Protocol    string           `json:"protocol"`
	TestedAt    time.Time        `json:"tested_at"`
}

// setFailure 設定失敗原因：機器碼 + 同碼 ZhFallback 的過渡文案。
// errorCode 為既有的粗分類機器欄（前端徽章沿用），維持不動。
func (r *ConnectionTestResult) setFailure(code apierror.ErrCode, errorCode string) {
	r.Code = code
	r.ErrorCode = errorCode
	if d, ok := apierror.DescriptorOf(code); ok {
		r.Message = d.ZhFallback
	}
}

// testResultCodeFor 撥測粗分類（ErrorCode*）→ 使用者可見的機器碼。
func testResultCodeFor(errorCode string) apierror.ErrCode {
	switch errorCode {
	case ErrorCodeConnectionRefused:
		return apierror.CodeAssetTestConnectionRefused
	case ErrorCodeAuthFailed:
		return apierror.CodeAssetTestAuthFailed
	case ErrorCodeTimeout:
		return apierror.CodeAssetTestTimeout
	case ErrorCodeProtocolError:
		return apierror.CodeAssetTestProtocolError
	default:
		return apierror.CodeAssetTestUnknownError
	}
}

// TestConnection 測試資產連線並持久化結果
func (s *AssetService) TestConnection(ctx context.Context, assetID uint, timeout int) (*ConnectionTestResult, error) {
	result, err := s.testConnection(ctx, assetID, timeout)
	if result != nil {
		s.persistTestResult(assetID, result)
	}
	return result, err
}

// persistTestResult 落庫最近一次連測結果（best-effort，失敗僅記日誌不影響回傳）。
// 用 UpdateColumns 跳過 updated_at：連測屬探針行為，不應更動資產的修改時間語意。
func (s *AssetService) persistTestResult(assetID uint, result *ConnectionTestResult) {
	status := "unreachable"
	if result.Success {
		status = "reachable"
	}
	err := database.DB.Model(&model.Asset{}).Where("id = ?", assetID).UpdateColumns(map[string]interface{}{
		"last_test_status":     status,
		"last_test_at":         result.TestedAt,
		"last_test_latency_ms": result.LatencyMs,
	}).Error
	if err != nil {
		log.Printf("[TestConnection] 連測結果落庫失敗: Asset ID=%d, err=%v", assetID, err)
	}
}

func (s *AssetService) testConnection(ctx context.Context, assetID uint, timeout int) (*ConnectionTestResult, error) {
	// 1. 獲取資產及憑證（連測維持 default 帳號語義，不帶 account 參數）
	creds, err := s.GetWithCredentialsDefault(assetID)
	if err != nil {
		return nil, err
	}
	asset := creds.Asset

	// 零帳號資產：空密碼撥測對允許空密碼的伺服器可能回「成功」，給出假象。
	// 早退維持在分派之前、對所有協議一體適用——DB 的 TCP 探測技術上不需憑證，
	// 但「無可用帳號」時「我連得上嗎」的答案恆為否，下放到各 probe 會讓 DB 資產
	// 在沒有帳號時回報 reachable。
	if creds.AccountID == 0 {
		result := &ConnectionTestResult{Protocol: string(asset.Protocol), TestedAt: time.Now()}
		result.setFailure(apierror.CodeAssetTestNoAccount, ErrorCodeNoUsableAccount)
		return result, nil
	}

	// 逾時夾制：1..30 秒，預設 10。夾制在分派之前，故所有 probe 收到的都是已夾制值。
	timeout = clampTestTimeout(timeout)

	log.Printf("[TestConnection] 開始測試資產連線: ID=%d, Protocol=%s, Host=%s:%d, Timeout=%ds",
		assetID, asset.Protocol, asset.Host, asset.Port, timeout)

	// 顯式對照表分派：查表命中即呼叫對應 probe。
	// 未命中一律回 protocol_unsupported，**絕不 fallthrough 到 guacd 或任何中介**
	// ——比照 identity/local_admin_invariant.go 的 default: return error 慣例。
	probe, ok := connectionProbes[asset.Protocol]
	if !ok {
		result := &ConnectionTestResult{Protocol: string(asset.Protocol), TestedAt: time.Now()}
		result.setFailure(apierror.CodeAssetTestProtocolUnsupported, ErrorCodeProtocolUnsupport)
		log.Printf("[TestConnection] 協議未登記撥測方式: Asset ID=%d, Protocol=%s", assetID, asset.Protocol)
		return result, nil
	}

	defer creds.Destroy()
	testResult := probe.run(s, ctx, creds, timeout)
	if testResult.Success {
		log.Printf("[TestConnection] 連線測試成功: Asset ID=%d, Probe=%s, Latency=%dms",
			assetID, probe.name, testResult.LatencyMs)
	} else {
		log.Printf("[TestConnection] 連線測試失敗: Asset ID=%d, Probe=%s, Code=%s",
			assetID, probe.name, testResult.Code)
	}
	return testResult, nil
}

// testSSHDirect SSH 資產直連測試（test-connection 修復：guacd 退場後 SSH 撥測走原生路徑）。
// 吃 AssetCredentials 而非拆散的 asset+秘密：username 與密碼、私鑰必須同帳號。
// 由 connectionProbes["ssh"] 呼叫；timeout 已於分派前夾制。
func (s *AssetService) testSSHDirect(ctx context.Context, assetID uint, creds *AssetCredentials, timeout int) *ConnectionTestResult {
	defer creds.Destroy()
	asset := creds.Asset
	result := &ConnectionTestResult{Protocol: string(asset.Protocol), TestedAt: time.Now()}
	if s.hostKeys == nil {
		result.setFailure(apierror.CodeAssetTestHostKeyUnavailable, "host_key_unavailable")
		return result
	}
	if timeout <= 0 {
		timeout = 10
	}

	// 認證方式與正式終端連線一致（私鑰先、密碼後、同一次交握），規則見 sshProbeAuthMethods。
	// 無任何秘密、或私鑰無法解析時都不撥號：前者無從測起，後者正式連線同樣會失敗
	start := time.Now()
	password := sshmaterial.NewPassword(creds.Password)
	// 主機金鑰回呼帶撥號脈絡：連線使用者為測試發起者、連線識別留空（host-key-verification）
	userID, username := model.UserFromContext(ctx)
	hostKeyCB, hostKeyResult := s.hostKeys.CallbackFor(HostKeyDialContext{
		AssetID: assetID, Path: HostKeyPathConnectionTest, UserID: userID, Username: username,
		AccountID: creds.AccountID, ClientIP: clientIPFromContext(ctx), AddressSetter: HostKeyAddressSetterOf(asset),
	})
	client, err := dialSSHProbe(context.Background(), fmt.Sprintf("%s:%d", asset.Host, asset.Port), creds.Username, password, creds.PrivateKey, hostKeyCB, time.Duration(timeout)*time.Second)
	creds.Destroy()
	if hostKeyResult.Mismatch() {
		// 不符放行：憑證已送到這台未核對的主機，無論撥測結果都附警示碼並補記（同 correlation_id）
		result.WarningCode = apierror.CodeSSHHostKeyChanged
		authResult := HostKeyAuthUnknown
		switch {
		case err == nil:
			authResult = HostKeyAuthSucceeded
		case strings.Contains(err.Error(), "unable to authenticate"):
			authResult = HostKeyAuthFailed
		}
		s.hostKeys.RecordCredentialSent(hostKeyResult, authResult)
	}
	switch {
	case errors.Is(err, errProbeNoSecret):
		result.setFailure(apierror.CodeAssetTestNoAccount, ErrorCodeNoUsableAccount)
		return result
	case errors.Is(err, errProbePrivateKeyInvalid):
		result.setFailure(apierror.CodeAssetTestPrivateKeyInvalid, ErrorCodePrivateKeyInvalid)
		log.Printf("[TestConnection] SSH 私鑰無法解析: ID=%d err=%v", assetID, err)
		return result
	}
	result.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		// 碼化：主機金鑰查核失敗與認證失敗直接复用 RULE_SSH_*（同一事實同一文案）；
		// 主機金鑰不符不是失敗（互動路徑放行，見下方 warning_code）
		switch {
		case errors.Is(err, ErrHostKeyCheckFailed):
			result.setFailure(apierror.CodeSSHHostKeyCheckFailed, "host_key_check_failed")
		case strings.Contains(err.Error(), "unable to authenticate"):
			result.setFailure(apierror.CodeSSHAuthFailed, "auth_failed")
		default:
			result.setFailure(apierror.CodeAssetTestConnectionFailed, ErrorCodeConnectionFailed)
		}
		log.Printf("[TestConnection] SSH 直連失敗: ID=%d err=%v", assetID, err)
		return result
	}
	client.Close()
	result.Success = true
	// 成功不帶 UI 文案：前端以 $t('assets.testSuccess') 自有文案提示
	return result
}

// encryptOwnedPassword 把候選轉正要寫入的密碼加密成憑證版本欄位的密文。
// **必須在開提交交易之前呼叫**：加密可能經資料金鑰快取到期去查 data_keys、呼叫外部保管處解封，
// 這些都不得發生在持有資產列鎖與主機金鑰鎖的交易內。
func (s *AssetService) encryptOwnedPassword(secret *material.Secret) (string, error) {
	encrypted, err := material.Use(secret, func(raw []byte) (string, error) {
		return s.bytesCrypto.EncryptBytesFor(context.Background(), keyvault.RefCredentialVersionPassword, raw)
	})
	if err != nil {
		return "", fmt.Errorf("加密密碼失敗: %w", err)
	}
	return encrypted, nil
}

// encryptOwnedPrivateKey 私鑰版的 encryptOwnedPassword，同樣必須在開交易之前呼叫。
//
// 同時回傳這把私鑰對應的公鑰：轉正本來就為了加密而持有明文，在同一處取得公鑰，
// 不另開解密途徑；取不到時為空（未知）。候選列上的公鑰欄不在此採用——版本列保存的
// 必須是實際加密進去的那一把私鑰的公鑰。
func (s *AssetService) encryptOwnedPrivateKey(secret *material.Secret) (versionSecret, error) {
	var publicKey string
	encrypted, err := material.Use(secret, func(raw []byte) (string, error) {
		publicKey = versionPublicKeyFromPlaintext(raw)
		return s.bytesCrypto.EncryptBytesFor(context.Background(), keyvault.RefCredentialVersionPrivateKey, raw)
	})
	if err != nil {
		return versionSecret{}, fmt.Errorf("加密私鑰失敗: %w", err)
	}
	return versionSecret{PrivateKeyEnc: encrypted, PublicKey: publicKey}, nil
}

// updateOwnedPasswordTx 候選轉正的密碼提交：在呼叫端的交易內建新版本、就位、鏡像並寫審計。
// 密文由呼叫端在開交易前以 encryptOwnedPassword 備好，交易內不做加密。
func (s *AssetService) updateOwnedPasswordTx(tx *gorm.DB, assetID, accountID uint, username, encrypted string) error {
	if accountID == 0 {
		return ErrAssetAccountNotFound
	}
	return s.commitBindingSecretTx(tx, assetID, accountID, username, model.ChangeSecretTypePassword,
		versionSecret{PasswordEnc: encrypted}, "password", "更新帳號密碼失敗")
}

// updateOwnedPrivateKeyTx 候選轉正的私鑰提交：在呼叫端的交易內建新版本、就位、鏡像並寫審計。
// 密文由呼叫端在開交易前以 encryptOwnedPrivateKey 備好，交易內不做加密。
func (s *AssetService) updateOwnedPrivateKeyTx(tx *gorm.DB, assetID, accountID uint, username string, encrypted versionSecret) error {
	if accountID == 0 {
		return ErrAssetAccountNotFound
	}
	encrypted.PasswordEnc = ""
	return s.commitBindingSecretTx(tx, assetID, accountID, username, model.ChangeSecretTypeSSHKey,
		encrypted, "private_key", "更新帳號私鑰失敗")
}

// dialSSHProbe 撥測撥號：password 與 privateKey 的所有權移交本函式，返回前一律銷毀。
// 認證清單組不出來（無秘密、私鑰無法解析）時不建立任何連線，錯誤以 errors.Is 辨識。
func dialSSHProbe(ctx context.Context, addr, user string, password *sshmaterial.Password, privateKey *material.Secret, hostKey ssh.HostKeyCallback, timeout time.Duration) (*ssh.Client, error) {
	defer password.Destroy()
	defer privateKey.Destroy()
	methods, err := sshProbeAuthMethods(password, privateKey)
	if err != nil {
		return nil, err
	}
	return sshmaterial.Dial(ctx, addr, &ssh.ClientConfig{User: user, Auth: methods, HostKeyCallback: hostKey, Timeout: timeout})
}
