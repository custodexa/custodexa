package identity

import (
	"errors"
	"fmt"
	"github.com/custodexa/backend/internal/modules/policy"
	"github.com/custodexa/backend/pkg/crypto"
	"log"
	"strings"
	"time"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/kernel/dberr"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/go-playground/validator/v10"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// emailValidator 沿用 gin binding 所用的 go-playground validator 的 `email` 語義：
// Update 端點放寬 binding 後，由 service 於 trim/小寫正規化
// 「之後」以「同一套 validator」把關格式——與原 binding:"email" 完全一致（不比其寬鬆），
// 且讓「僅前後空白差異的既有 email」能被 trim 後偵測為衝突回 409，而非在 binding 層被 400
var emailValidator = validator.New()

var (
	// ErrUsernameExists 使用者名稱已存在
	ErrUsernameExists = errors.New("使用者名稱已存在")
	// ErrLastAdmin 不能刪除最後一個管理員
	ErrLastAdmin = errors.New("不能刪除最後一個管理員")
	// ErrRoleNotFound 角色不存在
	ErrRoleNotFound = errors.New("角色不存在")
	// ErrLDAPUserPassword LDAP 使用者的密碼由目錄管理，本地不可修改。
	// 保留供既有呼叫端相容；新路徑一律用 ErrExternalUserPassword
	ErrLDAPUserPassword = errors.New("LDAP 使用者的密碼由目錄服務管理，無法在本系統修改")
	// ErrExternalUserPassword 外部身分帳號（LDAP／OIDC）的密碼由身分提供者管理。
	// 判定經 user.IsExternal() 取三訊號聯集，
	// 不直讀 is_ldap——OIDC 供應帳號的 is_ldap 為 false，只認該欄會讓 admin
	// 得以為其設定本地密碼，形成繞過 IdP 的 MFA 與條件式存取的永久後門
	ErrExternalUserPassword = errors.New("此帳號的密碼由外部身分提供者管理，無法在本系統修改")
	// ErrOldPasswordMismatch 自助改密時目前密碼驗證失敗
	ErrOldPasswordMismatch = errors.New("目前密碼錯誤")
	// ErrEmailConflict admin 更新 email 撞其他 live 帳號：
	// handler 據此回 409（非通用 500）
	ErrEmailConflict = errors.New("此 email 已被其他帳號使用")
	// ErrInvalidEmail 正規化後仍非合法 email 格式（Update 端點放寬 binding 後由 service 把關）
	ErrInvalidEmail = errors.New("email 格式不正確")
)

// normalizeEmail 正規化 email：trim + 小寫；空字串（未知）回 nil，以 NULL 儲存
// （未知 email 存 NULL，唯一性僅約束非 NULL 值）
func normalizeEmail(raw string) *string {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" {
		return nil
	}
	return &t
}

// emailInUseByOther 回報是否有「其他 live 帳號」已使用此 email（trim/小寫正規化後
// 僅非 NULL 比對）。GORM 預設 scope 已排除 soft-deleted，故僅比對 live 帳號
func (s *UserService) emailInUseByOther(normalizedEmail string, excludeID uint) (bool, error) {
	var count int64
	q := s.db.Model(&model.User{}).Where("LOWER(email) = ?", normalizedEmail)
	if excludeID > 0 {
		q = q.Where("id <> ?", excludeID)
	}
	if err := q.Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}

// authorizationCascadeRevoker 刪除使用者／使用者群組時對 authz 表的級聯撤銷。
//
// **消費者側窄介面**：介面在消費者側宣告、由組裝根注入 authz 的實作，
// 使 identity 的呼叫面收斂為兩個具名方法而非「任意對 authz 的表下 Delete」。
//
// **誠實邊界（不得高估）**：identity **本來就 import authz**
// （`auth_service.go` 的 `IsEffectiveApprover`，矩陣 identity→authz ✔），
// 故此介面的價值是**窄化寫入面**，**不是**阻斷 import——這一點與 asset 側不同
// （asset→authz 為禁止邊，那一側的介面確實由 `go list -deps` 證得零 import）。
// 且介面把整個 `*gorm.DB` 交出去，**編譯器管不到對方寫哪張表**
// （白名單見 `cmd/server/tx_taking_whitelist_test.go`）。
type authorizationCascadeRevoker interface {
	RevokeByUserGroup(tx *gorm.DB, groupID uint) (revokedAuthorizations int64, err error)
	RevokeByUser(tx *gorm.DB, userID uint) error
}

// OwnerTransferGuard agent 擁有者轉移前的防自我授權判定（identity 定義、authz 實作的窄 port）：
// 新擁有者曾替該 agent 建立仍有效的授權規則或申請人型審核範圍即回錯。
// 呼叫發生在更新交易內、agent 使用者列已鎖之後。
type OwnerTransferGuard interface {
	CheckOwnerTransfer(tx *gorm.DB, agentID, newOwnerID uint) error
}

// ErrOwnerTransferGuardMissing 擁有者轉移守衛未注入：fail-close，不回退為放行
var ErrOwnerTransferGuardMissing = errors.New("擁有者轉移守衛未注入，無法判定")

// SessionTerminator 停用帳號時強制終斷該使用者全部進行中協議會話（
// 沿用 admin_terminate 語義）。介面而非直接依賴 SessionService，避免 service 相互耦合
type SessionTerminator interface {
	TerminateAllByUser(userID uint) (int, error)
}

// UserService 使用者管理服務
type UserService struct {
	agentTokens *AgentTokenService
	db          *gorm.DB
	// policies 安全政策服務（密碼 validator 與強制改密開關）；
	// nil 表示不啟用政策驗證（僅測試建構路徑，生產組裝一律注入）
	policies *policy.SecurityPolicyService
	// sessionTerminator 停用帳號的即時撤權收線（8.2.5）；nil 時僅撤 refresh 不斷協議會話
	sessionTerminator SessionTerminator
	// subscriptions 唯讀訂閱（監看／分享觀看）的按-user 收線管道。
	// 訂閱不建 sessions 列，sessionTerminator 掃不到它；nil 時該管道不生效
	subscriptions SubscriptionTerminator
	// recordingTokens 錄影存取 token 的按-user 撤銷管道（同上，nil 時不生效）
	recordingTokens RecordingTokenRevoker
	// audit 外部身分管理四操作的審計出口；nil 表示停用（僅測試建構路徑）
	audit oidcAuditSink
	// authzRevoker 刪除使用者時的 authz 級聯撤銷（tx-taking 窄 port）
	authzRevoker authorizationCascadeRevoker
	// guard 共用指派關卡；nil 時用相容目錄的預設關卡。組裝根注入與其他入口共用的同一個
	guard *AssignmentGuard
	// pinAudit 釘住的交易內審計落地面；nil 時 PinMappedRoleBy fail-close（不以空替身代寫）
	pinAudit port.TxSink
	// ownerTransferGuard agent 擁有者轉移的防自我授權 port；nil 時轉移 fail-close
	ownerTransferGuard OwnerTransferGuard
	// grader 授權變更的分級與留痕；nil 時不分級（僅測試與內部入口，生產組裝自檢拒絕 nil）
	grader *GrantGrader
	// acctOps 帳號身分操作關卡（設定密碼、綁定、解綁）；nil 時只有控制權、沒有留痕落地面
	acctOps *ProtectedAccountOps
	// passkeyRP 目前 passkey 設定的讀取來源（帳號詳情的逐把清單用）；nil 時視為功能不可用
	passkeyRP func() PasskeyRelyingParty
}

// SetGrantGrader 注入授權變更的分級與留痕。
func (s *UserService) SetGrantGrader(g *GrantGrader) { s.grader = g }

// dbFor 帶操作者的入口開交易用的連線：交易的 context 帶上該次請求的脈絡，
// 資料層寫角色指派審計列時才指認得出操作者。沒有操作者（登入供應、映射重算等）與系統操作者維持原連線。
func (s *UserService) dbFor(op *Operator) *gorm.DB {
	if op == nil || op.IsSystem() {
		return s.db
	}
	return s.db.WithContext(op.AuditContext())
}

// SetAssignmentGuard 注入共用指派關卡（與群組服務、日後的映射與釘住路徑共用同一個）。
func (s *UserService) SetAssignmentGuard(g *AssignmentGuard) { s.guard = g }

// SetPinAuditSink 注入釘住的交易內審計落地面。
func (s *UserService) SetPinAuditSink(sink port.TxSink) { s.pinAudit = sink }

func (s *UserService) assignmentGuard() *AssignmentGuard {
	if s.guard == nil {
		return NewAssignmentGuard(nil)
	}
	return s.guard
}

// DirectAssignOptions 直接指派請求的附帶事實，由 handler 依請求原文判定後帶入。
type DirectAssignOptions struct {
	// ScopeRequested 請求帶了任何範圍或節點欄位。節點範圍指派開放前整筆拒絕，不得改存為全域。
	ScopeRequested bool
	// RoleNodes 整組替換入口的 role_nodes（角色名 → 範圍值）。鍵不存在即保留現有範圍；
	// 只有 AssignRolesBy 讀它，其他入口帶任何範圍欄位仍以 ScopeRequested 整筆拒絕。
	RoleNodes map[string]RoleNodesValue
}

// RoleNodesValue role_nodes 的一個值：Global 為 JSON null（改為或維持全域），
// 否則 NodeIDs 為節點集合（空集合由關卡以空範圍碼拒絕）。
type RoleNodesValue struct {
	Global  bool
	NodeIDs []uint
}

func mergeDirectAssignOptions(opts []DirectAssignOptions) DirectAssignOptions {
	var out DirectAssignOptions
	for _, o := range opts {
		out.ScopeRequested = out.ScopeRequested || o.ScopeRequested
		if len(o.RoleNodes) > 0 {
			out.RoleNodes = o.RoleNodes
		}
	}
	return out
}

// CreateBy 帶操作者的建帳號：經共用指派關卡裁決指派的角色。
func (s *UserService) CreateBy(op Operator, req *CreateUserRequest, opts ...DirectAssignOptions) (*model.User, error) {
	cp := *req
	cp.operator = &op
	cp.scopeRequested = mergeDirectAssignOptions(opts).ScopeRequested
	return s.Create(&cp)
}

// AddRoleBy 帶操作者的追加：經共用指派關卡裁決。
func (s *UserService) AddRoleBy(op Operator, userID uint, roleName string, opts ...DirectAssignOptions) error {
	return s.addRole(&op, userID, roleName, mergeDirectAssignOptions(opts).ScopeRequested)
}

// AssignRolesBy 帶操作者的替換：經共用指派關卡裁決。
func (s *UserService) AssignRolesBy(op Operator, userID uint, roleNames []string, opts ...DirectAssignOptions) (*RoleAssignResult, error) {
	return s.assignRoles(&op, userID, roleNames, mergeDirectAssignOptions(opts))
}

// manualRoleIDs 目前管理者指派集（來源 manual 或 both）的角色編號。
func manualRoleIDs(tx *gorm.DB, userID uint) ([]uint, error) {
	var ids []uint
	if err := tx.Table("user_roles").
		Where("user_id = ? AND source IN ?", userID, []string{model.RoleSourceManual, model.RoleSourceBoth}).
		Order("role_id").Pluck("role_id", &ids).Error; err != nil {
		return nil, fmt.Errorf("讀取現行角色失敗: %w", err)
	}
	return ids, nil
}

// NewUserService 創建使用者服務。
// authzRevoker 為級聯撤銷面（窄 port），未注入時 Delete 會 fail-close。
func NewUserService(db *gorm.DB, authzRevoker authorizationCascadeRevoker) *UserService {
	return &UserService{
		db:           db,
		authzRevoker: authzRevoker,
	}
}

// SetOwnerTransferGuard 注入 agent 擁有者轉移的防自我授權 port（組裝端呼叫）。
func (s *UserService) SetOwnerTransferGuard(g OwnerTransferGuard) {
	s.ownerTransferGuard = g
}

// SetSecurityPolicies 注入安全政策服務。
// 比照 AuthService.SetLDAPResolver 的 setter 模式：既有呼叫端零改動
func (s *UserService) SetSecurityPolicies(policies *policy.SecurityPolicyService) {
	s.policies = policies
}

// SetSessionTerminator 注入會話終斷器（停用帳號即時收線用）
func (s *UserService) SetSessionTerminator(t SessionTerminator) {
	s.sessionTerminator = t
}

// ListUsersRequest 獲取使用者列表請求
type ListUsersRequest struct {
	Kind          string // Explicit human/agent filter takes precedence over include_agents.
	IncludeAgents bool   // Explicit opt-in; zero value excludes agents from user/approver/group candidates.
	Search        string // 搜尋使用者名稱或郵箱
	Active        *bool  // 篩選啟用狀態（nil = 全部）
	// ProvisioningOrigin 供應來源篩選（local/ldap/oidc；空＝全部）。
	// **必須是伺服端篩選**：列表是分頁的，在前端篩當頁資料會讓使用者看到
	// 「第 2 頁明明有 oidc 帳號，篩選後卻說沒有」
	ProvisioningOrigin string
	// AuthProviderID 依已綁定的 OIDC provider 實例篩選（0＝不篩）
	AuthProviderID uint
	// ExactUsername 非 nil＝只列使用者名稱與其完全相同者（原樣等值，與建立時的使用者名稱判重同一比對）；
	// 其他篩選照常生效，例如未要求包含自動化帳號時不回自動化帳號
	ExactUsername *string
	Page          int // 頁碼（從 1 開始）
	PageSize      int // 每頁大小
}

// UserListResponse 使用者列表回應
type UserListResponse struct {
	Data  []model.User `json:"data"`
	Total int64        `json:"total"`
}

// CreateUserRequest 創建使用者請求
type CreateUserRequest struct {
	selfCreation     *agentSelfCreation // Internal-only context; never populated from JSON.
	operator         *Operator          // 帶操作者的建帳號入口（CreateBy）填入；不由 JSON 填入。
	scopeRequested   bool               // 請求帶了範圍或節點欄位（CreateBy 填入）；不由 JSON 填入。
	passwordProvided bool               // JSON presence: even an empty password field is forbidden for agents.
	Kind             string             `json:"kind"`
	OwnerUserID      *uint              `json:"owner_user_id"`
	Username         string             `json:"username" binding:"required,min=3,max=50"`
	Password         string             `json:"password" binding:"required_unless=Kind agent,omitempty,min=6"`
	// Email 對 human 必填且驗格式；agent 不收信、不登入，選填（有帶仍驗格式）。
	// 未帶或空字串經 normalizeEmail 存 NULL——存空字串會讓第二個無 email 的
	// agent 撞 email 唯一索引。管理端建 agent 的表單不送 email
	// （契約見 api/testdata/agent_create_payload.json）
	Email    string   `json:"email" binding:"required_unless=Kind agent,omitempty,email"`
	FullName string   `json:"full_name"`
	Roles    []string `json:"roles"` // 角色名稱列表
	// AllowedCIDRs 允許來源網段清單；省略＝不限。逐項驗證與正規化由
	// sourceip 單一實作承載，任一項不合法整體拒絕
	AllowedCIDRs []string `json:"allowed_cidrs"`
}

// UpdateUserRequest 更新使用者請求。
// Email 不在 binding 層做 email 格式驗證：改由 service 於 trim/小寫正規化「之後」
// 校驗格式（emailFormatRe），使「僅前後空白差異的既有 email」能被 trim 後偵測為
// 衝突回 409（spec：surrounding whitespace → conflict），而非在 binding 層被 400 擋下
type UpdateUserRequest struct {
	Kind        *string `json:"kind"`
	OwnerUserID *uint   `json:"owner_user_id"`
	Email       string  `json:"email"`
	FullName    string  `json:"full_name"`
	// AllowedCIDRs 具 presence 語義：欄位省略與 JSON null 皆解為 nil 指標＝保留現值；
	// 非 nil 空陣列＝清除為不限；非空＝整體取代。指標型別即語義——舊形狀 payload
	// （只帶 email／full_name）不會把既有限制靜默清空
	AllowedCIDRs *[]string `json:"allowed_cidrs"`
}

// CountLocalAdmins 現存本地 admin 數（管理端警示用的唯讀查詢）。
//
// 刻意只是 local_admin_invariant.go 的 CountLocalAdmins 的薄轉發，**不得在此
// 另寫查詢**：警示的判準與不變式的拒絕判準必須同一事實源，否則會出現
// 「擋你的條件」與「告訴你的條件」漂移。此處存在的唯一理由是讓 handler
// 經 UserServiceInterface 取得該計數（handler 不持有 *gorm.DB）
func (s *UserService) CountLocalAdmins() (int64, error) {
	return CountLocalAdmins(s.db)
}

// ListRoles 角色清單。
//
// 原本住在 `api/role_handler.go:28`——handler 自持 `*gorm.DB` 直查 `model.Role`，
// 是 api 層繞過 service 直接碰資料層的四處之一。查詢本體逐字搬入，行為位元相同
// （`Find` 的排序、錯誤傳遞、`RowsAffected` 語義皆由呼叫端沿用）。
// 角色主檔屬 identity 域，故落在 `UserService`。
func (s *UserService) ListRoles() ([]model.Role, int64, error) {
	var roles []model.Role
	result := s.db.Where(legacyRoleCatalogCond).Find(&roles)
	if result.Error != nil {
		return nil, 0, result.Error
	}
	return roles, result.RowsAffected, nil
}

// GetByID 根據 ID 獲取使用者（含角色）
func (s *UserService) GetByID(id uint) (*model.User, error) {
	var user model.User
	result := s.db.Preload("Roles").First(&user, id)

	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, result.Error
	}

	DecorateSourcePolicy(&user)
	return &user, nil
}

// List 獲取使用者列表（支援分頁、搜尋）
func (s *UserService) List(req *ListUsersRequest) (*UserListResponse, error) {
	var users []model.User
	var total int64

	// 設定預設分頁參數
	if req.Page < 1 {
		req.Page = 1
	}
	if req.PageSize < 1 {
		req.PageSize = 20
	}

	// 構建查詢
	query := s.db.Model(&model.User{})
	if req.Kind != "" {
		if req.Kind != model.KindHuman && req.Kind != model.KindAgent {
			return nil, gorm.ErrInvalidValue
		}
		query = query.Where("kind = ?", req.Kind)
	} else if !req.IncludeAgents {
		query = query.Where("kind = ?", model.KindHuman)
	}

	// 搜尋條件：使用者名稱或郵箱
	if req.Search != "" {
		query = query.Where("username LIKE ? OR email LIKE ?",
			"%"+req.Search+"%", "%"+req.Search+"%")
	}

	if req.ExactUsername != nil {
		query = query.Where("username = ?", *req.ExactUsername)
	}

	// 啟用狀態篩選
	if req.Active != nil {
		query = query.Where("active = ?", *req.Active)
	}

	// 供應來源篩選
	if req.ProvisioningOrigin != "" {
		query = query.Where("provisioning_origin = ?", req.ProvisioningOrigin)
	}

	// 依 provider 實例篩選：以子查詢而非 JOIN——JOIN 會讓綁多個身分的帳號
	// 在結果中重複出現，連帶使 Count 與分頁失準
	if req.AuthProviderID != 0 {
		query = query.Where("id IN (?)",
			s.db.Model(&model.UserExternalIdentity{}).
				Select("user_id").
				Where("provider_id = ? AND deleted_at IS NULL", req.AuthProviderID))
	}

	// 計算總數
	if err := query.Count(&total).Error; err != nil {
		log.Printf("[UserService] List: Count error: %v", err)
		return nil, fmt.Errorf("計算使用者總數失敗: %w", err)
	}

	// 分頁查詢
	offset := (req.Page - 1) * req.PageSize
	result := query.
		Preload("Roles").
		Order("username").
		Offset(offset).
		Limit(req.PageSize).
		Find(&users)

	if result.Error != nil {
		log.Printf("[UserService] List: Query error: %v", result.Error)
		return nil, fmt.Errorf("查詢使用者列表失敗: %w", result.Error)
	}

	if err := s.fillAgentOwnerNames(users); err != nil {
		return nil, err
	}
	s.fillAuthProviderNames(users)
	s.fillApproverOnly(users)
	s.fillSecondFactorFlags(users)
	decorateSourcePolicyAll(users)

	return &UserListResponse{
		Data:  users,
		Total: total,
	}, nil
}

// fillAuthProviderNames 為當頁使用者填入已綁定的 provider 實例名（來源欄）。
//
// 單次批量查詢而非逐列查——列表頁一次 20 筆，逐列查即 20 次往返。
// 查詢失敗只記錄不中斷：來源欄是輔助資訊，不值得讓整個列表 500
func (s *UserService) fillAuthProviderNames(users []model.User) {
	if len(users) == 0 {
		return
	}
	ids := make([]uint, 0, len(users))
	for i := range users {
		ids = append(ids, users[i].ID)
	}

	var rows []struct {
		UserID uint
		Name   string
	}
	err := s.db.Model(&model.UserExternalIdentity{}).
		Select("user_external_identities.user_id AS user_id, oidc_providers.name AS name").
		Joins("JOIN oidc_providers ON oidc_providers.id = user_external_identities.provider_id").
		Where("user_external_identities.user_id IN ?", ids).
		Where("user_external_identities.deleted_at IS NULL").
		Order("oidc_providers.name").
		Scan(&rows).Error
	if err != nil {
		log.Printf("[UserService] fillAuthProviderNames: %v", err)
		return
	}

	byUser := make(map[uint][]string, len(rows))
	for _, r := range rows {
		byUser[r.UserID] = append(byUser[r.UserID], r.Name)
	}
	for i := range users {
		users[i].AuthProviderNames = byUser[users[i].ID]
	}
}

// Create 創建使用者
func (s *UserService) Create(req *CreateUserRequest) (*model.User, error) {
	// 帶角色時由關卡在交易內拒絕；沒帶角色也不能把範圍欄位當沒看到
	if req.scopeRequested && len(req.Roles) == 0 {
		return nil, ErrRoleBindingScopeUnsupported
	}
	self := req.selfCreation
	kind := req.Kind
	if kind == "" {
		kind = model.KindHuman
	}
	if kind != model.KindHuman && kind != model.KindAgent {
		return nil, ErrPrincipalKindImmutable
	}
	if kind == model.KindAgent {
		if err := validateAgentOwner(s.db, req.OwnerUserID); err != nil {
			return nil, err
		}
		if req.passwordProvided || req.Password != "" {
			return nil, ErrAgentPassword
		}
	} else {
		if req.OwnerUserID != nil {
			return nil, ErrAgentOwnerRequired
		}
		if req.Password == "" {
			return nil, ErrAgentPassword
		}
	}
	if err := GuardAgentRoles(s.db, &model.User{Kind: kind}, req.Roles); err != nil {
		return nil, err
	}
	// 檢查使用者名稱與電子郵件是否已被使用；兩個請求同時通過預查時，由寫入撞唯一索引轉成同一個衝突
	err := s.ensureCreateIdentityFree(req.Username, req.Email)
	if err != nil {
		if !errors.Is(err, ErrUsernameExists) && !errors.Is(err, ErrEmailConflict) {
			log.Printf("[UserService] Create: Check identity error: %v", err)
		}
		return nil, err
	}

	// 密碼政策驗證（單一 validator；新帳號無歷史，userID=0 跳過歷史比對）
	if kind == model.KindHuman {
		if err := s.ValidateNewPassword(0, req.Password); err != nil {
			return nil, err
		}

	}
	// 允許來源網段：省略＝不限；任一項不合法整體拒絕
	allowedCIDRs, err := normalizeAllowedCIDRs(req.AllowedCIDRs)
	if err != nil {
		return nil, err
	}

	// "!" cannot be accepted by any supported password verifier.
	hashedPassword := "!"
	if kind == model.KindHuman {
		hashedPassword, err = crypto.DefaultPasswordHasher().Hash([]byte(req.Password))
		if err != nil {
			return nil, fmt.Errorf("密碼加密失敗: %w", err)
		}
	}

	// 創建使用者。last_login_at 以建立時間起算（閒置停用以「距最後登入」判定，
	// 新建卻未登入者若 last_login_at 為 NULL 亦以 created_at 起算，此處顯式填入更直觀）。
	// 取到微秒：資料庫只保存到微秒，建立回應帶的值才與隨後讀取相同
	now := time.Now().Truncate(time.Microsecond)
	// 身分欄位顯式賦值：GORM 對 struct literal 未列的
	// 欄位交由 DB default，雖然本路徑的值恰與 default 相同，仍顯式寫出——
	// 三個建號路徑各自顯式賦值是不變式守衛的前提，靠 default 巧合成立的語義
	// 會在日後有人改 default 時無聲失效
	//
	// 人類帳號 MustChangePassword 一律 true，agent 恆 false。**不接任何政策開關**：初始密碼必然經建號者之手，
	// 不存在「只有本人知道」的狀態，該帳號的操作在審計上無法與建號者區分。
	// force_change_on_reset 管的是 admin 重設既有帳號密碼——那時帳號持有人已建立過
	// 自己的密碼，管理者可依情境判斷；建號沒有對應的正當關閉場景，可關閉的強制會使
	// 「本地帳號的現行密碼不曾為他人所知」退化為視設定而定。
	// PasswordChangedAt 維持不賦值：NULL 的語義即「密碼從未由持有人變更過」。
	user := &model.User{
		Kind: kind, OwnerUserID: req.OwnerUserID,
		Username:           req.Username,
		Password:           hashedPassword,
		Email:              normalizeEmail(req.Email),
		FullName:           req.FullName,
		Active:             true,
		LastLoginAt:        &now,
		ProvisioningOrigin: model.AuthSourceLocal,
		ExternalCredential: false,
		AllowedCIDRs:       allowedCIDRs,
		MustChangePassword: kind == model.KindHuman,
	}

	// 開始事務
	tx := s.dbFor(req.operator).Begin()
	if tx.Error != nil {
		return nil, fmt.Errorf("開始交易失敗: %w", tx.Error)
	}
	var tracker *grantTracker

	if self != nil {
		if err := self.check(tx); err != nil {
			tx.Rollback()
			return nil, err
		}
	}
	// 權限狀態事件：任何寫入之前先把既有直寫隔離成無來源變動事件
	if err := authz.BeginPermissionChange(tx); err != nil {
		tx.Rollback()
		return nil, err
	}

	// 創建使用者記錄
	if err := tx.Create(user).Error; err != nil {
		tx.Rollback()
		log.Printf("[UserService] Create: Create user error: %v", err)
		return nil, userCreateError(err)
	}

	// 初始密碼寫入歷史（否則首次改密可設回原密碼）
	if kind == model.KindHuman {
		if err := s.recordPasswordHistory(tx, user.ID, user.Password); err != nil {
			tx.Rollback()
			log.Printf("[UserService] Create: Record password history error: %v", err)
			return nil, err
		}

	}
	// 如果指定了角色，分配角色
	if len(req.Roles) > 0 {
		var roles []model.Role
		result := s.assignmentGuard().catalog.Scope(tx.Where("name IN ?", req.Roles)).Find(&roles)
		if result.Error != nil {
			tx.Rollback()
			log.Printf("[UserService] Create: Query roles error: %v", result.Error)
			return nil, fmt.Errorf("查詢角色失敗: %w", result.Error)
		}

		// 檢查是否所有角色都存在
		if len(roles) != len(req.Roles) {
			tx.Rollback()
			return nil, ErrRoleNotFound
		}
		if req.operator != nil {
			var gerr error
			if tracker, gerr = s.grader.begin(tx, *req.operator, PathCreate, 0, 0); gerr != nil {
				tx.Rollback()
				return nil, gerr
			}
			ids := make([]uint, 0, len(roles))
			for _, r := range roles {
				ids = append(ids, r.ID)
			}
			if err := s.assignmentGuard().Check(tx, *req.operator, AssignmentChange{
				Path: PathCreate, TargetKind: kind, NewRoleIDs: ids, ScopeRequested: req.scopeRequested}); err != nil {
				tx.Rollback()
				return nil, err
			}
		}

		// 分配角色。走 model 的唯一寫入面（role-assignment-integrity）：
		// 每一筆指派同交易留一筆 `user_role` 審計列，否則對帳會把本地建帳號
		// 這條合法路徑報成資料庫直寫
		for _, r := range roles {
			if err := model.AssignUserRole(tx, user.ID, r.ID, model.RoleOriginRegister); err != nil {
				tx.Rollback()
				log.Printf("[UserService] Create: Assign roles error: %v", err)
				return nil, fmt.Errorf("分配角色失敗: %w", err)
			}
		}
		if err := assertNotApproverOnly(tx, user.ID); err != nil {
			tx.Rollback()
			return nil, err
		}
		// 權限版本：帶角色建帳號改變授權集合，與指派同交易
		if err := authz.AdvanceVersion(tx); err != nil {
			tx.Rollback()
			return nil, err
		}
	}

	if err := recordPrincipalState(tx, user, model.ActionCreate); err != nil {
		tx.Rollback()
		return nil, err
	}
	// 不帶角色的建帳號（含 agent）改變主體集合卻不推進權限版本；帶角色者推進後無新寫入，
	// 此處無差異即不寫。結尾補記使事件鏈涵蓋合法寫入。
	if err := authz.SettlePermissionChange(tx); err != nil {
		tx.Rollback()
		return nil, err
	}

	if tracker != nil {
		if err := tracker.finishDirect(tx, user.ID); err != nil {
			tx.Rollback()
			return nil, err
		}
	}
	if self != nil {
		if err := self.audit(tx, user); err != nil {
			tx.Rollback()
			return nil, err
		}
	}

	// 提交事務
	if err := tx.Commit().Error; err != nil {
		log.Printf("[UserService] Create: Commit error: %v", err)
		return nil, fmt.Errorf("提交交易失敗: %w", err)
	}
	if kind == model.KindAgent {
		s.grader.afterAgentRoleWrite(s.db, req.operator, string(model.ResourceUser), user.ID,
			[]uint{user.ID}, roleIDsByNames(s.db, req.Roles))
	}

	// 預加載角色後返回
	if err := s.db.Preload("Roles").First(user, user.ID).Error; err != nil {
		log.Printf("[UserService] Create: Reload user error: %v", err)
		// 使用者已創建，但預加載失敗，返回不帶角色的使用者
		DecorateSourcePolicy(user)
		return user, nil
	}

	log.Printf("[UserService] Create: User created successfully, ID: %d, Username: %s", user.ID, user.Username)
	DecorateSourcePolicy(user)
	// 新帳號的清單也進恢復謂詞的評估面：失效中時新增一個乾淨帳號不該結案，
	// 而 EvaluateSourcePolicyHealth 掃的是全表，判定因此不會被單筆新增誤導
	EvaluateSourcePolicyHealth(s.db)
	return user, nil
}

// Update 更新使用者（基本資訊，不含密碼和角色）。
// 回傳的 diff 為欄位級 before/after 變更（key 形如 "email.before"/"email.after"，
// 僅含實際變更的欄位），供 handler 注入審計日誌（稽核可查）。
// op 是這次請求的操作者：以 API token 認證的請求不能改動所屬帳號本人的允許來源網段，
// 判定在寫入交易內以現值比對；其他操作者的行為不受 op 影響。
func (s *UserService) Update(op Operator, id uint, req *UpdateUserRequest) (*model.User, map[string]string, error) {
	// 檢查使用者是否存在
	var user model.User
	if err := s.db.First(&user, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrUserNotFound
		}
		log.Printf("[UserService] Update: Query user error: %v", err)
		return nil, nil, fmt.Errorf("查詢使用者失敗: %w", err)
	}

	if req.Kind != nil && *req.Kind != user.Kind {
		return nil, nil, ErrPrincipalKindImmutable
	}
	if req.OwnerUserID != nil {
		if user.Kind != model.KindAgent {
			return nil, nil, ErrAgentOwnerRequired
		}
		if err := validateAgentOwner(s.db, req.OwnerUserID); err != nil {
			return nil, nil, err
		}
	}
	// 更新欄位與 before/after 差異（僅記實際變更者）
	updates := map[string]interface{}{}
	diff := map[string]string{}
	if req.OwnerUserID != nil && (user.OwnerUserID == nil || *user.OwnerUserID != *req.OwnerUserID) {
		updates["owner_user_id"] = *req.OwnerUserID
		if user.OwnerUserID != nil {
			diff["owner_user_id.before"] = fmt.Sprint(*user.OwnerUserID)
		}
		diff["owner_user_id.after"] = fmt.Sprint(*req.OwnerUserID)
	}

	if req.Email != "" {
		normalized := strings.ToLower(strings.TrimSpace(req.Email))
		// binding 已放寬，service 於 trim/小寫後以同一 validator 把關格式（無效→400）
		if err := emailValidator.Var(normalized, "email"); err != nil {
			return nil, nil, ErrInvalidEmail
		}
		if normalized != user.EmailString() {
			// email 唯一性預查：trim/小寫正規化後與其他 live 帳號比對，
			// 撞則回 typed ErrEmailConflict → handler 回 409（取代原直寫撞 DB 唯一索引的通用 500）
			conflict, err := s.emailInUseByOther(normalized, id)
			if err != nil {
				return nil, nil, fmt.Errorf("檢查 email 衝突失敗: %w", err)
			}
			if conflict {
				return nil, nil, ErrEmailConflict
			}
			updates["email"] = normalized
			diff["email.before"] = user.EmailString()
			diff["email.after"] = normalized
		}
	}
	if req.FullName != "" && req.FullName != user.FullName {
		updates["full_name"] = req.FullName
		diff["full_name.before"] = user.FullName
		diff["full_name.after"] = req.FullName
	}
	// 允許來源網段（presence 語義）：nil 指標（欄位省略或 JSON null）＝保留現值、
	// diff 無該欄；空陣列＝清除為不限；非空＝驗證正規化後整體取代。
	// diff 記正規化後的前後清單原文（判定依據本身，不遮罩）
	if req.AllowedCIDRs != nil {
		normalized, err := normalizeAllowedCIDRs(*req.AllowedCIDRs)
		if err != nil {
			return nil, nil, err
		}
		if normalized != user.AllowedCIDRs {
			updates["allowed_cidrs"] = normalized
			diff["allowed_cidrs.before"] = user.AllowedCIDRs
			diff["allowed_cidrs.after"] = normalized
		}
	}

	// 清單成功寫入後重評估恢復謂詞：管理者修好損壞的那一列之後，
	// 失效事件要能自己結案，不必等重啟。**放在寫入之後**——寫入前評估只會
	// 看到舊值。無變更時 defer 仍會跑一次，成本是失效期間的一次全表掃描
	if _, changed := updates["allowed_cidrs"]; changed {
		defer func() { EvaluateSourcePolicyHealth(s.db) }()
	}

	// 執行更新
	if len(updates) > 0 {
		if h := loadLockOrderHook(); h != nil {
			h("user_update_before_tx", s.db, id)
		}
		if err := s.db.Transaction(func(tx *gorm.DB) error {
			if next, has := updates["allowed_cidrs"]; has && op.ViaAPIToken() && id == op.UserID {
				var cur model.User
				if err := tx.Select("id", "allowed_cidrs").First(&cur, id).Error; err != nil {
					return err
				}
				if err := apiTokenSelfChange(op, id, cur.AllowedCIDRs != next.(string)); err != nil {
					return err
				}
				// 與交易內現值相同：這次請求不寫這個欄位。寫回讀到的值會在讀與寫之間留下空隙，
				// 期間其他請求提交的新限制會被蓋回去。
				delete(updates, "allowed_cidrs")
				delete(diff, "allowed_cidrs.before")
				delete(diff, "allowed_cidrs.after")
				if h := loadLockOrderHook(); h != nil {
					h("user_update_token_self_cidrs_checked", tx, id)
				}
			}
			if len(updates) == 0 {
				return nil
			}
			if newOwner, changed := updates["owner_user_id"]; changed {
				// 先鎖 agent 列再判定（與以 agent 為主體建規則同鎖序），判定在任何
				// 寫入之前：被拒時權限版本與主體狀態事件都不推進
				if err := s.guardOwnerTransfer(tx, user.ID, newOwner.(uint)); err != nil {
					return err
				}
				if h := loadLockOrderHook(); h != nil {
					h("owner_transfer_after_guard", tx, user.ID)
				}
				if err := authz.BeginPermissionChange(tx); err != nil {
					return err
				}
			}
			if err := tx.Model(&user).Updates(updates).Error; err != nil {
				return err
			}
			if _, changed := updates["owner_user_id"]; changed {
				// 權限版本：agent 擁有者變更，僅 updates 含 owner_user_id 時推進
				if err := authz.AdvanceVersion(tx); err != nil {
					return err
				}
				return recordPrincipalState(tx, &user, model.ActionUpdate)
			}
			return nil
		}); err != nil {
			// 預查與 UPDATE 非原子：兩併發更新皆過預查後、後寫者撞 DB 唯一索引，
			// 轉成 ErrEmailConflict 回 409（defense in depth，非通用 500）
			if dberr.IsUniqueViolation(err) {
				return nil, nil, ErrEmailConflict
			}
			if errors.Is(err, ErrAPITokenSelfChange) {
				return nil, nil, err
			}
			log.Printf("[UserService] Update: Update user error: %v", err)
			return nil, nil, fmt.Errorf("更新使用者失敗: %w", err)
		}
		// 擁有者變更推進了權限版本：提交後通知行程內持有者重新驗證
		authz.NotifyVersionCommittedAfter(s.db, nil)
	}

	// 預加載角色後返回
	if err := s.db.Preload("Roles").First(&user, id).Error; err != nil {
		log.Printf("[UserService] Update: Reload user error: %v", err)
		DecorateSourcePolicy(&user)
		return &user, diff, nil
	}

	log.Printf("[UserService] Update: User updated successfully, ID: %d", id)
	DecorateSourcePolicy(&user)
	return &user, diff, nil
}

// DeletedUserSummary 刪除帳號的結果摘要（供刪除審計列帶出被刪帳號）
type DeletedUserSummary struct {
	// Username 取自被刪除的那一筆帳號記錄，不是刪除後另查的值
	Username string
	// ExternalIdentitiesRevoked 與軟刪除同交易作廢的外部身分綁定數
	ExternalIdentitiesRevoked int64
}

// Delete 刪除使用者（軟刪除）
func (s *UserService) Delete(id uint) error {
	_, err := s.DeleteWithSummary(id)
	return err
}

// DeleteWithSummary 刪除使用者（軟刪除），回傳被刪帳號名與作廢的外部身分綁定數。
// 不經帳號身分操作關卡，只供無操作者的系統路徑；管理端入口一律走 DeleteWithSummaryBy
func (s *UserService) DeleteWithSummary(id uint) (DeletedUserSummary, error) {
	op := systemOperator()
	return s.deleteWithSummary(&op, id)
}

// DeleteWithSummaryBy 帶操作者的刪除：經帳號身分操作關卡（持保護角色的帳號只有超管能刪）
func (s *UserService) DeleteWithSummaryBy(op Operator, id uint) (DeletedUserSummary, error) {
	return s.deleteWithSummary(&op, id)
}

func (s *UserService) deleteWithSummary(op *Operator, id uint) (DeletedUserSummary, error) {
	var summary DeletedUserSummary
	// 檢查使用者是否存在
	var user model.User
	if err := s.db.Preload("Roles").First(&user, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return summary, ErrUserNotFound
		}
		log.Printf("[UserService] Delete: Query user error: %v", err)
		return summary, fmt.Errorf("查詢使用者失敗: %w", err)
	}
	// 保護角色持有者先於其他前置檢查拒絕（不讓非超管從「最後一位超管」等錯誤探知目標身分）；
	// 交易內再判一次，以鎖內重讀的現值為準
	if err := s.gateLifecycle(s.db, op, id, AccountOpDelete); err != nil {
		return summary, err
	}

	if err := rejectOwnedAgents(s.db, id); err != nil {
		return summary, err
	}
	// 檢查是否為管理員
	isAdmin := hasSuperAdminRole(user.Roles)

	// 如果是管理員，檢查是否為最後一個
	if isAdmin {
		var adminCount int64
		err := s.db.Model(&model.User{}).
			Joins("JOIN user_roles ON user_roles.user_id = users.id").
			Joins("JOIN roles ON roles.id = user_roles.role_id").
			Where("roles.builtin_key = ? AND users.deleted_at IS NULL AND users.id != ?", model.BuiltinSuperAdmin, id).
			Count(&adminCount).Error

		if err != nil {
			log.Printf("[UserService] Delete: Count admins error: %v", err)
			return summary, fmt.Errorf("檢查管理員數量失敗: %w", err)
		}

		if adminCount == 0 {
			return summary, ErrLastAdmin
		}
	}

	// 執行軟刪除＋連動清理（同交易：不留幽靈引用）：
	// 審核範圍（作審核方 approver_id 或作申請人 subject_user_id）連動軟刪；
	// 群組成員關係（join 表無軟刪）直接清——否則殘留成員列可回復審核方群組資格
	//
	// 外層為「本地 admin 不變式」的系統級鎖（2.7）：上方 isAdmin 的既有檢查問的是
	// 「還有沒有 admin」且在鎖外，擋不住「刪掉最後一個**本地** admin（其他 admin 皆為
	// 外部身分）」，也擋不住兩個並發刪除各自看見對方仍在。判定於鎖內重讀且與寫入同交易
	//
	// 憑證失效與軟刪除同交易（spec「帳號刪除」情境）：
	// 原本此路徑**連 refresh 與協議會話都不動**，是三條生命週期路徑中缺口最大的一條
	// ——帳號已不存在，其持有者卻仍有活著的 shell、活著的監看訂閱，以及可再撐一個
	// TTL 的 access token。取鎖順序 system → user
	if err := WithLocalAdminInvariant(s.dbFor(op), id, func(tx *gorm.DB) error {
		return withUserCredentialLockTx(tx, id, func(tx *gorm.DB) error {
			if err := s.gateLifecycle(tx, op, id, AccountOpDelete); err != nil {
				return err
			}
			if userCredentialPreWriteHook != nil {
				userCredentialPreWriteHook()
			}
			if err := authz.BeginPermissionChange(tx); err != nil {
				return err
			}
			if err := rejectOwnedAgents(tx, id); err != nil {
				return err
			}
			// **必須早於軟刪除**：軟刪後 Model(&User{}).Where("id = ?") 帶
			// deleted_at IS NULL，世代推進會匹配 0 列而回 ErrUserNotFound
			if err := s.invalidateCredentialsLocked(tx, id, "account_deleted"); err != nil {
				return err
			}
			// 審核範圍屬 authz：經 tx-taking 窄 port 交由擁有者寫入。
			// 未注入即 fail-close——靜默略過會留下可回復審核資格的幽靈範圍
			if s.authzRevoker == nil {
				return fmt.Errorf("authz 級聯撤銷面未注入：刪帳號不得在不撤銷審核範圍的情況下完成")
			}
			if err := s.authzRevoker.RevokeByUser(tx, id); err != nil {
				return err
			}
			// 節點範圍列只是指向節點的引用，隨主體一併清除；不取拓撲序列化鎖——這裡只移除引用，
			// 並發的節點刪除若在本交易提交前讀到引用，就回「被引用」、可重試（方向保守），
			// 提交後讀不到引用則照常刪除，兩種先後都不會留下指向已刪節點的列
			if err := authz.ClearBindingNodes(tx, model.BindingSubjectUser, id); err != nil {
				return err
			}
			if err := tx.Exec("DELETE FROM user_role_mapping_rule_supports WHERE user_id=?", id).Error; err != nil {
				return err
			}
			if err := tx.Exec("DELETE FROM user_group_mapping_rule_supports WHERE user_id=?", id).Error; err != nil {
				return err
			}
			if err := tx.Exec("DELETE FROM user_role_mappings WHERE user_id=?", id).Error; err != nil {
				return err
			}
			if err := tx.Exec("DELETE FROM user_group_members WHERE user_id = ?", id).Error; err != nil {
				return fmt.Errorf("清除使用者群組成員關係失敗: %w", err)
			}
			// 外部身分綁定一併作廢（軟刪）：留著會成為指向已刪帳號的有效綁定，
			// 此人再登入、管理者重綁、provider 刪除都會撞到它。
			// 身分域唯一索引排除已作廢列，作廢後同一外部身分可再綁到新帳號
			revoked := tx.Where("user_id = ?", id).Delete(&model.UserExternalIdentity{})
			if revoked.Error != nil {
				return fmt.Errorf("作廢外部身分綁定失敗: %w", revoked.Error)
			}
			summary.ExternalIdentitiesRevoked = revoked.RowsAffected
			// 該帳號的 API token 同交易標記撤銷（認證入口另以帳號已刪除拒絕）；與建立持同一把帳號層級鎖
			if err := markAPITokensRevokedForDeletedUserTx(tx, id, op); err != nil {
				return err
			}
			// passkey 與未用完的挑戰值一併刪除：帳號是軟刪除，外鍵的連帶刪除不會觸發
			if err := deletePasskeyDataForDeletedUserTx(tx, id); err != nil {
				return err
			}
			if err := tx.Delete(&user).Error; err != nil {
				return fmt.Errorf("刪除使用者失敗: %w", err)
			}
			// 權限版本：主體刪除連同其成員、映射事實的清除，與刪除同交易
			if err := authz.AdvanceVersion(tx); err != nil {
				return err
			}
			return recordPrincipalState(tx, &user, model.ActionDelete)
		})
	}); err != nil {
		log.Printf("[UserService] Delete: Delete user error: %v", err)
		return DeletedUserSummary{}, err
	}
	summary.Username = user.Username

	// 鎖外收線三管道（同停用路徑；世代閘只能拒絕「下一次出示憑證」的請求，
	// 已建立的長連線與訂閱建立後不再出示憑證，對世代完全免疫）
	s.revokeUserAccess(id, "account_deleted")

	log.Printf("[UserService] Delete: User deleted successfully, ID: %d", id)
	return summary, nil
}

// AddRole 冪等追加單一角色（一站式代配用）：
// 不觸碰既有角色——避免以舊快照呼叫全量 AssignRoles 的 lost update
// （併發 admin 剛授予的 admin/auditor 被靜默覆蓋）。
// 已具該角色時為 no-op（先查後寫，跨 PG/SQLite 可攜的冪等）
func (s *UserService) AddRole(userID uint, roleName string) error {
	return s.addRole(nil, userID, roleName, false)
}

func (s *UserService) addRole(op *Operator, userID uint, roleName string, scopeRequested bool) error {
	var user model.User
	if err := s.db.First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		return fmt.Errorf("查詢使用者失敗: %w", err)
	}
	if err := GuardAgentRoles(s.db, &user, []string{roleName}); err != nil {
		return err
	}

	var role model.Role
	if err := s.assignmentGuard().catalog.Scope(s.db.Where("name = ?", roleName)).First(&role).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrRoleNotFound
		}
		return fmt.Errorf("查詢角色失敗: %w", err)
	}
	// 原子冪等追加：底層建列為 ON CONFLICT DO NOTHING，讓兩 admin 併發代配同一人時，
	// 敗方 no-op 而非撞 user_roles 複合主鍵回 500——先查後寫有 TOCTOU 窗會退化
	// idempotent 端點。單條 upsert 不觸碰其他角色列，Postgres/SQLite 皆支援。
	//
	// **交易**：指派與其審計列必須同生共死，審計寫不進去就不許掛上角色。
	// 已存在時寫入面回 no-op、不留痕，冪等語義不變。
	//
	// **使用者鎖**：關卡在對象鎖之內以交易內重讀的現值判定（與替換路徑同一把鎖），
	// 否則併發的另一個寫入可在判定之後改變對象身分，本次仍以舊判定寫入。
	//
	// **對既有的映射列升為並存態**：這是把外部群組賦予的角色固定下來的原語
	// （固定之後不再隨群組異動消失）。副作用要寫進文件——一站式代配審核範圍時
	// 若順帶追加角色，會把該映射列釘成管理者指派。純追加不縮減有效集，
	// 故本端點一如既往不推進憑證世代。
	if err := WithUserCredentialLock(s.dbFor(op), userID, func(tx *gorm.DB) error {
		var tr *grantTracker
		if op != nil {
			old, err := manualRoleIDs(tx, userID)
			if err != nil {
				return err
			}
			if err := s.assignmentGuard().Check(tx, *op, AssignmentChange{
				Path: PathAdd, TargetUserID: userID, OldRoleIDs: old, NewRoleIDs: unionIDs(old, []uint{role.ID}),
				ScopeRequested: scopeRequested}); err != nil {
				return err
			}
			if tr, err = s.grader.begin(tx, *op, PathAdd, userID, 0); err != nil {
				return err
			}
		}
		if err := authz.BeginPermissionChange(tx); err != nil {
			return err
		}
		if _, err := AddManualRole(tx, userID, role.ID); err != nil {
			return err
		}
		if err := assertNotApproverOnly(tx, userID); err != nil {
			return err
		}
		return tr.finishDirect(tx, userID)
	}); err != nil {
		var pe *PrincipalError
		if errors.As(err, &pe) || errors.Is(err, ErrUserNotFound) || errors.Is(err, ErrRoleNotFound) {
			return err
		}
		return fmt.Errorf("追加角色失敗: %w", err)
	}
	if user.Kind == model.KindAgent {
		s.grader.afterAgentRoleWrite(s.db, op, string(model.ResourceUser), userID, []uint{userID}, []uint{role.ID})
	}
	return nil
}

// roleSetDiffers 現行角色集是否異於待寫入角色集（集合語義，不計順序）。
//
// 供 AssignRoles 判定「角色是否**實際**變動」：僅變動時才推進 credential_epoch。
// 呼叫端 SHALL 於使用者級憑證鎖內、與 Replace 同交易呼叫——鎖外預讀會讓兩個並發
// 替換各自讀到舊集合，其一誤判為「無變動」而漏推進世代（write-skew 的同一形狀）。
//
// 直接查關聯表而非走 Association("Roles").Find：後者會覆寫傳入 user 的 Roles 欄位，
// 而該欄位隨後即被 Replace 使用，避免任何隱性耦合。
// 重複角色名不需在此處理——AssignRoles 前段已以 len(roles) != len(roleNames) 擋下
func roleSetDiffers(tx *gorm.DB, userID uint, want []model.Role) (bool, error) {
	added, removed, err := roleSetDelta(tx, userID, want)
	if err != nil {
		return false, err
	}
	return len(added) > 0 || len(removed) > 0, nil
}

// roleSetDelta 現行**管理者指派集**到目標角色集的差量（added＝要授予的、removed＝要移除的）。
//
// **替換必須拆成差量**（留痕的單位是一筆指派的授予或撤銷）：整組覆寫是一個黑箱
// ——它刪了什麼、加了什麼，呼叫端看不到，也就寫不出對帳重放得回來的事件流。
// 讀取與寫入同交易、同鎖內：鎖外預讀會讓兩個並發替換各自看見舊集合。
//
// **只看管理者指派的列**（來源為 manual 或 both）：替換端點的作用範圍限於管理者
// 指派集。把僅由外部群組賦予的列算進現行集，會讓一次「以有效集重送」把那些列
// 判成要保留的手動列（升格）或要移除的列（刪光），兩種都是靜默的權限改動。
func roleSetDelta(tx *gorm.DB, userID uint, want []model.Role) (added, removed []uint, err error) {
	var currentIDs []uint
	if err := tx.Table("user_roles").
		Where("user_id = ? AND source IN ?", userID,
			[]string{model.RoleSourceManual, model.RoleSourceBoth}).
		Pluck("role_id", &currentIDs).Error; err != nil {
		return nil, nil, fmt.Errorf("讀取現行角色失敗: %w", err)
	}
	current := make(map[uint]struct{}, len(currentIDs))
	for _, id := range currentIDs {
		current[id] = struct{}{}
	}
	target := make(map[uint]struct{}, len(want))
	for _, r := range want {
		target[r.ID] = struct{}{}
		if _, ok := current[r.ID]; !ok {
			added = append(added, r.ID)
		}
	}
	for _, id := range currentIDs {
		if _, ok := target[id]; !ok {
			removed = append(removed, id)
		}
	}
	return added, removed, nil
}

// RoleSets 一個帳號的角色兩份集合。
//
// 讀取端必須拆開回傳：合成一份「有效角色集」的話，用戶端無從分辨哪些角色是
// 管理者指派的、哪些來自外部群組，於是「讀出來整包回寫」就成了預設操作，
// 而那正是把映射角色靜默升格為管理者指派的路徑。
//
// 兩者並存的角色**同時出現在兩份集合裡**——那是它的實情，不是重複。
type RoleSets struct {
	// Manual 管理者指派的成分存在的角色（來源 manual 或 both）
	Manual []string `json:"manual"`
	// Mapped 外部群組映射賦予的成分存在的角色（來源 mapped 或 both）
	Mapped []string `json:"mapped"`
}

// RoleAssignDisclosure 回應的揭露欄一項：機器碼＋參數，對外文字由用戶端依碼決定。
// 形態與證據包的揭露欄一致（後端硬編文案會把語言釘死在後端）。
type RoleAssignDisclosure struct {
	Code   string            `json:"code"`
	Params map[string]string `json:"params,omitempty"`
}

// DisclosureRoleMappedIgnored 請求主體含目前僅由映射賦予的角色，該角色已被忽略。
// 參數 roles 以逗號分隔列出被忽略者，供介面提示「要固定下來請用釘住」。
const DisclosureRoleMappedIgnored = "role.mapped_ignored"

// RoleAssignResult 替換端點的結果：套用之後的兩份集合，以及本次的揭露。
type RoleAssignResult struct {
	Sets        RoleSets               `json:"role_sets"`
	Disclosures []RoleAssignDisclosure `json:"disclosures,omitempty"`
	// NodeRangeNoEffect 寫入後該對象以節點範圍持有、而範圍不會產生能力的全部角色（含本次沒動的）。
	// 清單為空時不出現在回應。
	NodeRangeNoEffect []NodeRangeNoEffect `json:"-"`
}

// roleSetsOf 讀一個帳號的兩份角色集合（依角色名排序，供回應與比對穩定）。
func roleSetsOf(tx *gorm.DB, userID uint) (RoleSets, error) {
	type roleSourceRow struct {
		Name   string
		Source string
	}
	var rows []roleSourceRow
	if err := tx.Table("user_roles").
		Select("roles.name AS name, user_roles.source AS source").
		Joins("JOIN roles ON roles.id = user_roles.role_id").
		Where("user_roles.user_id = ?", userID).
		Order("roles.name").
		Scan(&rows).Error; err != nil {
		return RoleSets{}, fmt.Errorf("讀取角色來源分集失敗: %w", err)
	}
	sets := RoleSets{Manual: []string{}, Mapped: []string{}}
	for _, r := range rows {
		if model.IsManualSource(r.Source) {
			sets.Manual = append(sets.Manual, r.Name)
		}
		if r.Source == model.RoleSourceMapped || r.Source == model.RoleSourceBoth {
			sets.Mapped = append(sets.Mapped, r.Name)
		}
	}
	return sets, nil
}

// mappedOnlyRoleIDs 目前**僅**由映射賦予的角色（來源 mapped）。
// 這些角色出現在替換端點的主體裡時被忽略——見 AssignRoles 的說明。
func mappedOnlyRoleIDs(tx *gorm.DB, userID uint) (map[uint]struct{}, error) {
	var ids []uint
	if err := tx.Table("user_roles").
		Where("user_id = ? AND source = ?", userID, model.RoleSourceMapped).
		Pluck("role_id", &ids).Error; err != nil {
		return nil, fmt.Errorf("讀取僅由映射賦予的角色失敗: %w", err)
	}
	out := make(map[uint]struct{}, len(ids))
	for _, id := range ids {
		out[id] = struct{}{}
	}
	return out, nil
}

// RoleSetsOf 讀取端：回一個帳號的兩份角色集合。
func (s *UserService) RoleSetsOf(userID uint) (*RoleSets, error) {
	var user model.User
	if err := s.db.First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("查詢使用者失敗: %w", err)
	}
	sets, err := roleSetsOf(s.db, userID)
	if err != nil {
		return nil, err
	}
	return &sets, nil
}

// AssignRoles 替換**管理者指派集**（不動外部群組映射賦予的部分）。
//
// # 作用範圍
//
// 主體描述的是管理者指派集的完整內容。目前僅由映射賦予的角色出現在主體裡時
// **被忽略**：不建立管理者指派、不報錯，改以回應的揭露欄告知。理由是讀取端
// 回的是兩份集合，用戶端把兩份併起來回送是最容易犯的錯——報錯會讓既有用法
// 全數壞掉，而升為並存態則是把「讀出來整包回寫」靜默轉成釘住，
// 審計上與管理者主動指派無從區分。釘住是獨立的顯式動作。
//
// # 世代推進的判準
//
// 判準是**有效角色集（管理者指派集聯集映射集）是否有列被移除**，
// 不是集合是否相等。純追加不撤走任何憑證已賦予的能力，推進世代只是把人無故
// 踢下線；而角色從一個特權角色換成另一個時數量不變、確有撤除，必須推進。
// 冪等追加端點本就不推進，兩條路徑於此不再不對稱——同一件事在兩條路徑上得到
// 相反的結果，會讓「我的會話為什麼斷了」無法回答。
func (s *UserService) AssignRoles(userID uint, roleNames []string) (*RoleAssignResult, error) {
	return s.assignRoles(nil, userID, roleNames, DirectAssignOptions{})
}

func (s *UserService) assignRoles(op *Operator, userID uint, roleNames []string, opts DirectAssignOptions) (*RoleAssignResult, error) {
	// 檢查使用者是否存在
	var user model.User
	if err := s.db.First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUserNotFound
		}
		log.Printf("[UserService] AssignRoles: Query user error: %v", err)
		return nil, fmt.Errorf("查詢使用者失敗: %w", err)
	}

	if err := GuardAgentRoles(s.db, &user, roleNames); err != nil {
		return nil, err
	}

	// 查詢角色
	var roles []model.Role
	if len(roleNames) > 0 {
		result := s.assignmentGuard().catalog.Scope(s.db.Where("name IN ?", roleNames)).Find(&roles)
		if result.Error != nil {
			log.Printf("[UserService] AssignRoles: Query roles error: %v", result.Error)
			return nil, fmt.Errorf("查詢角色失敗: %w", result.Error)
		}

		// 檢查是否所有角色都存在
		if len(roles) != len(roleNames) {
			return nil, ErrRoleNotFound
		}
	}

	// role_nodes 的鍵必須是本次管理者指派集內的角色，否則整筆拒絕、零變更
	for k := range opts.RoleNodes {
		listed := false
		for _, n := range roleNames {
			if n == k {
				listed = true
				break
			}
		}
		if !listed {
			return nil, errRoleNodesKeyNotListed()
		}
	}

	// 替換管理者指派集。
	// 新角色集不含 admin ＝ 本操作會移除該帳號的 admin 資格，須受「本地 admin 不變式」
	// 約束（2.7）：判定於系統級鎖內重讀且與 Replace 同交易。保留 admin 的角色重設
	// 不減少本地 admin 數，不取系統級鎖（避免無謂爭用）——但**兩條分支都要取使用者級
	// 憑證鎖**，因為兩者都可能變動角色集而須推進世代（C-1：只覆蓋其一等於留一半漏洞）
	keepsAdmin := hasSuperAdminRole(roles)
	// applyRoles 鎖內三步：重讀現行角色 → 比對 → 替換＋（有變動時）失效既有憑證。
	//
	// 角色變更 SHALL 推進 credential_epoch：管理面的權限判定讀的是 JWT 內的
	// **角色快照**（middleware/auth.go 的 RequireRole、permission.go 的 RequirePermission），
	// 世代閘只比對 epoch 不重查角色。不推進世代，被撤除 admin 者在其 access token 的
	// 剩餘壽命內仍以 admin 通過管理端判定，據以呼叫本端點把自己的角色改回來——
	// 降權可被當事人自行復原。
	//
	// **必須與 Replace 同交易**：停在「角色已改、世代未推進」的中間態即為漏洞原形。
	//
	// **角色集無變動時不推進**：管理端重存同一組角色是常態操作，推進等於無故把人踢下線。
	// 比對必須在鎖內重讀（鎖外預讀會讓兩個並發替換各自看見舊集合而其一誤判無變動）。
	//
	// 刻意**不呼叫 revokeUserAccess**：終斷協議會話／唯讀訂閱／錄影 token 是「此帳號
	// 整體不該再有存取」的語義（停用、刪除、解綁），角色縮減不屬之——同改密路徑的取捨。
	// 惟此類比不完全成立：改密是使用者自身的例行操作，降權是管理者發動的權限剝奪，
	// 兩者威脅模型不等價。進行中唯讀監看訂閱的殘留（monitor 不受 -01 約束）
	// 已另行記錄，非本函式邏輯需處理範圍。
	// 降權後**新的**特權連線已由 -01 的 DB 現查角色擋下
	var epochBumped bool
	var result RoleAssignResult
	var tr *grantTracker
	applyRolesInner := func(tx *gorm.DB) error {
		result = RoleAssignResult{}
		// 主體內目前僅由映射賦予的角色一律忽略：不建管理者指派、不報錯，
		// 改以揭露欄告知；對它帶的 role_nodes 同樣忽略。判定要在鎖內重讀——
		// 鎖外預讀會讓一次併發的登入重算把角色的來源改掉，而本次仍以舊來源決定忽略與否
		mappedOnly, err := mappedOnlyRoleIDs(tx, userID)
		if err != nil {
			return err
		}
		manualTarget := make([]model.Role, 0, len(roles))
		var ignored []string
		newScopes := map[uint][]uint{}
		for _, r := range roles {
			if _, only := mappedOnly[r.ID]; only {
				ignored = append(ignored, r.Name)
				continue
			}
			manualTarget = append(manualTarget, r)
			if v, has := opts.RoleNodes[r.Name]; has && !v.Global {
				newScopes[r.ID] = append(make([]uint, 0, len(v.NodeIDs)), v.NodeIDs...)
			}
		}
		// 拓撲序列化鎖：對象鎖之後、BeginPermissionChange 與任何指派寫入之前。
		// 本次寫入帶節點範圍，或對象現有任何指派為節點範圍（本次可能改寫、清除或降級重設，
		// 包含 RemoveManualRole 的並存降為僅映射）時才取；純全域的對象不取。
		// 是否節點範圍只看 user_roles 的範圍種類：該欄只在對象的使用者鎖內被改寫，
		// 取鎖前的讀取不會被並發寫入改變
		var nodeScopedRows int64
		if err := tx.Table("user_roles").Where("user_id = ? AND scope_kind = ?", userID, model.ScopeKindNodes).
			Count(&nodeScopedRows).Error; err != nil {
			return fmt.Errorf("讀取角色指派範圍失敗: %w", err)
		}
		if nodeScopedRows > 0 || len(newScopes) > 0 {
			if err := authz.LockScopeTopologyTx(tx); err != nil {
				return err
			}
		}
		// 節點範圍列在取鎖之後才讀，後續差異、縮小判定與審計都以取鎖後的現值為準
		beforeNodes := map[uint][]uint{}
		if nodeScopedRows > 0 || len(newScopes) > 0 {
			if beforeNodes, err = authz.SubjectBindingNodes(tx, model.BindingSubjectUser, userID); err != nil {
				return err
			}
		}
		if op != nil {
			old, err := manualRoleIDs(tx, userID)
			if err != nil {
				return err
			}
			next := make([]uint, 0, len(roles))
			var ignoredIDs []uint
			for _, r := range roles {
				next = append(next, r.ID)
				if _, only := mappedOnly[r.ID]; only {
					ignoredIDs = append(ignoredIDs, r.ID)
				}
			}
			if err := s.assignmentGuard().Check(tx, *op, AssignmentChange{
				Path: PathReplace, TargetUserID: userID, OldRoleIDs: old, NewRoleIDs: next,
				ScopeRequested: opts.ScopeRequested, NodeScopes: newScopes,
				IgnoredRoleIDs: ignoredIDs, RescopedRoleIDs: rescopedUserRoles(manualTarget, old, beforeNodes, opts.RoleNodes)}); err != nil {
				return err
			}
			if err := s.assignmentGuard().CheckNodesLive(tx, newScopes); err != nil {
				return err
			}
			if tr, err = s.grader.begin(tx, *op, PathReplace, userID, 0); err != nil {
				return err
			}
		}
		if err := authz.BeginPermissionChange(tx); err != nil {
			return err
		}

		added, removed, err := roleSetDelta(tx, userID, manualTarget)
		if err != nil {
			return err
		}
		// 差量寫入取代整組覆寫：每一筆授予與撤銷同交易留痕，留痕失敗即整筆回滾。
		// 經狀態轉移函式而非直接寫入面——移出手動集時，兩者並存的列只降回映射態
		// 而不刪列（外部群組給的那一半不因管理者收回自己那一半而消失）
		effectiveShrunk := false
		for _, roleID := range removed {
			gone, err := RemoveManualRole(tx, userID, roleID)
			if err != nil {
				return err
			}
			if gone {
				effectiveShrunk = true
			}
		}
		for _, roleID := range added {
			if _, err := AddManualRoleInRange(tx, userID, roleID, newScopes[roleID]); err != nil {
				return err
			}
		}

		narrowed, err := s.applyUserRoleScopes(tx, userID, manualTarget, added, beforeNodes, opts.RoleNodes)
		if err != nil {
			return err
		}
		effectiveShrunk = effectiveShrunk || narrowed
		noEffect, err := userNodeRangeNoEffect(tx, userID)
		if err != nil {
			return err
		}
		result.NodeRangeNoEffect = noEffect
		if err := assertNotApproverOnly(tx, userID); err != nil {
			return err
		}

		sets, err := roleSetsOf(tx, userID)
		if err != nil {
			return err
		}
		result.Sets = sets
		if len(ignored) > 0 {
			result.Disclosures = append(result.Disclosures, RoleAssignDisclosure{
				Code:   DisclosureRoleMappedIgnored,
				Params: map[string]string{"roles": strings.Join(ignored, ",")},
			})
		}

		// 有效角色集沒有列被移除即不推進：純追加不撤走任何憑證已賦予的能力
		if !effectiveShrunk {
			return nil
		}
		if err := BumpCredentialEpoch(tx, userID, "roles_changed"); err != nil {
			return err
		}
		epochBumped = true
		// 撤 refresh 比照 invalidateCredentialsLocked：換發本就會被世代閘拒，撤銷是為了
		// 讓失效原因可稽核，並避免留下一批 revoked_at IS NULL 卻實際不可用的憑證列
		if _, err := RevokeAllRefreshTokens(tx, userID, model.RefreshRevokeCredentialEpoch); err != nil {
			return fmt.Errorf("撤銷更新憑證失敗: %w", err)
		}
		return nil
	}
	applyRoles := func(tx *gorm.DB) error {
		if err := applyRolesInner(tx); err != nil {
			return err
		}
		if err := tr.finishDirect(tx, userID); err != nil {
			return err
		}
		// 新建角色的節點範圍在推進版本之後才寫入，交易收尾補記進事件鏈
		return authz.SettlePermissionChange(tx)
	}
	var assignErr error
	if keepsAdmin {
		assignErr = WithUserCredentialLock(s.dbFor(op), userID, applyRoles)
	} else {
		// 取鎖順序 system → user，與停用路徑同形
		assignErr = WithLocalAdminInvariant(s.dbFor(op), userID, func(tx *gorm.DB) error {
			return withUserCredentialLockTx(tx, userID, applyRoles)
		})
	}
	if assignErr != nil {
		var pe *PrincipalError
		if errors.Is(assignErr, ErrLastAdmin) || errors.As(assignErr, &pe) ||
			errors.Is(assignErr, ErrUserNotFound) || errors.Is(assignErr, ErrRoleNotFound) {
			return nil, assignErr
		}
		log.Printf("[UserService] AssignRoles: Replace roles error: %v", assignErr)
		return nil, fmt.Errorf("分配角色失敗: %w", assignErr)
	}

	if epochBumped && s.agentTokens != nil {
		s.agentTokens.finishSuspendedOwner(userID)
	}
	if user.Kind == model.KindAgent {
		s.grader.afterAgentRoleWrite(s.db, op, string(model.ResourceUser), userID, []uint{userID}, roleIDsByNames(s.db, roleNames))
	}
	log.Printf("[UserService] AssignRoles: Roles assigned successfully, UserID: %d, Roles: %v", userID, roleNames)
	return &result, nil
}

// UpdateStatus 更新使用者狀態（啟用/禁用）。
// 不經帳號身分操作關卡，只供無操作者的系統路徑（閒置自動停用）；管理端入口一律走 UpdateStatusBy
func (s *UserService) UpdateStatus(userID uint, active bool) error {
	op := systemOperator()
	return s.updateStatus(&op, userID, active)
}

// UpdateStatusBy 帶操作者的啟用與停用：兩者都經帳號身分操作關卡（持保護角色的帳號只有超管能停用或啟用）
func (s *UserService) UpdateStatusBy(op Operator, userID uint, active bool) error {
	return s.updateStatus(&op, userID, active)
}

func (s *UserService) updateStatus(op *Operator, userID uint, active bool) error {
	// 檢查使用者是否存在
	var user model.User
	if err := s.db.Preload("Roles").First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		log.Printf("[UserService] UpdateStatus: Query user error: %v", err)
		return fmt.Errorf("查詢使用者失敗: %w", err)
	}

	// 停用與啟用持保護角色的帳號限超管：先於最後一位超管的檢查（同刪除），交易內再判一次。
	// 啟用讓該帳號重新取得全部角色，與停用同一界線
	lifecycleOp := AccountOpDisable
	if active {
		lifecycleOp = AccountOpEnable
	}
	if err := s.gateLifecycle(s.db, op, userID, lifecycleOp); err != nil {
		return err
	}

	// 如果要禁用管理員，檢查是否為最後一個
	if !active {
		if hasSuperAdminRole(user.Roles) {
			var activeAdminCount int64
			err := s.db.Model(&model.User{}).
				Joins("JOIN user_roles ON user_roles.user_id = users.id").
				Joins("JOIN roles ON roles.id = user_roles.role_id").
				Where("roles.builtin_key = ? AND users.active = ? AND users.deleted_at IS NULL AND users.id != ?",
					model.BuiltinSuperAdmin, true, userID).
				Count(&activeAdminCount).Error

			if err != nil {
				log.Printf("[UserService] UpdateStatus: Count active admins error: %v", err)
				return fmt.Errorf("檢查活動管理員數量失敗: %w", err)
			}

			if activeAdminCount == 0 {
				return ErrLastAdmin
			}
		}
	}

	// 更新狀態。停用時經「本地 admin 不變式」的系統級鎖：判定於鎖內重讀且與寫入同交易
	//（2.7）——上方 isAdmin 的既有檢查在鎖外、且只問「還有沒有 active admin」，
	// 對「最後一個本地 admin，但另有外部身分 admin」與並發停用兩種情形皆無感。
	// 啟用（active=true）不減少本地 admin，也不使任何憑證失效，不經系統級鎖；
	// 只取使用者憑證鎖，讓關卡於鎖內重讀現值並與寫入同交易
	//
	// 關卡與寫入共用的是目標的使用者憑證鎖：凡改變該使用者有效角色集的寫入（直接指派、群組
	// 角色替換、群組成員異動、刪群組、映射重算）都持同一把鎖，故關卡在取得鎖之後重讀到的角色
	// 就是寫入時的角色，不存在「判定時不持保護角色、寫入時已持有」的窗。取鎖順序 system →
	// user → authz_state（版本推進在最後）
	//
	// 權限版本：啟用與停用都改變主體能否出示有效授權，寫入與推進同交易、推進置於寫入之後。
	// 冪等重送（狀態未翻轉）也推進——過度推進只多一次重新解析，漏推進才是撤權不生效
	writeStatus := func(tx *gorm.DB) error {
		if err := authz.BeginPermissionChange(tx); err != nil {
			return err
		}
		if err := tx.Model(&model.User{}).Where("id = ?", userID).Update("active", active).Error; err != nil {
			return err
		}
		if h := loadLockOrderHook(); h != nil {
			h("user_status_before_advance", tx, userID)
		}
		return authz.AdvanceVersion(tx)
	}
	var statusErr error
	if active {
		statusErr = s.db.Transaction(func(tx *gorm.DB) error {
			return withUserCredentialLockTx(tx, userID, func(tx *gorm.DB) error {
				if err := s.gateLifecycle(tx, op, userID, AccountOpEnable); err != nil {
					return err
				}
				if userCredentialPreWriteHook != nil {
					userCredentialPreWriteHook()
				}
				return writeStatus(tx)
			})
		})
		authz.NotifyVersionCommittedAfter(s.db, statusErr)
	} else {
		// 停用同時推進 credential_epoch（spec「帳號停用」情境）：**access token
		// 是 stateless 的**，只撤 refresh 對它毫無作用，攻擊者手上的 access 與尚未兌換的
		// ticket／MFA pending／connect grant 會全數撐滿一個 TTL。
		// 三步同交易同鎖（active=false ＋ 世代推進 ＋ 撤 refresh）：中途失敗一律整筆回滾，
		// 不得停在「已停用但憑證仍有效」的中間態。取鎖順序 system → user
		statusErr = WithLocalAdminInvariant(s.db, userID, func(tx *gorm.DB) error {
			return withUserCredentialLockTx(tx, userID, func(tx *gorm.DB) error {
				if err := s.gateLifecycle(tx, op, userID, AccountOpDisable); err != nil {
					return err
				}
				if userCredentialPreWriteHook != nil {
					userCredentialPreWriteHook()
				}
				if err := writeStatus(tx); err != nil {
					return err
				}
				if err := BumpCredentialEpoch(tx, userID, "account_disabled"); err != nil {
					return err
				}
				// 撤銷成因沿用 disabled（既有稽核語義，非 credential_epoch）
				if _, err := RevokeAllRefreshTokens(tx, userID, model.RefreshRevokeDisabled); err != nil {
					return fmt.Errorf("撤銷更新憑證失敗: %w", err)
				}
				return nil
			})
		})
	}
	if statusErr != nil {
		if errors.Is(statusErr, ErrLastAdmin) || errors.Is(statusErr, ErrProtectedAccountOperation) {
			return statusErr
		}
		log.Printf("[UserService] UpdateStatus: Update status error: %v", statusErr)
		return fmt.Errorf("更新使用者狀態失敗: %w", statusErr)
	}

	// 停用即時撤權（8.2.5）：鎖外收線三管道——
	// 協議會話（活著的目標機 shell 不得等閒置逾時）、唯讀訂閱（監看／分享不建
	// sessions 列，會話掃描完全掃不到）、錄影 token（in-memory 且不做世代比對）。
	// 與外部身分四操作共用 revokeUserAccess 出口，避免各寫一份而漏掉其中一條。
	// 個別失敗不回滾停用本身——停用已生效是主要安全目標，收線失敗記日誌人工跟進
	if !active {
		s.revokeUserAccess(userID, "account_disabled")
	}

	log.Printf("[UserService] UpdateStatus: Status updated successfully, UserID: %d, Active: %v", userID, active)
	return nil
}

// SetInactivityExemptBy 帶操作者的閒置停用豁免設定：以 API token 認證的請求不能變更所屬帳號本人的豁免，
// 判定在使用者憑證鎖內以現值比對（值未變不拒絕）；其他操作者的行為與 SetInactivityExempt 相同。
func (s *UserService) SetInactivityExemptBy(op Operator, userID uint, exempt bool) error {
	if !op.ViaAPIToken() || userID != op.UserID {
		return s.SetInactivityExempt(userID, exempt)
	}
	err := WithUserCredentialLock(s.db, userID, func(tx *gorm.DB) error {
		var user model.User
		if err := tx.Select("id", "inactivity_exempt").First(&user, userID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrUserNotFound
			}
			return fmt.Errorf("查詢使用者失敗: %w", err)
		}
		if err := apiTokenSelfChange(op, userID, user.InactivityExempt != exempt); err != nil {
			return err
		}
		if user.InactivityExempt == exempt {
			return nil // 值未變：不寫入
		}
		return tx.Model(&model.User{}).Where("id = ?", userID).Update("inactivity_exempt", exempt).Error
	})
	if err != nil {
		return err
	}
	log.Printf("[UserService] SetInactivityExempt: UserID=%d, exempt=%v", userID, exempt)
	return nil
}

// SetInactivityExempt 設定閒置停用豁免旗標（PCI 8.2.6；呼叫端負責權限與審計）
func (s *UserService) SetInactivityExempt(userID uint, exempt bool) error {
	var user model.User
	if err := s.db.First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		return fmt.Errorf("查詢使用者失敗: %w", err)
	}
	if err := s.db.Model(&model.User{}).Where("id = ?", userID).
		Update("inactivity_exempt", exempt).Error; err != nil {
		return fmt.Errorf("更新豁免旗標失敗: %w", err)
	}
	log.Printf("[UserService] SetInactivityExempt: UserID=%d, exempt=%v", userID, exempt)
	return nil
}

// ChangePassword 管理員重設他人密碼。
// 依政策 force_change_on_reset 設 must_change_password（PCI 8.3.5：重設後首次使用須改密）
func (s *UserService) ChangePassword(userID uint, newPassword string) error {
	return s.setPassword(userID, newPassword, s.forceChangeOnReset())
}

func (s *UserService) forceChangeOnReset() bool {
	return s.policies != nil && s.policies.GetBool(policy.PolicyForceChangeOnReset)
}

// SelfChangePassword 自助改密（/auth/change-password）：
// userID 一律取自 token claims；須驗證目前密碼，防 token 被竊後直接奪取帳號
func (s *UserService) SelfChangePassword(userID uint, oldPassword, newPassword string) error {
	var user model.User
	if err := s.db.First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		return fmt.Errorf("查詢使用者失敗: %w", err)
	}
	if user.Kind == model.KindAgent {
		return ErrAgentHumanOnly
	}

	if user.IsExternal() {
		return ErrExternalUserPassword
	}
	if err := crypto.DefaultPasswordVerifier().Verify(user.Password, []byte(oldPassword)); err != nil {
		return ErrOldPasswordMismatch
	}
	return s.setPassword(userID, newPassword, false)
}

// setPassword 密碼設定共用路徑：政策驗證 → 更新密碼與強制改密旗標 → 寫入歷史（同事務）
func (s *UserService) setPassword(userID uint, newPassword string, mustChange bool) error {
	return s.setPasswordOp(userID, newPassword, mustChange, nil)
}

// setPasswordOp 同 setPassword；op 非 nil 時（管理端經帳號身分操作關卡）在寫入交易內裁決，
// 目標為系統安全管理員時同交易寫服務審計與系統告警事件。
func (s *UserService) setPasswordOp(userID uint, newPassword string, mustChange bool, op *Operator) error {
	var user model.User
	if err := s.db.First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		log.Printf("[UserService] setPassword: Query user error: %v", err)
		return fmt.Errorf("查詢使用者失敗: %w", err)
	}

	// 外部身分帳號的密碼真身在身分提供者端；本地設定只會製造「改了卻沒生效」的假象，
	// 更嚴重的是 OIDC 帳號一旦有可用本地密碼，即取得繞過 IdP（連同其 MFA、條件式存取、
	// provider 停用治理）的永久後門，必須明確拒絕
	if user.Kind == model.KindAgent {
		return ErrAgentHumanOnly
	}

	if user.IsExternal() {
		return ErrExternalUserPassword
	}

	// 新密碼須異於目前密碼：獨立於歷史政策，history_count=0 時仍成立——
	// 否則 must_change 用戶可「改」成相同值卻清掉強制改密旗標，8.3.5 形同虛設
	if crypto.DefaultPasswordVerifier().Verify(user.Password, []byte(newPassword)) == nil {
		return &policy.PasswordPolicyViolation{
			Reason:  policy.ErrPasswordReused,
			Message: "新密碼不可與目前密碼相同",
			Code:    apierror.CodePasswordSameAsCurrent,
		}
	}

	// 密碼政策驗證（單一 validator，含歷史重用比對）
	if err := s.ValidateNewPassword(userID, newPassword); err != nil {
		return err
	}

	hashedPassword, err := crypto.DefaultPasswordHasher().Hash([]byte(newPassword))
	if err != nil {
		log.Printf("[UserService] setPassword: Hash password error: %v", err)
		return fmt.Errorf("密碼加密失敗: %w", err)
	}

	// 寫入與世代推進同交易同鎖：改密 SHALL 推進 credential_epoch——
	// **access token 是 stateless 的**，撤 refresh 對它毫無作用，不推進世代則
	// 「密碼可能已洩漏所以改掉」之後，竊得舊 access 者仍可用滿一整個 TTL，
	// 且未兌換的 connect grant／MFA pending 一併存活。
	// 改密者本人不會被自己的推進鎖在門外：換發路徑以**現查**世代簽新會話
	now := time.Now()
	err = WithUserCredentialLock(s.db, userID, func(tx *gorm.DB) error {
		record := func() error { return nil }
		if op != nil {
			var gerr error
			record, gerr = accountOpsOrDefault(s.acctOps).gateAndRecord(tx, *op, userID, AccountOpPasswordChange)
			if gerr != nil {
				return gerr
			}
		}
		// 密碼由空變非空會改變「可本地登入」投影（本地帳號密碼空白的漂移列），
		// 此路徑不推進權限版本；Begin／Settle 讓事件鏈涵蓋
		if err := authz.BeginPermissionChange(tx); err != nil {
			return err
		}
		if err := tx.Model(&model.User{}).Where("id = ?", userID).Updates(map[string]interface{}{
			"password":             string(hashedPassword),
			"password_changed_at":  now,
			"must_change_password": mustChange,
		}).Error; err != nil {
			return fmt.Errorf("更新密碼失敗: %w", err)
		}
		if err := s.recordPasswordHistory(tx, userID, string(hashedPassword)); err != nil {
			return err
		}
		if err := authz.SettlePermissionChange(tx); err != nil {
			return err
		}
		if err := BumpCredentialEpoch(tx, userID, "password_changed"); err != nil {
			return err
		}
		return record()
	})
	if err != nil {
		log.Printf("[UserService] setPassword: Transaction error: %v", err)
		return err
	}

	if s.agentTokens != nil {
		s.agentTokens.finishSuspendedOwner(userID)
	}
	// 改密撤銷全部會話（spec：自助或 admin 重設皆同）——密碼可能因洩漏而改，
	// 各裝置既存會話須重新驗證。強制改密流程隨後由 handler 換發新會話，順序不受影響。
	//
	// **刻意不呼叫 revokeUserAccess**：spec 對改密只要求推進世代，未列入收線；
	// 改密是使用者自己的例行操作，連帶砍掉其正在進行的維運 shell 與監看不是該條款的
	// 意圖（停用／刪除／解綁才是「此人不該再有存取」的語義）
	if n, err := RevokeAllRefreshTokens(s.db, userID, model.RefreshRevokePasswordChange); err != nil {
		log.Printf("[UserService] setPassword: 改密撤銷 refresh 憑證失敗 (UserID=%d): %v", userID, err)
	} else if n > 0 {
		log.Printf("[UserService] setPassword: 已撤銷 %d 個 refresh 憑證 (UserID=%d)", n, userID)
	}

	log.Printf("[UserService] setPassword: Password changed successfully, UserID: %d", userID)
	return nil
}

// Unlock 管理員手動解鎖帳號（8.3.4）：清零計數與鎖定時間（呼叫端負責權限與審計）
func (s *UserService) Unlock(userID uint) error {
	var user model.User
	if err := s.db.First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		return fmt.Errorf("查詢使用者失敗: %w", err)
	}

	if err := s.db.Model(&model.User{}).Where("id = ?", userID).Updates(map[string]interface{}{
		"failed_login_attempts": 0,
		"locked_until":          nil,
	}).Error; err != nil {
		return fmt.Errorf("解鎖帳號失敗: %w", err)
	}

	log.Printf("[UserService] Unlock: Account unlocked, UserID: %d", userID)
	return nil
}

// guardOwnerTransfer 擁有者轉移的防自我授權：鎖 agent 使用者列後交 port 判定。
// port 未注入即拒（fail-close）。
func (s *UserService) guardOwnerTransfer(tx *gorm.DB, agentID, newOwnerID uint) error {
	if s.ownerTransferGuard == nil {
		return ErrOwnerTransferGuardMissing
	}
	// 鎖序守衛探針（測試期；生產恆為 nil）：取帳號列鎖之前
	if probe := authz.LockOrderProbeHook(); probe != nil {
		probe(tx, authz.LockLayerUserRow, agentID)
	}
	q := tx.Model(&model.User{})
	if tx.Dialector.Name() == "postgres" {
		q = q.Clauses(clause.Locking{Strength: "NO KEY UPDATE"})
	}
	var lockedID uint
	if err := q.Where("id = ?", agentID).Limit(1).Pluck("id", &lockedID).Error; err != nil {
		return fmt.Errorf("鎖定 agent 帳號失敗: %w", err)
	}
	return s.ownerTransferGuard.CheckOwnerTransfer(tx, agentID, newOwnerID)
}

// rescopedUserRoles 保留的手動角色中，請求帶的節點範圍與現況不同者（新增的角色不算，它本身已是角色集的變更）。
func rescopedUserRoles(target []model.Role, old []uint, before map[uint][]uint, req map[string]RoleNodesValue) []uint {
	var out []uint
	for _, r := range target {
		if !containsID(old, r.ID) {
			continue
		}
		v, has := req[r.Name]
		if !has {
			continue
		}
		cur := before[r.ID]
		wantNodes := !v.Global
		if wantNodes != (len(cur) > 0) || (wantNodes && !authz.SameNodeSet(v.NodeIDs, cur)) {
			out = append(out, r.ID)
		}
	}
	return out
}
