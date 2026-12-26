package identity

import (
	"fmt"
	"time"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/sourceip"
	"gorm.io/gorm"
)

// API token 認證失敗的稽核側原因碼。對外一律回同一個未認證錯誤碼，這些值只進稽核。
const (
	APITokenReasonStoreUnavailable   = "api_token_store_unavailable"
	APITokenReasonNotFound           = "api_token_not_found"
	APITokenReasonRevoked            = "api_token_revoked"
	APITokenReasonExpired            = "api_token_expired"
	APITokenReasonRestoreInvalidated = "api_token_restore_invalidated"
	APITokenReasonAccountDeleted     = "api_token_account_deleted"
	APITokenReasonAccountNotHuman    = "api_token_account_not_human"
	APITokenReasonAccountDisabled    = "api_token_account_disabled"
	APITokenReasonRolesUnreadable    = "api_token_roles_unreadable"
)

// apiTokenLastUsedInterval 最近使用時間的更新間隔：同一來源在間隔內的重複請求不再寫入。
const apiTokenLastUsedInterval = time.Minute

// APITokenIdentity 通過認證的 API token 與其所屬帳號（不含明文或雜湊）。
type APITokenIdentity struct {
	TokenID   uint
	TokenName string
	UserID    uint
	Username  string
	Email     string
	// CredentialEpoch 所屬帳號當下的憑證世代（與其他欄位同一次查詢讀出）；只用於下游的認證脈絡，
	// 驗證本身不比對世代：改密等推進世代的事件不影響 token。
	CredentialEpoch int
	// GrantedRoles 建立時授權的角色與層級（層級已正規化：不認得的值為唯讀）；可能為空集合（角色列遺失時），
	// 呼叫端仍須以非 nil 的限定傳入解析器。
	GrantedRoles []APITokenGrantedRole
}

// APITokenGrantedRole 一個授權角色與其層級（model.APITokenLevel*）。
type APITokenGrantedRole struct {
	RoleID uint
	Level  string
}

// RoleIDsCounted 這次請求計入的授權角色：countAll 為真（路由性質恰為讀）時為全部授權角色，
// 否則只含層級為讀寫者。回傳值永不為 nil，呼叫端據此建立非 nil 的限定。
func (id *APITokenIdentity) RoleIDsCounted(countAll bool) []uint {
	out := []uint{}
	for _, r := range id.GrantedRoles {
		if countAll || model.NormalizeAPITokenLevel(r.Level) == model.APITokenLevelReadWrite {
			out = append(out, r.RoleID)
		}
	}
	return out
}

// HasReadWriteRole 是否至少有一個層級為讀寫的授權角色（不論該角色目前是否在所屬帳號上生效）。
func (id *APITokenIdentity) HasReadWriteRole() bool {
	for _, r := range id.GrantedRoles {
		if model.NormalizeAPITokenLevel(r.Level) == model.APITokenLevelReadWrite {
			return true
		}
	}
	return false
}

// apiTokenAuthRow 一次查詢讀出 token 與所屬帳號的授權事實。帳號以未過濾軟刪除的方式聯結，
// 才能把「帳號已刪除」與「token 不存在」分成不同的稽核原因。
type apiTokenAuthRow struct {
	model.APIToken `gorm:"embedded"`
	OwnerKind      string     `gorm:"column:owner_kind"`
	OwnerActive    bool       `gorm:"column:owner_active"`
	OwnerDeletedAt *time.Time `gorm:"column:owner_deleted_at"`
	OwnerUsername  string     `gorm:"column:owner_username"`
	OwnerEmail     *string    `gorm:"column:owner_email"`
	OwnerCIDRs     string     `gorm:"column:owner_cidrs"`
	OwnerEpoch     int        `gorm:"column:owner_epoch"`
}

// apiTokenAuthSelect 讀出一把 token 與所屬帳號的授權事實。請求以雜湊查、背景工作以識別查，欄位與聯結同一份。
func apiTokenAuthSelect(db *gorm.DB) *gorm.DB {
	return db.Table("api_tokens AS t").
		Select("t.*, u.kind AS owner_kind, u.active AS owner_active, u.deleted_at AS owner_deleted_at, u.username AS owner_username, u.email AS owner_email, u.allowed_cidrs AS owner_cidrs, u.credential_epoch AS owner_epoch").
		Joins("JOIN users u ON u.id = t.user_id")
}

// apiTokenInvalidReason 一把存在的 token 不能再使用的原因；空字串表示有效。請求的認證與背景工作的重驗共用這一份
// 條件，都不看來源位址。還原世代讀不出來時回 err，其餘條件都已在 row 上。
//
// 檢查順序：未撤銷、未到期、還原世代相同；帳號未刪除、為人類、啟用中。
func apiTokenInvalidReason(src RestoreGenerationSource, db *gorm.DB, row *apiTokenAuthRow, now time.Time) (string, error) {
	if row.RevokedAt != nil {
		return APITokenReasonRevoked, nil
	}
	if row.ExpiresAt != nil && !row.ExpiresAt.After(now) {
		return APITokenReasonExpired, nil
	}
	gen, err := currentRestoreGeneration(src, db)
	if err != nil {
		return "", fmt.Errorf("讀取還原世代失敗: %w", err)
	}
	switch {
	case src != nil && gen != row.RestoreGeneration:
		return APITokenReasonRestoreInvalidated, nil
	case row.OwnerDeletedAt != nil:
		return APITokenReasonAccountDeleted, nil
	case row.OwnerKind != model.KindHuman:
		return APITokenReasonAccountNotHuman, nil
	case !row.OwnerActive:
		return APITokenReasonAccountDisabled, nil
	}
	return "", nil
}

// apiTokenGrantedRoles 讀出 token 當下的授權角色與層級。
func apiTokenGrantedRoles(db *gorm.DB, tokenID uint) ([]APITokenGrantedRole, error) {
	var links []model.APITokenRole
	if err := db.Where("api_token_id = ?", tokenID).Order("role_id").Find(&links).Error; err != nil {
		return nil, fmt.Errorf("讀取 API token 授權角色失敗: %w", err)
	}
	granted := make([]APITokenGrantedRole, 0, len(links))
	for _, l := range links {
		granted = append(granted, APITokenGrantedRole{RoleID: l.RoleID, Level: model.NormalizeAPITokenLevel(l.Level)})
	}
	return granted, nil
}

func (row *apiTokenAuthRow) identity(granted []APITokenGrantedRole) *APITokenIdentity {
	email := ""
	if row.OwnerEmail != nil {
		email = *row.OwnerEmail
	}
	return &APITokenIdentity{TokenID: row.ID, TokenName: row.Name, UserID: row.UserID, Username: row.OwnerUsername,
		Email: email, CredentialEpoch: row.OwnerEpoch, GrantedRoles: granted}
}

// ValidateAPIToken 每次請求現查 token、所屬帳號與來源位址，不快取。
//
// 檢查順序：token 存在，apiTokenInvalidReason 的各項，授權角色讀得出來，最後才是來源在帳號的允許網段內。
// 任一不符時 id 為 nil 並回原因碼。只有來源不符、其餘各項都已通過時，另以 sourceBlocked 帶回這把 token 的身分，
// 供呼叫端回可分辨的回應並留下是哪一把；請求仍是被拒絕的，它不得當成通過認證的身分使用。
//
// 帳號鎖定、被要求改密、被要求註冊兩步驟驗證、工作階段被撤銷、改為僅外部登入都不在檢查之列：那些只約束互動式登入。
//
// 最近使用時間與來源是遙測：在全部檢查通過後以條件式更新寫入，不在任何鎖內，寫入失敗不影響結果。
func (s *AuthService) ValidateAPIToken(plaintext, ip string) (id *APITokenIdentity, reason string, sourceBlocked *APITokenIdentity) {
	db := s.epochDB()
	if db == nil {
		return nil, APITokenReasonStoreUnavailable, nil
	}
	var row apiTokenAuthRow
	// 以雜湊查詢：這條語句的 SQL 紀錄（含查無資料）不帶參數值
	if err := apiTokenAuthSelect(database.WithheldSQLParams(db)).
		Where("t.token_hash = ?", apiTokenDigest(plaintext)).Take(&row).Error; err != nil {
		return nil, APITokenReasonNotFound, nil
	}
	now := time.Now()
	reason, err := apiTokenInvalidReason(s.restoreGen, db, &row, now)
	if err != nil {
		// 還原世代讀不出來：無法證明這把 token 仍有效，不接受
		return nil, APITokenReasonRestoreInvalidated, nil
	}
	if reason != "" {
		return nil, reason, nil
	}
	granted, err := apiTokenGrantedRoles(db, row.ID)
	if err != nil {
		return nil, APITokenReasonRolesUnreadable, nil
	}
	found := row.identity(granted)
	if verdict := sourceip.Evaluate(row.OwnerCIDRs, nil, ip); !verdict.Allowed {
		if verdict.Reason != sourceip.ReasonSourceNotAllowed {
			// 允許清單讀不出來，不屬於「只有來源不符」
			return nil, verdict.Reason, nil
		}
		return nil, verdict.Reason, found
	}
	touchAPITokenLastUsed(db, row.ID, row.LastUsedAt, row.LastUsedIP, ip, now)
	return found, "", nil
}

// APITokenRecheck 背景工作重驗一把 token 的結果。
type APITokenRecheck struct {
	// InvalidReason 不能再使用的原因（APITokenReason*）；空字串表示仍有效
	InvalidReason string
	// Identity token 當下的身分與授權角色，失效時照樣帶回。token 紀錄不存在時為 nil
	Identity *APITokenIdentity
}

// CheckAPITokenByID 以識別重驗一把 token，供請求結束之後才執行的背景工作使用。條件與請求時相同，只略過來源位址
// （請求已結束，沒有來源可驗），也不更新最近使用時間。
//
// 讀不到與失效分開：資料庫或還原世代讀取失敗時回 err，不回原因碼。紀錄不存在不是讀取失敗，回 APITokenReasonNotFound。
func CheckAPITokenByID(db *gorm.DB, src RestoreGenerationSource, tokenID uint) (APITokenRecheck, error) {
	var rows []apiTokenAuthRow
	if err := apiTokenAuthSelect(db).Where("t.id = ?", tokenID).Limit(1).Find(&rows).Error; err != nil {
		return APITokenRecheck{}, fmt.Errorf("讀取 API token 失敗: %w", err)
	}
	if len(rows) == 0 {
		return APITokenRecheck{InvalidReason: APITokenReasonNotFound}, nil
	}
	reason, err := apiTokenInvalidReason(src, db, &rows[0], time.Now())
	if err != nil {
		return APITokenRecheck{}, err
	}
	granted, err := apiTokenGrantedRoles(db, tokenID)
	if err != nil {
		return APITokenRecheck{}, err
	}
	return APITokenRecheck{InvalidReason: reason, Identity: rows[0].identity(granted)}, nil
}

// touchAPITokenLastUsed 更新最近使用時間與來源。間隔內且來源相同時不寫；條件式更新讓多副本不重複寫。
// 單一陳述、不開交易，錯誤刻意忽略：這是遙測，不得使已通過認證的請求失敗。
func touchAPITokenLastUsed(db *gorm.DB, tokenID uint, lastAt *time.Time, lastIP, ip string, now time.Time) {
	threshold := now.Add(-apiTokenLastUsedInterval)
	if lastAt != nil && !lastAt.Before(threshold) && lastIP == ip {
		return
	}
	_ = db.Session(&gorm.Session{SkipDefaultTransaction: true}).Model(&model.APIToken{}).
		Where("id = ? AND (last_used_at IS NULL OR last_used_at < ? OR last_used_ip <> ?)", tokenID, threshold, ip).
		UpdateColumns(map[string]any{"last_used_at": now, "last_used_ip": ip}).Error
}
