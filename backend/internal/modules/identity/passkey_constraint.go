package identity

import (
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz"
)

// 「須保留驗證器 App 的帳號」的判定。
//
// 能替他人停用多因素驗證的帳號（有效權限含帳號管理）不得停在「有 passkey 而未啟用驗證器 App」。
// 判定以帳號編號當下解析有效權限（不讀憑證內的角色），權限來自直接指派、群組或外部群組映射皆算；
// 解析失敗時呼叫端一律拒絕。
//
// 執行點：登錄 passkey、自助停用驗證器 App、重設密鑰、登入時補綁、強制註冊只列驗證器 App。
// 不論多因素驗證強制政策的設定都適用。

// TOTPRequirementResolver 判定帳號是否須保留驗證器 App。
type TOTPRequirementResolver interface {
	// RequiresTOTP 帳號是否受約束；db 可為交易（鎖內重查時傳入同一筆交易）。
	// err 非 nil 時呼叫端必須拒絕，不得當成不受約束
	RequiresTOTP(db *gorm.DB, userID uint) (bool, error)
}

// AuthzTOTPRequirement 以授權模組解析有效權限的判定（組裝根注入的實作）。
type AuthzTOTPRequirement struct{}

// RequiresTOTP 有效權限含帳號管理即受約束。帳號不存在或解析失敗回錯誤。
func (AuthzTOTPRequirement) RequiresTOTP(db *gorm.DB, userID uint) (bool, error) {
	if db == nil || userID == 0 {
		return false, fmt.Errorf("無法判定帳號是否須保留驗證器 App")
	}
	var user model.User
	if err := db.Select("id", "kind").First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, ErrUserNotFound
		}
		return false, fmt.Errorf("讀取帳號失敗: %w", err)
	}
	if user.Kind == model.KindAgent {
		return false, ErrAgentHumanOnly
	}
	p, err := authz.ResolveUserOn(db, userID, authz.TokenFacts{SubjectKind: user.Kind})
	if err != nil {
		return false, fmt.Errorf("解析有效權限失敗: %w", err)
	}
	return p.Has(authz.PermUserManage), nil
}

// SetTOTPRequirementResolver 注入判定（組裝根呼叫）。未注入時一律視為不受約束。
func (s *AuthService) SetTOTPRequirementResolver(r TOTPRequirementResolver) {
	s.totpRequirement = r
}

// accountRequiresTOTP 帳號是否須保留驗證器 App。未注入判定時回 false。db 為 nil 時用預設連線。
func (s *AuthService) accountRequiresTOTP(db *gorm.DB, userID uint) (bool, error) {
	if s.totpRequirement == nil {
		return false, nil
	}
	if db == nil {
		db = database.DB
	}
	return s.totpRequirement.RequiresTOTP(db, userID)
}
