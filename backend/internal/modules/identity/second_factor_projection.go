package identity

import (
	"fmt"
	"log"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 使用者清單與帳號詳情的第二因子標示。
//
// passkey_count：帳號登錄的 passkey 數量（不論目前網域是否可用）。
// passkeys：只在單筆讀取，逐把的名稱、加入與最後使用時間、目前是否可用（與本人清單同一型別與判定）。
// totp_required_missing：帳號具帳號管理權限、有 passkey、未啟用驗證器 App。授予權限不因對象只有 passkey
// 而被拒，這個標示讓管理者看得到「下次登入前只有 passkey 的管理者」；帳號啟用驗證器 App、失去權限或
// 不再有 passkey 後，標示隨即不再出現（每次讀取即時判定，不另存狀態）。

// passkeyCountsOf 一次查出多個帳號的 passkey 數量。
func passkeyCountsOf(db *gorm.DB, ids []uint) (map[uint]int64, error) {
	out := make(map[uint]int64, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct {
		UserID uint
		N      int64
	}
	if err := db.Model(&model.WebAuthnCredential{}).Select("user_id, COUNT(*) AS n").
		Where("user_id IN ?", ids).Group("user_id").Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("讀取 passkey 數量失敗: %w", err)
	}
	for _, r := range rows {
		out[r.UserID] = r.N
	}
	return out, nil
}

// markSecondFactor 依 passkey 數量與當下解析的有效權限填入兩個標示。
func markSecondFactor(db *gorm.DB, users []*model.User) error {
	ids := make([]uint, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.ID)
	}
	counts, err := passkeyCountsOf(db, ids)
	if err != nil {
		return err
	}
	resolver := AuthzTOTPRequirement{}
	for _, u := range users {
		n := counts[u.ID]
		missing := false
		if n > 0 && !u.TOTPEnabled && u.Kind != model.KindAgent {
			constrained, err := resolver.RequiresTOTP(db, u.ID)
			if err != nil {
				return err
			}
			missing = constrained
		}
		u.PasskeyCount = &n
		u.TOTPRequiredMissing = &missing
	}
	return nil
}

// fillSecondFactorFlags 為當頁使用者填入第二因子標示。查詢失敗只記錄不中斷，欄位維持 nil（標示是輔助資訊）。
func (s *UserService) fillSecondFactorFlags(users []model.User) {
	ptrs := make([]*model.User, 0, len(users))
	for i := range users {
		ptrs = append(ptrs, &users[i])
	}
	if err := markSecondFactor(s.db, ptrs); err != nil {
		log.Printf("[UserService] fillSecondFactorFlags: %v", err)
		for _, u := range ptrs {
			u.PasskeyCount, u.TOTPRequiredMissing = nil, nil
		}
	}
}

// MarkSecondFactor 單筆讀取路徑填入同一組標示（與列表同一個判定），另填逐把 passkey 清單。
// 任一查詢失敗回錯誤（由呼叫端以內部錯誤回應，與 passkey_count 同一個處理）。
func (s *UserService) MarkSecondFactor(user *model.User) error {
	if user == nil {
		return nil
	}
	if err := markSecondFactor(s.db, []*model.User{user}); err != nil {
		return err
	}
	creds, err := ListPasskeys(s.db, user.ID)
	if err != nil {
		return err
	}
	views := s.passkeyRelyingParty().ProjectPasskeys(creds)
	user.Passkeys = &views
	return nil
}

// SetPasskeyRelyingParty 注入目前 passkey 設定的讀取來源（組裝根傳入認證服務的同名方法，
// 讓帳號詳情的「目前是否可用」與本人清單同一個判定）。
func (s *UserService) SetPasskeyRelyingParty(f func() PasskeyRelyingParty) { s.passkeyRP = f }

// passkeyRelyingParty 目前的 passkey 設定；未注入時視為功能不可用（每一把都標示目前無法使用）。
func (s *UserService) passkeyRelyingParty() PasskeyRelyingParty {
	if s.passkeyRP == nil {
		return DerivePasskeyRelyingParty("")
	}
	return s.passkeyRP()
}
