package identity

import (
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 改變帳號第二因子的寫入。
//
// 不變式：凡改變帳號第二因子集合的操作（passkey 的登錄完成與刪除、驗證器 App 的啟用、停用與重設、
// 管理端清除、補綁驗證器 App 的完成）一律在使用者級憑證鎖內、同一筆交易裡「重讀前提、判定、寫入」，
// 兩個同時送出的操作不會各自讀到較早的狀態而一起成立。鎖內只用傳入的交易查詢，不碰預設連線。
//
// 管理端清除涵蓋驗證器 App 的密鑰與啟用狀態、全部 passkey、未用完的挑戰值：進行到一半的登錄
// 不能在清除之後把 passkey 加回來。

// ErrPasskeysBlockTOTPRemoval 帳號須保留驗證器 App 且有 passkey：停用或重設驗證器 App 前須先刪除 passkey
var ErrPasskeysBlockTOTPRemoval = errors.New("請先刪除 passkey，再停用或重設驗證器 App")

// SecondFactorClearResult 管理端清除的結果。
type SecondFactorClearResult struct {
	// PasskeysRemoved 實際移除的 passkey 數量
	PasskeysRemoved int64
	// TOTPCleared 是否清除了驗證器 App（已啟用或留有未啟用的密鑰）
	TOTPCleared bool
	// TargetUsername 目標帳號的使用者名稱（審計列用；由管理端停用的入口在交易內讀出後填入）
	TargetUsername string
}

// clearAllSecondFactorsTx 於既有交易內清除帳號全部第二因子與未用完的挑戰值。呼叫端須已持使用者級鎖。
func clearAllSecondFactorsTx(tx *gorm.DB, user *model.User) (SecondFactorClearResult, error) {
	var out SecondFactorClearResult
	out.TOTPCleared = user.TOTPEnabled || user.TOTPSecretEnc != ""
	if err := tx.Model(&model.User{}).Where("id = ?", user.ID).
		Updates(map[string]interface{}{"totp_secret_enc": "", "totp_enabled": false}).Error; err != nil {
		return out, fmt.Errorf("清除驗證器 App 失敗: %w", err)
	}
	res := tx.Where("user_id = ?", user.ID).Delete(&model.WebAuthnCredential{})
	if res.Error != nil {
		return out, fmt.Errorf("清除 passkey 失敗: %w", res.Error)
	}
	out.PasskeysRemoved = res.RowsAffected
	if _, err := DeleteUserChallenges(tx, user.ID); err != nil {
		return out, err
	}
	return out, nil
}

// deletePasskeyDataForDeletedUserTx 刪除帳號時於同一交易刪除該帳號的 passkey 與未用完的挑戰值。
// 呼叫端須已持使用者級鎖（與登錄、改名、刪除 passkey 逐一執行）。
func deletePasskeyDataForDeletedUserTx(tx *gorm.DB, userID uint) error {
	if err := tx.Where("user_id = ?", userID).Delete(&model.WebAuthnCredential{}).Error; err != nil {
		return fmt.Errorf("刪除帳號的 passkey 失敗: %w", err)
	}
	if _, err := DeleteUserChallenges(tx, userID); err != nil {
		return err
	}
	return nil
}

// loadUserTx 於交易內重新載入帳號（不含角色）；agent 一律拒絕。
func loadUserTx(tx *gorm.DB, userID uint) (*model.User, error) {
	var user model.User
	if err := tx.First(&user, userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	if user.Kind == model.KindAgent {
		return nil, ErrAgentHumanOnly
	}
	return &user, nil
}

// requireTOTPRemovableTx 停用或重設驗證器 App 前的鎖內重查：須保留驗證器 App 而有 passkey 時拒絕。
func (s *AuthService) requireTOTPRemovableTx(tx *gorm.DB, userID uint) error {
	n, err := CountPasskeys(tx, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	constrained, err := s.accountRequiresTOTP(tx, userID)
	if err != nil {
		return err
	}
	if constrained {
		return ErrPasskeysBlockTOTPRemoval
	}
	return nil
}

// preWrite 鎖內判定通過、寫入之前的測試同步點（生產路徑為 nil）。
func preWrite() {
	if h := userCredentialPreWriteHook; h != nil {
		h()
	}
}
