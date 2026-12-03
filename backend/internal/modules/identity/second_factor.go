package identity

import (
	"errors"
	"fmt"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"gorm.io/gorm"
)

// 「帳號有第二因子」的單一判定。
//
// 定義：驗證器 App 已啟用，或至少有一把 passkey。passkey **不論在目前網域是否可用**都算：
// 只算「目前可用」的話，對外網域一改，只綁 passkey 的帳號就會變成只用密碼即可登入。
//
// 不在 users 加彙總欄位：彙總值與明細不一致時的後果是少驗一個因子，每次以 user_id 即時查詢。
//
// 需要第二因子的判斷點（登入時是否發待驗證憑證、強制註冊判定、密碼政策旗標寫入失敗時的拒絕）
// 一律呼叫本檔的函式；回應裡的 totp_enabled、驗證碼驗證、密鑰的條件寫入維持驗證器 App 專屬語義。

// errNilUser 呼叫端傳入空帳號：程式錯誤，一律拒絕而不是當成「沒有第二因子」。
var errNilUser = errors.New("帳號為空，無法判定第二因子")

// CountPasskeys 帳號登錄的 passkey 數量（不論網域）。db 可為交易。
func CountPasskeys(db *gorm.DB, userID uint) (int64, error) {
	var n int64
	if err := db.Model(&model.WebAuthnCredential{}).Where("user_id = ?", userID).Count(&n).Error; err != nil {
		return 0, fmt.Errorf("查詢帳號的 passkey 數量失敗（user=%d）: %w", userID, err)
	}
	return n, nil
}

// HasSecondFactor 帳號是否有第二因子：驗證器 App 已啟用，或至少有一把 passkey（不論是否可用）。
//
// 查詢失敗回錯誤：呼叫端一律以拒絕處理（fail-close），不得當成沒有第二因子。
// user.TOTPEnabled 取呼叫端已載入的值；需要在鎖內重查的呼叫端應先重新載入帳號。
func HasSecondFactor(db *gorm.DB, user *model.User) (bool, error) {
	if user == nil {
		return false, errNilUser
	}
	if user.TOTPEnabled {
		return true, nil
	}
	n, err := CountPasskeys(db, user.ID)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// hasSecondFactor AuthService 的判斷點入口（資料來源與其他登入閘相同，為全域連線）。
func (s *AuthService) hasSecondFactor(user *model.User) (bool, error) {
	return HasSecondFactor(database.DB, user)
}
