package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/go-webauthn/webauthn/webauthn"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// passkey 挑戰值服務。
//
// 不變式：
//   - 用途分開：取用時用途必須相符。
//   - 流程綁定：發出時記下發起請求所持憑證（待驗證憑證、註冊專用憑證或正式會話的憑證）的雜湊，
//     取用時必須出示同一枚憑證。同一帳號的另一次流程拿不到、也消耗不了這個挑戰值。
//   - 替換：同一帳號、同一枚憑證、同一用途至多一列，新的取代舊的（資料庫唯一索引加上覆寫寫入）；
//     不同流程互不影響。
//   - 上限：每個帳號未用完的挑戰值至多 webauthnChallengesPerUser 筆，超過時淘汰最舊的。
//   - 取用：先以挑戰值雜湊找到該列並比對帳號、用途、流程綁定與到期時間；全部相符才以
//     「同一組條件、影響列數為 1」刪除。比對不符不刪任何列（不能作廢別人的挑戰值）。
//     取用發生在驗簽章之前：驗證失敗也不能用同一個挑戰值再試。
//   - 存活 5 分鐘；過期列由清除函式刪除（取用時另行檢查到期，不依賴清除的時點）；
//     服務每次啟動時清空整張表（升級前與備份中的挑戰值不能在之後使用）。
//
// 挑戰值原文不入庫：只存 SHA-256；函式庫的驗證狀態保存時去掉挑戰值，取用時以出示的值補回。

// webauthnChallengeTTL 挑戰值存活時間。
const webauthnChallengeTTL = passkeyCeremonyTimeout

// webauthnChallengesPerUser 每個帳號未用完的挑戰值上限（多個分頁各自登入仍足夠）。
const webauthnChallengesPerUser = 20

var (
	// ErrChallengeUnavailable 挑戰值不存在、已被取用或已過期：沒有發生猜測，
	// 呼叫端不計入鎖定計數，回應讓使用者重新開始。
	ErrChallengeUnavailable = errors.New("挑戰值不存在、已被取用或已過期")
	// ErrChallengeMismatch 挑戰值存在但帳號、用途或流程不符：不使任何驗證成立，也不作廢該列。
	ErrChallengeMismatch = errors.New("挑戰值與本次流程不符")
)

// ChallengeFlowBinding 發起憑證的雜湊（流程綁定值）。明文憑證不入庫、不進日誌。
func ChallengeFlowBinding(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func challengeHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// IssueChallengeParams 發出挑戰值的參數。
type IssueChallengeParams struct {
	UserID uint
	// Purpose 用途（model.WebAuthnPurpose*）
	Purpose string
	// FlowToken 發起請求所持的憑證原文（只用來算雜湊）
	FlowToken string
	// Session 函式庫產生的驗證狀態（含挑戰值）
	Session *webauthn.SessionData
	// RPID 發出當下的網域
	RPID string
	// TargetCredentialID 只用於「為了刪除某一把」的確認
	TargetCredentialID *uint
	// Confirmed 只用於自助登錄：發出時帳號已有第二因子且經過確認。未經確認發出的登錄挑戰值，
	// 完成時若帳號已有第二因子一律拒絕
	Confirmed bool
	// ConfirmedWith 只用於自助登錄：發出前以何種方式確認（PasskeyConfirmedWith*），完成時寫進審計
	ConfirmedWith string
}

// storedChallengeSession 保存的驗證狀態：函式庫的狀態加上本系統的附註（不含挑戰值原文）。
type storedChallengeSession struct {
	webauthn.SessionData
	Confirmed     bool   `json:"x_confirmed,omitempty"`
	ConfirmedWith string `json:"x_confirmed_with,omitempty"`
}

// IssueChallenge 保存挑戰值（取代同一帳號、同一憑證、同一用途的舊列），並維持每帳號上限。
// db 可為交易；未在交易內呼叫時自行開交易。now 為發出時刻。
func IssueChallenge(db *gorm.DB, p IssueChallengeParams, now time.Time) error {
	if p.UserID == 0 || p.FlowToken == "" || p.Session == nil || p.Session.Challenge == "" || p.RPID == "" {
		return fmt.Errorf("挑戰值參數不完整")
	}
	if !model.IsWebAuthnPurpose(p.Purpose) {
		return fmt.Errorf("不認得的挑戰值用途 %q", p.Purpose)
	}
	if (p.Purpose == model.WebAuthnPurposeConfirmDelete) != (p.TargetCredentialID != nil) {
		return fmt.Errorf("只有刪除確認帶目標 passkey")
	}
	stored := storedChallengeSession{SessionData: *p.Session, Confirmed: p.Confirmed, ConfirmedWith: p.ConfirmedWith}
	stored.Challenge = ""
	data, err := json.Marshal(&stored)
	if err != nil {
		return fmt.Errorf("序列化驗證狀態失敗: %w", err)
	}
	row := model.WebAuthnChallenge{
		ChallengeHash:      challengeHash(p.Session.Challenge),
		UserID:             p.UserID,
		FlowBinding:        ChallengeFlowBinding(p.FlowToken),
		Purpose:            p.Purpose,
		TargetCredentialID: p.TargetCredentialID,
		SessionData:        string(data),
		RPID:               p.RPID,
		ExpiresAt:          now.Add(webauthnChallengeTTL),
		CreatedAt:          now,
	}
	return db.Transaction(func(tx *gorm.DB) error {
		// 該帳號的過期列順手清掉（只動自己的帳號）
		if err := tx.Where("user_id = ? AND expires_at <= ?", p.UserID, now).
			Delete(&model.WebAuthnChallenge{}).Error; err != nil {
			return fmt.Errorf("清除帳號的過期挑戰值失敗: %w", err)
		}
		if err := tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "user_id"}, {Name: "flow_binding"}, {Name: "purpose"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"challenge_hash", "target_credential_id", "session_data", "rp_id", "expires_at", "created_at",
			}),
		}).Create(&row).Error; err != nil {
			return fmt.Errorf("保存挑戰值失敗: %w", err)
		}
		return enforceChallengeCap(tx, p.UserID)
	})
}

// enforceChallengeCap 帳號未用完的挑戰值超過上限時淘汰最舊的。
func enforceChallengeCap(tx *gorm.DB, userID uint) error {
	var ids []uint
	if err := tx.Model(&model.WebAuthnChallenge{}).Where("user_id = ?", userID).
		Order("created_at DESC, id DESC").Offset(webauthnChallengesPerUser).Pluck("id", &ids).Error; err != nil {
		return fmt.Errorf("讀取帳號的挑戰值失敗: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	if err := tx.Where("user_id = ? AND id IN ?", userID, ids).Delete(&model.WebAuthnChallenge{}).Error; err != nil {
		return fmt.Errorf("淘汰超過上限的挑戰值失敗: %w", err)
	}
	return nil
}

// ConsumeChallengeParams 取用挑戰值的參數。
type ConsumeChallengeParams struct {
	UserID    uint
	Purpose   string
	FlowToken string
	// RawChallenge 驗證器回應裡的挑戰值（clientDataJSON 的 challenge，base64url 字串）
	RawChallenge string
}

// ConsumedChallenge 取用成功的挑戰值。
type ConsumedChallenge struct {
	// Session 補回挑戰值原文的驗證狀態，交給函式庫驗證
	Session            webauthn.SessionData
	RPID               string
	TargetCredentialID *uint
	// Confirmed 發出時是否經過確認（見 IssueChallengeParams.Confirmed）
	Confirmed bool
	// ConfirmedWith 發出前的確認方式（見 IssueChallengeParams.ConfirmedWith）
	ConfirmedWith string
}

// ConsumeChallenge 取用挑戰值（只能一次）。db 可為交易：在交易內呼叫時，刪除隨交易提交才生效，
// 呼叫端驗簽章失敗時仍應提交取用（挑戰值作廢），只是不寫入其他資料。now 為取用時刻。
func ConsumeChallenge(db *gorm.DB, p ConsumeChallengeParams, now time.Time) (*ConsumedChallenge, error) {
	if p.RawChallenge == "" || p.FlowToken == "" || p.UserID == 0 {
		return nil, ErrChallengeUnavailable
	}
	hash := challengeHash(p.RawChallenge)
	var row model.WebAuthnChallenge
	err := db.Where("challenge_hash = ?", hash).Limit(1).Find(&row).Error
	if err != nil {
		return nil, fmt.Errorf("讀取挑戰值失敗: %w", err)
	}
	if row.ID == 0 {
		return nil, ErrChallengeUnavailable
	}
	flow := ChallengeFlowBinding(p.FlowToken)
	if row.UserID != p.UserID || row.Purpose != p.Purpose ||
		subtle.ConstantTimeCompare([]byte(row.FlowBinding), []byte(flow)) != 1 {
		return nil, ErrChallengeMismatch
	}
	if !now.Before(row.ExpiresAt) {
		return nil, ErrChallengeUnavailable
	}
	res := db.Where("id = ? AND challenge_hash = ? AND user_id = ? AND purpose = ? AND flow_binding = ? AND expires_at > ?",
		row.ID, hash, p.UserID, p.Purpose, flow, now).Delete(&model.WebAuthnChallenge{})
	if res.Error != nil {
		return nil, fmt.Errorf("取用挑戰值失敗: %w", res.Error)
	}
	if res.RowsAffected != 1 {
		// 同時有另一個請求先取用了
		return nil, ErrChallengeUnavailable
	}
	var sd storedChallengeSession
	if err := json.Unmarshal([]byte(row.SessionData), &sd); err != nil {
		return nil, fmt.Errorf("還原驗證狀態失敗: %w", err)
	}
	sd.Challenge = p.RawChallenge
	return &ConsumedChallenge{Session: sd.SessionData, RPID: row.RPID, TargetCredentialID: row.TargetCredentialID,
		Confirmed: sd.Confirmed, ConfirmedWith: sd.ConfirmedWith}, nil
}

// DeleteUserChallenges 作廢帳號全部未用完的挑戰值（管理端停用多因素驗證時於同一交易呼叫）。
func DeleteUserChallenges(db *gorm.DB, userID uint) (int64, error) {
	res := db.Where("user_id = ?", userID).Delete(&model.WebAuthnChallenge{})
	if res.Error != nil {
		return 0, fmt.Errorf("作廢帳號的挑戰值失敗（user=%d）: %w", userID, res.Error)
	}
	return res.RowsAffected, nil
}

// CleanupExpiredChallenges 刪除全部過期的挑戰值（排程呼叫；取用時另行檢查到期）。
func CleanupExpiredChallenges(db *gorm.DB, now time.Time) {
	if err := db.Where("expires_at <= ?", now).Delete(&model.WebAuthnChallenge{}).Error; err != nil {
		log.Printf("[Passkey] 清除過期挑戰值失敗: %v", err)
	}
}

// ClearAllChallenges 清空挑戰值表（服務啟動時呼叫）。失敗時回錯誤，由組裝根決定是否中止啟動。
func ClearAllChallenges(db *gorm.DB) error {
	if err := db.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&model.WebAuthnChallenge{}).Error; err != nil {
		return fmt.Errorf("啟動時清空挑戰值失敗: %w", err)
	}
	return nil
}
