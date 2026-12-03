package model

import "time"

// WebAuthnCredential 帳號登錄的一把 passkey（登入第二步的第二因子）。
//
// 一個帳號可有多列。公鑰不是機密（洩漏不能用來登入），故明文保存，不依賴資料金鑰，
// 與封存狀態無關。憑證識別碼全域唯一；帳號刪除時一併刪除（外鍵只在 DDL）。
//
// RPID 是登錄當下的網域：網域改變後，舊網域登錄的列仍算「帳號有第二因子」，
// 但不會出現在驗證選項裡，清單與管理端投影標示為目前無法使用。
type WebAuthnCredential struct {
	ID     uint `gorm:"primarykey" json:"id"`
	UserID uint `gorm:"not null;index:idx_webauthn_credentials_user_id" json:"user_id"`
	// Name 使用者取的名稱：去掉頭尾空白後 1 到 64 個字元；同一帳號內不分大小寫不得重複（由登錄流程在使用者級鎖內判定）
	Name string `gorm:"size:64;not null" json:"name"`
	// CredentialID 驗證器回傳的憑證識別碼（原始位元組）
	CredentialID []byte `gorm:"type:bytea;not null;uniqueIndex:idx_webauthn_credentials_credential_id" json:"-"`
	// PublicKey 憑證公鑰（COSE 編碼）
	PublicKey []byte `gorm:"type:bytea;not null" json:"-"`
	// SignCount 簽章計數器；只在新值較大時寫入
	SignCount int64 `gorm:"not null;default:0" json:"-"`
	// RPID 登錄當下的網域
	RPID string `gorm:"column:rp_id;size:253;not null" json:"rp_id"`
	// Transports 驗證器宣告的傳輸方式，以逗號分隔
	Transports string `gorm:"size:255;not null;default:''" json:"-"`
	// AAGUID 裝置類別識別碼（原始位元組；可為空）
	AAGUID []byte `gorm:"column:aaguid;type:bytea" json:"-"`
	// BackupEligible／BackupState 備份資格與備份狀態旗標
	BackupEligible bool `gorm:"not null;default:false" json:"-"`
	BackupState    bool `gorm:"not null;default:false" json:"-"`
	// UserVerified 最近一次是否做了使用者驗證（PIN 或生物辨識）
	UserVerified bool       `gorm:"not null;default:false" json:"-"`
	CreatedAt    time.Time  `gorm:"not null" json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at"`
}

// TableName 指定資料表名
func (WebAuthnCredential) TableName() string { return "webauthn_credentials" }

// PasskeyView passkey 清單的一列（本人清單與管理端帳號詳情共用）。不是資料表，只是回應的投影：
// 不含憑證識別碼、公鑰、計數器或任何可用來驗證的材料。
type PasskeyView struct {
	ID         uint       `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	// UsableNow 目前是否可用：功能可用且登錄當下的網域與目前網域相同。
	// 為 false 時畫面標示「登錄於另一個位址，目前無法使用」（或功能不可用）
	UsableNow bool `json:"usable_now"`
}

// WebAuthnChallenge passkey 儀式的伺服器端挑戰值（短效、只能取用一次）。
//
// ChallengeHash 是挑戰值的 SHA-256；SessionData 是函式庫的驗證狀態（JSON），保存時不含挑戰值原文，
// 取用時以出示的挑戰值補回。FlowBinding 是發起請求所持憑證的 SHA-256：取用時須出示同一枚憑證。
// 同一帳號、同一憑證、同一用途至多一列（新的取代舊的）。
type WebAuthnChallenge struct {
	ID            uint   `gorm:"primarykey" json:"-"`
	ChallengeHash string `gorm:"size:64;not null;uniqueIndex:idx_webauthn_challenges_challenge_hash" json:"-"`
	UserID        uint   `gorm:"not null;uniqueIndex:idx_webauthn_challenges_flow,priority:1" json:"-"`
	FlowBinding   string `gorm:"size:64;not null;uniqueIndex:idx_webauthn_challenges_flow,priority:2" json:"-"`
	Purpose       string `gorm:"size:32;not null;uniqueIndex:idx_webauthn_challenges_flow,priority:3" json:"-"`
	// TargetCredentialID 只用於「為了刪除某一把」的確認：被保護的那一把
	TargetCredentialID *uint     `json:"-"`
	SessionData        string    `gorm:"type:text;not null" json:"-"`
	RPID               string    `gorm:"column:rp_id;size:253;not null" json:"-"`
	ExpiresAt          time.Time `gorm:"not null;index:idx_webauthn_challenges_expires_at" json:"-"`
	CreatedAt          time.Time `gorm:"not null" json:"-"`
}

// TableName 指定資料表名
func (WebAuthnChallenge) TableName() string { return "webauthn_challenges" }

// passkey 挑戰值的用途。用途不符的挑戰值不得取用。
const (
	// WebAuthnPurposeLogin 登入第二步
	WebAuthnPurposeLogin = "login"
	// WebAuthnPurposeRegister 自助登錄
	WebAuthnPurposeRegister = "register"
	// WebAuthnPurposeEnrollRegister 強制註冊時的登錄
	WebAuthnPurposeEnrollRegister = "enroll_register"
	// WebAuthnPurposeConfirmRegister 以既有 passkey 確認，為了登錄新的一把
	WebAuthnPurposeConfirmRegister = "confirm_register"
	// WebAuthnPurposeConfirmTOTP 以既有 passkey 確認，為了綁定驗證器 App
	WebAuthnPurposeConfirmTOTP = "confirm_totp"
	// WebAuthnPurposeConfirmDelete 以既有 passkey 確認，為了刪除指定的某一把
	WebAuthnPurposeConfirmDelete = "confirm_delete"
)

// IsWebAuthnPurpose 是否為系統認得的挑戰值用途。
func IsWebAuthnPurpose(p string) bool {
	switch p {
	case WebAuthnPurposeLogin, WebAuthnPurposeRegister, WebAuthnPurposeEnrollRegister,
		WebAuthnPurposeConfirmRegister, WebAuthnPurposeConfirmTOTP, WebAuthnPurposeConfirmDelete:
		return true
	}
	return false
}
