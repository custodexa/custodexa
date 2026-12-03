package identity

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"gorm.io/gorm"
)

// passkey 憑證列與函式庫型別之間的轉換、清單投影、驗證選項。

// ErrPasskeyUnavailable passkey 功能在目前的對外位址設定下不可用。
var ErrPasskeyUnavailable = errors.New("passkey 功能目前不可用")

// ErrNoUsablePasskey 帳號在目前網域沒有可用的 passkey（可能全部登錄於另一個網域）。
var ErrNoUsablePasskey = errors.New("帳號在目前網域沒有可用的 passkey")

// PasskeyUserHandle 給驗證器的使用者識別：帳號內部編號的 8 位元組大端序表示。
//
// 不含帳號名稱或信箱。**編碼方式之後不得改變**：驗證器保存這個值，改變後已登錄的憑證
// 回傳的使用者識別會對不上（下一期免密碼登入也沿用它）。
func PasskeyUserHandle(userID uint) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(userID))
	return b
}

// passkeyUser 函式庫要求的帳號介面；Credentials 由呼叫端決定放哪些（驗證時只放目前網域可用者）。
type passkeyUser struct {
	user        *model.User
	credentials []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return PasskeyUserHandle(u.user.ID) }
func (u passkeyUser) WebAuthnName() string                       { return u.user.Username }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.user.DisplayName() }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// newPasskeyUser 以已載入的憑證列建立函式庫的帳號介面。
func newPasskeyUser(user *model.User, creds []model.WebAuthnCredential) passkeyUser {
	out := make([]webauthn.Credential, 0, len(creds))
	for i := range creds {
		out = append(out, ToLibraryCredential(&creds[i]))
	}
	return passkeyUser{user: user, credentials: out}
}

// ToLibraryCredential 憑證列轉為函式庫的憑證（驗證時使用）。
func ToLibraryCredential(c *model.WebAuthnCredential) webauthn.Credential {
	var transports []protocol.AuthenticatorTransport
	for _, t := range strings.Split(c.Transports, ",") {
		if t = strings.TrimSpace(t); t != "" {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
	}
	signCount := uint32(0)
	if c.SignCount > 0 && c.SignCount <= int64(^uint32(0)) {
		signCount = uint32(c.SignCount)
	}
	return webauthn.Credential{
		ID:              c.CredentialID,
		PublicKey:       c.PublicKey,
		AttestationType: "none",
		Transport:       transports,
		Flags: webauthn.CredentialFlags{
			UserPresent:    true,
			UserVerified:   c.UserVerified,
			BackupEligible: c.BackupEligible,
			BackupState:    c.BackupState,
		},
		Authenticator: webauthn.Authenticator{AAGUID: c.AAGUID, SignCount: signCount},
	}
}

// NewPasskeyRecord 登錄成功後由函式庫的憑證建立憑證列；rpID 為登錄當下的網域。
// 名稱的規則（長度、不重複）由登錄流程在使用者級鎖內判定，這裡只組欄位。
func NewPasskeyRecord(userID uint, name, rpID string, c *webauthn.Credential, now time.Time) model.WebAuthnCredential {
	transports := make([]string, 0, len(c.Transport))
	for _, t := range c.Transport {
		transports = append(transports, string(t))
	}
	return model.WebAuthnCredential{
		UserID:         userID,
		Name:           name,
		CredentialID:   c.ID,
		PublicKey:      c.PublicKey,
		SignCount:      int64(c.Authenticator.SignCount),
		RPID:           rpID,
		Transports:     strings.Join(transports, ","),
		AAGUID:         c.Authenticator.AAGUID,
		BackupEligible: c.Flags.BackupEligible,
		BackupState:    c.Flags.BackupState,
		UserVerified:   c.Flags.UserVerified,
		CreatedAt:      now,
	}
}

// ListPasskeys 帳號的全部 passkey（不論網域），依加入時間排序。db 可為交易。
func ListPasskeys(db *gorm.DB, userID uint) ([]model.WebAuthnCredential, error) {
	var creds []model.WebAuthnCredential
	if err := db.Where("user_id = ?", userID).Order("created_at ASC, id ASC").Find(&creds).Error; err != nil {
		return nil, fmt.Errorf("讀取帳號的 passkey 失敗（user=%d）: %w", userID, err)
	}
	return creds, nil
}

// PasskeyView 清單與管理端投影的一列（定義在 model，帳號詳情回應也用同一型別）。不含憑證識別碼與公鑰。
type PasskeyView = model.PasskeyView

// ProjectPasskeys 依目前設定把憑證列投影為清單列。
func (rp PasskeyRelyingParty) ProjectPasskeys(creds []model.WebAuthnCredential) []PasskeyView {
	out := make([]PasskeyView, 0, len(creds))
	for i := range creds {
		c := &creds[i]
		out = append(out, PasskeyView{
			ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt,
			UsableNow: rp.PasskeyUsableNow(c),
		})
	}
	return out
}

// BeginPasskeyLogin 產生登入第二步的驗證選項：只列帳號在目前網域登錄的 passkey。
//
// 回傳的 SessionData 由呼叫端交給挑戰值服務保存（IssueChallenge）。功能不可用回
// ErrPasskeyUnavailable；帳號在目前網域沒有任何 passkey 回 ErrNoUsablePasskey。
// 本函式不寫入任何資料。
func BeginPasskeyLogin(db *gorm.DB, rp PasskeyRelyingParty, user *model.User) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	w, ok, err := rp.NewWebAuthn()
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, ErrPasskeyUnavailable
	}
	all, err := ListPasskeys(db, user.ID)
	if err != nil {
		return nil, nil, err
	}
	usable := rp.UsablePasskeys(all)
	if len(usable) == 0 {
		return nil, nil, ErrNoUsablePasskey
	}
	return w.BeginLogin(newPasskeyUser(user, usable))
}
