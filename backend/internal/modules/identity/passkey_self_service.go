package identity

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/keyvault"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"gorm.io/gorm"
)

// passkey 的自助管理（清單、登錄、改名、刪除）、增刪前的確認協定，以及強制註冊時以 passkey 綁定。
//
// 確認規則：帳號已有第二因子時，登錄新的 passkey、刪除一把 passkey、在有 passkey 而未啟用驗證器 App 時綁定
// 驗證器 App，之前都要以現有的第二因子確認一次。已啟用驗證器 App 交現行驗證碼；否則以任一把目前可用的
// passkey 簽一次。確認隨被保護的那一個請求送出並由該請求取用：沒有可保留或重複使用的「確認成功」狀態。
// 兩種確認都受鎖定閘約束，失敗計入與登入共用的計數。帳號只有目前無法使用的 passkey 且未啟用驗證器 App 時，
// 沒有可用來確認的因子，一律拒絕並指出由管理者處理。

// PasskeysPerUser 每個帳號可登錄的 passkey 上限。
const PasskeysPerUser = 10

// passkeyNameMaxRunes 名稱上限（以字元計）。
const passkeyNameMaxRunes = 64

var (
	// ErrPasskeyLimitReached 已達上限
	ErrPasskeyLimitReached = errors.New("passkey 已達上限")
	// ErrPasskeyNameInvalid 名稱不符規則（必填、去掉頭尾空白後 1 到 64 個字元、不含控制字元與格式字元）
	ErrPasskeyNameInvalid = errors.New("passkey 名稱不符規則")
	// ErrPasskeyNameTaken 同一帳號內名稱已使用（不分大小寫）
	ErrPasskeyNameTaken = errors.New("passkey 名稱已使用")
	// ErrPasskeyNotFound 找不到這把 passkey（不存在與屬於他人回應相同）
	ErrPasskeyNotFound = errors.New("找不到這把 passkey")
	// ErrPasskeyAlreadyRegistered 這把憑證已經登錄過
	ErrPasskeyAlreadyRegistered = errors.New("這把 passkey 已經登錄過")
	// ErrPasskeyRegistrationFailed 驗證器的登錄回應不成立
	ErrPasskeyRegistrationFailed = errors.New("passkey 登錄不成立")
	// ErrPasskeyConfirmationRequired 帳號已有第二因子，此操作須先以現有的第二因子確認
	ErrPasskeyConfirmationRequired = errors.New("此操作須先以現有的第二因子確認")
	// ErrPasskeyConfirmationNotNeeded 帳號沒有任何第二因子，不需要確認
	ErrPasskeyConfirmationNotNeeded = errors.New("帳號沒有第二因子，不需要確認")
	// ErrPasskeyConfirmWithCode 帳號已啟用驗證器 App，確認一律以現行驗證碼
	ErrPasskeyConfirmWithCode = errors.New("請以驗證器 App 的驗證碼確認")
	// ErrPasskeyConfirmPurposeInvalid 確認的用途不認得，或刪除確認未指定 passkey
	ErrPasskeyConfirmPurposeInvalid = errors.New("確認的用途不正確")
	// ErrPasskeyNoUsableFactor 帳號只有目前無法使用的 passkey 且未啟用驗證器 App：須由管理者處理
	ErrPasskeyNoUsableFactor = errors.New("沒有可用來確認的第二因子，請聯絡管理者處理")
	// ErrPasskeyRequiresTOTP 帳號須保留驗證器 App：未啟用驗證器 App 前不得登錄 passkey
	ErrPasskeyRequiresTOTP = errors.New("請先啟用驗證器 App 再登錄 passkey")
)

// 確認請求帶的用途（對外的值）
const (
	PasskeyConfirmForRegister = "register"
	PasskeyConfirmForTOTP     = "totp"
	PasskeyConfirmForDelete   = "delete"
)

// 增刪 passkey 時以何種方式確認（審計列 details 的 confirmed_with）
const (
	// PasskeyConfirmedWithTOTP 以驗證器 App 的驗證碼確認
	PasskeyConfirmedWithTOTP = "totp"
	// PasskeyConfirmedWithPasskey 以另一把（刪除時可為同一把）passkey 確認
	PasskeyConfirmedWithPasskey = "passkey"
	// PasskeyConfirmedWithNone 帳號當時沒有任何第二因子，免確認（含強制註冊）
	PasskeyConfirmedWithNone = "none"
)

// PasskeyChange 自助登錄、改名、刪除的結果與審計所需的附帶事實。
type PasskeyChange struct {
	// Passkey 被登錄、改名或刪除的那一把（改名後為新名稱）
	Passkey *model.WebAuthnCredential
	// ConfirmedWith 登錄與刪除：以何種方式確認（PasskeyConfirmedWith*）；改名為空
	ConfirmedWith string
	// OldName 改名：改名前的名稱；其他操作為空
	OldName string
}

// PasskeyConfirmation 隨被保護的請求送出的確認：驗證碼或 passkey 簽章擇一（依帳號現況）。
type PasskeyConfirmation struct {
	Code             string
	PasskeyAssertion []byte
}

// NormalizePasskeyName 去掉頭尾空白並檢查名稱規則。
func NormalizePasskeyName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(name)
	if n < 1 || n > passkeyNameMaxRunes || !utf8.ValidString(name) {
		return "", ErrPasskeyNameInvalid
	}
	for _, r := range name {
		// 控制字元與格式字元（雙向控制、零寬字元等）會讓清單與操作日誌的顯示與實際內容不一致
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", ErrPasskeyNameInvalid
		}
	}
	return name, nil
}

// passkeyNameTaken 同一帳號內是否已有同名（不分大小寫）；exceptID 為改名時排除自己。
func passkeyNameTaken(creds []model.WebAuthnCredential, name string, exceptID uint) bool {
	for i := range creds {
		if creds[i].ID != exceptID && strings.EqualFold(creds[i].Name, name) {
			return true
		}
	}
	return false
}

// confirmWithPasskeyIfAny 帳號未啟用驗證器 App 時的確認：沒有 passkey＝不需要確認（回 false）；
// 有 passkey 而都不可用＝拒絕（由管理者處理）；否則必須附上一把目前可用的 passkey 的簽章（成立時回 true）。
func (s *AuthService) confirmWithPasskeyIfAny(user *model.User, flowToken, purpose string, assertion []byte, target *uint) (bool, error) {
	n, err := CountPasskeys(database.DB, user.ID)
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	all, err := ListPasskeys(database.DB, user.ID)
	if err != nil {
		return false, err
	}
	if len(s.PasskeyRelyingParty().UsablePasskeys(all)) == 0 {
		return false, ErrPasskeyNoUsableFactor
	}
	if len(assertion) == 0 || flowToken == "" {
		return false, ErrPasskeyConfirmationRequired
	}
	if err := s.gateLockout(user); err != nil {
		return false, err
	}
	if _, err := s.verifyPasskeyAssertion(user, flowToken, purpose, assertion, target); err != nil {
		return false, err
	}
	return true, nil
}

// confirmSecondFactor 增刪前的確認：已啟用驗證器 App 交現行驗證碼，否則以 passkey 確認（見 confirmWithPasskeyIfAny）。
// 成立時回確認方式（PasskeyConfirmedWith*）；帳號沒有任何第二因子而免確認時回 PasskeyConfirmedWithNone。
func (s *AuthService) confirmSecondFactor(user *model.User, flowToken, purpose string, conf PasskeyConfirmation, target *uint) (string, error) {
	if !user.TOTPEnabled {
		confirmed, err := s.confirmWithPasskeyIfAny(user, flowToken, purpose, conf.PasskeyAssertion, target)
		if err != nil {
			return "", err
		}
		if confirmed {
			return PasskeyConfirmedWithPasskey, nil
		}
		return PasskeyConfirmedWithNone, nil
	}
	if conf.Code == "" {
		return "", ErrPasskeyConfirmationRequired
	}
	if s.mfaCrypto == nil {
		return "", ErrMFACryptoUnavailable
	}
	if err := s.gateLockout(user); err != nil {
		return "", err
	}
	secret, err := s.mfaCrypto.DecryptFor(context.Background(), keyvault.RefUserTOTPSecret, user.TOTPSecretEnc)
	if err != nil {
		return "", err
	}
	if err := s.consumeTOTP(user.ID, secret, conf.Code); err != nil {
		// 碼錯與重放計入鎖定並回原錯（與換密鑰的確認同一組回應碼）
		if errors.Is(err, ErrMFAInvalidCode) || errors.Is(err, ErrMFAReplay) {
			if lockErr := s.recordFailedAttempt(user.ID); errors.Is(lockErr, ErrAccountLocked) {
				return "", lockErr
			}
		}
		return "", err
	}
	return PasskeyConfirmedWithTOTP, nil
}

// PasskeyListResult 清單與功能可用狀態。
type PasskeyListResult struct {
	Passkeys          []PasskeyView
	Available         bool
	UnavailableReason PasskeyUnavailableReason
	// Origin 目前網域的來源（與選項端點回的同一個值）；功能不可用時為空
	Origin string
}

// ListOwnPasskeys 自己的 passkey 清單（不論網域，標示目前是否可用）。
func (s *AuthService) ListOwnPasskeys(userID uint) (*PasskeyListResult, error) {
	if _, err := s.findUserByID(userID); err != nil {
		return nil, err
	}
	all, err := ListPasskeys(database.DB, userID)
	if err != nil {
		return nil, err
	}
	rp := s.PasskeyRelyingParty()
	return &PasskeyListResult{Passkeys: rp.ProjectPasskeys(all), Available: rp.Available, UnavailableReason: rp.Reason, Origin: rp.Origin}, nil
}

// beginPasskeyRegistration 產生登錄選項並保存挑戰值（排除這個帳號在目前網域已登錄的憑證）。
// confirmedWith 記下取選項時以何種方式確認（自助登錄用；強制註冊為空），完成時寫進審計。
func (s *AuthService) beginPasskeyRegistration(user *model.User, flowToken, purpose string, existing []model.WebAuthnCredential, confirmed bool, confirmedWith string) (*PasskeyOptionsResponse, error) {
	rp := s.PasskeyRelyingParty()
	w, ok, err := rp.NewWebAuthn()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrPasskeyUnavailable
	}
	usable := rp.UsablePasskeys(existing)
	exclusions := make([]protocol.CredentialDescriptor, 0, len(usable))
	for i := range usable {
		lib := ToLibraryCredential(&usable[i])
		exclusions = append(exclusions, lib.Descriptor())
	}
	creation, session, err := w.BeginRegistration(newPasskeyUser(user, nil), webauthn.WithExclusions(exclusions))
	if err != nil {
		return nil, err
	}
	if err := IssueChallenge(database.DB, IssueChallengeParams{
		UserID: user.ID, Purpose: purpose, FlowToken: flowToken, Session: session, RPID: rp.RPID,
		Confirmed: confirmed, ConfirmedWith: confirmedWith,
	}, s.passkeyClock()); err != nil {
		return nil, err
	}
	return &PasskeyOptionsResponse{PublicKey: creation.Response, Origin: rp.Origin}, nil
}

// BeginOwnPasskeyRegistration 自助登錄：取得登錄選項。帳號已有第二因子時 conf 必須成立。
// flowToken 是發起請求所持的正式會話憑證（挑戰值綁定它）。
func (s *AuthService) BeginOwnPasskeyRegistration(userID uint, flowToken string, conf PasskeyConfirmation) (*PasskeyOptionsResponse, error) {
	user, err := s.findUserByID(userID)
	if err != nil {
		return nil, err
	}
	if !s.PasskeyRelyingParty().Available {
		return nil, ErrPasskeyUnavailable
	}
	if !user.TOTPEnabled {
		constrained, err := s.accountRequiresTOTP(nil, userID)
		if err != nil {
			return nil, err
		}
		if constrained {
			return nil, ErrPasskeyRequiresTOTP
		}
	}
	all, err := ListPasskeys(database.DB, userID)
	if err != nil {
		return nil, err
	}
	if len(all) >= PasskeysPerUser {
		return nil, ErrPasskeyLimitReached
	}
	s.mfaStage("passkey-register-listed")
	// 「已確認」只由這次實際完成的確認決定（驗證碼或 passkey 簽章），不由較早讀到的因子狀態推得：
	// 確認當下帳號已沒有任何第二因子而免確認發出的挑戰值，完成時一律於鎖內重查帳號現況
	confirmedWith, err := s.confirmSecondFactor(user, flowToken, model.WebAuthnPurposeConfirmRegister, conf, nil)
	if err != nil {
		return nil, err
	}
	confirmed := confirmedWith == PasskeyConfirmedWithTOTP || confirmedWith == PasskeyConfirmedWithPasskey
	return s.beginPasskeyRegistration(user, flowToken, model.WebAuthnPurposeRegister, all, confirmed, confirmedWith)
}

// parsePasskeyCreation 解析登錄回應（不碰資料庫）。
func (s *AuthService) parsePasskeyCreation(body []byte) (*protocol.ParsedCredentialCreationData, error) {
	if len(body) == 0 {
		return nil, ErrPasskeyMalformed
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return nil, ErrPasskeyMalformed
	}
	return parsed, nil
}

// registerPasskeyParams 完成一次登錄的參數。
type registerPasskeyParams struct {
	user      *model.User
	flowToken string
	purpose   string
	name      string
	parsed    *protocol.ParsedCredentialCreationData
	// requireNoFactor 第一次註冊：帳號仍然沒有任何第二因子
	requireNoFactor bool
}

// registerPasskeyLocked 在使用者級鎖內、同一筆交易裡：取用挑戰值、由函式庫驗證登錄回應、重讀前提、寫入。
//
// 前提：帳號存在、須保留驗證器 App 而未啟用者拒絕、上限、名稱不重複、憑證未登錄過、第一次註冊時仍沒有任何
// 第二因子、免確認發出的自助登錄挑戰值在帳號已有第二因子時拒絕（請使用者重來，屆時須確認）。
// 挑戰值一經取用即作廢：驗證或前提不成立時仍提交這次取用，只是不寫入憑證。
// 寫入同時清掉帳號尚未啟用的驗證器 App 密鑰（免確認產生的密鑰不得在帳號有 passkey 之後被啟用）。
// 成功時一併回確認方式：取選項時記下的方式；免確認發出（含強制註冊）為 PasskeyConfirmedWithNone
// （寫入前提保證此時帳號沒有任何第二因子）。
func (s *AuthService) registerPasskeyLocked(p registerPasskeyParams) (*model.WebAuthnCredential, string, error) {
	rp := s.PasskeyRelyingParty()
	w, ok, err := rp.NewWebAuthn()
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", ErrPasskeyUnavailable
	}
	var row model.WebAuthnCredential
	var refused error
	confirmedWith := PasskeyConfirmedWithNone
	err = WithUserCredentialLock(database.DB, p.user.ID, func(tx *gorm.DB) error {
		consumed, err := ConsumeChallenge(tx, ConsumeChallengeParams{
			UserID: p.user.ID, Purpose: p.purpose, FlowToken: p.flowToken,
			RawChallenge: p.parsed.Response.CollectedClientData.Challenge,
		}, s.passkeyClock())
		switch {
		case errors.Is(err, ErrChallengeUnavailable):
			refused = ErrPasskeyChallengeExpired
			return nil
		case errors.Is(err, ErrChallengeMismatch):
			refused = ErrPasskeyRegistrationFailed
			return nil
		case err != nil:
			return err
		}
		if consumed.RPID != rp.RPID {
			refused = ErrPasskeyChallengeExpired
			return nil
		}
		user, err := loadUserTx(tx, p.user.ID)
		if err != nil {
			return err
		}
		cred, err := w.CreateCredential(newPasskeyUser(user, nil), consumed.Session, p.parsed)
		if err != nil {
			log.Printf("[Passkey] 登錄回應驗證不成立 (userID=%d): %v", user.ID, err)
			refused = ErrPasskeyRegistrationFailed
			return nil
		}
		if refused = s.passkeyInsertPreconditionsTx(tx, user, p, consumed.Confirmed, cred); refused != nil {
			return nil
		}
		if consumed.Confirmed && consumed.ConfirmedWith != "" {
			confirmedWith = consumed.ConfirmedWith
		}
		preWrite()
		row = NewPasskeyRecord(user.ID, p.name, rp.RPID, cred, s.passkeyClock())
		if err := tx.Create(&row).Error; err != nil {
			return fmt.Errorf("寫入 passkey 失敗: %w", err)
		}
		if !user.TOTPEnabled {
			if err := tx.Model(&model.User{}).Where("id = ? AND totp_enabled = ?", user.ID, false).
				Update("totp_secret_enc", "").Error; err != nil {
				return fmt.Errorf("清除未啟用的驗證器 App 密鑰失敗: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if refused != nil {
		return nil, "", refused
	}
	return &row, confirmedWith, nil
}

// passkeyInsertPreconditionsTx 鎖內重讀的寫入前提；不成立時回對應的錯誤。
func (s *AuthService) passkeyInsertPreconditionsTx(tx *gorm.DB, user *model.User, p registerPasskeyParams, confirmed bool, cred *webauthn.Credential) error {
	all, err := ListPasskeys(tx, user.ID)
	if err != nil {
		return err
	}
	hasFactor := user.TOTPEnabled || len(all) > 0
	if p.requireNoFactor && hasFactor {
		return ErrMFAAlreadyEnrolled
	}
	if p.purpose == model.WebAuthnPurposeRegister && !confirmed && hasFactor {
		return ErrPasskeyConfirmationRequired
	}
	if !user.TOTPEnabled {
		constrained, err := s.accountRequiresTOTP(tx, user.ID)
		if err != nil {
			return err
		}
		if constrained {
			return ErrPasskeyRequiresTOTP
		}
	}
	if len(all) >= PasskeysPerUser {
		return ErrPasskeyLimitReached
	}
	if passkeyNameTaken(all, p.name, 0) {
		return ErrPasskeyNameTaken
	}
	var dup int64
	if err := tx.Model(&model.WebAuthnCredential{}).Where("credential_id = ?", cred.ID).Count(&dup).Error; err != nil {
		return err
	}
	if dup > 0 {
		return ErrPasskeyAlreadyRegistered
	}
	return nil
}

// FinishOwnPasskeyRegistration 自助登錄：完成。名稱在此判定；確認已在取登錄選項時完成（登錄挑戰值只能用一次）。
func (s *AuthService) FinishOwnPasskeyRegistration(userID uint, flowToken, name string, body []byte) (*model.WebAuthnCredential, error) {
	ch, err := s.FinishOwnPasskeyRegistrationChange(userID, flowToken, name, body)
	if err != nil {
		return nil, err
	}
	return ch.Passkey, nil
}

// FinishOwnPasskeyRegistrationChange 同 FinishOwnPasskeyRegistration，另回確認方式（審計用）。
func (s *AuthService) FinishOwnPasskeyRegistrationChange(userID uint, flowToken, name string, body []byte) (*PasskeyChange, error) {
	name, err := NormalizePasskeyName(name)
	if err != nil {
		return nil, err
	}
	user, err := s.findUserByID(userID)
	if err != nil {
		return nil, err
	}
	// 名稱重複先擋（不取用挑戰值，使用者改名後可直接重送）；寫入時在鎖內再判一次
	existing, err := ListPasskeys(database.DB, userID)
	if err != nil {
		return nil, err
	}
	if passkeyNameTaken(existing, name, 0) {
		return nil, ErrPasskeyNameTaken
	}
	if !s.PasskeyRelyingParty().Available {
		return nil, ErrPasskeyUnavailable
	}
	parsed, err := s.parsePasskeyCreation(body)
	if err != nil {
		return nil, err
	}
	row, confirmedWith, err := s.registerPasskeyLocked(registerPasskeyParams{
		user: user, flowToken: flowToken, purpose: model.WebAuthnPurposeRegister, name: name, parsed: parsed,
	})
	if err != nil {
		return nil, err
	}
	return &PasskeyChange{Passkey: row, ConfirmedWith: confirmedWith}, nil
}

// RenameOwnPasskey 改名（不需要確認）。他人的與不存在的回應相同。
func (s *AuthService) RenameOwnPasskey(userID, passkeyID uint, rawName string) (*model.WebAuthnCredential, error) {
	ch, err := s.RenameOwnPasskeyChange(userID, passkeyID, rawName)
	if err != nil {
		return nil, err
	}
	return ch.Passkey, nil
}

// RenameOwnPasskeyChange 同 RenameOwnPasskey，另回改名前的名稱（審計用）。
func (s *AuthService) RenameOwnPasskeyChange(userID, passkeyID uint, rawName string) (*PasskeyChange, error) {
	name, err := NormalizePasskeyName(rawName)
	if err != nil {
		return nil, err
	}
	var row model.WebAuthnCredential
	var oldName string
	// 名稱唯一性沒有資料庫約束，靠使用者級鎖與登錄、其他改名逐一執行：鎖內讀取、判定、寫入
	err = WithUserCredentialLock(database.DB, userID, func(tx *gorm.DB) error {
		all, err := ListPasskeys(tx, userID)
		if err != nil {
			return err
		}
		found := false
		for i := range all {
			if all[i].ID == passkeyID {
				row = all[i]
				found = true
			}
		}
		if !found {
			return ErrPasskeyNotFound
		}
		if passkeyNameTaken(all, name, passkeyID) {
			return ErrPasskeyNameTaken
		}
		preWrite()
		res := tx.Model(&model.WebAuthnCredential{}).Where("id = ? AND user_id = ?", passkeyID, userID).Update("name", name)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrPasskeyNotFound
		}
		oldName = row.Name
		row.Name = name
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &PasskeyChange{Passkey: &row, OldName: oldName}, nil
}

// findOwnPasskey 自己的某一把；他人的與不存在的同為 ErrPasskeyNotFound。
func findOwnPasskey(db *gorm.DB, userID, passkeyID uint) (*model.WebAuthnCredential, error) {
	var row model.WebAuthnCredential
	if err := db.Where("id = ? AND user_id = ?", passkeyID, userID).Limit(1).Find(&row).Error; err != nil {
		return nil, err
	}
	if row.ID == 0 {
		return nil, ErrPasskeyNotFound
	}
	return &row, nil
}

// DeleteOwnPasskey 刪除自己的一把 passkey。帳號已有第二因子（至少就是這一把），故一律要確認：
// 已啟用驗證器 App 交驗證碼；否則以 passkey 確認，且確認的挑戰值必須是為這一把發出的。
func (s *AuthService) DeleteOwnPasskey(userID, passkeyID uint, flowToken string, conf PasskeyConfirmation) (*model.WebAuthnCredential, error) {
	ch, err := s.DeleteOwnPasskeyChange(userID, passkeyID, flowToken, conf)
	if err != nil {
		return nil, err
	}
	return ch.Passkey, nil
}

// DeleteOwnPasskeyChange 同 DeleteOwnPasskey，另回確認方式（審計用）。
//
// 失敗時若已確認目標存在且屬於本人，仍回帶 Passkey 的結果（審計列據以寫名稱）；目標不存在或屬於他人時
// 結果為 nil，名稱不外流。
func (s *AuthService) DeleteOwnPasskeyChange(userID, passkeyID uint, flowToken string, conf PasskeyConfirmation) (*PasskeyChange, error) {
	user, err := s.findUserByID(userID)
	if err != nil {
		return nil, err
	}
	row, err := findOwnPasskey(database.DB, userID, passkeyID)
	if err != nil {
		return nil, err
	}
	found := &PasskeyChange{Passkey: row}
	target := row.ID
	confirmedWith, err := s.confirmSecondFactor(user, flowToken, model.WebAuthnPurposeConfirmDelete, conf, &target)
	if err != nil {
		return found, err
	}
	found.ConfirmedWith = confirmedWith
	// 刪除在使用者級鎖內重讀並寫入（與其他改變第二因子的操作逐一執行）
	err = WithUserCredentialLock(database.DB, userID, func(tx *gorm.DB) error {
		if _, err := findOwnPasskey(tx, userID, passkeyID); err != nil {
			return err
		}
		preWrite()
		res := tx.Where("id = ? AND user_id = ?", passkeyID, userID).Delete(&model.WebAuthnCredential{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrPasskeyNotFound
		}
		return nil
	})
	if err != nil {
		// 鎖內重讀發現已不存在（並行刪除）：不再視為本人仍持有，不帶名稱
		if errors.Is(err, ErrPasskeyNotFound) {
			return nil, err
		}
		return found, err
	}
	return found, nil
}

// confirmPurposeOf 對外的確認用途對應到挑戰值用途。
func confirmPurposeOf(purpose string) (string, bool) {
	switch purpose {
	case PasskeyConfirmForRegister:
		return model.WebAuthnPurposeConfirmRegister, true
	case PasskeyConfirmForTOTP:
		return model.WebAuthnPurposeConfirmTOTP, true
	case PasskeyConfirmForDelete:
		return model.WebAuthnPurposeConfirmDelete, true
	}
	return "", false
}

// BeginPasskeyConfirmation 取得「以既有 passkey 確認」的挑戰值。purpose 為 register、totp、delete；
// delete 必須指定自己的某一把（targetID），其餘不得指定。已啟用驗證器 App 的帳號以驗證碼確認，不發挑戰值。
func (s *AuthService) BeginPasskeyConfirmation(userID uint, flowToken, purpose string, targetID *uint) (*PasskeyOptionsResponse, error) {
	stored, ok := confirmPurposeOf(purpose)
	if !ok || (stored == model.WebAuthnPurposeConfirmDelete) != (targetID != nil) {
		return nil, ErrPasskeyConfirmPurposeInvalid
	}
	user, err := s.findUserByID(userID)
	if err != nil {
		return nil, err
	}
	if targetID != nil {
		if _, err := findOwnPasskey(database.DB, userID, *targetID); err != nil {
			return nil, err
		}
	}
	if user.TOTPEnabled {
		return nil, ErrPasskeyConfirmWithCode
	}
	all, err := ListPasskeys(database.DB, userID)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, ErrPasskeyConfirmationNotNeeded
	}
	rp := s.PasskeyRelyingParty()
	w, ok, err := rp.NewWebAuthn()
	if err != nil {
		return nil, err
	}
	usable := rp.UsablePasskeys(all)
	if !ok || len(usable) == 0 {
		return nil, ErrPasskeyNoUsableFactor
	}
	assertion, session, err := w.BeginLogin(newPasskeyUser(user, usable))
	if err != nil {
		return nil, err
	}
	if err := IssueChallenge(database.DB, IssueChallengeParams{
		UserID: userID, Purpose: stored, FlowToken: flowToken, Session: session, RPID: rp.RPID,
		TargetCredentialID: targetID,
	}, s.passkeyClock()); err != nil {
		return nil, err
	}
	return &PasskeyOptionsResponse{PublicKey: assertion.Response, Origin: rp.Origin}, nil
}

// EnrollmentPasskeyOptions 強制註冊：以第一次註冊的憑證取得 passkey 登錄選項。
// 動作前重查帳號仍然沒有任何第二因子；須保留驗證器 App 的帳號只能綁驗證器 App；憑證世代閘在寫入之前。
func (s *AuthService) EnrollmentPasskeyOptions(enrollmentToken string) (*PasskeyOptionsResponse, error) {
	claims, err := s.validateEnrollmentClaims(enrollmentToken)
	if err != nil {
		return nil, err
	}
	if err := s.requireNotEnrolled(claims.UserID); err != nil {
		return nil, err
	}
	constrained, err := s.accountRequiresTOTP(nil, claims.UserID)
	if err != nil {
		return nil, err
	}
	if constrained {
		return nil, ErrPasskeyRequiresTOTP
	}
	// 憑證世代閘在寫入挑戰值之前
	if err := s.VerifyCredentialGenerationByUserID(claims.AuthContext, claims.UserID); err != nil {
		log.Printf("[MFA] enrollment token 憑證世代已失效 (userID=%d): %v", claims.UserID, err)
		return nil, ErrMFAPendingTokenInvalid
	}
	user, err := s.findUserByID(claims.UserID)
	if err != nil {
		return nil, err
	}
	return s.beginPasskeyRegistration(user, enrollmentToken, model.WebAuthnPurposeEnrollRegister, nil, false, "")
}

// EnrollmentPasskeyFinish 強制註冊：以 passkey 完成登錄並直接換發正式會話（不重走登入）。
// 憑證世代閘在任何寫入之前；寫入時在交易內再查一次「沒有任何第二因子」。
func (s *AuthService) EnrollmentPasskeyFinish(enrollmentToken, rawName string, body []byte) (*LoginResponse, error) {
	claims, err := s.validateEnrollmentClaims(enrollmentToken)
	if err != nil {
		return nil, err
	}
	if err := s.requireNotEnrolled(claims.UserID); err != nil {
		return nil, err
	}
	if err := s.VerifyCredentialGenerationByUserID(claims.AuthContext, claims.UserID); err != nil {
		log.Printf("[MFA] enrollment token 憑證世代已失效 (userID=%d): %v", claims.UserID, err)
		return nil, ErrMFAPendingTokenInvalid
	}
	name, err := NormalizePasskeyName(rawName)
	if err != nil {
		return nil, err
	}
	user, err := s.findUserByID(claims.UserID)
	if err != nil {
		return nil, err
	}
	if !s.PasskeyRelyingParty().Available {
		return nil, ErrPasskeyUnavailable
	}
	parsed, err := s.parsePasskeyCreation(body)
	if err != nil {
		return nil, err
	}
	row, _, err := s.registerPasskeyLocked(registerPasskeyParams{
		user: user, flowToken: enrollmentToken, purpose: model.WebAuthnPurposeEnrollRegister, name: name,
		parsed: parsed, requireNoFactor: true,
	})
	if err != nil {
		return nil, err
	}

	var full model.User
	if err := database.DB.Preload("Roles").First(&full, claims.UserID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	if !full.Active {
		return nil, ErrUserInactive
	}
	resp, err := s.finishLoginCarryingContext(&full, claims)
	if err != nil {
		return nil, err
	}
	resp.MFAFactor = MFAFactorPasskey
	resp.PasskeyName = row.Name
	return resp, nil
}
