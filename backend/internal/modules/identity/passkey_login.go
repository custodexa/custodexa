package identity

import (
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/pkg/crypto"
	"github.com/go-webauthn/webauthn/protocol"
)

// 以 passkey 完成登入第二步，以及 passkey 簽章驗證的共用部分（登入第二步與增刪前的確認共用）。
//
// 不變式：
//   - 驗證前的檢查（憑證用途、重新載入帳號與啟用狀態、憑證世代、鎖定）與驗證碼路徑是同一段程式（preMFAVerify）。
//   - 收尾（計數歸零、登入時的密碼檢查、發正式會話）與驗證碼路徑是同一段程式（completeMFALogin）。
//   - 挑戰值的取用在驗簽章之前：驗證失敗也不能用同一個挑戰值再試。
//   - 簽章不成立、憑證不屬於該帳號、憑證不存在、計數器倒退計入與密碼共用的鎖定計數；
//     挑戰值過期、已取用、用途或流程不符不計入（沒有發生對因子的猜測），回可重新開始的錯誤；
//     用途或流程不符另以原因類別寫進審計。
//   - 計數器只在新值較大時寫入。

// 第二步的因子種類（審計標註與 mfa_methods 的值）
const (
	MFAFactorTOTP    = "totp"
	MFAFactorPasskey = "passkey"
)

// MFAUnavailablePasskeyOtherDomain 帳號的 passkey 全部登錄於另一個網域（mfa_methods 為空時的原因）。
const MFAUnavailablePasskeyOtherDomain = "passkey_registered_elsewhere"

var (
	// ErrPasskeyVerifyFailed passkey 驗證不成立（對使用者不分原因；原因類別只進審計）
	ErrPasskeyVerifyFailed = errors.New("passkey 驗證不成立")
	// ErrPasskeyChallengeExpired 挑戰值過期、已取用，或儀式中途設定改變：不計入鎖定，使用者重新開始即可
	ErrPasskeyChallengeExpired = errors.New("passkey 驗證已逾時或已使用，請重新開始")
	// ErrPasskeyMalformed 送來的驗證器回應無法解析
	ErrPasskeyMalformed = errors.New("passkey 回應格式不正確")
	// ErrPasskeyConfirmationMismatch 確認的挑戰值是為另一把 passkey 發出的
	ErrPasskeyConfirmationMismatch = errors.New("這次確認不適用於此操作")
)

// passkey 驗證失敗的原因類別（只寫進審計，不出現在回應）
const (
	PasskeyFailSignatureInvalid  = "signature_invalid"
	PasskeyFailCredentialUnknown = "credential_not_found"
	PasskeyFailCredentialForeign = "credential_not_owned"
	PasskeyFailCounterRegressed  = "counter_regressed"
	PasskeyFailChallengeMismatch = "challenge_mismatch"
)

// passkeyFailure 帶原因類別的 passkey 驗證失敗。
//
// 一般情形計入鎖定，errors.Is 對 ErrPasskeyVerifyFailed 恆成立；這次失敗使帳號達到鎖定門檻時，
// 對 ErrAccountLocked 亦成立。restart 為真（挑戰值用途或流程不符）時不計入鎖定，
// errors.Is 只對 ErrPasskeyChallengeExpired 成立：回應請使用者重新開始，原因只進審計。
type passkeyFailure struct {
	reason  string
	locked  bool
	restart bool
}

func (e *passkeyFailure) Error() string {
	switch {
	case e.restart:
		return ErrPasskeyChallengeExpired.Error() + "（" + e.reason + "）"
	case e.locked:
		return ErrAccountLocked.Error() + "（" + e.reason + "）"
	}
	return ErrPasskeyVerifyFailed.Error() + "（" + e.reason + "）"
}

func (e *passkeyFailure) Is(target error) bool {
	if e.restart {
		return target == ErrPasskeyChallengeExpired
	}
	return target == ErrPasskeyVerifyFailed || (e.locked && target == ErrAccountLocked)
}

// PasskeyFailureReason 取 passkey 驗證失敗的原因類別（供審計）；登入第二步沒有可用的 passkey 時回
// 不可用的原因類別（值同登入回應的 mfa_unavailable_reason）。都不是時回空字串。
func PasskeyFailureReason(err error) string {
	var f *passkeyFailure
	if errors.As(err, &f) {
		return f.reason
	}
	var u *passkeyUnavailable
	if errors.As(err, &u) {
		return u.reason
	}
	return ""
}

// passkeyUnavailable 登入第二步沒有可用的 passkey（功能不可用，或帳號的 passkey 全部登錄於另一個網域），
// 帶原因類別供審計。errors.Is 對原本的錯誤（ErrPasskeyUnavailable 或 ErrNoUsablePasskey）照常成立，
// 回應的狀態碼與機器碼不變。
type passkeyUnavailable struct {
	base   error
	reason string
}

func (e *passkeyUnavailable) Error() string { return e.base.Error() + "（" + e.reason + "）" }
func (e *passkeyUnavailable) Unwrap() error { return e.base }

// withUnavailableReason 為登入第二步的「沒有可用的 passkey」錯誤附上原因類別。功能不可用帶設定的原因；
// 功能可用而帳號有 passkey、目前網域一把都不能用帶 MFAUnavailablePasskeyOtherDomain。帳號根本沒有
// passkey、或查詢失敗時維持原錯誤（不帶原因，不臆測）。
func withUnavailableReason(rp PasskeyRelyingParty, userID uint, err error) error {
	switch {
	case errors.Is(err, ErrPasskeyUnavailable):
		if !rp.Available && rp.Reason != PasskeyReasonNone {
			return &passkeyUnavailable{base: err, reason: string(rp.Reason)}
		}
	case errors.Is(err, ErrNoUsablePasskey):
		n, cErr := CountPasskeys(database.DB, userID)
		if cErr == nil && n > 0 {
			return &passkeyUnavailable{base: err, reason: MFAUnavailablePasskeyOtherDomain}
		}
	}
	return err
}

// passkeyFail 記一次失敗並回對應的錯誤。計數寫入失敗時回該錯誤（呼叫端以內部錯誤拒絕）。
func (s *AuthService) passkeyFail(userID uint, reason string) error {
	lockErr := s.recordFailedAttempt(userID)
	switch {
	case errors.Is(lockErr, ErrAccountLocked):
		return &passkeyFailure{reason: reason, locked: true}
	case lockErr == nil, errors.Is(lockErr, ErrInvalidCredentials):
		return &passkeyFailure{reason: reason}
	default:
		return lockErr
	}
}

// passkeyClock passkey 流程的時間來源（與驗證碼共用注入點）。
func (s *AuthService) passkeyClock() time.Time { return s.mfaClock() }

// verifiedPasskey 一次成立的 passkey 簽章驗證。
type verifiedPasskey struct {
	Credential model.WebAuthnCredential
}

// verifyPasskeyAssertion 取用挑戰值並驗證一次 passkey 簽章。
//
// 呼叫端負責在呼叫前做完鎖定閘。wantTarget 只用於「為了刪除某一把」的確認：挑戰值記的那一把必須相同。
// 驗證成立後在提交點原子地寫回計數器（見下方條件）、使用者驗證旗標、備份狀態與最後使用時間。
func (s *AuthService) verifyPasskeyAssertion(user *model.User, flowToken, purpose string, body []byte, wantTarget *uint) (*verifiedPasskey, error) {
	rp := s.PasskeyRelyingParty()
	w, ok, err := rp.NewWebAuthn()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrPasskeyUnavailable
	}
	if len(body) == 0 {
		return nil, ErrPasskeyMalformed
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, ErrPasskeyMalformed
	}
	now := s.passkeyClock()

	consumed, err := ConsumeChallenge(database.DB, ConsumeChallengeParams{
		UserID: user.ID, Purpose: purpose, FlowToken: flowToken,
		RawChallenge: parsed.Response.CollectedClientData.Challenge,
	}, now)
	switch {
	case errors.Is(err, ErrChallengeUnavailable):
		return nil, ErrPasskeyChallengeExpired
	case errors.Is(err, ErrChallengeMismatch):
		// 不計入鎖定（沒有發生對因子的猜測），原因類別寫進審計
		return nil, &passkeyFailure{reason: PasskeyFailChallengeMismatch, restart: true}
	case err != nil:
		return nil, err
	}
	// 儀式中途對外位址改變：挑戰值已作廢，使用者在新的位址重新開始
	if consumed.RPID != rp.RPID {
		return nil, ErrPasskeyChallengeExpired
	}
	if wantTarget != nil && (consumed.TargetCredentialID == nil || *consumed.TargetCredentialID != *wantTarget) {
		return nil, ErrPasskeyConfirmationMismatch
	}

	var cred model.WebAuthnCredential
	if err := database.DB.Where("credential_id = ?", []byte(parsed.RawID)).Limit(1).Find(&cred).Error; err != nil {
		return nil, err
	}
	switch {
	case cred.ID == 0:
		return nil, s.passkeyFail(user.ID, PasskeyFailCredentialUnknown)
	case cred.UserID != user.ID:
		return nil, s.passkeyFail(user.ID, PasskeyFailCredentialForeign)
	case !rp.PasskeyUsableNow(&cred):
		return nil, s.passkeyFail(user.ID, PasskeyFailCredentialUnknown)
	}

	all, err := ListPasskeys(database.DB, user.ID)
	if err != nil {
		return nil, err
	}
	libCred, err := w.ValidateLogin(newPasskeyUser(user, rp.UsablePasskeys(all)), consumed.Session, parsed)
	if err != nil {
		return nil, s.passkeyFail(user.ID, PasskeyFailSignatureInvalid)
	}
	// 計數器：保存值大於 0 而收到的值小於或等於保存值時拒絕這一次（不永久停用該憑證）
	if libCred.Authenticator.CloneWarning {
		log.Printf("[Passkey] 簽章計數器未遞增，拒絕本次驗證 (userID=%d, passkeyID=%d)", user.ID, cred.ID)
		return nil, s.passkeyFail(user.ID, PasskeyFailCounterRegressed)
	}

	s.mfaStage("passkey-verified-before-write")
	flags := parsed.Response.AuthenticatorData.Flags
	newCount := int64(parsed.Response.AuthenticatorData.Counter)
	// 提交點原子地重判計數器與憑證仍存在：只有在保存值小於收到的值（或雙方皆為零＝驗證器不支援計數）時
	// 才寫入。函式庫的比較用的是先前讀到的值，兩次驗證並行時都可能通過；以實際更新的列數決定這一次是否成立
	res := database.DB.Model(&model.WebAuthnCredential{}).
		Where("id = ? AND user_id = ? AND (sign_count < ? OR (sign_count = 0 AND ? = 0))", cred.ID, user.ID, newCount, newCount).
		Updates(map[string]interface{}{
			"sign_count":    newCount,
			"user_verified": flags.HasUserVerified(),
			"backup_state":  flags.HasBackupState(),
			"last_used_at":  now,
		})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		var still int64
		if err := database.DB.Model(&model.WebAuthnCredential{}).Where("id = ? AND user_id = ?", cred.ID, user.ID).Count(&still).Error; err != nil {
			return nil, err
		}
		if still == 0 {
			log.Printf("[Passkey] 驗證期間憑證已被刪除，本次驗證不成立 (userID=%d, passkeyID=%d)", user.ID, cred.ID)
			return nil, s.passkeyFail(user.ID, PasskeyFailCredentialUnknown)
		}
		log.Printf("[Passkey] 簽章計數器已被並行的驗證推進，拒絕本次驗證 (userID=%d, passkeyID=%d)", user.ID, cred.ID)
		return nil, s.passkeyFail(user.ID, PasskeyFailCounterRegressed)
	}
	cred.LastUsedAt = &now
	return &verifiedPasskey{Credential: cred}, nil
}

// PasskeyOptionsResponse 交給瀏覽器的 passkey 選項。Origin 供前端在呼叫瀏覽器之前比對目前網址。
type PasskeyOptionsResponse struct {
	PublicKey interface{} `json:"publicKey"`
	Origin    string      `json:"origin"`
}

// PasskeyLoginOptions 登入第二步：取得 passkey 的驗證選項（以待驗證憑證為憑）。
//
// 驗證前的四道檢查與驗證碼路徑相同；帳號允許來源不在此判定（尚未通過第二因子者不得探知來源政策）。
func (s *AuthService) PasskeyLoginOptions(pendingToken string) (*PasskeyOptionsResponse, error) {
	user, _, err := s.preMFAVerify(pendingToken)
	if err != nil {
		return nil, err
	}
	rp := s.PasskeyRelyingParty()
	assertion, session, err := BeginPasskeyLogin(database.DB, rp, user)
	if err != nil {
		return nil, withUnavailableReason(rp, user.ID, err)
	}
	if err := IssueChallenge(database.DB, IssueChallengeParams{
		UserID: user.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: pendingToken,
		Session: session, RPID: rp.RPID,
	}, s.passkeyClock()); err != nil {
		return nil, err
	}
	return &PasskeyOptionsResponse{PublicKey: assertion.Response, Origin: rp.Origin}, nil
}

// VerifyPasskeyLogin 登入第二步：以 passkey 簽章交換正式會話（或補綁驗證器 App 的憑證、改密憑證）。
func (s *AuthService) VerifyPasskeyLogin(pendingToken string, credential json.RawMessage) (*LoginResponse, error) {
	user, claims, err := s.preMFAVerify(pendingToken)
	if err != nil {
		return nil, err
	}
	verified, err := s.verifyPasskeyAssertion(user, pendingToken, model.WebAuthnPurposeLogin, credential, nil)
	if err != nil {
		return nil, withUnavailableReason(s.PasskeyRelyingParty(), user.ID, err)
	}
	return s.completeMFALogin(user, claims, MFAFactorPasskey, verified.Credential.Name)
}

// completeMFALogin 第二步通過後的收尾（驗證碼與 passkey 共用）。
//
// 以 passkey 通過、帳號須保留驗證器 App 而尚未啟用時，不發正式會話，改發補綁驗證器 App 的憑證；
// 判定失敗時拒絕（不得當成不受約束）。其餘情形走既有收尾。
func (s *AuthService) completeMFALogin(user *model.User, claims *crypto.Claims, factor, passkeyName string) (*LoginResponse, error) {
	if factor == MFAFactorPasskey && !user.TOTPEnabled {
		constrained, err := s.accountRequiresTOTP(nil, user.ID)
		if err != nil {
			return nil, err
		}
		if constrained {
			bindToken, err := s.jwtManager.GenerateScopedToken(
				user.ID, user.Username, user.EmailString(), primaryRoleOf(user),
				crypto.ScopeMFATOTPBind, mfaEnrollmentTokenTTL, claims.AuthContext,
			)
			if err != nil {
				return nil, err
			}
			resp := &LoginResponse{
				MFATOTPBindRequired: true, TOTPBindToken: bindToken,
				PendingUserID: user.ID, PendingUsername: user.Username,
				MFAFactor: factor, PasskeyName: passkeyName,
			}
			if claims.EffectiveMethod() != crypto.AuthMethodLocalPassword {
				resp.AuthSource = claims.EffectiveMethod()
				resp.AuthProviderID = claims.ProviderID
				resp.AuthProviderName = s.authProviderName(claims.ProviderID)
			}
			return resp, nil
		}
	}
	resp, err := s.finishLoginCarryingContext(user, claims)
	if err != nil {
		return nil, err
	}
	resp.MFAFactor = factor
	resp.PasskeyName = passkeyName
	return resp, nil
}

// secondStepMethods 第二步此刻可用的方式與原因。
//
// passkey 功能不可用時不查憑證表（沒有任何一把能用）。帳號的 passkey 全部登錄於另一個網域時，
// 不論是否另有可用方式（驗證器 App）都回 MFAUnavailablePasskeyOtherDomain，讓登入頁說明
// passkey 為何不在選項裡；這一步在密碼通過之後。
func (s *AuthService) secondStepMethods(user *model.User) ([]string, string, error) {
	methods := []string{}
	if user.TOTPEnabled {
		methods = append(methods, MFAFactorTOTP)
	}
	rp := s.PasskeyRelyingParty()
	hasOtherDomain := false
	if rp.Available {
		all, err := ListPasskeys(database.DB, user.ID)
		if err != nil {
			return nil, "", err
		}
		if len(rp.UsablePasskeys(all)) > 0 {
			methods = append(methods, MFAFactorPasskey)
		} else if len(all) > 0 {
			hasOtherDomain = true
		}
	}
	if len(methods) > 0 {
		if hasOtherDomain {
			return methods, MFAUnavailablePasskeyOtherDomain, nil
		}
		return methods, "", nil
	}
	if !rp.Available {
		return methods, string(rp.Reason), nil
	}
	if hasOtherDomain {
		return methods, MFAUnavailablePasskeyOtherDomain, nil
	}
	return methods, "", nil
}

// enrollmentMethods 註冊步驟可選的方式：驗證器 App 恆可選；passkey 功能可用且帳號不須保留驗證器 App 時加上 passkey。
//
// totpRequired 為真＝passkey 功能可用、但帳號須保留驗證器 App 而只列驗證器 App（與「功能不可用」區分）。
func (s *AuthService) enrollmentMethods(user *model.User) (methods []string, totpRequired bool, err error) {
	methods = []string{MFAFactorTOTP}
	if !s.PasskeyRelyingParty().Available {
		return methods, false, nil
	}
	constrained, err := s.accountRequiresTOTP(nil, user.ID)
	if err != nil {
		return nil, false, err
	}
	if constrained {
		return methods, true, nil
	}
	return append(methods, MFAFactorPasskey), false, nil
}
