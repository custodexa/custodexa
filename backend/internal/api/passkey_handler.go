package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/gin-gonic/gin"
)

// passkey 的端點：登入第二步、自助管理與增刪前的確認、強制註冊。
//
// 審計：對使用者的驗證失敗訊息不分原因，原因類別只寫進審計列的 Details（reason）。
// passkey 名稱可寫進審計，憑證資料（識別碼、公鑰、簽章）一律不寫。

// passkeyErrorStatus passkey 相關 sentinel 的 HTTP 狀態；不認得的回 fallback。
func passkeyErrorStatus(err error, fallback int) int {
	switch {
	case errors.Is(err, identity.ErrAccountLocked):
		return http.StatusLocked
	case errors.Is(err, identity.ErrPasskeyVerifyFailed),
		errors.Is(err, identity.ErrMFAPendingTokenInvalid),
		errors.Is(err, identity.ErrUserInactive):
		return http.StatusUnauthorized
	case errors.Is(err, identity.ErrPasskeyNotFound):
		return http.StatusNotFound
	case errors.Is(err, identity.ErrPasskeyNameTaken),
		errors.Is(err, identity.ErrPasskeyAlreadyRegistered),
		errors.Is(err, identity.ErrMFAAlreadyEnrolled):
		return http.StatusConflict
	case errors.Is(err, identity.ErrPasskeyUnavailable),
		errors.Is(err, identity.ErrNoUsablePasskey),
		errors.Is(err, identity.ErrPasskeyChallengeExpired),
		errors.Is(err, identity.ErrPasskeyMalformed),
		errors.Is(err, identity.ErrPasskeyLimitReached),
		errors.Is(err, identity.ErrPasskeyNameInvalid),
		errors.Is(err, identity.ErrPasskeyRegistrationFailed),
		errors.Is(err, identity.ErrPasskeyConfirmationRequired),
		errors.Is(err, identity.ErrPasskeyConfirmationNotNeeded),
		errors.Is(err, identity.ErrPasskeyConfirmWithCode),
		errors.Is(err, identity.ErrPasskeyConfirmationMismatch),
		errors.Is(err, identity.ErrPasskeyConfirmPurposeInvalid),
		errors.Is(err, identity.ErrPasskeyNoUsableFactor),
		errors.Is(err, identity.ErrPasskeyRequiresTOTP),
		errors.Is(err, identity.ErrPasskeysBlockTOTPRemoval),
		errors.Is(err, identity.ErrMFAInvalidCode),
		errors.Is(err, identity.ErrMFAReplay),
		errors.Is(err, identity.ErrMFACurrentCodeRequired),
		errors.Is(err, identity.ErrMFASetupRequired):
		return http.StatusBadRequest
	}
	return principalErrorStatus(err, fallback)
}

// passkeySentinelCode passkey 相關 sentinel 的機器碼；其餘交給 mfaSentinelCode。
// 鎖定排在驗證失敗之前：達門檻的那一次同時是驗證失敗與鎖定，回鎖定。
func passkeySentinelCode(err error) apierror.ErrCode {
	switch {
	case errors.Is(err, identity.ErrAccountLocked):
		return apierror.CodeAccountLocked
	case errors.Is(err, identity.ErrPasskeyVerifyFailed):
		return apierror.CodePasskeyVerifyFailed
	case errors.Is(err, identity.ErrPasskeyUnavailable):
		return apierror.CodePasskeyUnavailable
	case errors.Is(err, identity.ErrNoUsablePasskey):
		return apierror.CodePasskeyNoUsable
	case errors.Is(err, identity.ErrPasskeyChallengeExpired):
		return apierror.CodePasskeyChallengeExpired
	case errors.Is(err, identity.ErrPasskeyMalformed):
		return apierror.CodePasskeyMalformed
	case errors.Is(err, identity.ErrPasskeyLimitReached):
		return apierror.CodePasskeyLimitReached
	case errors.Is(err, identity.ErrPasskeyNameInvalid):
		return apierror.CodePasskeyNameInvalid
	case errors.Is(err, identity.ErrPasskeyNameTaken):
		return apierror.CodePasskeyNameTaken
	case errors.Is(err, identity.ErrPasskeyNotFound):
		return apierror.CodePasskeyNotFound
	case errors.Is(err, identity.ErrPasskeyAlreadyRegistered):
		return apierror.CodePasskeyAlreadyRegistered
	case errors.Is(err, identity.ErrPasskeyRegistrationFailed):
		return apierror.CodePasskeyRegistrationFailed
	case errors.Is(err, identity.ErrPasskeyConfirmationRequired):
		return apierror.CodePasskeyConfirmationRequired
	case errors.Is(err, identity.ErrPasskeyConfirmationNotNeeded):
		return apierror.CodePasskeyConfirmationNotNeeded
	case errors.Is(err, identity.ErrPasskeyConfirmWithCode):
		return apierror.CodePasskeyConfirmWithCode
	case errors.Is(err, identity.ErrPasskeyConfirmationMismatch):
		return apierror.CodePasskeyConfirmationMismatch
	case errors.Is(err, identity.ErrPasskeyConfirmPurposeInvalid):
		return apierror.CodePasskeyConfirmPurposeInvalid
	case errors.Is(err, identity.ErrPasskeyNoUsableFactor):
		return apierror.CodePasskeyNoUsableFactor
	case errors.Is(err, identity.ErrPasskeyRequiresTOTP):
		return apierror.CodePasskeyRequiresTOTP
	case errors.Is(err, identity.ErrPasskeysBlockTOTPRemoval):
		return apierror.CodePasskeyDeleteFirst
	}
	return mfaSentinelCode(err)
}

// respondPasskeyError passkey 端點的統一失敗回應：5xx 泛化，4xx 依 sentinel 給機器碼。
func respondPasskeyError(c *gin.Context, status int, err error, internalCode apierror.ErrCode) {
	if respondPrincipalError(c, err) {
		return
	}
	if status >= http.StatusInternalServerError {
		apierror.RespondInternal(c, status, internalCode, err)
		return
	}
	apierror.Respond(c, status, passkeySentinelCode(err), nil)
}

// passkeyAuditStatus 確認不成立、被規則擋下的回 denied；其餘失敗回 failure。
func passkeyAuditStatus(err error) model.AuditStatus {
	switch {
	case errors.Is(err, identity.ErrAccountLocked),
		errors.Is(err, identity.ErrPasskeyConfirmationRequired),
		errors.Is(err, identity.ErrPasskeyConfirmationMismatch),
		errors.Is(err, identity.ErrPasskeyNoUsableFactor),
		errors.Is(err, identity.ErrPasskeyRequiresTOTP),
		errors.Is(err, identity.ErrPasskeysBlockTOTPRemoval),
		errors.Is(err, identity.ErrMFAInvalidCode),
		errors.Is(err, identity.ErrMFAReplay),
		errors.Is(err, identity.ErrMFAAlreadyEnrolled):
		return model.StatusDenied
	}
	return model.StatusFailure
}

// passkeyAuditDetails 審計列的 Details：因子種類、passkey 名稱、失敗原因類別（皆可省略）。
func passkeyAuditDetails(passkeyName string, err error) string {
	return passkeyAuditDetailsWith(passkeyName, err, nil)
}

// passkeyAuditDetailsWith 同 passkeyAuditDetails，另併入操作的附帶事實（confirmed_with、old_name；值為空字串的鍵不寫）。
func passkeyAuditDetailsWith(passkeyName string, err error, extra map[string]string) string {
	m := map[string]any{"mfa_factor": identity.MFAFactorPasskey}
	if passkeyName != "" {
		m["passkey_name"] = passkeyName
	}
	if reason := identity.PasskeyFailureReason(err); reason != "" {
		m["reason"] = reason
	}
	for k, v := range extra {
		if v != "" {
			m[k] = v
		}
	}
	b, mErr := json.Marshal(m)
	if mErr != nil {
		return ""
	}
	return string(b)
}

// mfaSuccessDetails 第二步成功列的 Details：標示第二步使用的因子種類（驗證碼或 passkey；passkey 另帶名稱），
// 經外部認證時另帶認證方式與身分提供者。回應沒有因子種類時（不經第二步）維持只有 provider 標註。
func mfaSuccessDetails(resp *identity.LoginResponse) string {
	return mfaSuccessDetailsWith(resp, nil)
}

// mfaSuccessDetailsWith 同 mfaSuccessDetails，另併入附帶事實（強制註冊的 confirmed_with）。
func mfaSuccessDetailsWith(resp *identity.LoginResponse, extra map[string]string) string {
	if resp == nil || resp.MFAFactor == "" {
		return authProviderDetails(resp)
	}
	m := map[string]any{"mfa_factor": resp.MFAFactor}
	for k, v := range extra {
		if v != "" {
			m[k] = v
		}
	}
	if resp.MFAFactor == identity.MFAFactorPasskey {
		m["passkey_name"] = resp.PasskeyName
	}
	if resp.AuthSource != "" {
		m["provider_id"] = resp.AuthProviderID
		m["provider_name"] = resp.AuthProviderName
		m["auth_method"] = resp.AuthSource
	}
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(b)
}

// --- 登入第二步（公開路由，以待驗證憑證為憑） ---

type passkeyPendingRequest struct {
	PendingToken string `json:"pending_token" binding:"required"`
}

type passkeyVerifyRequest struct {
	PendingToken string          `json:"pending_token" binding:"required"`
	Credential   json.RawMessage `json:"credential" binding:"required"`
}

// MFAPasskeyOptions 登入第二步：取得 passkey 驗證選項。帳號允許來源不在此判定
// （尚未通過第二因子者不得探知來源政策；回應不因來源而不同）。
func (h *AuthHandler) MFAPasskeyOptions(c *gin.Context) {
	var req passkeyPendingRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadRequestFormat, nil)
		return
	}
	resp, err := h.authService.PasskeyLoginOptions(req.PendingToken)
	if err != nil {
		status := passkeyErrorStatus(err, http.StatusInternalServerError)
		h.auditSecondStep(c, req.PendingToken, model.ActionLogin, model.StatusFailure, status, err.Error(),
			passkeyAuditDetails("", err))
		respondPasskeyError(c, status, err, apierror.CodeInternalMFAVerify)
		return
	}
	c.JSON(http.StatusOK, resp)
}

// MFAPasskeyVerify 登入第二步：以 passkey 簽章換正式會話（或補綁驗證器 App 的憑證、改密憑證）。
func (h *AuthHandler) MFAPasskeyVerify(c *gin.Context) {
	var req passkeyVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadRequestFormat, nil)
		return
	}
	resp, err := h.authService.VerifyPasskeyLogin(req.PendingToken, req.Credential)
	if err != nil {
		status := passkeyErrorStatus(err, http.StatusInternalServerError)
		// 公開端點無認證 context，失敗直記（原因類別只進審計）；帳號取自待驗證憑證
		h.auditSecondStep(c, req.PendingToken, model.ActionLogin, model.StatusFailure, status, err.Error(),
			passkeyAuditDetails("", err))
		respondPasskeyError(c, status, err, apierror.CodeInternalMFAVerify)
		return
	}

	// 來源限定：與驗證碼路徑同一時點——passkey 已通過，其後每條分支都會發出正式會話、
	// 補綁驗證器 App 的憑證或改密憑證，故判定放在分岔之前一次涵蓋。拒絕不計入失敗次數
	subjectID, subjectName := loginSubject(resp)
	if !h.requireSourceAllowed(c, subjectID, func(note string) {
		h.auditAuthEventFull(c, subjectID, subjectName, model.ActionLogin, model.StatusDenied,
			http.StatusForbidden, annotateAuthSource(note, resp.AuthSource), 0, mfaSuccessDetails(resp))
	}) {
		return
	}

	switch {
	case resp.MFATOTPBindRequired:
		h.auditMFALoginSuccess(c, resp.PendingUserID, resp.PendingUsername, "mfa_totp_bind_required", resp)
		c.JSON(http.StatusOK, resp)
		return
	case resp.PasswordChangeRequired:
		h.auditMFALoginSuccess(c, resp.PendingUserID, resp.PendingUsername, "password_change_required", resp)
		c.JSON(http.StatusOK, resp)
		return
	}
	h.auditMFALoginSuccess(c, resp.User.ID, resp.User.Username, "", resp)
	h.refreshCookies.SetFromLogin(c, resp)
	h.observeLoginSource(c, resp)
	c.JSON(http.StatusOK, resp)
}

// --- 強制註冊（公開路由，以第一次註冊的憑證為憑） ---

type passkeyEnrollFinishRequest struct {
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential" binding:"required"`
}

// MFAEnrollPasskeyOptions 強制註冊：取得 passkey 登錄選項。
func (h *AuthHandler) MFAEnrollPasskeyOptions(c *gin.Context) {
	token := extractBearer(c)
	if token == "" {
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeMFAEnrollTokenMissing, nil)
		return
	}
	// 來源限定：憑證驗證之後、寫入挑戰值之前
	if subject, known := h.authService.EnrollmentTokenSubject(token); known {
		if !h.requireSourceAllowed(c, subject, func(note string) {
			h.auditSecondStep(c, token, model.ActionUpdate, model.StatusDenied, http.StatusForbidden, note, "")
		}) {
			return
		}
	}
	resp, err := h.authService.EnrollmentPasskeyOptions(token)
	if err != nil {
		status := passkeyErrorStatus(err, http.StatusInternalServerError)
		h.auditSecondStep(c, token, model.ActionCreate, passkeyAuditStatus(err), status, err.Error(),
			passkeyAuditDetails("", err))
		respondPasskeyError(c, status, err, apierror.CodeInternalMFAEnroll)
		return
	}
	c.JSON(http.StatusOK, resp)
}

// MFAEnrollPasskeyFinish 強制註冊：以 passkey 完成登錄並直接換發正式會話。
func (h *AuthHandler) MFAEnrollPasskeyFinish(c *gin.Context) {
	token := extractBearer(c)
	if token == "" {
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeMFAEnrollTokenMissing, nil)
		return
	}
	var req passkeyEnrollFinishRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadRequestFormat, nil)
		return
	}
	// 來源限定：憑證驗證之後、寫入第二因子之前
	if subject, known := h.authService.EnrollmentTokenSubject(token); known {
		if !h.requireSourceAllowed(c, subject, func(note string) {
			h.auditSecondStep(c, token, model.ActionUpdate, model.StatusDenied, http.StatusForbidden, note, "")
		}) {
			return
		}
	}
	resp, err := h.authService.EnrollmentPasskeyFinish(token, req.Name, req.Credential)
	if err != nil {
		status := passkeyErrorStatus(err, http.StatusInternalServerError)
		h.auditSecondStep(c, token, model.ActionCreate, passkeyAuditStatus(err), status, err.Error(),
			passkeyAuditDetails("", err))
		respondPasskeyError(c, status, err, apierror.CodeInternalMFAEnroll)
		return
	}
	// 強制註冊＝帳號當時沒有任何第二因子，登錄免確認
	enrolled := map[string]string{"confirmed_with": identity.PasskeyConfirmedWithNone}
	if resp.PasswordChangeRequired {
		h.auditAuthEventFull(c, resp.PendingUserID, resp.PendingUsername, model.ActionLogin, model.StatusSuccess, http.StatusOK,
			annotateAuthSource("mfa_enrolled_password_change_required", resp.AuthSource), 0, mfaSuccessDetailsWith(resp, enrolled))
		c.JSON(http.StatusOK, resp)
		return
	}
	h.auditAuthEventFull(c, resp.User.ID, resp.User.Username, model.ActionLogin, model.StatusSuccess, http.StatusOK,
		annotateAuthSource("mfa_enrolled", resp.AuthSource), 0, mfaSuccessDetailsWith(resp, enrolled))
	h.refreshCookies.SetFromLogin(c, resp)
	h.observeLoginSource(c, resp)
	c.JSON(http.StatusOK, resp)
}

// --- 自助管理（正式會話，只能操作自己的） ---

type passkeyConfirmationBody struct {
	Code             string          `json:"code"`
	PasskeyAssertion json.RawMessage `json:"passkey_assertion"`
}

func (b passkeyConfirmationBody) toConfirmation() identity.PasskeyConfirmation {
	return identity.PasskeyConfirmation{Code: b.Code, PasskeyAssertion: b.PasskeyAssertion}
}

// bindOptionalJSON 解析可為空的本體；空本體視為零值。
func bindOptionalJSON(c *gin.Context, dst any) bool {
	if c.Request.ContentLength == 0 {
		return true
	}
	if err := c.ShouldBindJSON(dst); err != nil && !errors.Is(err, io.EOF) {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadRequestFormat, nil)
		return false
	}
	return true
}

// parsePasskeyID 路徑上的 passkey 識別。
func parsePasskeyID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeInvalidID, map[string]any{"resource": "passkey"})
		return 0, false
	}
	return uint(id), true
}

// PasskeyList 自己的 passkey 清單與功能可用狀態（唯讀）。
func (h *AuthHandler) PasskeyList(c *gin.Context) {
	userID, _, ok := currentUser(c)
	if !ok {
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeUnauthenticated, nil)
		return
	}
	res, err := h.authService.ListOwnPasskeys(userID)
	if err != nil {
		respondPasskeyError(c, passkeyErrorStatus(err, http.StatusInternalServerError), err, apierror.CodeInternalMFASetup)
		return
	}
	body := gin.H{
		"data":               res.Passkeys,
		"total":              len(res.Passkeys),
		"limit":              identity.PasskeysPerUser,
		"available":          res.Available,
		"unavailable_reason": res.UnavailableReason,
	}
	// origin：與選項端點同一個值，頁面一載入即可判斷是否自其他網址開啟；功能不可用時不帶
	if res.Available && res.Origin != "" {
		body["origin"] = res.Origin
	}
	c.JSON(http.StatusOK, body)
}

// passkeyAudit 自助端點的審計包覆。
func (h *AuthHandler) passkeyAudit(c *gin.Context, userID uint, username string, action model.AuditAction,
	status model.AuditStatus, code int, errMsg, passkeyName string, passkeyID uint, err error) {
	h.passkeyAuditWith(c, userID, username, action, status, code, errMsg, passkeyName, passkeyID, err, nil)
}

// passkeyAuditWith 同 passkeyAudit，另帶附帶事實（confirmed_with、old_name）。
func (h *AuthHandler) passkeyAuditWith(c *gin.Context, userID uint, username string, action model.AuditAction,
	status model.AuditStatus, code int, errMsg, passkeyName string, passkeyID uint, err error, extra map[string]string) {
	h.auditAuthEventFull(c, userID, username, action, status, code, errMsg, passkeyID, passkeyAuditDetailsWith(passkeyName, err, extra))
}

// PasskeyRegisterOptions 自助登錄：取得登錄選項。帳號已有第二因子時，確認隨本請求送出並在此取用。
func (h *AuthHandler) PasskeyRegisterOptions(c *gin.Context) {
	userID, username, ok := currentUser(c)
	if !ok {
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeUnauthenticated, nil)
		return
	}
	var req passkeyConfirmationBody
	if !bindOptionalJSON(c, &req) {
		return
	}
	if !h.requireSourceAllowed(c, userID, func(note string) {
		h.auditAuthEvent(c, userID, username, model.ActionCreate, model.StatusDenied, http.StatusForbidden, note)
	}) {
		return
	}
	resp, err := h.authService.BeginOwnPasskeyRegistration(userID, extractBearer(c), req.toConfirmation())
	if err != nil {
		status := passkeyErrorStatus(err, http.StatusInternalServerError)
		h.passkeyAudit(c, userID, username, model.ActionCreate, passkeyAuditStatus(err), status, err.Error(), "", 0, err)
		respondPasskeyError(c, status, err, apierror.CodeInternalMFASetup)
		return
	}
	c.JSON(http.StatusOK, resp)
}

type passkeyRegisterFinishRequest struct {
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential" binding:"required"`
}

// PasskeyRegisterFinish 自助登錄：完成。
func (h *AuthHandler) PasskeyRegisterFinish(c *gin.Context) {
	userID, username, ok := currentUser(c)
	if !ok {
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeUnauthenticated, nil)
		return
	}
	var req passkeyRegisterFinishRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadRequestFormat, nil)
		return
	}
	if !h.requireSourceAllowed(c, userID, func(note string) {
		h.auditAuthEvent(c, userID, username, model.ActionCreate, model.StatusDenied, http.StatusForbidden, note)
	}) {
		return
	}
	ch, err := h.authService.FinishOwnPasskeyRegistrationChange(userID, extractBearer(c), req.Name, req.Credential)
	if err != nil {
		status := passkeyErrorStatus(err, http.StatusInternalServerError)
		h.passkeyAudit(c, userID, username, model.ActionCreate, passkeyAuditStatus(err), status, err.Error(), "", 0, err)
		respondPasskeyError(c, status, err, apierror.CodeInternalMFASetup)
		return
	}
	row := ch.Passkey
	h.passkeyAuditWith(c, userID, username, model.ActionCreate, model.StatusSuccess, http.StatusOK, "", row.Name, row.ID, nil,
		map[string]string{"confirmed_with": ch.ConfirmedWith})
	c.JSON(http.StatusOK, gin.H{"data": identity.PasskeyView{ID: row.ID, Name: row.Name, CreatedAt: row.CreatedAt, UsableNow: true}})
}

type passkeyRenameRequest struct {
	Name string `json:"name"`
}

// PasskeyRename 改名（不需要確認）。
func (h *AuthHandler) PasskeyRename(c *gin.Context) {
	userID, username, ok := currentUser(c)
	if !ok {
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeUnauthenticated, nil)
		return
	}
	id, ok := parsePasskeyID(c)
	if !ok {
		return
	}
	var req passkeyRenameRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadRequestFormat, nil)
		return
	}
	ch, err := h.authService.RenameOwnPasskeyChange(userID, id, req.Name)
	if err != nil {
		status := passkeyErrorStatus(err, http.StatusInternalServerError)
		h.passkeyAudit(c, userID, username, model.ActionUpdate, passkeyAuditStatus(err), status, err.Error(), "", 0, err)
		respondPasskeyError(c, status, err, apierror.CodeInternalMFASetup)
		return
	}
	row := ch.Passkey
	// passkey_name 是新名稱，old_name 是改名前的名稱
	h.passkeyAuditWith(c, userID, username, model.ActionUpdate, model.StatusSuccess, http.StatusOK, "", row.Name, row.ID, nil,
		map[string]string{"old_name": ch.OldName})
	c.JSON(http.StatusOK, gin.H{"data": gin.H{"id": row.ID, "name": row.Name}})
}

// PasskeyDelete 刪除自己的一把 passkey。確認（驗證碼或為這一把發出的 passkey 確認）隨本請求送出。
func (h *AuthHandler) PasskeyDelete(c *gin.Context) {
	userID, username, ok := currentUser(c)
	if !ok {
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeUnauthenticated, nil)
		return
	}
	id, ok := parsePasskeyID(c)
	if !ok {
		return
	}
	var req passkeyConfirmationBody
	if !bindOptionalJSON(c, &req) {
		return
	}
	if !h.requireSourceAllowed(c, userID, func(note string) {
		h.auditAuthEvent(c, userID, username, model.ActionDelete, model.StatusDenied, http.StatusForbidden, note)
	}) {
		return
	}
	ch, err := h.authService.DeleteOwnPasskeyChange(userID, id, extractBearer(c), req.toConfirmation())
	if err != nil {
		status := passkeyErrorStatus(err, http.StatusInternalServerError)
		// 目標存在且屬於本人時才帶名稱（服務只在這時回結果）；不存在或屬於他人時不帶，回應也不分原因
		name := ""
		if ch != nil && ch.Passkey != nil {
			name = ch.Passkey.Name
		}
		h.passkeyAudit(c, userID, username, model.ActionDelete, passkeyAuditStatus(err), status, err.Error(), name, 0, err)
		respondPasskeyError(c, status, err, apierror.CodeInternalMFASetup)
		return
	}
	row := ch.Passkey
	h.passkeyAuditWith(c, userID, username, model.ActionDelete, model.StatusSuccess, http.StatusOK, "", row.Name, row.ID, nil,
		map[string]string{"confirmed_with": ch.ConfirmedWith})
	c.JSON(http.StatusOK, gin.H{})
}

type passkeyConfirmOptionsRequest struct {
	Purpose   string `json:"purpose" binding:"required"`
	PasskeyID *uint  `json:"passkey_id"`
}

// PasskeyConfirmOptions 取得「以既有 passkey 確認」的挑戰值（用途：register、totp、delete）。
func (h *AuthHandler) PasskeyConfirmOptions(c *gin.Context) {
	userID, username, ok := currentUser(c)
	if !ok {
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeUnauthenticated, nil)
		return
	}
	var req passkeyConfirmOptionsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadRequestFormat, nil)
		return
	}
	if !h.requireSourceAllowed(c, userID, func(note string) {
		h.auditAuthEvent(c, userID, username, model.ActionUpdate, model.StatusDenied, http.StatusForbidden, note)
	}) {
		return
	}
	resp, err := h.authService.BeginPasskeyConfirmation(userID, extractBearer(c), req.Purpose, req.PasskeyID)
	if err != nil {
		status := passkeyErrorStatus(err, http.StatusInternalServerError)
		respondPasskeyError(c, status, err, apierror.CodeInternalMFASetup)
		return
	}
	c.JSON(http.StatusOK, resp)
}

// isPasskeyConfirmError 驗證器 App 設定端點遇到的 passkey 確認類錯誤。
func isPasskeyConfirmError(err error) bool {
	return errors.Is(err, identity.ErrPasskeyVerifyFailed) ||
		errors.Is(err, identity.ErrPasskeyConfirmationRequired) ||
		errors.Is(err, identity.ErrPasskeyNoUsableFactor) ||
		errors.Is(err, identity.ErrPasskeyChallengeExpired) ||
		errors.Is(err, identity.ErrPasskeyMalformed) ||
		errors.Is(err, identity.ErrPasskeyUnavailable) ||
		errors.Is(err, identity.ErrPasskeysBlockTOTPRemoval)
}
