package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/config"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/custodexa/backend/internal/modules/policy"
	"github.com/descope/virtualwebauthn"
	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
)

// 稽核明細的附帶事實：登錄與刪除的確認方式（confirmed_with）、改名前的名稱（old_name）、刪除被拒列的
// passkey 名稱（只在目標存在且屬於本人時）、登入第二步沒有可用 passkey 時的原因類別（reason）、
// 管理端停用的目標帳號名稱（target_username）。對使用者的回應不變。

const pkAuditSession = "pk-audit-session"

// authed 以已認證脈絡打一個端點（模擬認證中介層已設好身分；flow token 以 Bearer 帶入）。
func (e *authSrcEnv) authed(t *testing.T, method, path string, handler gin.HandlerFunc, uid uint, username string,
	params map[string]string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	r := gin.New()
	r.Handle(method, path, func(c *gin.Context) {
		c.Set("userID", uid)
		c.Set("username", username)
		handler(c)
	})
	target := path
	for k, v := range params {
		target = strings.ReplaceAll(target, ":"+k, v)
	}
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pkAuditSession)
	req.RemoteAddr = authSrcRemoteAddr
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// lastRow 最後一筆審計列與其 details。
func (e *authSrcEnv) lastRow(t *testing.T) (model.AuditLog, map[string]any) {
	t.Helper()
	rows := e.rows(t)
	if len(rows) == 0 {
		t.Fatal("應有審計列")
	}
	r := rows[len(rows)-1]
	d := map[string]any{}
	if r.Details != "" {
		if err := json.Unmarshal([]byte(r.Details), &d); err != nil {
			t.Fatalf("details 不是 JSON：%q", r.Details)
		}
	}
	return r, d
}

// attestFor 以新的軟體金鑰回應登錄選項。
func attestFor(t *testing.T, opts *identity.PasskeyOptionsResponse) (*apiKey, []byte) {
	t.Helper()
	raw, _ := json.Marshal(opts.PublicKey)
	aopts, err := virtualwebauthn.ParseAttestationOptions(string(raw))
	if err != nil {
		t.Fatalf("ParseAttestationOptions: %v", err)
	}
	k := &apiKey{
		authn: virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserNotVerified: true}),
		key:   virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
	k.authn.AddCredential(k.key)
	return k, []byte(virtualwebauthn.CreateAttestationResponse(apiPasskeyRP, k.authn, k.key, *aopts))
}

// signConfirm 以金鑰簽一次確認選項。
func (k *apiKey) signConfirm(t *testing.T, opts *identity.PasskeyOptionsResponse) []byte {
	t.Helper()
	b, _ := json.Marshal(opts)
	return k.signOptions(t, b)
}

func newPasskeyAuditEnv(t *testing.T) *authSrcEnv {
	t.Helper()
	e := setupAuthSourceEnv(t)
	if err := e.db.AutoMigrate(&model.WebAuthnChallenge{}, &model.WebAuthnCredential{}); err != nil {
		t.Fatal(err)
	}
	e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
	return e
}

func (e *authSrcEnv) finishViaHandler(t *testing.T, name string, body []byte) (model.AuditLog, map[string]any) {
	t.Helper()
	e.clearAudit(t)
	w := e.authed(t, http.MethodPost, "/api/v1/auth/passkeys/register/finish", e.h.PasskeyRegisterFinish,
		e.uid, "source-subject", nil, map[string]any{"name": name, "credential": json.RawMessage(body)})
	if w.Code != http.StatusOK {
		t.Fatalf("登錄完成應成功：%d %s", w.Code, w.Body.String())
	}
	return e.lastRow(t)
}

// TestPasskeyAuditConfirmedWithAndRename 登錄（免確認、以 passkey 確認）、改名、刪除成功列的附帶事實。
func TestPasskeyAuditConfirmedWithAndRename(t *testing.T) {
	e := newPasskeyAuditEnv(t)

	// 第一把：帳號沒有任何第二因子，免確認
	opts, err := e.auth.BeginOwnPasskeyRegistration(e.uid, pkAuditSession, identity.PasskeyConfirmation{})
	if err != nil {
		t.Fatal(err)
	}
	k1, body := attestFor(t, opts)
	r, d := e.finishViaHandler(t, "first key", body)
	if r.Action != model.ActionCreate || r.Status != model.StatusSuccess || d["confirmed_with"] != "none" ||
		d["passkey_name"] != "first key" || d["mfa_factor"] != "passkey" {
		t.Fatalf("第一把的登錄列應為 confirmed_with=none：%s %s %s", r.Action, r.Status, r.Details)
	}

	// 第二把：以第一把 passkey 確認
	copts, err := e.auth.BeginPasskeyConfirmation(e.uid, pkAuditSession, identity.PasskeyConfirmForRegister, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts, err = e.auth.BeginOwnPasskeyRegistration(e.uid, pkAuditSession,
		identity.PasskeyConfirmation{PasskeyAssertion: k1.signConfirm(t, copts)})
	if err != nil {
		t.Fatal(err)
	}
	_, body = attestFor(t, opts)
	r, d = e.finishViaHandler(t, "second key", body)
	if r.Status != model.StatusSuccess || d["confirmed_with"] != "passkey" || d["passkey_name"] != "second key" {
		t.Fatalf("第二把的登錄列應為 confirmed_with=passkey：%s", r.Details)
	}
	var second model.WebAuthnCredential
	e.db.Where("user_id = ? AND name = ?", e.uid, "second key").First(&second)

	// 改名：passkey_name 為新名稱、old_name 為舊名稱
	e.clearAudit(t)
	w := e.authed(t, http.MethodPatch, "/api/v1/auth/passkeys/:id", e.h.PasskeyRename, e.uid, "source-subject",
		map[string]string{"id": uintToStr(second.ID)}, map[string]string{"name": "renamed key"})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "old_name") {
		t.Fatalf("改名應成功且回應不變：%d %s", w.Code, w.Body.String())
	}
	r, d = e.lastRow(t)
	if r.Action != model.ActionUpdate || d["passkey_name"] != "renamed key" || d["old_name"] != "second key" {
		t.Fatalf("改名列應帶新舊名稱：%s", r.Details)
	}
	if _, has := d["confirmed_with"]; has {
		t.Fatalf("改名不需要確認，不帶 confirmed_with：%s", r.Details)
	}

	// 刪除：以 passkey（被刪的這一把以外的第一把）確認
	e.clearAudit(t)
	target := second.ID
	dopts, err := e.auth.BeginPasskeyConfirmation(e.uid, pkAuditSession, identity.PasskeyConfirmForDelete, &target)
	if err != nil {
		t.Fatal(err)
	}
	w = e.authed(t, http.MethodDelete, "/api/v1/auth/passkeys/:id", e.h.PasskeyDelete, e.uid, "source-subject",
		map[string]string{"id": uintToStr(second.ID)}, map[string]any{"passkey_assertion": json.RawMessage(k1.signConfirm(t, dopts))})
	if w.Code != http.StatusOK {
		t.Fatalf("刪除應成功：%d %s", w.Code, w.Body.String())
	}
	r, d = e.lastRow(t)
	if r.Action != model.ActionDelete || r.Status != model.StatusSuccess || d["confirmed_with"] != "passkey" ||
		d["passkey_name"] != "renamed key" {
		t.Fatalf("刪除列應為 confirmed_with=passkey：%s", r.Details)
	}
}

// TestPasskeyAuditConfirmedWithTOTP 已啟用驗證器 App 的帳號：登錄與刪除以驗證碼確認。
func TestPasskeyAuditConfirmedWithTOTP(t *testing.T) {
	e := newPasskeyAuditEnv(t)
	e.enableTOTP(t) // 綁定碼用前一個時間窗

	code, _ := totp.GenerateCode(e.totpSecret, time.Now())
	opts, err := e.auth.BeginOwnPasskeyRegistration(e.uid, pkAuditSession, identity.PasskeyConfirmation{Code: code})
	if err != nil {
		t.Fatal(err)
	}
	_, body := attestFor(t, opts)
	r, d := e.finishViaHandler(t, "totp-confirmed", body)
	if d["confirmed_with"] != "totp" || r.Status != model.StatusSuccess {
		t.Fatalf("以驗證碼確認的登錄列應為 confirmed_with=totp：%s", r.Details)
	}
	var row model.WebAuthnCredential
	e.db.Where("user_id = ?", e.uid).First(&row)

	e.clearAudit(t)
	next, _ := totp.GenerateCode(e.totpSecret, time.Now().Add(totpTestPeriod))
	w := e.authed(t, http.MethodDelete, "/api/v1/auth/passkeys/:id", e.h.PasskeyDelete, e.uid, "source-subject",
		map[string]string{"id": uintToStr(row.ID)}, map[string]string{"code": next})
	if w.Code != http.StatusOK {
		t.Fatalf("刪除應成功：%d %s", w.Code, w.Body.String())
	}
	r, d = e.lastRow(t)
	if r.Status != model.StatusSuccess || d["confirmed_with"] != "totp" || d["passkey_name"] != "totp-confirmed" {
		t.Fatalf("以驗證碼確認的刪除列應為 confirmed_with=totp：%s", r.Details)
	}
}

// TestPasskeyAuditDeleteRefusedName 刪除被拒：自己的那一把帶名稱；不存在或屬於他人時不帶名稱，回應相同。
func TestPasskeyAuditDeleteRefusedName(t *testing.T) {
	e := newPasskeyAuditEnv(t)
	apiRegisterPasskey(t, e.auth, e.uid, "mine")
	var mine model.WebAuthnCredential
	e.db.Where("user_id = ?", e.uid).First(&mine)

	other := &model.User{Username: "someone-else", Password: "x", Active: true}
	if err := e.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	apiRegisterPasskey(t, e.auth, other.ID, "theirs-secret-name")
	var theirs model.WebAuthnCredential
	e.db.Where("user_id = ?", other.ID).First(&theirs)

	del := func(id uint) (*httptest.ResponseRecorder, model.AuditLog, map[string]any) {
		e.clearAudit(t)
		w := e.authed(t, http.MethodDelete, "/api/v1/auth/passkeys/:id", e.h.PasskeyDelete, e.uid, "source-subject",
			map[string]string{"id": uintToStr(id)}, map[string]any{})
		r, d := e.lastRow(t)
		return w, r, d
	}

	// 自己的：沒有附確認 → 被拒，帶名稱
	w, r, d := del(mine.ID)
	if w.Code != http.StatusBadRequest || r.Status != model.StatusDenied || d["passkey_name"] != "mine" {
		t.Fatalf("自己的那一把被拒應帶名稱：%d %s %s", w.Code, r.Status, r.Details)
	}
	if strings.Contains(w.Body.String(), "mine") {
		t.Fatal("回應不得帶名稱")
	}

	// 他人的與不存在的：不帶名稱，回應相同
	wOther, rOther, dOther := del(theirs.ID)
	wMissing, _, dMissing := del(999999)
	if _, has := dOther["passkey_name"]; has || strings.Contains(rOther.Details, "theirs-secret-name") {
		t.Fatalf("他人的 passkey 不得在審計列帶名稱：%s", rOther.Details)
	}
	if _, has := dMissing["passkey_name"]; has {
		t.Fatalf("不存在的 passkey 不帶名稱：%v", dMissing)
	}
	if wOther.Code != wMissing.Code || wOther.Body.String() != wMissing.Body.String() {
		t.Fatalf("他人的與不存在的回應應相同：%d %s / %d %s", wOther.Code, wOther.Body.String(), wMissing.Code, wMissing.Body.String())
	}

	// 須由管理者處理（只剩登錄於另一個網域的 passkey、沒有驗證器 App）：仍是自己的，帶名稱
	e.auth.SetPasskeyPublicBaseURL("https://new-bastion.example.com")
	w, r, d = del(mine.ID)
	if w.Code != http.StatusBadRequest || r.Status != model.StatusDenied || d["passkey_name"] != "mine" {
		t.Fatalf("沒有可用的確認方式被拒應帶名稱：%d %s %s", w.Code, r.Status, r.Details)
	}
}

// TestPasskeyAuditLoginNoUsableReason 登入第二步沒有可用的 passkey：審計列帶原因類別（值同登入回應的
// mfa_unavailable_reason），回應不變；帳號根本沒有 passkey 時不帶原因。
func TestPasskeyAuditLoginNoUsableReason(t *testing.T) {
	e := newPasskeyAuditEnv(t)
	apiRegisterPasskey(t, e.auth, e.uid, "office key")

	login := func() *identity.LoginResponse {
		p, err := e.auth.Login(&identity.LoginRequest{Username: "source-subject", Password: authSrcPassword})
		if err != nil || !p.MFARequired {
			t.Fatalf("應進入第二步：%v", err)
		}
		return p
	}
	options := func(pending string) (*httptest.ResponseRecorder, model.AuditLog, map[string]any) {
		e.clearAudit(t)
		w := e.post(t, "/auth/mfa/passkey/options", e.h.MFAPasskeyOptions, map[string]string{"pending_token": pending}, false)
		r, d := e.lastRow(t)
		return w, r, d
	}

	// 全部登錄於另一個網域
	e.auth.SetPasskeyPublicBaseURL("https://new-bastion.example.com")
	p := login()
	if p.MFAUnavailableReason != identity.MFAUnavailablePasskeyOtherDomain {
		t.Fatalf("前提：登入回應應帶 passkey_registered_elsewhere，實得 %q", p.MFAUnavailableReason)
	}
	w, r, d := options(p.PendingToken)
	if w.Code != http.StatusBadRequest || r.Action != model.ActionLogin || r.Status != model.StatusFailure ||
		d["reason"] != p.MFAUnavailableReason || d["mfa_factor"] != "passkey" {
		t.Fatalf("沒有可用 passkey 的列應帶原因：%d %s %s %s", w.Code, r.Action, r.Status, r.Details)
	}
	if strings.Contains(w.Body.String(), "registered_elsewhere") {
		t.Fatal("回應不得帶原因類別")
	}

	// 功能不可用（對外位址未設定）
	e.auth.SetPasskeyPublicBaseURL("")
	p = login()
	w, r, d = options(p.PendingToken)
	if r.Status != model.StatusFailure || d["reason"] != string(identity.PasskeyReasonNotConfigured) ||
		d["reason"] != p.MFAUnavailableReason {
		t.Fatalf("功能不可用的列應帶設定原因：%d %s %s", w.Code, r.Status, r.Details)
	}

	// 帳號沒有 passkey（只有驗證器 App）卻取 passkey 選項：不帶原因（不臆測）
	e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
	e.db.Where("user_id = ?", e.uid).Delete(&model.WebAuthnCredential{})
	e.enableTOTP(t)
	p = login()
	_, r, d = options(p.PendingToken)
	if _, has := d["reason"]; has || r.Status != model.StatusFailure {
		t.Fatalf("沒有 passkey 時不帶原因：%s %s", r.Status, r.Details)
	}
}

// TestAdminMFAClearDetailsTargetUsername 管理端停用成功列帶目標帳號名稱；讀不到時不寫這個鍵。
func TestAdminMFAClearDetailsTargetUsername(t *testing.T) {
	var d map[string]any
	_ = json.Unmarshal([]byte(adminMFAClearDetails(identity.SecondFactorClearResult{
		PasskeysRemoved: 2, TOTPCleared: true, TargetUsername: "alice"})), &d)
	if d["target_username"] != "alice" || d["passkeys_removed"] != float64(2) || d["totp_cleared"] != true || len(d) != 3 {
		t.Fatalf("details 應帶三鍵：%v", d)
	}
	d = nil
	_ = json.Unmarshal([]byte(adminMFAClearDetails(identity.SecondFactorClearResult{})), &d)
	if _, has := d["target_username"]; has || len(d) != 2 {
		t.Fatalf("沒有名稱時不帶 target_username：%v", d)
	}
}

// TestPasskeyAuditEnrollmentConfirmedWithNone 強制註冊以 passkey 完成：成功列帶 confirmed_with=none。
func TestPasskeyAuditEnrollmentConfirmedWithNone(t *testing.T) {
	e := setupRefreshCookieEnv(t)
	if err := e.db.AutoMigrate(&model.WebAuthnChallenge{}, &model.WebAuthnCredential{}); err != nil {
		t.Fatal(err)
	}
	e.h.auditService = audit.NewAuditLogService(&config.FeatureFlags{
		AuditLogEnabled: true, AsyncAuditEnabled: false, AuditFallbackToFile: false,
	})
	e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
	if _, err := e.policies.Update(policy.PolicyMFARequired, policy.MFARequiredAll, "admin"); err != nil {
		t.Fatal(err)
	}
	first, err := e.auth.Login(&identity.LoginRequest{Username: e.user.Username, Password: refreshCookieGuardPassword})
	if err != nil || !first.MFAEnrollmentRequired {
		t.Fatalf("應被要求註冊：%v", err)
	}
	opts, err := e.auth.EnrollmentPasskeyOptions(first.EnrollmentToken)
	if err != nil {
		t.Fatal(err)
	}
	_, body := attestFor(t, opts)
	e.db.Exec("DELETE FROM audit_logs")
	w := e.post(t, "/api/v1/auth/mfa/enroll/passkey/finish", e.h.MFAEnrollPasskeyFinish,
		map[string]any{"name": "first key", "credential": json.RawMessage(body)}, first.EnrollmentToken)
	if w.Code != http.StatusOK {
		t.Fatalf("強制註冊應完成：%d %s", w.Code, w.Body.String())
	}
	var rows []model.AuditLog
	e.db.Order("id ASC").Find(&rows)
	var found bool
	for _, r := range rows {
		if r.Action != model.ActionLogin || r.Status != model.StatusSuccess {
			continue
		}
		var d map[string]any
		_ = json.Unmarshal([]byte(r.Details), &d)
		if d["confirmed_with"] != "none" || d["mfa_factor"] != "passkey" || d["passkey_name"] != "first key" {
			t.Fatalf("強制註冊的成功列應帶 confirmed_with=none：%s", r.Details)
		}
		if !strings.Contains(r.ErrorMsg, "mfa_enrolled") {
			t.Fatalf("既有的階段標註應保留：%q", r.ErrorMsg)
		}
		found = true
	}
	if !found {
		t.Fatalf("應有強制註冊的成功列：%+v", rows)
	}
}

// TestUserDetailResponseCarriesPasskeys GET /users/:id 的 data 帶 passkeys（逐把五個欄位），
// 與 passkey_count 一起出現；查詢失敗時與 passkey_count 同樣回內部錯誤。
func TestUserDetailResponseCarriesPasskeys(t *testing.T) {
	e := setupRefreshCookieEnv(t)
	if err := e.db.AutoMigrate(&model.WebAuthnChallenge{}, &model.WebAuthnCredential{}); err != nil {
		t.Fatal(err)
	}
	e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
	target := e.seedTargetUser(t)
	apiRegisterPasskey(t, e.auth, target.ID, "desk key")

	users := identity.NewUserService(e.db, authz.NewAssetAuthorizationService(e.db))
	users.SetSecurityPolicies(e.policies)
	users.SetPasskeyRelyingParty(e.auth.PasskeyRelyingParty)
	h := NewUserHandler(users)
	get := func() *httptest.ResponseRecorder {
		return e.authenticated(t, http.MethodGet, "/api/v1/users/:id", h.Get, e.user.ID, nil,
			map[string]string{"id": uintToStr(target.ID)})
	}
	w := get()
	if w.Code != http.StatusOK {
		t.Fatalf("詳情應成功：%d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var items []map[string]any
	if err := json.Unmarshal(resp.Data["passkeys"], &items); err != nil || len(items) != 1 {
		t.Fatalf("data.passkeys 應為一項的陣列：%s", resp.Data["passkeys"])
	}
	it := items[0]
	if it["name"] != "desk key" || it["usable_now"] != true || len(it) != 5 {
		t.Fatalf("清單項目形狀不符：%v", it)
	}
	for _, banned := range []string{"credential_id", "public_key", "rp_id", "sign_count", "user_id"} {
		if _, has := it[banned]; has {
			t.Fatalf("不得回傳 %s：%v", banned, it)
		}
	}
	if string(resp.Data["passkey_count"]) != "1" {
		t.Fatalf("passkey_count 應同時出現：%s", resp.Data["passkey_count"])
	}

	// 查詢失敗：與 passkey_count 同一個處理（內部錯誤）
	if err := e.db.Migrator().DropTable(&model.WebAuthnCredential{}); err != nil {
		t.Fatal(err)
	}
	if w := get(); w.Code != http.StatusInternalServerError {
		t.Fatalf("查詢失敗應回內部錯誤：%d %s", w.Code, w.Body.String())
	}
}
