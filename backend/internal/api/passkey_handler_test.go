package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/custodexa/backend/internal/modules/policy"
	"github.com/descope/virtualwebauthn"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// passkey 端點的處理層測試：來源判定的時點、兩種註冊用憑證的來源判定、審計列的因子標註與失敗原因。

const apiPasskeyBase = "https://bastion.example.com"

var apiPasskeyRP = virtualwebauthn.RelyingParty{ID: "bastion.example.com", Name: "Custodexa", Origin: apiPasskeyBase}

type apiKey struct {
	authn virtualwebauthn.Authenticator
	key   virtualwebauthn.Credential
}

// apiRegisterPasskey 以服務層的自助登錄流程為沒有第二因子的帳號登錄一把軟體金鑰。
func apiRegisterPasskey(t *testing.T, auth *identity.AuthService, userID uint, name string) *apiKey {
	t.Helper()
	const sess = "registration-session"
	opts, err := auth.BeginOwnPasskeyRegistration(userID, sess, identity.PasskeyConfirmation{})
	if err != nil {
		t.Fatalf("BeginOwnPasskeyRegistration: %v", err)
	}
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
	body := virtualwebauthn.CreateAttestationResponse(apiPasskeyRP, k.authn, k.key, *aopts)
	if _, err := auth.FinishOwnPasskeyRegistration(userID, sess, name, []byte(body)); err != nil {
		t.Fatalf("FinishOwnPasskeyRegistration: %v", err)
	}
	return k
}

// signOptions 以金鑰回應選項端點的回應本文。
func (k *apiKey) signOptions(t *testing.T, optionsBody []byte) json.RawMessage {
	t.Helper()
	var resp struct {
		PublicKey json.RawMessage `json:"publicKey"`
	}
	if err := json.Unmarshal(optionsBody, &resp); err != nil || len(resp.PublicKey) == 0 {
		t.Fatalf("選項回應形狀不符：%s", optionsBody)
	}
	aopts, err := virtualwebauthn.ParseAssertionOptions(string(resp.PublicKey))
	if err != nil {
		t.Fatalf("ParseAssertionOptions: %v", err)
	}
	return json.RawMessage(virtualwebauthn.CreateAssertionResponse(apiPasskeyRP, k.authn, k.key, *aopts))
}

func apiTamper(t *testing.T, body json.RawMessage) json.RawMessage {
	t.Helper()
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	r := m["response"].(map[string]any)
	sig, _ := base64.RawURLEncoding.DecodeString(r["signature"].(string))
	sig[0] ^= 0xff
	r["signature"] = base64.RawURLEncoding.EncodeToString(sig)
	out, _ := json.Marshal(m)
	return out
}

func failedAttemptsOf(t *testing.T, e *refreshCookieEnv) int {
	t.Helper()
	var u model.User
	e.db.First(&u, e.user.ID)
	return u.FailedLoginAttempts
}

// TestPasskeyVerifySourceGateTiming 取挑戰值不判來源（清單外與清單內的回應相同）；
// 驗證通過之後、發會話之前判定，被拒時回來源專屬錯誤、不發會話、不計入失敗次數。
func TestPasskeyVerifySourceGateTiming(t *testing.T) {
	e := setupRefreshCookieEnv(t)
	if err := e.db.AutoMigrate(&model.WebAuthnChallenge{}); err != nil {
		t.Fatal(err)
	}
	e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
	k := apiRegisterPasskey(t, e.auth, e.user.ID, "office key")
	e.useRealSourcePolicy()

	optionsShape := func(raw string) []string {
		e.setSourcePolicy(t, raw)
		p, err := e.auth.Login(&identity.LoginRequest{Username: e.user.Username, Password: refreshCookieGuardPassword})
		if err != nil || !p.MFARequired {
			t.Fatalf("應進入第二步：%v", err)
		}
		w := e.post(t, "/api/v1/auth/mfa/passkey/options", e.h.MFAPasskeyOptions,
			map[string]string{"pending_token": p.PendingToken}, "")
		if w.Code != http.StatusOK {
			t.Fatalf("取選項應成功（%s），實得 %d %s", raw, w.Code, w.Body.String())
		}
		var m map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		keys := []string{}
		for key := range m {
			keys = append(keys, key)
		}
		return keys
	}
	inside := optionsShape(gateSourceInside)
	outside := optionsShape(gateSourceOutside)
	if len(inside) != len(outside) {
		t.Fatalf("取選項的回應不得因來源而不同：%v / %v", inside, outside)
	}

	// 清單外：驗證通過後被拒
	p, _ := e.auth.Login(&identity.LoginRequest{Username: e.user.Username, Password: refreshCookieGuardPassword})
	w := e.post(t, "/api/v1/auth/mfa/passkey/options", e.h.MFAPasskeyOptions,
		map[string]string{"pending_token": p.PendingToken}, "")
	assertion := k.signOptions(t, w.Body.Bytes())
	before := failedAttemptsOf(t, e)
	w = e.post(t, "/api/v1/auth/mfa/passkey/verify", e.h.MFAPasskeyVerify,
		map[string]any{"pending_token": p.PendingToken, "credential": assertion}, "")
	assertSourceDenied(t, "passkey 第二步", w)
	if strings.Contains(w.Body.String(), `"token"`) || len(w.Result().Cookies()) != 0 {
		t.Fatalf("來源被拒時不得發出會話：%s", w.Body.String())
	}
	if failedAttemptsOf(t, e) != before {
		t.Fatal("來源被拒不得計入失敗次數")
	}

	// 清單內：同一流程重新取選項後完成
	e.setSourcePolicy(t, gateSourceInside)
	p, _ = e.auth.Login(&identity.LoginRequest{Username: e.user.Username, Password: refreshCookieGuardPassword})
	w = e.post(t, "/api/v1/auth/mfa/passkey/options", e.h.MFAPasskeyOptions,
		map[string]string{"pending_token": p.PendingToken}, "")
	assertion = k.signOptions(t, w.Body.Bytes())
	w = e.post(t, "/api/v1/auth/mfa/passkey/verify", e.h.MFAPasskeyVerify,
		map[string]any{"pending_token": p.PendingToken, "credential": assertion}, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"token"`) {
		t.Fatalf("清單內應完成登入：%d %s", w.Code, w.Body.String())
	}
}

// TestPasskeyEnrollmentAndBindTokenSourceGate 兩種註冊用憑證：發放點（第二步）與消費點（登錄選項、完成、
// 驗證器 App 設定）在寫入之前判定來源。
func TestPasskeyEnrollmentAndBindTokenSourceGate(t *testing.T) {
	t.Run("第一次註冊的憑證", func(t *testing.T) {
		e := setupRefreshCookieEnv(t)
		if err := e.db.AutoMigrate(&model.WebAuthnChallenge{}, &model.WebAuthnCredential{}); err != nil {
			t.Fatal(err)
		}
		e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
		if _, err := e.policies.Update(policy.PolicyMFARequired, policy.MFARequiredAll, "admin"); err != nil {
			t.Fatal(err)
		}
		first, err := e.auth.Login(&identity.LoginRequest{Username: e.user.Username, Password: refreshCookieGuardPassword})
		if err != nil || !first.MFAEnrollmentRequired {
			t.Fatalf("應被要求註冊：%v", err)
		}
		e.useRealSourcePolicy()
		e.setSourcePolicy(t, gateSourceOutside)
		w := e.post(t, "/api/v1/auth/mfa/enroll/passkey/options", e.h.MFAEnrollPasskeyOptions, map[string]string{}, first.EnrollmentToken)
		assertSourceDenied(t, "強制註冊 passkey 選項", w)
		w = e.post(t, "/api/v1/auth/mfa/enroll/passkey/finish", e.h.MFAEnrollPasskeyFinish,
			map[string]any{"name": "k", "credential": json.RawMessage(`{}`)}, first.EnrollmentToken)
		assertSourceDenied(t, "強制註冊 passkey 完成", w)
		var n int64
		e.db.Model(&model.WebAuthnChallenge{}).Count(&n)
		if n != 0 {
			t.Fatal("來源被拒時不得寫入挑戰值")
		}
	})
	t.Run("補綁驗證器 App 的憑證", func(t *testing.T) {
		e := setupRefreshCookieEnv(t)
		if err := e.db.AutoMigrate(&model.WebAuthnChallenge{}); err != nil {
			t.Fatal(err)
		}
		e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
		k := apiRegisterPasskey(t, e.auth, e.user.ID, "k")
		e.auth.SetTOTPRequirementResolver(apiFixedConstraint{e.user.ID: true})
		e.useRealSourcePolicy()

		// 發放點：清單外來源完成第二步，不得拿到補綁憑證
		e.setSourcePolicy(t, gateSourceOutside)
		p, _ := e.auth.Login(&identity.LoginRequest{Username: e.user.Username, Password: refreshCookieGuardPassword})
		w := e.post(t, "/api/v1/auth/mfa/passkey/options", e.h.MFAPasskeyOptions,
			map[string]string{"pending_token": p.PendingToken}, "")
		w = e.post(t, "/api/v1/auth/mfa/passkey/verify", e.h.MFAPasskeyVerify,
			map[string]any{"pending_token": p.PendingToken, "credential": k.signOptions(t, w.Body.Bytes())}, "")
		assertSourceDenied(t, "補綁憑證發放", w)
		if strings.Contains(w.Body.String(), "totp_bind_token") {
			t.Fatal("來源被拒時不得發出補綁憑證")
		}

		// 清單內取得補綁憑證，再到清單外消費
		e.setSourcePolicy(t, gateSourceInside)
		p, _ = e.auth.Login(&identity.LoginRequest{Username: e.user.Username, Password: refreshCookieGuardPassword})
		w = e.post(t, "/api/v1/auth/mfa/passkey/options", e.h.MFAPasskeyOptions,
			map[string]string{"pending_token": p.PendingToken}, "")
		w = e.post(t, "/api/v1/auth/mfa/passkey/verify", e.h.MFAPasskeyVerify,
			map[string]any{"pending_token": p.PendingToken, "credential": k.signOptions(t, w.Body.Bytes())}, "")
		var resp identity.LoginResponse
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if w.Code != http.StatusOK || !resp.MFATOTPBindRequired || resp.TOTPBindToken == "" || resp.Token != "" {
			t.Fatalf("應只拿到補綁憑證：%d %s", w.Code, w.Body.String())
		}
		e.setSourcePolicy(t, gateSourceOutside)
		w = e.post(t, "/api/v1/auth/mfa/enroll/setup", e.h.MFAEnrollSetup, map[string]string{}, resp.TOTPBindToken)
		assertSourceDenied(t, "補綁憑證消費：設定", w)
		w = e.post(t, "/api/v1/auth/mfa/enroll/confirm", e.h.MFAEnrollConfirm, map[string]string{"code": "000000"}, resp.TOTPBindToken)
		assertSourceDenied(t, "補綁憑證消費：確認", w)
		var u model.User
		e.db.First(&u, e.user.ID)
		if u.TOTPSecretEnc != "" || u.TOTPEnabled {
			t.Fatal("來源被拒時不得寫入密鑰")
		}
	})
}

type apiFixedConstraint map[uint]bool

func (f apiFixedConstraint) RequiresTOTP(_ *gorm.DB, userID uint) (bool, error) {
	return f[userID], nil
}

// TestPasskeyLoginAuditRows 成功列標示因子種類與 passkey 名稱，經外部單一登入時保留 provider 標註；
// 失敗列含原因類別；以驗證碼完成的本地登入列維持既有輸出。
func TestPasskeyLoginAuditRows(t *testing.T) {
	e := setupAuthSourceEnv(t)
	if err := e.db.AutoMigrate(&model.WebAuthnChallenge{}, &model.WebAuthnCredential{}); err != nil {
		t.Fatal(err)
	}
	e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
	k := apiRegisterPasskey(t, e.auth, e.uid, "office key")

	options := func(pending string) []byte {
		w := e.post(t, "/auth/mfa/passkey/options", e.h.MFAPasskeyOptions, map[string]string{"pending_token": pending}, false)
		if w.Code != http.StatusOK {
			t.Fatalf("options: %d %s", w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}

	// 經外部單一登入
	pending := e.oidcPendingToken(t)
	w := e.post(t, "/auth/mfa/passkey/verify", e.h.MFAPasskeyVerify,
		map[string]any{"pending_token": pending, "credential": k.signOptions(t, options(pending))}, false)
	if w.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", w.Code, w.Body.String())
	}
	var success *model.AuditLog
	for _, r := range e.rows(t) {
		if r.Action == model.ActionLogin && r.Status == model.StatusSuccess {
			r := r
			success = &r
		}
	}
	if success == nil {
		t.Fatal("應有一筆登入成功列")
	}
	var d map[string]any
	_ = json.Unmarshal([]byte(success.Details), &d)
	if d["mfa_factor"] != "passkey" || d["passkey_name"] != "office key" || d["auth_method"] != "oidc" ||
		d["provider_name"] != "corp-idp" {
		t.Fatalf("成功列應標示因子、名稱與 provider：%s", success.Details)
	}
	if !strings.Contains(success.ErrorMsg, "source=oidc") {
		t.Fatalf("應保留認證方式標註：%q", success.ErrorMsg)
	}

	// 失敗列：原因類別只進審計，回應不分原因
	e.clearAudit(t)
	pending = e.oidcPendingToken(t)
	w = e.post(t, "/auth/mfa/passkey/verify", e.h.MFAPasskeyVerify,
		map[string]any{"pending_token": pending, "credential": apiTamper(t, k.signOptions(t, options(pending)))}, false)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), string(apierror.CodePasskeyVerifyFailed)) {
		t.Fatalf("失敗應回 401 與不分原因的碼：%d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), identity.PasskeyFailSignatureInvalid) {
		t.Fatal("回應不得帶失敗原因")
	}
	rows := e.rows(t)
	if len(rows) == 0 || rows[len(rows)-1].Status != model.StatusFailure ||
		!strings.Contains(rows[len(rows)-1].Details, `"reason":"signature_invalid"`) {
		t.Fatalf("失敗列應含原因類別：%+v", rows)
	}
}

// TestPasskeyHandlersRejectMissingSession 自助端點沒有已認證脈絡時一律 401（不進服務）。
func TestPasskeyHandlersRejectMissingSession(t *testing.T) {
	e := setupAuthSourceEnv(t)
	for name, h := range map[string]gin.HandlerFunc{
		"list": e.h.PasskeyList, "register-options": e.h.PasskeyRegisterOptions,
		"register-finish": e.h.PasskeyRegisterFinish, "confirm-options": e.h.PasskeyConfirmOptions,
	} {
		w := e.post(t, "/x", h, map[string]any{}, false)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s：未認證應回 401，實得 %d", name, w.Code)
		}
	}
}

// TestPasskeyListOrigin 清單回應帶 origin（與選項端點同一個值）；功能不可用時照不可用的回法、不帶 origin。
func TestPasskeyListOrigin(t *testing.T) {
	e := setupRefreshCookieEnv(t)
	if err := e.db.AutoMigrate(&model.WebAuthnChallenge{}); err != nil {
		t.Fatal(err)
	}
	e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
	apiRegisterPasskey(t, e.auth, e.user.ID, "office key")

	list := func() map[string]any {
		w := e.authenticated(t, http.MethodGet, "/api/v1/auth/passkeys", e.h.PasskeyList, e.user.ID, nil, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("清單應成功：%d %s", w.Code, w.Body.String())
		}
		var m map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := list()
	p, err := e.auth.Login(&identity.LoginRequest{Username: e.user.Username, Password: refreshCookieGuardPassword})
	if err != nil || !p.MFARequired {
		t.Fatalf("應進入第二步：%v", err)
	}
	w := e.post(t, "/api/v1/auth/mfa/passkey/options", e.h.MFAPasskeyOptions,
		map[string]string{"pending_token": p.PendingToken}, "")
	var opts struct {
		Origin string `json:"origin"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &opts)
	if m["origin"] != apiPasskeyBase || opts.Origin != apiPasskeyBase {
		t.Fatalf("清單與選項端點應回同一個 origin：list=%v options=%q", m["origin"], opts.Origin)
	}

	e.auth.SetPasskeyPublicBaseURL("")
	m = list()
	if _, has := m["origin"]; has {
		t.Fatalf("功能不可用時不帶 origin：%v", m)
	}
	if m["available"] != false || m["unavailable_reason"] != string(identity.PasskeyReasonNotConfigured) {
		t.Fatalf("功能不可用的回法不變：%v", m)
	}
}
