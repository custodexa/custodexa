package identity

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
	"github.com/custodexa/backend/pkg/crypto"
	"github.com/descope/virtualwebauthn"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
)

// passkey 流程（登入第二步、自助管理與確認、強制註冊與兩種憑證）的服務層測試。
// 軟體金鑰以 virtualwebauthn 產生真的簽章。

const pkFlowBase = "https://bastion.example.com"

type pkFlowEnv struct {
	auth     *AuthService
	policies *policy.SecurityPolicyService
	db       *gorm.DB
}

func setupPasskeyFlowEnv(t *testing.T) *pkFlowEnv {
	t.Helper()
	auth, policies, db := setupMFAEnv(t)
	if err := db.AutoMigrate(&model.WebAuthnChallenge{}, &model.OIDCProvider{}); err != nil {
		t.Fatalf("migrate challenges: %v", err)
	}
	auth.SetPasskeyPublicBaseURL(pkFlowBase)
	return &pkFlowEnv{auth: auth, policies: policies, db: db}
}

type vKey struct {
	authn virtualwebauthn.Authenticator
	key   virtualwebauthn.Credential
	row   *model.WebAuthnCredential
}

func (e *pkFlowEnv) addKey(t *testing.T, user *model.User, name string) *vKey {
	t.Helper()
	row, a, k := registerVirtualPasskey(t, e.db, e.auth.PasskeyRelyingParty(), user, name)
	return &vKey{authn: a, key: k, row: row}
}

func (e *pkFlowEnv) vrp() virtualwebauthn.RelyingParty {
	rp := e.auth.PasskeyRelyingParty()
	return virtualwebauthn.RelyingParty{ID: rp.RPID, Name: passkeyRPDisplayName, Origin: rp.Origin}
}

// sign 以金鑰對選項簽章，回傳送給驗證端點的本體。
func (e *pkFlowEnv) sign(t *testing.T, opts *PasskeyOptionsResponse, k *vKey) []byte {
	t.Helper()
	raw, _ := json.Marshal(opts.PublicKey)
	aopts, err := virtualwebauthn.ParseAssertionOptions(string(raw))
	if err != nil {
		t.Fatalf("ParseAssertionOptions: %v", err)
	}
	return []byte(virtualwebauthn.CreateAssertionResponse(e.vrp(), k.authn, k.key, *aopts))
}

// attest 以新的軟體金鑰回應登錄選項；existing 不為 nil 時改用該金鑰（測試重複登錄）。
func (e *pkFlowEnv) attest(t *testing.T, opts *PasskeyOptionsResponse, existing *vKey) ([]byte, *vKey) {
	t.Helper()
	raw, _ := json.Marshal(opts.PublicKey)
	aopts, err := virtualwebauthn.ParseAttestationOptions(string(raw))
	if err != nil {
		t.Fatalf("ParseAttestationOptions: %v", err)
	}
	k := existing
	if k == nil {
		k = &vKey{
			authn: virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserNotVerified: true}),
			key:   virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
		}
		k.authn.AddCredential(k.key)
	}
	return []byte(virtualwebauthn.CreateAttestationResponse(e.vrp(), k.authn, k.key, *aopts)), k
}

// tamperSignature 把簽章的一個位元組改掉（其餘不變）。
func tamperSignature(t *testing.T, body []byte) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	resp := m["response"].(map[string]any)
	sig, err := base64.RawURLEncoding.DecodeString(resp["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sig[len(sig)-1] ^= 0xff
	resp["signature"] = base64.RawURLEncoding.EncodeToString(sig)
	out, _ := json.Marshal(m)
	return out
}

// oidcContext 經外部身分提供者認證的脈絡（建一個啟用中的 provider）。
func (e *pkFlowEnv) oidcContext(t *testing.T, u *model.User) crypto.AuthContext {
	t.Helper()
	p := model.OIDCProvider{Name: "corp-idp", Issuer: "https://idp.example.com", ClientID: "cid", Enabled: true}
	if err := e.db.Create(&p).Error; err != nil {
		t.Fatalf("seed provider: %v", err)
	}
	return e.auth.buildAuthContext(u, crypto.AuthMethodOIDC, p.ID)
}

func (e *pkFlowEnv) pendingLogin(t *testing.T, username string) *LoginResponse {
	t.Helper()
	resp, err := e.auth.Login(&LoginRequest{Username: username, Password: "right-pass-1"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !resp.MFARequired || resp.PendingToken == "" {
		t.Fatalf("應進入第二步：%+v", resp)
	}
	return resp
}

func (e *pkFlowEnv) failedAttempts(t *testing.T, userID uint) int {
	t.Helper()
	var u model.User
	if err := e.db.First(&u, userID).Error; err != nil {
		t.Fatal(err)
	}
	return u.FailedLoginAttempts
}

func (e *pkFlowEnv) setLockout(t *testing.T, n string) {
	t.Helper()
	if _, err := e.policies.Update(policy.PolicyLockoutMaxAttempts, n, "admin"); err != nil {
		t.Fatalf("set lockout: %v", err)
	}
}

func (e *pkFlowEnv) passkeyCount(t *testing.T, userID uint) int64 {
	t.Helper()
	n, err := CountPasskeys(e.db, userID)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func methodsOf(resp *LoginResponse) []string {
	if resp.MFAMethods == nil {
		return nil
	}
	return *resp.MFAMethods
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// passkeyLogin 以待驗證憑證取選項並簽章完成第二步。
func (e *pkFlowEnv) passkeyLogin(t *testing.T, pending string, k *vKey) (*LoginResponse, error) {
	t.Helper()
	opts, err := e.auth.PasskeyLoginOptions(pending)
	if err != nil {
		t.Fatalf("PasskeyLoginOptions: %v", err)
	}
	return e.auth.VerifyPasskeyLogin(pending, e.sign(t, opts, k))
}

// fixedConstraint 測試用判定：列出的帳號須保留驗證器 App。
type fixedConstraint map[uint]bool

func (f fixedConstraint) RequiresTOTP(_ *gorm.DB, userID uint) (bool, error) { return f[userID], nil }

type failingConstraint struct{}

func (failingConstraint) RequiresTOTP(*gorm.DB, uint) (bool, error) {
	return false, errors.New("解析失敗")
}

// TestPasskeyLoginLocalPassword 本地密碼第一步後以 passkey 完成第二步；成功後寫回最後使用時間、計數歸零。
func TestPasskeyLoginLocalPassword(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "pk-local")
	k := e.addKey(t, u, "office key")

	first := e.pendingLogin(t, "pk-local")
	if !sameStrings(methodsOf(first), []string{MFAFactorPasskey}) || first.MFAUnavailableReason != "" {
		t.Fatalf("可用方式應只有 passkey：%v reason=%q", methodsOf(first), first.MFAUnavailableReason)
	}
	opts, err := e.auth.PasskeyLoginOptions(first.PendingToken)
	if err != nil {
		t.Fatalf("options: %v", err)
	}
	if opts.Origin != pkFlowBase {
		t.Fatalf("選項應帶允許的來源，got %q", opts.Origin)
	}
	resp, err := e.auth.VerifyPasskeyLogin(first.PendingToken, e.sign(t, opts, k))
	if err != nil {
		t.Fatalf("VerifyPasskeyLogin: %v", err)
	}
	if resp.Token == "" || resp.User == nil || resp.MFAFactor != MFAFactorPasskey || resp.PasskeyName != "office key" {
		t.Fatalf("應發正式會話並標示因子：token=%v factor=%q name=%q", resp.Token != "", resp.MFAFactor, resp.PasskeyName)
	}
	var row model.WebAuthnCredential
	e.db.First(&row, k.row.ID)
	if row.LastUsedAt == nil {
		t.Fatal("成功後應寫回最後使用時間")
	}
}

// TestPasskeyLoginBothFactors 兩種因子都有時列出兩種方式，任一種都能完成。
func TestPasskeyLoginBothFactors(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedMFAUser(t, e.auth, e.db, "")
	k := e.addKey(t, u, "both key")

	first := e.pendingLogin(t, "mfauser")
	if !sameStrings(methodsOf(first), []string{MFAFactorTOTP, MFAFactorPasskey}) {
		t.Fatalf("可用方式應為驗證碼與 passkey：%v", methodsOf(first))
	}
	resp, err := e.passkeyLogin(t, first.PendingToken, k)
	if err != nil || resp.Token == "" {
		t.Fatalf("以 passkey 完成應成功：%v", err)
	}
	second := e.pendingLogin(t, "mfauser")
	resp, err = e.auth.VerifyMFALogin(&MFAVerifyRequest{PendingToken: second.PendingToken, Code: validTestCode(t)})
	if err != nil || resp.Token == "" || resp.MFAFactor != MFAFactorTOTP {
		t.Fatalf("以驗證碼完成應成功並標示 totp：%v %+v", err, resp)
	}
}

// TestPasskeyLoginExternalIdentity 外部單一登入第一步後以 passkey 完成，保留認證方式。
func TestPasskeyLoginExternalIdentity(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "pk-oidc")
	k := e.addKey(t, u, "sso key")
	first, err := e.auth.LoginWithExternalIdentity(u, e.oidcContext(t, u))
	if err != nil || !first.MFARequired {
		t.Fatalf("外部單一登入後應進入第二步：%v %+v", err, first)
	}
	if !sameStrings(methodsOf(first), []string{MFAFactorPasskey}) {
		t.Fatalf("可用方式：%v", methodsOf(first))
	}
	resp, err := e.passkeyLogin(t, first.PendingToken, k)
	if err != nil || resp.Token == "" {
		t.Fatalf("以 passkey 完成應成功：%v", err)
	}
	if resp.AuthSource != crypto.AuthMethodOIDC {
		t.Fatalf("應保留認證方式標註，got %q", resp.AuthSource)
	}
}

// TestPasskeyLoginDirectoryPassword 目錄密碼第一步（影子帳號）後以 passkey 完成。
func TestPasskeyLoginDirectoryPassword(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	shadow := &model.User{Username: "dir-user", Active: true, IsLDAP: true, ProvisioningOrigin: model.AuthSourceLDAP}
	if err := e.db.Create(shadow).Error; err != nil {
		t.Fatal(err)
	}
	k := e.addKey(t, shadow, "dir key")
	pending, err := e.auth.jwtManager.GenerateScopedToken(shadow.ID, shadow.Username, "", "user",
		crypto.ScopeMFAPending, mfaPendingTokenTTL, e.auth.buildAuthContext(shadow, crypto.AuthMethodLDAP, 0))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.passkeyLogin(t, pending, k)
	if err != nil || resp.Token == "" {
		t.Fatalf("目錄帳號以 passkey 完成應成功：%v", err)
	}
	if resp.AuthSource != crypto.AuthMethodLDAP {
		t.Fatalf("應保留認證方式標註，got %q", resp.AuthSource)
	}
}

// TestPasskeyLoginFailuresAndLockout 簽章不成立、不屬於該帳號、不存在、計數器倒退都計入與密碼共用的計數；
// 挑戰值過期或已取用不計入；鎖定後驗證碼與 passkey 都被拒。計數器只在新值較大時寫入。
func TestPasskeyLoginFailuresAndLockout(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	e.setLockout(t, "10")
	u := seedMFAUser(t, e.auth, e.db, "")
	k := e.addKey(t, u, "mine")
	other := seedPasswordUser(t, e.db, "someone-else")
	foreign := e.addKey(t, other, "theirs")
	stranger := &vKey{
		authn: virtualwebauthn.NewAuthenticator(),
		key:   virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
	stranger.authn.AddCredential(stranger.key)

	attempt := func(t *testing.T, mk func(opts *PasskeyOptionsResponse) []byte) error {
		t.Helper()
		first := e.pendingLogin(t, "mfauser")
		opts, err := e.auth.PasskeyLoginOptions(first.PendingToken)
		if err != nil {
			t.Fatalf("options: %v", err)
		}
		_, err = e.auth.VerifyPasskeyLogin(first.PendingToken, mk(opts))
		return err
	}

	// 計數器先推進到 5（成功一次），之後倒退的簽章被拒
	k.key.Counter = 5
	first := e.pendingLogin(t, "mfauser")
	if _, err := e.passkeyLogin(t, first.PendingToken, k); err != nil {
		t.Fatalf("推進計數器的登入應成功：%v", err)
	}
	var row model.WebAuthnCredential
	e.db.First(&row, k.row.ID)
	if row.SignCount != 5 {
		t.Fatalf("計數器應寫回 5，got %d", row.SignCount)
	}

	counted := []struct {
		name   string
		reason string
		mk     func(opts *PasskeyOptionsResponse) []byte
	}{
		{"簽章不成立", PasskeyFailSignatureInvalid, func(o *PasskeyOptionsResponse) []byte { return tamperSignature(t, e.sign(t, o, k)) }},
		{"不屬於該帳號", PasskeyFailCredentialForeign, func(o *PasskeyOptionsResponse) []byte { return e.sign(t, o, foreign) }},
		{"不存在", PasskeyFailCredentialUnknown, func(o *PasskeyOptionsResponse) []byte { return e.sign(t, o, stranger) }},
		{"計數器倒退", PasskeyFailCounterRegressed, func(o *PasskeyOptionsResponse) []byte { k.key.Counter = 3; return e.sign(t, o, k) }},
	}
	for i, c := range counted {
		before := e.failedAttempts(t, u.ID)
		err := attempt(t, c.mk)
		if !errors.Is(err, ErrPasskeyVerifyFailed) || PasskeyFailureReason(err) != c.reason {
			t.Fatalf("%s：應為驗證失敗、原因 %s，got %v（%q）", c.name, c.reason, err, PasskeyFailureReason(err))
		}
		if got := e.failedAttempts(t, u.ID); got != before+1 {
			t.Fatalf("%s：失敗次數應 +1（%d→%d）", c.name, before, got)
		}
		_ = i
	}
	e.db.First(&row, k.row.ID)
	if row.SignCount != 5 {
		t.Fatalf("倒退的簽章不得改寫計數器，got %d", row.SignCount)
	}

	// 已取用：同一份簽章原樣再送一次，不計入
	k.key.Counter = 9
	p := e.pendingLogin(t, "mfauser")
	opts, _ := e.auth.PasskeyLoginOptions(p.PendingToken)
	body := e.sign(t, opts, k)
	if _, err := e.auth.VerifyPasskeyLogin(p.PendingToken, body); err != nil {
		t.Fatalf("第一次應成功：%v", err)
	}
	e.setLockout(t, "10")
	before := e.failedAttempts(t, u.ID)
	if _, err := e.auth.VerifyPasskeyLogin(p.PendingToken, body); !errors.Is(err, ErrPasskeyChallengeExpired) {
		t.Fatalf("重放應回可重新開始的錯誤，got %v", err)
	}
	if e.failedAttempts(t, u.ID) != before {
		t.Fatal("已取用的挑戰值不得計入失敗次數")
	}

	// 過期：取得選項超過 5 分鐘後才送，不計入
	k.key.Counter = 10
	p = e.pendingLogin(t, "mfauser")
	opts, _ = e.auth.PasskeyLoginOptions(p.PendingToken)
	body = e.sign(t, opts, k)
	e.auth.mfaNow = func() time.Time { return time.Now().Add(6 * time.Minute) }
	_, err := e.auth.VerifyPasskeyLogin(p.PendingToken, body)
	e.auth.mfaNow = nil
	if !errors.Is(err, ErrPasskeyChallengeExpired) || e.failedAttempts(t, u.ID) != before {
		t.Fatalf("過期應回可重新開始且不計入：%v attempts=%d", err, e.failedAttempts(t, u.ID))
	}

	// 鎖定：門檻 2，再兩次失敗即鎖；之後驗證碼與 passkey 都被拒
	e.setLockout(t, "2")
	_ = attempt(t, func(o *PasskeyOptionsResponse) []byte { return e.sign(t, o, stranger) })
	p = e.pendingLogin(t, "mfauser") // 第一步在鎖定前取得
	err = attempt(t, func(o *PasskeyOptionsResponse) []byte { return e.sign(t, o, stranger) })
	if !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("達門檻應回鎖定，got %v", err)
	}
	if _, err := e.auth.VerifyMFALogin(&MFAVerifyRequest{PendingToken: p.PendingToken, Code: validTestCode(t)}); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("鎖定後驗證碼應被拒，got %v", err)
	}
	if _, err := e.auth.PasskeyLoginOptions(p.PendingToken); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("鎖定後 passkey 應被拒，got %v", err)
	}
}

// TestPasskeyLoginUserDeactivatedDuringPending 待驗證期間帳號被停用，不發正式會話。
func TestPasskeyLoginUserDeactivatedDuringPending(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "pk-deact")
	k := e.addKey(t, u, "k")
	p := e.pendingLogin(t, "pk-deact")
	opts, _ := e.auth.PasskeyLoginOptions(p.PendingToken)
	e.db.Model(&model.User{}).Where("id = ?", u.ID).Update("active", false)
	if resp, err := e.auth.VerifyPasskeyLogin(p.PendingToken, e.sign(t, opts, k)); !errors.Is(err, ErrUserInactive) || resp != nil {
		t.Fatalf("停用後不得發正式會話，got %v", err)
	}
}

// TestPasskeyNoFallbackToSingleFactor 只有 passkey 而全部不可用時，三條第一步路徑都不發正式會話，
// 回應表明沒有可用方式與原因；以驗證碼也無法完成。
func TestPasskeyNoFallbackToSingleFactor(t *testing.T) {
	changes := []struct {
		name, base, reason string
		optsErr            error
	}{
		{"改網域", "https://new.example.org", MFAUnavailablePasskeyOtherDomain, ErrNoUsablePasskey},
		{"改成 IP 位址", "https://192.0.2.10", string(PasskeyReasonIPAddress), ErrPasskeyUnavailable},
		{"取消設定", "", string(PasskeyReasonNotConfigured), ErrPasskeyUnavailable},
	}
	paths := []string{"local", "directory", "external"}
	for _, ch := range changes {
		for _, path := range paths {
			t.Run(ch.name+"/"+path, func(t *testing.T) {
				e := setupPasskeyFlowEnv(t)
				u := seedPasswordUser(t, e.db, "pk-only")
				if path == "directory" {
					e.db.Model(&model.User{}).Where("id = ?", u.ID).Updates(map[string]any{"is_ldap": true, "provisioning_origin": model.AuthSourceLDAP})
					u.IsLDAP = true
				}
				e.addKey(t, u, "k")
				e.auth.SetPasskeyPublicBaseURL(ch.base)

				var resp *LoginResponse
				var err error
				switch path {
				case "local":
					resp, err = e.auth.Login(&LoginRequest{Username: "pk-only", Password: "right-pass-1"})
				case "directory":
					e.auth.SetLDAPResolver(staticLDAPResolver(&fakeLDAPAuthenticator{info: &LDAPUserInfo{Username: "pk-only"}}))
					resp, err = e.auth.Login(&LoginRequest{Username: "pk-only", Password: "directory-pass"})
				case "external":
					resp, err = e.auth.LoginWithExternalIdentity(u, e.oidcContext(t, u))
				}
				if err != nil {
					t.Fatalf("第一步: %v", err)
				}
				if resp.Token != "" || resp.RefreshToken != "" || !resp.MFARequired {
					t.Fatalf("不得發正式會話：%+v", resp)
				}
				if resp.MFAMethods == nil || len(*resp.MFAMethods) != 0 || resp.MFAUnavailableReason != ch.reason {
					t.Fatalf("應表明沒有可用方式與原因 %q：%v %q", ch.reason, methodsOf(resp), resp.MFAUnavailableReason)
				}
				if _, err := e.auth.PasskeyLoginOptions(resp.PendingToken); !errors.Is(err, ch.optsErr) {
					t.Fatalf("取選項應回 %v，got %v", ch.optsErr, err)
				}
				if _, err := e.auth.VerifyMFALogin(&MFAVerifyRequest{PendingToken: resp.PendingToken, Code: "123456"}); !errors.Is(err, ErrMFANotEnabled) {
					t.Fatalf("沒有驗證器 App 的帳號不得以驗證碼完成，got %v", err)
				}
			})
		}
	}
}

// TestPasskeyOtherDomainWithTOTPOnlyTOTP 另有驗證器 App 的帳號在網域改變後只列驗證碼。
func TestPasskeyOtherDomainWithTOTPOnlyTOTP(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedMFAUser(t, e.auth, e.db, "")
	e.addKey(t, u, "old")
	e.auth.SetPasskeyPublicBaseURL("https://new.example.org")
	first := e.pendingLogin(t, "mfauser")
	if !sameStrings(methodsOf(first), []string{MFAFactorTOTP}) {
		t.Fatalf("應只列驗證碼：%v", methodsOf(first))
	}
}

// TestPasskeyLoginOtherFlowCannotUseChallenge 另一次登入流程不能使用這個挑戰值（不成立，但不計入鎖定的
// 失敗次數），也不會使它作廢。
func TestPasskeyLoginOtherFlowCannotUseChallenge(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "pk-flows")
	k := e.addKey(t, u, "k")
	a := e.pendingLogin(t, "pk-flows")
	// 第二個流程的待驗證憑證：同一秒內簽出的憑證內容相同，故以不同的存活時間區分兩次流程
	bTok, err := e.auth.jwtManager.GenerateScopedToken(u.ID, u.Username, "", "user",
		crypto.ScopeMFAPending, mfaPendingTokenTTL-time.Second, e.auth.buildAuthContext(u, crypto.AuthMethodLocalPassword, 0))
	if err != nil || bTok == a.PendingToken {
		t.Fatalf("第二個流程的憑證應不同：%v", err)
	}
	optsA, _ := e.auth.PasskeyLoginOptions(a.PendingToken)
	if _, err := e.auth.PasskeyLoginOptions(bTok); err != nil {
		t.Fatal(err)
	}
	bodyA := e.sign(t, optsA, k)
	// 流程不符：不成立、請使用者重新開始、不計入鎖定（原因類別進審計）
	before := e.failedAttempts(t, u.ID)
	if _, err := e.auth.VerifyPasskeyLogin(bTok, bodyA); !errors.Is(err, ErrPasskeyChallengeExpired) ||
		PasskeyFailureReason(err) != PasskeyFailChallengeMismatch {
		t.Fatalf("以另一流程的憑證提交應不成立，got %v", err)
	}
	if got := e.failedAttempts(t, u.ID); got != before {
		t.Fatalf("流程不符不計入鎖定：%d → %d", before, got)
	}
	if resp, err := e.auth.VerifyPasskeyLogin(a.PendingToken, bodyA); err != nil || resp.Token == "" {
		t.Fatalf("原流程的挑戰值應仍有效：%v", err)
	}
}

// --- 第 6 節：自助管理與確認 ---

// TestPasskeySelfRegistration 第一次登錄不需確認；之後要確認；上限、名稱重複（大小寫不同）、重複登錄。
func TestPasskeySelfRegistration(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "self-reg")
	const sess = "session-token-1"

	opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, sess, PasskeyConfirmation{})
	if err != nil {
		t.Fatalf("第一次登錄不應要求確認：%v", err)
	}
	body, k1 := e.attest(t, opts, nil)
	row, err := e.auth.FinishOwnPasskeyRegistration(u.ID, sess, "  Office Key ", body)
	if err != nil || row.Name != "Office Key" || row.RPID != "bastion.example.com" {
		t.Fatalf("登錄應成功並去掉頭尾空白：%v %+v", err, row)
	}
	k1.row = row

	// 已有第二因子：未附確認被拒、清單不變
	if _, err := e.auth.BeginOwnPasskeyRegistration(u.ID, sess, PasskeyConfirmation{}); !errors.Is(err, ErrPasskeyConfirmationRequired) {
		t.Fatalf("未附確認應被拒，got %v", err)
	}
	// 以既有 passkey 確認後繼續；選項排除已登錄的憑證
	copts, err := e.auth.BeginPasskeyConfirmation(u.ID, sess, PasskeyConfirmForRegister, nil)
	if err != nil {
		t.Fatalf("confirm options: %v", err)
	}
	opts, err = e.auth.BeginOwnPasskeyRegistration(u.ID, sess, PasskeyConfirmation{PasskeyAssertion: e.sign(t, copts, k1)})
	if err != nil {
		t.Fatalf("確認後應可取得登錄選項：%v", err)
	}
	raw, _ := json.Marshal(opts.PublicKey)
	var parsed struct {
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
	}
	_ = json.Unmarshal(raw, &parsed)
	if len(parsed.ExcludeCredentials) != 1 {
		t.Fatalf("選項應排除已登錄的一把：%s", raw)
	}
	// 名稱重複（大小寫不同）
	body, _ = e.attest(t, opts, nil)
	if _, err := e.auth.FinishOwnPasskeyRegistration(u.ID, sess, "office key", body); !errors.Is(err, ErrPasskeyNameTaken) {
		t.Fatalf("名稱重複應被拒，got %v", err)
	}
	// 名稱規則
	for _, bad := range []string{"", "   ", string(make([]rune, 65))} {
		if _, err := e.auth.FinishOwnPasskeyRegistration(u.ID, sess, bad, body); !errors.Is(err, ErrPasskeyNameInvalid) {
			t.Fatalf("名稱 %q 應不符規則，got %v", bad, err)
		}
	}
	// 同一把憑證重複登錄
	copts, _ = e.auth.BeginPasskeyConfirmation(u.ID, sess, PasskeyConfirmForRegister, nil)
	opts, err = e.auth.BeginOwnPasskeyRegistration(u.ID, sess, PasskeyConfirmation{PasskeyAssertion: e.sign(t, copts, k1)})
	if err != nil {
		t.Fatal(err)
	}
	body, _ = e.attest(t, opts, k1)
	if _, err := e.auth.FinishOwnPasskeyRegistration(u.ID, sess, "again", body); !errors.Is(err, ErrPasskeyAlreadyRegistered) {
		t.Fatalf("同一把憑證不得重複登錄，got %v", err)
	}
	if e.passkeyCount(t, u.ID) != 1 {
		t.Fatal("被拒的登錄不得改變清單")
	}
}

// TestPasskeyLimit 達上限時拒絕，清單不變。
func TestPasskeyLimit(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "limit-user")
	for i := 0; i < PasskeysPerUser; i++ {
		seedPasskeyRow(t, e.db, u.ID, "seed-"+string(rune('a'+i)), "bastion.example.com")
	}
	if _, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "s", PasskeyConfirmation{}); !errors.Is(err, ErrPasskeyLimitReached) {
		t.Fatalf("達上限應被拒，got %v", err)
	}
	if e.passkeyCount(t, u.ID) != PasskeysPerUser {
		t.Fatal("清單不應改變")
	}
}

// TestPasskeyRenameAndOwnership 改名不需確認；名稱重複被拒；他人的識別回應與不存在相同。
func TestPasskeyRenameAndOwnership(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "rename-user")
	a := seedPasskeyRow(t, e.db, u.ID, "Alpha", "bastion.example.com")
	seedPasskeyRow(t, e.db, u.ID, "Beta", "bastion.example.com")
	other := seedPasswordUser(t, e.db, "rename-other")
	theirs := seedPasskeyRow(t, e.db, other.ID, "Theirs", "bastion.example.com")

	if _, err := e.auth.RenameOwnPasskey(u.ID, a.ID, "BETA"); !errors.Is(err, ErrPasskeyNameTaken) {
		t.Fatalf("改成大小寫不同的既有名稱應被拒，got %v", err)
	}
	if row, err := e.auth.RenameOwnPasskey(u.ID, a.ID, "alpha"); err != nil || row.Name != "alpha" {
		t.Fatalf("改成自己的名稱的大小寫變化應可：%v", err)
	}
	_, errOther := e.auth.RenameOwnPasskey(u.ID, theirs.ID, "mine")
	_, errMissing := e.auth.RenameOwnPasskey(u.ID, 99999, "mine")
	if !errors.Is(errOther, ErrPasskeyNotFound) || !errors.Is(errMissing, ErrPasskeyNotFound) || errOther.Error() != errMissing.Error() {
		t.Fatalf("他人的與不存在的回應應相同：%v / %v", errOther, errMissing)
	}
	_, errOther = e.auth.DeleteOwnPasskey(u.ID, theirs.ID, "s", PasskeyConfirmation{})
	_, errMissing = e.auth.DeleteOwnPasskey(u.ID, 99999, "s", PasskeyConfirmation{})
	if !errors.Is(errOther, ErrPasskeyNotFound) || !errors.Is(errMissing, ErrPasskeyNotFound) || errOther.Error() != errMissing.Error() {
		t.Fatalf("刪除他人的與不存在的回應應相同：%v / %v", errOther, errMissing)
	}
	var row model.WebAuthnCredential
	e.db.First(&row, theirs.ID)
	if row.Name != "Theirs" {
		t.Fatal("他人的 passkey 不得被改動")
	}
}

// TestPasskeyDeleteConfirmation 刪除要確認；為刪除某一把的確認不能刪另一把、不能拿去登錄；確認後刪除成立。
func TestPasskeyDeleteConfirmation(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "del-user")
	ka := e.addKey(t, u, "A")
	kb := e.addKey(t, u, "B")
	kc := e.addKey(t, u, "C")
	const sess = "sess-del"

	if _, err := e.auth.DeleteOwnPasskey(u.ID, kb.row.ID, sess, PasskeyConfirmation{}); !errors.Is(err, ErrPasskeyConfirmationRequired) {
		t.Fatalf("未附確認應被拒，got %v", err)
	}
	// 為刪除 A 取得確認並以 B 簽章，拿去刪 C
	target := ka.row.ID
	copts, err := e.auth.BeginPasskeyConfirmation(u.ID, sess, PasskeyConfirmForDelete, &target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth.DeleteOwnPasskey(u.ID, kc.row.ID, sess, PasskeyConfirmation{PasskeyAssertion: e.sign(t, copts, kb)}); !errors.Is(err, ErrPasskeyConfirmationMismatch) {
		t.Fatalf("為另一把的確認不能刪這一把，got %v", err)
	}
	// 為刪除 A 的確認拿去登錄
	copts, _ = e.auth.BeginPasskeyConfirmation(u.ID, sess, PasskeyConfirmForDelete, &target)
	if _, err := e.auth.BeginOwnPasskeyRegistration(u.ID, sess, PasskeyConfirmation{PasskeyAssertion: e.sign(t, copts, kb)}); !errors.Is(err, ErrPasskeyChallengeExpired) {
		t.Fatalf("刪除的確認不能用來登錄（用途不符，請重新開始），got %v", err)
	}
	if e.passkeyCount(t, u.ID) != 3 {
		t.Fatal("被拒後清單不變")
	}
	// 正確：以 B 確認刪除 A
	copts, _ = e.auth.BeginPasskeyConfirmation(u.ID, sess, PasskeyConfirmForDelete, &target)
	okBody := e.sign(t, copts, kb)
	if _, err := e.auth.DeleteOwnPasskey(u.ID, ka.row.ID, sess, PasskeyConfirmation{PasskeyAssertion: okBody}); err != nil {
		t.Fatalf("確認後刪除應成立：%v", err)
	}
	if e.passkeyCount(t, u.ID) != 2 {
		t.Fatal("清單應剩兩把")
	}
	// 一次確認只換一次：同一份簽章再送（拿去刪另一把）被拒
	if _, err := e.auth.DeleteOwnPasskey(u.ID, kc.row.ID, sess, PasskeyConfirmation{PasskeyAssertion: okBody}); !errors.Is(err, ErrPasskeyChallengeExpired) {
		t.Fatalf("同一次確認不得再用，got %v", err)
	}
	if e.passkeyCount(t, u.ID) != 2 {
		t.Fatal("重用確認不得改變清單")
	}
}

// TestPasskeyLoginRealDirectoryFirstStep 以目錄密碼走真的第一步（影子帳號、fake 目錄認證器），再以 passkey 完成。
func TestPasskeyLoginRealDirectoryFirstStep(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	shadow := &model.User{Username: "dir-real", Active: true, IsLDAP: true, ProvisioningOrigin: model.AuthSourceLDAP}
	if err := e.db.Create(shadow).Error; err != nil {
		t.Fatal(err)
	}
	k := e.addKey(t, shadow, "dir key")
	e.auth.SetLDAPResolver(staticLDAPResolver(&fakeLDAPAuthenticator{info: &LDAPUserInfo{Username: "dir-real"}}))
	first, err := e.auth.Login(&LoginRequest{Username: "dir-real", Password: "directory-pass"})
	if err != nil {
		t.Fatalf("目錄第一步：%v", err)
	}
	if !first.MFARequired || first.AuthSource != model.AuthSourceLDAP || !sameStrings(methodsOf(first), []string{MFAFactorPasskey}) {
		t.Fatalf("目錄帳號應進入第二步並列出 passkey：%+v", first)
	}
	resp, err := e.passkeyLogin(t, first.PendingToken, k)
	if err != nil || resp.Token == "" || resp.AuthSource != crypto.AuthMethodLDAP {
		t.Fatalf("以 passkey 完成應成功並保留認證方式：%v", err)
	}
	// 對外位址改成另一個網域：不退回單一因子
	e.auth.SetPasskeyPublicBaseURL("https://new.example.org")
	first, err = e.auth.Login(&LoginRequest{Username: "dir-real", Password: "directory-pass"})
	if err != nil || first.Token != "" || !first.MFARequired || len(methodsOf(first)) != 0 ||
		first.MFAUnavailableReason != MFAUnavailablePasskeyOtherDomain {
		t.Fatalf("網域改變後不得發正式會話：%v %+v", err, first)
	}
}

// TestPasskeyConfirmationFailureLocks 確認失敗計入鎖定；鎖定後確認一律被拒。驗證碼確認同樣受約束。
func TestPasskeyConfirmationFailureLocks(t *testing.T) {
	t.Run("passkey 確認", func(t *testing.T) {
		e := setupPasskeyFlowEnv(t)
		e.setLockout(t, "2")
		u := seedPasswordUser(t, e.db, "lock-pk")
		k := e.addKey(t, u, "k")
		var last error
		for i := 0; i < 2; i++ {
			copts, _ := e.auth.BeginPasskeyConfirmation(u.ID, "s", PasskeyConfirmForRegister, nil)
			_, last = e.auth.BeginOwnPasskeyRegistration(u.ID, "s", PasskeyConfirmation{PasskeyAssertion: tamperSignature(t, e.sign(t, copts, k))})
		}
		if !errors.Is(last, ErrAccountLocked) {
			t.Fatalf("達門檻應鎖定，got %v", last)
		}
		copts, _ := e.auth.BeginPasskeyConfirmation(u.ID, "s", PasskeyConfirmForRegister, nil)
		if _, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "s", PasskeyConfirmation{PasskeyAssertion: e.sign(t, copts, k)}); !errors.Is(err, ErrAccountLocked) {
			t.Fatalf("鎖定後正確的確認也應被拒，got %v", err)
		}
	})
	t.Run("驗證碼確認", func(t *testing.T) {
		e := setupPasskeyFlowEnv(t)
		e.setLockout(t, "2")
		u := seedMFAUser(t, e.auth, e.db, "")
		var last error
		for i := 0; i < 2; i++ {
			_, last = e.auth.BeginOwnPasskeyRegistration(u.ID, "s", PasskeyConfirmation{Code: wrongTestCode(t)})
		}
		if !errors.Is(last, ErrAccountLocked) {
			t.Fatalf("達門檻應鎖定，got %v", last)
		}
		if _, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "s", PasskeyConfirmation{Code: validTestCode(t)}); !errors.Is(err, ErrAccountLocked) {
			t.Fatalf("鎖定後應被拒，got %v", err)
		}
	})
	t.Run("已啟用驗證器 App 以驗證碼確認", func(t *testing.T) {
		e := setupPasskeyFlowEnv(t)
		u := seedMFAUser(t, e.auth, e.db, "")
		if _, err := e.auth.BeginPasskeyConfirmation(u.ID, "s", PasskeyConfirmForRegister, nil); !errors.Is(err, ErrPasskeyConfirmWithCode) {
			t.Fatalf("已啟用驗證器 App 者不發 passkey 確認挑戰值，got %v", err)
		}
		if _, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "s", PasskeyConfirmation{Code: validTestCode(t)}); err != nil {
			t.Fatalf("附正確驗證碼應可繼續：%v", err)
		}
	})
}

// TestTOTPSetupRequiresPasskeyConfirmation 帳號有 passkey 而未啟用驗證器 App 時，先以 passkey 確認才產生密鑰。
func TestTOTPSetupRequiresPasskeyConfirmation(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "totp-after-pk")
	k := e.addKey(t, u, "k")
	const sess = "sess-totp"

	resp, err := e.auth.GenerateMFASetupWithConfirmation(u.ID, "", sess, nil)
	if !errors.Is(err, ErrPasskeyConfirmationRequired) || resp != nil {
		t.Fatalf("未確認不得回傳密鑰，got %v", err)
	}
	var row model.User
	e.db.First(&row, u.ID)
	if row.TOTPSecretEnc != "" || row.TOTPEnabled {
		t.Fatal("未確認時帳號狀態不得改變")
	}
	// 為登錄發出的確認不能用於綁定驗證器 App
	copts, _ := e.auth.BeginPasskeyConfirmation(u.ID, sess, PasskeyConfirmForRegister, nil)
	if _, err := e.auth.GenerateMFASetupWithConfirmation(u.ID, "", sess, e.sign(t, copts, k)); !errors.Is(err, ErrPasskeyChallengeExpired) {
		t.Fatalf("跨用途的確認應被拒（用途不符，請重新開始），got %v", err)
	}
	copts, _ = e.auth.BeginPasskeyConfirmation(u.ID, sess, PasskeyConfirmForTOTP, nil)
	resp, err = e.auth.GenerateMFASetupWithConfirmation(u.ID, "", sess, e.sign(t, copts, k))
	if err != nil || resp.Secret == "" {
		t.Fatalf("確認後應產生密鑰：%v", err)
	}
	// 沒有任何第二因子：照舊免確認
	plain := seedPasswordUser(t, e.db, "plain-totp")
	if _, err := e.auth.GenerateMFASetupWithConfirmation(plain.ID, "", "", nil); err != nil {
		t.Fatalf("沒有第二因子者照舊免確認：%v", err)
	}
}

// TestOnlyUnusablePasskeysNeedsAdmin 只有不可用的 passkey 且未啟用驗證器 App：新增與刪除一律被拒，指出由管理者處理。
func TestOnlyUnusablePasskeysNeedsAdmin(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "stranded")
	k := e.addKey(t, u, "old")
	e.auth.SetPasskeyPublicBaseURL("https://new.example.org")

	if _, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "s", PasskeyConfirmation{}); !errors.Is(err, ErrPasskeyNoUsableFactor) {
		t.Fatalf("登錄應被拒並指出由管理者處理，got %v", err)
	}
	if _, err := e.auth.DeleteOwnPasskey(u.ID, k.row.ID, "s", PasskeyConfirmation{}); !errors.Is(err, ErrPasskeyNoUsableFactor) {
		t.Fatalf("刪除應被拒，got %v", err)
	}
	if _, err := e.auth.GenerateMFASetupWithConfirmation(u.ID, "", "s", nil); !errors.Is(err, ErrPasskeyNoUsableFactor) {
		t.Fatalf("綁定驗證器 App 應被拒，got %v", err)
	}
	if _, err := e.auth.BeginPasskeyConfirmation(u.ID, "s", PasskeyConfirmForRegister, nil); !errors.Is(err, ErrPasskeyNoUsableFactor) {
		t.Fatalf("確認選項應被拒，got %v", err)
	}
	if e.passkeyCount(t, u.ID) != 1 {
		t.Fatal("清單不變")
	}
}

// --- 第 7 節：強制註冊與兩種憑證 ---

// TestEnrollmentWithPasskey 以 passkey 完成強制註冊；之後同一枚憑證呼叫四個端點都被拒且不回傳密鑰；
// passkey 功能不可用時只列驗證器 App。
func TestEnrollmentWithPasskey(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	if _, err := e.policies.Update(policy.PolicyMFARequired, policy.MFARequiredAll, "admin"); err != nil {
		t.Fatal(err)
	}
	u := seedPasswordUser(t, e.db, "enroll-pk")
	first, err := e.auth.Login(&LoginRequest{Username: "enroll-pk", Password: "right-pass-1"})
	if err != nil || !first.MFAEnrollmentRequired {
		t.Fatalf("應被要求註冊：%v %+v", err, first)
	}
	if !sameStrings(first.EnrollmentMethods, []string{MFAFactorTOTP, MFAFactorPasskey}) {
		t.Fatalf("可選方式：%v", first.EnrollmentMethods)
	}
	tok := first.EnrollmentToken
	opts, err := e.auth.EnrollmentPasskeyOptions(tok)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := e.attest(t, opts, nil)
	resp, err := e.auth.EnrollmentPasskeyFinish(tok, "my key", body)
	if err != nil || resp.Token == "" || resp.MFAFactor != MFAFactorPasskey {
		t.Fatalf("完成後應直接換發正式會話：%v", err)
	}

	if s, err := e.auth.EnrollmentSetup(tok); !errors.Is(err, ErrMFAAlreadyEnrolled) || s != nil {
		t.Fatalf("同一枚憑證不得再取驗證器 App 密鑰，got %v", err)
	}
	if r, err := e.auth.CompleteEnrollment(tok, validTestCode(t)); !errors.Is(err, ErrMFAAlreadyEnrolled) || r != nil {
		t.Fatalf("同一枚憑證不得再確認驗證器 App，got %v", err)
	}
	if _, err := e.auth.EnrollmentPasskeyOptions(tok); !errors.Is(err, ErrMFAAlreadyEnrolled) {
		t.Fatalf("同一枚憑證不得再取登錄選項，got %v", err)
	}
	if _, err := e.auth.EnrollmentPasskeyFinish(tok, "second", body); !errors.Is(err, ErrMFAAlreadyEnrolled) {
		t.Fatalf("同一枚憑證不得再完成登錄，got %v", err)
	}
	var row model.User
	e.db.First(&row, u.ID)
	if row.TOTPSecretEnc != "" || row.TOTPEnabled || e.passkeyCount(t, u.ID) != 1 {
		t.Fatal("帳號的第二因子不得改變")
	}

	// passkey 功能不可用時只列驗證器 App
	e.auth.SetPasskeyPublicBaseURL("")
	seedPasswordUser(t, e.db, "enroll-nopk")
	first, err = e.auth.Login(&LoginRequest{Username: "enroll-nopk", Password: "right-pass-1"})
	if err != nil || !sameStrings(first.EnrollmentMethods, []string{MFAFactorTOTP}) {
		t.Fatalf("功能不可用時只列驗證器 App：%v %v", err, first.EnrollmentMethods)
	}
	if _, err := e.auth.EnrollmentPasskeyOptions(first.EnrollmentToken); !errors.Is(err, ErrPasskeyUnavailable) {
		t.Fatalf("功能不可用時不提供登錄，got %v", err)
	}
}

// TestTOTPBindToken 須保留驗證器 App、只有 passkey 的帳號：以 passkey 通過第二步後只拿到補綁憑證，
// 完成綁定才換發正式會話；其他憑證不能走這條路；補綁憑證不能拿去登錄 passkey。
func TestTOTPBindToken(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "admin-pk")
	k := e.addKey(t, u, "k")
	e.auth.SetTOTPRequirementResolver(fixedConstraint{u.ID: true})

	p := e.pendingLogin(t, "admin-pk")
	// 只通過第一步者以待驗證憑證或第一次註冊的憑證呼叫設定端點：被拒、不回傳密鑰
	if s, err := e.auth.EnrollmentSetup(p.PendingToken); !errors.Is(err, ErrMFAPendingTokenInvalid) || s != nil {
		t.Fatalf("待驗證憑證不得取密鑰，got %v", err)
	}
	enrollTok, _ := e.auth.jwtManager.GenerateScopedToken(u.ID, u.Username, "", "user",
		crypto.ScopeMFAEnrollment, mfaEnrollmentTokenTTL, crypto.AuthContext{})
	if s, err := e.auth.EnrollmentSetup(enrollTok); !errors.Is(err, ErrMFAAlreadyEnrolled) || s != nil {
		t.Fatalf("第一次註冊的憑證不得替有 passkey 的帳號取密鑰，got %v", err)
	}

	resp, err := e.passkeyLogin(t, p.PendingToken, k)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.MFATOTPBindRequired || resp.TOTPBindToken == "" || resp.Token != "" || resp.RefreshToken != "" {
		t.Fatalf("應只拿到補綁憑證：%+v", resp)
	}
	bind := resp.TOTPBindToken
	if _, err := e.auth.EnrollmentPasskeyOptions(bind); !errors.Is(err, ErrMFAPendingTokenInvalid) {
		t.Fatalf("補綁憑證不得拿去登錄 passkey，got %v", err)
	}
	if _, err := e.auth.ValidateConnectionToken(bind); err == nil {
		t.Fatal("補綁憑證不得用於協議連線")
	}

	setup, err := e.auth.EnrollmentSetup(bind)
	if err != nil || setup.Secret == "" {
		t.Fatalf("補綁憑證應可取得密鑰：%v", err)
	}
	code, _ := totp.GenerateCode(setup.Secret, time.Now())
	done, err := e.auth.CompleteEnrollment(bind, code)
	if err != nil || done.Token == "" {
		t.Fatalf("完成綁定後應換發正式會話：%v", err)
	}
	if _, err := e.auth.EnrollmentSetup(bind); !errors.Is(err, ErrMFAAlreadyEnrolled) {
		t.Fatalf("完成後同一枚補綁憑證不得再用，got %v", err)
	}
}

// TestTOTPBindNotIssuedWhenUnconstrained 一般使用者以 passkey 通過後直接取得正式會話；判定失敗時拒絕。
func TestTOTPBindNotIssuedWhenUnconstrained(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "plain-pk")
	k := e.addKey(t, u, "k")
	e.auth.SetTOTPRequirementResolver(fixedConstraint{})
	p := e.pendingLogin(t, "plain-pk")
	resp, err := e.passkeyLogin(t, p.PendingToken, k)
	if err != nil || resp.Token == "" || resp.MFATOTPBindRequired {
		t.Fatalf("一般使用者應直接取得正式會話：%v", err)
	}
	e.auth.SetTOTPRequirementResolver(failingConstraint{})
	p = e.pendingLogin(t, "plain-pk")
	k.key.Counter = 0
	if resp, err := e.passkeyLogin(t, p.PendingToken, k); err == nil || resp != nil {
		t.Fatal("判定失敗時不得當成不受約束而發正式會話")
	}
}

// TestConstrainedAccountPasskeyRules 須保留驗證器 App 而未啟用者：強制註冊只列驗證器 App、passkey 強制註冊端點拒絕、自助登錄拒絕。
func TestConstrainedAccountPasskeyRules(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	if _, err := e.policies.Update(policy.PolicyMFARequired, policy.MFARequiredAll, "admin"); err != nil {
		t.Fatal(err)
	}
	u := seedPasswordUser(t, e.db, "admin-new")
	e.auth.SetTOTPRequirementResolver(fixedConstraint{u.ID: true})
	first, err := e.auth.Login(&LoginRequest{Username: "admin-new", Password: "right-pass-1"})
	if err != nil || !sameStrings(first.EnrollmentMethods, []string{MFAFactorTOTP}) {
		t.Fatalf("只列驗證器 App：%v %v", err, first.EnrollmentMethods)
	}
	if _, err := e.auth.EnrollmentPasskeyOptions(first.EnrollmentToken); !errors.Is(err, ErrPasskeyRequiresTOTP) {
		t.Fatalf("passkey 強制註冊應被拒，got %v", err)
	}
	if _, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "s", PasskeyConfirmation{}); !errors.Is(err, ErrPasskeyRequiresTOTP) {
		t.Fatalf("自助登錄應被拒，got %v", err)
	}
}
