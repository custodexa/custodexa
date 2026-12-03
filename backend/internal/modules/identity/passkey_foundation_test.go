package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
	"github.com/descope/virtualwebauthn"
	"github.com/glebarez/sqlite"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// passkey 地基（第二因子判定、網域與可用條件、挑戰值）的測試。
// 軟體金鑰以 virtualwebauthn 產生真的簽章，不使用固定資料。

func setupPasskeyDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("sqlite: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("sql.DB: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&model.User{}, &model.WebAuthnCredential{}, &model.WebAuthnChallenge{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func seedPasskeyUser(t *testing.T, db *gorm.DB, name string, totp bool) *model.User {
	t.Helper()
	u := &model.User{Username: name, Active: true, TOTPEnabled: totp}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return u
}

func seedPasskeyRow(t *testing.T, db *gorm.DB, userID uint, name, rpID string) *model.WebAuthnCredential {
	t.Helper()
	c := &model.WebAuthnCredential{
		UserID: userID, Name: name, CredentialID: []byte(name + "-id"), PublicKey: []byte("pk"),
		RPID: rpID, CreatedAt: time.Now(),
	}
	if err := db.Create(c).Error; err != nil {
		t.Fatalf("seed passkey: %v", err)
	}
	return c
}

// TestSecondFactorCombinations 驗證器 App 與 passkey 的四種組合，加上「只有登錄於另一個網域的 passkey」。
func TestSecondFactorCombinations(t *testing.T) {
	db := setupPasskeyDB(t)
	cases := []struct {
		name       string
		totp       bool
		passkeyRP  string // 空字串＝沒有 passkey
		wantFactor bool
	}{
		{"兩者皆無", false, "", false},
		{"只有驗證器 App", true, "", true},
		{"只有 passkey", false, "passkey.example.com", true},
		{"兩者皆有", true, "passkey.example.com", true},
		{"只有登錄於另一個網域的 passkey", false, "old.example.com", true},
	}
	rp := DerivePasskeyRelyingParty("https://passkey.example.com")
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := seedPasskeyUser(t, db, "sf-user-"+string(rune('a'+i)), c.totp)
			if c.passkeyRP != "" {
				seedPasskeyRow(t, db, u.ID, "key-"+string(rune('a'+i)), c.passkeyRP)
			}
			got, err := HasSecondFactor(db, u)
			if err != nil {
				t.Fatalf("HasSecondFactor: %v", err)
			}
			if got != c.wantFactor {
				t.Fatalf("HasSecondFactor = %v, want %v", got, c.wantFactor)
			}
			if c.passkeyRP == "old.example.com" {
				creds, _ := ListPasskeys(db, u.ID)
				if len(rp.UsablePasskeys(creds)) != 0 {
					t.Fatal("登錄於另一個網域的 passkey 不應列為可用")
				}
			}
		})
	}
}

// TestSecondFactorQueryFailureFailsClosed 查詢失敗回錯誤，不得當成沒有第二因子。
func TestSecondFactorQueryFailureFailsClosed(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}); err != nil { // 刻意不建 passkey 表
		t.Fatal(err)
	}
	u := &model.User{Username: "nofactor", Active: true}
	db.Create(u)
	got, err := HasSecondFactor(db, u)
	if err == nil || got {
		t.Fatalf("HasSecondFactor = (%v, %v)，查詢失敗時應回錯誤", got, err)
	}
	if _, err := HasSecondFactor(db, nil); err == nil {
		t.Fatal("空帳號應回錯誤")
	}
}

// setupPasskeyLoginEnv 走真的登入流程的環境（sqlite、全域連線置換、政策服務）。
func setupPasskeyLoginEnv(t *testing.T) (*AuthService, *policy.SecurityPolicyService, *gorm.DB) {
	t.Helper()
	auth, policies, db := setupMFAEnv(t)
	return auth, policies, db
}

func seedPasswordUser(t *testing.T, db *gorm.DB, name string) *model.User {
	t.Helper()
	hash, _ := bcrypt.GenerateFromPassword([]byte("right-pass-1"), bcrypt.MinCost)
	u := &model.User{Username: name, Password: string(hash), Active: true}
	if err := db.Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

// TestSecondFactorLoginOnlyPasskeyGetsPendingToken 只有 passkey 的帳號第一步通過後拿到待驗證憑證，
// 不發正式會話（包含 passkey 登錄於另一個網域的情形）。
//
// 本段只改判斷點；完成第二步的 passkey 端點由後續實作提供。
func TestSecondFactorLoginOnlyPasskeyGetsPendingToken(t *testing.T) {
	for _, rpID := range []string{"passkey.example.com", "old.example.com"} {
		t.Run(rpID, func(t *testing.T) {
			auth, _, db := setupPasskeyLoginEnv(t)
			u := seedPasswordUser(t, db, "pk-only")
			seedPasskeyRow(t, db, u.ID, "key", rpID)
			resp, err := auth.Login(&LoginRequest{Username: "pk-only", Password: "right-pass-1"})
			if err != nil {
				t.Fatalf("Login: %v", err)
			}
			if !resp.MFARequired || resp.PendingToken == "" {
				t.Fatalf("應進入第二步：MFARequired=%v 有待驗證憑證=%v", resp.MFARequired, resp.PendingToken != "")
			}
			if resp.Token != "" || resp.RefreshToken != "" {
				t.Fatal("第二步之前不得發正式會話")
			}
		})
	}
}

// TestSecondFactorLoginNoFactorUnchanged 沒有任何第二因子、政策不強制時行為不變：直接發正式會話。
func TestSecondFactorLoginNoFactorUnchanged(t *testing.T) {
	auth, _, db := setupPasskeyLoginEnv(t)
	seedPasswordUser(t, db, "plain")
	resp, err := auth.Login(&LoginRequest{Username: "plain", Password: "right-pass-1"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if resp.MFARequired || resp.MFAEnrollmentRequired || resp.Token == "" {
		t.Fatalf("應直接發正式會話：%+v", resp)
	}
}

// TestSecondFactorEnrollmentSatisfiedByPasskey 政策要求全員註冊時，已有 passkey 的帳號不再被要求註冊，
// 沒有任何第二因子的帳號照舊被要求註冊。
func TestSecondFactorEnrollmentSatisfiedByPasskey(t *testing.T) {
	auth, policies, db := setupPasskeyLoginEnv(t)
	if _, err := policies.Update(policy.PolicyMFARequired, policy.MFARequiredAll, "admin"); err != nil {
		t.Fatalf("set policy: %v", err)
	}
	withKey := seedPasswordUser(t, db, "enrolled-by-passkey")
	seedPasskeyRow(t, db, withKey.ID, "key", "passkey.example.com")
	seedPasswordUser(t, db, "not-enrolled")

	resp, err := auth.Login(&LoginRequest{Username: "enrolled-by-passkey", Password: "right-pass-1"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if resp.MFAEnrollmentRequired || !resp.MFARequired {
		t.Fatalf("有 passkey 者應進入第二步而非註冊：%+v", resp)
	}
	resp, err = auth.Login(&LoginRequest{Username: "not-enrolled", Password: "right-pass-1"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !resp.MFAEnrollmentRequired || resp.EnrollmentToken == "" {
		t.Fatalf("沒有第二因子者應被要求註冊：%+v", resp)
	}
}

// TestPasskeyRelyingPartyDerivation 由對外位址推導網域、來源與可用條件。
func TestPasskeyRelyingPartyDerivation(t *testing.T) {
	cases := []struct {
		name, raw  string
		available  bool
		reason     PasskeyUnavailableReason
		rpID, orig string
	}{
		{"https 網域", "https://bastion.example.com", true, "", "bastion.example.com", "https://bastion.example.com"},
		{"https 網域帶尾斜線與大寫", "https://Bastion.Example.com/", true, "", "bastion.example.com", "https://bastion.example.com"},
		{"帶埠", "https://bastion.example.com:8443", true, "", "bastion.example.com", "https://bastion.example.com:8443"},
		{"帶路徑前綴", "https://example.com/custodexa", true, "", "example.com", "https://example.com"},
		{"IPv4", "https://192.0.2.10", false, PasskeyReasonIPAddress, "", ""},
		{"IPv4 帶埠", "https://192.0.2.10:8443", false, PasskeyReasonIPAddress, "", ""},
		{"IPv6", "https://[2001:db8::1]", false, PasskeyReasonIPAddress, "", ""},
		{"localhost（http）", "http://localhost:3000", true, "", "localhost", "http://localhost:3000"},
		{"localhost（https）", "https://localhost", true, "", "localhost", "https://localhost"},
		{"未設定", "", false, PasskeyReasonNotConfigured, "", ""},
		{"只有空白", "   ", false, PasskeyReasonNotConfigured, "", ""},
		{"http 網域", "http://bastion.example.com", false, PasskeyReasonNotHTTPS, "", ""},
		{"其他 scheme", "ftp://bastion.example.com", false, PasskeyReasonInvalid, "", ""},
		{"缺主機名", "https://", false, PasskeyReasonInvalid, "", ""},
		{"不含句點的主機名", "https://bastion", false, PasskeyReasonInvalid, "", ""},
		{"帶使用者資訊", "https://u:p@bastion.example.com", false, PasskeyReasonInvalid, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := DerivePasskeyRelyingParty(c.raw)
			want := PasskeyRelyingParty{Available: c.available, Reason: c.reason, RPID: c.rpID, Origin: c.orig}
			if got != want {
				t.Fatalf("DerivePasskeyRelyingParty(%q) = %+v, want %+v", c.raw, got, want)
			}
			w, ok, err := got.NewWebAuthn()
			if err != nil {
				t.Fatalf("NewWebAuthn: %v", err)
			}
			if ok != c.available || (w != nil) != c.available {
				t.Fatalf("NewWebAuthn ok=%v，可用條件為 %v", ok, c.available)
			}
		})
	}
}

// registerVirtualPasskey 以軟體金鑰走一次真的登錄，回傳寫入的憑證列與金鑰（供之後簽章）。
func registerVirtualPasskey(t *testing.T, db *gorm.DB, rp PasskeyRelyingParty, user *model.User, name string) (*model.WebAuthnCredential, virtualwebauthn.Authenticator, virtualwebauthn.Credential) {
	t.Helper()
	w, ok, err := rp.NewWebAuthn()
	if err != nil || !ok {
		t.Fatalf("NewWebAuthn ok=%v err=%v", ok, err)
	}
	creation, session, err := w.BeginRegistration(newPasskeyUser(user, nil))
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if creation.Response.AuthenticatorSelection.UserVerification != protocol.VerificationDiscouraged ||
		creation.Response.AuthenticatorSelection.ResidentKey != protocol.ResidentKeyRequirementDiscouraged {
		t.Fatalf("登錄參數應為不要求使用者驗證、不要求可發現憑證：%+v", creation.Response.AuthenticatorSelection)
	}
	if !bytes.Equal([]byte(creation.Response.User.ID.(protocol.URLEncodedBase64)), PasskeyUserHandle(user.ID)) {
		t.Fatal("給驗證器的使用者識別應為帳號編號的固定位元組")
	}
	optsJSON, _ := json.Marshal(creation.Response)
	opts, err := virtualwebauthn.ParseAttestationOptions(string(optsJSON))
	if err != nil {
		t.Fatalf("ParseAttestationOptions: %v", err)
	}
	vrp := virtualwebauthn.RelyingParty{ID: rp.RPID, Name: passkeyRPDisplayName, Origin: rp.Origin}
	authn := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{
		UserNotVerified: true, Transports: []virtualwebauthn.Transport{virtualwebauthn.TransportUSB},
	})
	key := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	attestation := virtualwebauthn.CreateAttestationResponse(vrp, authn, key, *opts)
	parsed, err := protocol.ParseCredentialCreationResponseBody(strings.NewReader(attestation))
	if err != nil {
		t.Fatalf("ParseCredentialCreationResponseBody: %v", err)
	}
	libCred, err := w.CreateCredential(newPasskeyUser(user, nil), *session, parsed)
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	row := NewPasskeyRecord(user.ID, name, rp.RPID, libCred, time.Now())
	if err := db.Create(&row).Error; err != nil {
		t.Fatalf("save passkey: %v", err)
	}
	authn.AddCredential(key)
	return &row, authn, key
}

// TestPasskeyOptionsFollowCurrentDomain 每把 passkey 記登錄當下的網域；驗證選項只列目前網域的；
// 清單投影帶「目前無法使用」。以改變設定前後各取一次選項。
func TestPasskeyOptionsFollowCurrentDomain(t *testing.T) {
	db := setupPasskeyDB(t)
	auth := &AuthService{}
	auth.SetPasskeyPublicBaseURL("https://bastion.example.com")
	user := seedPasskeyUser(t, db, "domain-user", false)

	row, authn, key := registerVirtualPasskey(t, db, auth.PasskeyRelyingParty(), user, "office key")
	if row.RPID != "bastion.example.com" {
		t.Fatalf("憑證列的網域 = %q，應記登錄當下的網域", row.RPID)
	}

	// 設定改變之前：選項列出這一把，且以軟體金鑰簽章可通過函式庫驗證（憑證列可還原為函式庫憑證）
	rp := auth.PasskeyRelyingParty()
	assertion, session, err := BeginPasskeyLogin(db, rp, user)
	if err != nil {
		t.Fatalf("BeginPasskeyLogin（改變前）: %v", err)
	}
	if len(assertion.Response.AllowedCredentials) != 1 ||
		!bytes.Equal(assertion.Response.AllowedCredentials[0].CredentialID, row.CredentialID) {
		t.Fatalf("改變前的選項應恰好列出這一把：%+v", assertion.Response.AllowedCredentials)
	}
	if assertion.Response.UserVerification != protocol.VerificationDiscouraged {
		t.Fatalf("驗證不要求使用者驗證，got %q", assertion.Response.UserVerification)
	}
	optsJSON, _ := json.Marshal(assertion.Response)
	aopts, err := virtualwebauthn.ParseAssertionOptions(string(optsJSON))
	if err != nil {
		t.Fatalf("ParseAssertionOptions: %v", err)
	}
	vrp := virtualwebauthn.RelyingParty{ID: rp.RPID, Name: passkeyRPDisplayName, Origin: rp.Origin}
	resp := virtualwebauthn.CreateAssertionResponse(vrp, authn, key, *aopts)
	parsed, err := protocol.ParseCredentialRequestResponseBody(strings.NewReader(resp))
	if err != nil {
		t.Fatalf("ParseCredentialRequestResponseBody: %v", err)
	}
	w, _, _ := rp.NewWebAuthn()
	creds, _ := ListPasskeys(db, user.ID)
	if _, err := w.ValidateLogin(newPasskeyUser(user, rp.UsablePasskeys(creds)), *session, parsed); err != nil {
		t.Fatalf("ValidateLogin: %v", err)
	}
	views := rp.ProjectPasskeys(creds)
	if len(views) != 1 || !views[0].UsableNow {
		t.Fatalf("改變前的投影應標示可用：%+v", views)
	}

	// 對外位址改為另一個網域之後：選項不再列出舊網域的 passkey，投影標示目前無法使用，
	// 但帳號仍算有第二因子
	auth.SetPasskeyPublicBaseURL("https://new.example.org")
	rp2 := auth.PasskeyRelyingParty()
	if _, _, err := BeginPasskeyLogin(db, rp2, user); !errors.Is(err, ErrNoUsablePasskey) {
		t.Fatalf("改變後 BeginPasskeyLogin = %v, want ErrNoUsablePasskey", err)
	}
	views = rp2.ProjectPasskeys(creds)
	if len(views) != 1 || views[0].UsableNow {
		t.Fatalf("改變後的投影應標示目前無法使用：%+v", views)
	}
	if has, err := HasSecondFactor(db, user); err != nil || !has {
		t.Fatalf("網域改變後帳號仍應算有第二因子：(%v, %v)", has, err)
	}

	// 改成 IP 位址或取消設定：功能不可用
	for _, raw := range []string{"https://192.0.2.10", ""} {
		auth.SetPasskeyPublicBaseURL(raw)
		if _, _, err := BeginPasskeyLogin(db, auth.PasskeyRelyingParty(), user); !errors.Is(err, ErrPasskeyUnavailable) {
			t.Fatalf("設定 %q 時 BeginPasskeyLogin = %v, want ErrPasskeyUnavailable", raw, err)
		}
	}

	// 改回原網域：同一把重新可用（沿用同一個網域名稱不受影響）
	auth.SetPasskeyPublicBaseURL("https://bastion.example.com")
	if _, _, err := BeginPasskeyLogin(db, auth.PasskeyRelyingParty(), user); err != nil {
		t.Fatalf("改回原網域後應可用: %v", err)
	}
}

// ── 挑戰值 ──

func newTestSession(t *testing.T, rp PasskeyRelyingParty, user *model.User) *webauthn.SessionData {
	t.Helper()
	w, ok, err := rp.NewWebAuthn()
	if err != nil || !ok {
		t.Fatalf("NewWebAuthn: %v", err)
	}
	_, session, err := w.BeginRegistration(newPasskeyUser(user, nil))
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	return session
}

func issueTestChallenge(t *testing.T, db *gorm.DB, rp PasskeyRelyingParty, user *model.User, purpose, flow string, now time.Time) string {
	t.Helper()
	s := newTestSession(t, rp, user)
	if err := IssueChallenge(db, IssueChallengeParams{
		UserID: user.ID, Purpose: purpose, FlowToken: flow, Session: s, RPID: rp.RPID,
	}, now); err != nil {
		t.Fatalf("IssueChallenge: %v", err)
	}
	return s.Challenge
}

func countChallenges(t *testing.T, db *gorm.DB, userID uint) int64 {
	t.Helper()
	var n int64
	db.Model(&model.WebAuthnChallenge{}).Where("user_id = ?", userID).Count(&n)
	return n
}

// TestChallengeLifecycle 重放、過期、用途不符、流程不符不作廢他人、另一流程不受影響、啟動清空，
// 以及替換、上限、原文不入庫。
func TestChallengeLifecycle(t *testing.T) {
	rp := DerivePasskeyRelyingParty("https://bastion.example.com")
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("取用成功後重放被拒", func(t *testing.T) {
		db := setupPasskeyDB(t)
		u := seedPasskeyUser(t, db, "c1", false)
		ch := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-A", now)
		got, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-A", RawChallenge: ch}, now.Add(time.Minute))
		if err != nil {
			t.Fatalf("取用: %v", err)
		}
		if got.Session.Challenge != ch || got.RPID != rp.RPID || !bytes.Equal(got.Session.UserID, PasskeyUserHandle(u.ID)) {
			t.Fatalf("還原的驗證狀態不完整：%+v", got)
		}
		_, err = ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-A", RawChallenge: ch}, now.Add(time.Minute))
		if !errors.Is(err, ErrChallengeUnavailable) {
			t.Fatalf("重放 = %v, want ErrChallengeUnavailable", err)
		}
	})

	t.Run("過期", func(t *testing.T) {
		db := setupPasskeyDB(t)
		u := seedPasskeyUser(t, db, "c2", false)
		ch := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-A", now)
		_, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-A", RawChallenge: ch}, now.Add(5*time.Minute))
		if !errors.Is(err, ErrChallengeUnavailable) {
			t.Fatalf("滿 5 分鐘 = %v, want ErrChallengeUnavailable", err)
		}
		// 過期清除
		CleanupExpiredChallenges(db, now.Add(6*time.Minute))
		if n := countChallenges(t, db, u.ID); n != 0 {
			t.Fatalf("過期清除後仍有 %d 列", n)
		}
	})

	t.Run("用途不符", func(t *testing.T) {
		db := setupPasskeyDB(t)
		u := seedPasskeyUser(t, db, "c3", false)
		ch := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeRegister, "flow-A", now)
		_, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-A", RawChallenge: ch}, now.Add(time.Minute))
		if !errors.Is(err, ErrChallengeMismatch) {
			t.Fatalf("用途不符 = %v, want ErrChallengeMismatch", err)
		}
		if n := countChallenges(t, db, u.ID); n != 1 {
			t.Fatalf("用途不符不應刪除該列，剩 %d 列", n)
		}
	})

	t.Run("流程不符不作廢他人", func(t *testing.T) {
		db := setupPasskeyDB(t)
		u := seedPasskeyUser(t, db, "c4", false)
		other := seedPasskeyUser(t, db, "c4-other", false)
		ch := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-A", now)
		// 同帳號另一個流程的憑證
		_, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-B", RawChallenge: ch}, now.Add(time.Minute))
		if !errors.Is(err, ErrChallengeMismatch) {
			t.Fatalf("流程不符 = %v, want ErrChallengeMismatch", err)
		}
		// 另一個帳號
		_, err = ConsumeChallenge(db, ConsumeChallengeParams{UserID: other.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-A", RawChallenge: ch}, now.Add(time.Minute))
		if !errors.Is(err, ErrChallengeMismatch) {
			t.Fatalf("帳號不符 = %v, want ErrChallengeMismatch", err)
		}
		// 原流程仍可取用
		if _, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-A", RawChallenge: ch}, now.Add(time.Minute)); err != nil {
			t.Fatalf("原流程應仍可取用: %v", err)
		}
	})

	t.Run("另一流程不受影響，同一流程同一用途只留最新", func(t *testing.T) {
		db := setupPasskeyDB(t)
		u := seedPasskeyUser(t, db, "c5", false)
		chA := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-A", now)
		chB := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-B", now)
		// 流程 A 再取一次：A 的舊挑戰值作廢，B 不受影響
		chA2 := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-A", now.Add(time.Second))
		if n := countChallenges(t, db, u.ID); n != 2 {
			t.Fatalf("應剩 2 列（A 最新、B），got %d", n)
		}
		if _, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-A", RawChallenge: chA}, now.Add(time.Minute)); !errors.Is(err, ErrChallengeUnavailable) {
			t.Fatalf("被取代的舊挑戰值 = %v, want ErrChallengeUnavailable", err)
		}
		if _, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-B", RawChallenge: chB}, now.Add(time.Minute)); err != nil {
			t.Fatalf("另一流程應不受影響: %v", err)
		}
		if _, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-A", RawChallenge: chA2}, now.Add(time.Minute)); err != nil {
			t.Fatalf("最新的挑戰值應可取用: %v", err)
		}
	})

	t.Run("每帳號上限淘汰最舊", func(t *testing.T) {
		db := setupPasskeyDB(t)
		u := seedPasskeyUser(t, db, "c6", false)
		first := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-0", now)
		for i := 1; i <= webauthnChallengesPerUser; i++ {
			issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-"+string(rune('a'+i)), now.Add(time.Duration(i)*time.Second))
		}
		if n := countChallenges(t, db, u.ID); n != webauthnChallengesPerUser {
			t.Fatalf("上限 %d，實有 %d", webauthnChallengesPerUser, n)
		}
		if _, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-0", RawChallenge: first}, now.Add(time.Minute)); !errors.Is(err, ErrChallengeUnavailable) {
			t.Fatalf("最舊的應被淘汰：%v", err)
		}
	})

	t.Run("啟動清空", func(t *testing.T) {
		db := setupPasskeyDB(t)
		u := seedPasskeyUser(t, db, "c7", false)
		ch := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-A", now)
		if err := ClearAllChallenges(db); err != nil {
			t.Fatalf("ClearAllChallenges: %v", err)
		}
		if _, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeLogin, FlowToken: "flow-A", RawChallenge: ch}, now.Add(time.Minute)); !errors.Is(err, ErrChallengeUnavailable) {
			t.Fatalf("清空後 = %v, want ErrChallengeUnavailable", err)
		}
	})

	t.Run("原文不入庫且刪除確認綁定目標", func(t *testing.T) {
		db := setupPasskeyDB(t)
		u := seedPasskeyUser(t, db, "c8", false)
		ch := issueTestChallenge(t, db, rp, u, model.WebAuthnPurposeLogin, "flow-secret-token", now)
		var row model.WebAuthnChallenge
		db.Where("user_id = ?", u.ID).First(&row)
		if strings.Contains(row.SessionData, ch) || row.ChallengeHash == ch ||
			strings.Contains(row.FlowBinding, "flow-secret-token") {
			t.Fatal("挑戰值或憑證原文不應出現在資料列")
		}
		s := newTestSession(t, rp, u)
		if err := IssueChallenge(db, IssueChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeConfirmDelete, FlowToken: "f", Session: s, RPID: rp.RPID}, now); err == nil {
			t.Fatal("刪除確認缺目標應被拒")
		}
		target := seedPasskeyRow(t, db, u.ID, "victim", rp.RPID)
		if err := IssueChallenge(db, IssueChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeConfirmDelete, FlowToken: "f", Session: s, RPID: rp.RPID, TargetCredentialID: &target.ID}, now); err != nil {
			t.Fatalf("刪除確認: %v", err)
		}
		got, err := ConsumeChallenge(db, ConsumeChallengeParams{UserID: u.ID, Purpose: model.WebAuthnPurposeConfirmDelete, FlowToken: "f", RawChallenge: s.Challenge}, now.Add(time.Minute))
		if err != nil || got.TargetCredentialID == nil || *got.TargetCredentialID != target.ID {
			t.Fatalf("刪除確認應帶回目標：(%+v, %v)", got, err)
		}
		if n, err := DeleteUserChallenges(db, u.ID); err != nil || n != 1 {
			t.Fatalf("DeleteUserChallenges = (%d, %v), want 剩下的 1 列", n, err)
		}
	})
}
