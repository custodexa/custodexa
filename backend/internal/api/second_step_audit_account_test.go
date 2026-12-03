package api

import (
	"net/http"
	"testing"

	"github.com/custodexa/backend/internal/model"
)

// TestSecondStepFailureRowsCarryAccount 登入第二步的失敗列帶上待驗證憑證所屬的帳號
// （驗證碼與 passkey 兩條路徑）；憑證本身不成立時不歸屬任何帳號。
func TestSecondStepFailureRowsCarryAccount(t *testing.T) {
	newEnv := func(t *testing.T) (*authSrcEnv, model.User) {
		t.Helper()
		e := setupAuthSourceEnv(t)
		if err := e.db.AutoMigrate(&model.WebAuthnChallenge{}, &model.WebAuthnCredential{}); err != nil {
			t.Fatal(err)
		}
		e.auth.SetPasskeyPublicBaseURL(apiPasskeyBase)
		var subject model.User
		if err := e.db.First(&subject, e.uid).Error; err != nil {
			t.Fatal(err)
		}
		if subject.Username == "" {
			t.Fatal("夾具帳號應有使用者名稱")
		}
		return e, subject
	}
	lastFailure := func(t *testing.T, e *authSrcEnv) model.AuditLog {
		t.Helper()
		rows := e.rows(t)
		if len(rows) == 0 {
			t.Fatal("應有審計列")
		}
		r := rows[len(rows)-1]
		if r.Status != model.StatusFailure {
			t.Fatalf("最後一列應為失敗列：%+v", r)
		}
		return r
	}
	assertAccount := func(t *testing.T, r model.AuditLog, subject model.User) {
		t.Helper()
		if r.UserID != subject.ID || r.Username != subject.Username {
			t.Fatalf("失敗列應帶帳號 id=%d name=%q，實得 id=%d name=%q", subject.ID, subject.Username, r.UserID, r.Username)
		}
	}

	t.Run("驗證碼錯誤", func(t *testing.T) {
		e, subject := newEnv(t)
		e.enableTOTP(t)
		e.clearAudit(t)
		w := e.post(t, "/auth/mfa/verify", e.h.MFAVerify,
			map[string]string{"pending_token": e.oidcPendingToken(t), "code": "000000"}, false)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("驗證碼錯誤應回 401：%d %s", w.Code, w.Body.String())
		}
		assertAccount(t, lastFailure(t, e), subject)
	})

	t.Run("passkey 簽章不成立", func(t *testing.T) {
		e, subject := newEnv(t)
		k := apiRegisterPasskey(t, e.auth, e.uid, "office key")
		pending := e.oidcPendingToken(t)
		w := e.post(t, "/auth/mfa/passkey/options", e.h.MFAPasskeyOptions, map[string]string{"pending_token": pending}, false)
		if w.Code != http.StatusOK {
			t.Fatalf("options: %d %s", w.Code, w.Body.String())
		}
		e.clearAudit(t)
		w = e.post(t, "/auth/mfa/passkey/verify", e.h.MFAPasskeyVerify,
			map[string]any{"pending_token": pending, "credential": apiTamper(t, k.signOptions(t, w.Body.Bytes()))}, false)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("簽章不成立應回 401：%d %s", w.Code, w.Body.String())
		}
		assertAccount(t, lastFailure(t, e), subject)
	})

	t.Run("憑證不成立時不歸屬帳號", func(t *testing.T) {
		e, _ := newEnv(t)
		e.enableTOTP(t)
		for name, token := range map[string]string{
			"不是憑證":  "not-a-token",
			"內容遭竄改": e.oidcPendingToken(t) + "x",
		} {
			e.clearAudit(t)
			w := e.post(t, "/auth/mfa/verify", e.h.MFAVerify,
				map[string]string{"pending_token": token, "code": "000000"}, false)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("%s：應回 401：%d %s", name, w.Code, w.Body.String())
			}
			r := lastFailure(t, e)
			if r.UserID != 0 || r.Username != "" {
				t.Fatalf("%s：不成立的憑證不得歸屬帳號，實得 id=%d name=%q", name, r.UserID, r.Username)
			}
		}
	})
}
