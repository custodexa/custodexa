package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/identity"
)

// 帳號完全沒有可用的第二步驗證方式時（第一步回空的方式清單），第一步的登入列明細帶 reason，
// 值與登入回應的 mfa_unavailable_reason 相同；列的動作、狀態與附註不變。三種第一步都適用。

// firstStepRow 唯一一筆登入列與其 details。
func firstStepRow(t *testing.T, rows []model.AuditLog) (model.AuditLog, map[string]any) {
	t.Helper()
	var found []model.AuditLog
	for _, r := range rows {
		if r.Action == model.ActionLogin {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("第一步應恰有一筆登入列，實得 %d 筆：%+v", len(found), rows)
	}
	d := map[string]any{}
	if found[0].Details != "" {
		if err := json.Unmarshal([]byte(found[0].Details), &d); err != nil {
			t.Fatalf("details 不是 JSON：%q", found[0].Details)
		}
	}
	return found[0], d
}

type fakeDirectoryAuth struct{ username string }

func (f fakeDirectoryAuth) Authenticate(username, _ string) (*identity.LDAPUserInfo, error) {
	return &identity.LDAPUserInfo{Username: f.username}, nil
}

func TestFirstStepAuditCarriesUnavailableReason(t *testing.T) {
	login := func(t *testing.T, e *authSrcEnv, username, password string) (identity.LoginResponse, model.AuditLog, map[string]any) {
		t.Helper()
		e.clearAudit(t)
		w := e.post(t, "/auth/login", e.h.Login, map[string]string{"username": username, "password": password}, false)
		if w.Code != http.StatusOK {
			t.Fatalf("第一步應成功：%d %s", w.Code, w.Body.String())
		}
		var resp identity.LoginResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		r, d := firstStepRow(t, e.rows(t))
		return resp, r, d
	}
	elsewhere := func(t *testing.T, e *authSrcEnv, uid uint) {
		t.Helper()
		if err := e.db.Create(&model.WebAuthnCredential{UserID: uid, Name: "old key", CredentialID: []byte{byte(uid), 9, 9},
			PublicKey: []byte{1}, RPID: "old-bastion.example.com", CreatedAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
	}

	t.Run("本地密碼：passkey 全在另一個網域", func(t *testing.T) {
		e := newPasskeyAuditEnv(t)
		elsewhere(t, e, e.uid)
		resp, r, d := login(t, e, "source-subject", authSrcPassword)
		if !resp.MFARequired || resp.MFAMethods == nil || len(*resp.MFAMethods) != 0 ||
			resp.MFAUnavailableReason != identity.MFAUnavailablePasskeyOtherDomain {
			t.Fatalf("前提：第一步應回空的方式清單與原因：%+v", resp)
		}
		if r.Status != model.StatusSuccess || !strings.Contains(r.ErrorMsg, "mfa_pending") {
			t.Fatalf("列的狀態與附註不變：%s %q", r.Status, r.ErrorMsg)
		}
		if d["reason"] != resp.MFAUnavailableReason || len(d) != 1 {
			t.Fatalf("明細應只帶 reason＝登入回應的原因：%s", r.Details)
		}
	})

	t.Run("本地密碼：功能不可用", func(t *testing.T) {
		e := newPasskeyAuditEnv(t)
		e.auth.SetPasskeyPublicBaseURL("")
		elsewhere(t, e, e.uid)
		resp, r, d := login(t, e, "source-subject", authSrcPassword)
		if d["reason"] != string(identity.PasskeyReasonNotConfigured) || d["reason"] != resp.MFAUnavailableReason {
			t.Fatalf("明細應帶設定原因：%s（回應 %q）", r.Details, resp.MFAUnavailableReason)
		}
	})

	t.Run("本地密碼：有可用方式時不帶 reason", func(t *testing.T) {
		e := newPasskeyAuditEnv(t)
		apiRegisterPasskey(t, e.auth, e.uid, "office key")
		resp, r, d := login(t, e, "source-subject", authSrcPassword)
		if !resp.MFARequired || resp.MFAMethods == nil || len(*resp.MFAMethods) == 0 {
			t.Fatalf("前提：應有可用方式：%+v", resp)
		}
		if _, has := d["reason"]; has || r.Details != "" {
			t.Fatalf("有可用方式時明細不帶原因：%q", r.Details)
		}
	})

	t.Run("目錄密碼", func(t *testing.T) {
		e := newPasskeyAuditEnv(t)
		shadow := &model.User{Username: "dir-reason", Active: true, IsLDAP: true, ProvisioningOrigin: model.AuthSourceLDAP}
		if err := e.db.Create(shadow).Error; err != nil {
			t.Fatal(err)
		}
		elsewhere(t, e, shadow.ID)
		e.auth.SetLDAPResolver(func() identity.LDAPLoginResolution {
			return identity.LDAPLoginResolution{State: identity.LDAPLoginReady, Auth: fakeDirectoryAuth{username: "dir-reason"}}
		})
		resp, r, d := login(t, e, "dir-reason", "directory-pass")
		if resp.MFAUnavailableReason == "" || !strings.Contains(r.ErrorMsg, model.AuthSourceLDAP) {
			t.Fatalf("前提：目錄帳號的第一步應回原因：%+v", resp)
		}
		if r.Status != model.StatusSuccess || !strings.Contains(r.ErrorMsg, "mfa_pending") || d["reason"] != resp.MFAUnavailableReason {
			t.Fatalf("目錄第一步列應帶 reason：%s %q %s", r.Status, r.ErrorMsg, r.Details)
		}
	})
}

// TestOIDCFirstStepAuditCarriesUnavailableReason 外部單一登入的第一步（交換）：同一個鍵，stage 與附註不變。
func TestOIDCFirstStepAuditCarriesUnavailableReason(t *testing.T) {
	env := setupOIDCAuditEnv(t)
	if err := env.db.AutoMigrate(&model.WebAuthnCredential{}, &model.WebAuthnChallenge{}); err != nil {
		t.Fatal(err)
	}
	// 對外位址未設定：passkey 功能不可用；帳號只有 passkey
	if err := env.db.Create(&model.WebAuthnCredential{UserID: env.user.ID, Name: "k", CredentialID: []byte{7, 7, 7},
		PublicKey: []byte{1}, RPID: "bastion.example.com", CreatedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	if code := env.postExchange(t, env.issueTicket(t)); code != http.StatusOK {
		t.Fatalf("exchange 應成功，實得 %d", code)
	}
	row, d := firstStepRow(t, env.rows(t))
	if row.Status != model.StatusSuccess || d["stage"] != "mfa_pending" || !strings.Contains(row.ErrorMsg, "oidc_login:mfa_pending") {
		t.Fatalf("列的狀態、stage 與附註不變：%s %q %s", row.Status, row.ErrorMsg, row.Details)
	}
	if d["reason"] != string(identity.PasskeyReasonNotConfigured) {
		t.Fatalf("明細應帶 reason：%s", row.Details)
	}
}
