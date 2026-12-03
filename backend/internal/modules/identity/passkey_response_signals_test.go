package identity

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/modules/policy"
)

// 登入回應與 passkey 清單給前端的三個訊號。

// TestSecondStepReasonWhenPasskeysElsewhere 帳號有驗證器 App、passkey 全部登錄在另一個網域：
// mfa_methods 只有 totp，同時帶 passkey_registered_elsewhere；回到原網域即不帶。
func TestSecondStepReasonWhenPasskeysElsewhere(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "sig-both")
	e.enableTOTPFor(t, u.ID)
	e.addKey(t, u, "k")

	first := e.pendingLogin(t, "sig-both")
	require.Equal(t, []string{MFAFactorTOTP, MFAFactorPasskey}, methodsOf(first))
	require.Empty(t, first.MFAUnavailableReason, "passkey 可用時不帶原因")

	e.auth.SetPasskeyPublicBaseURL("https://new.example.org")
	first = e.pendingLogin(t, "sig-both")
	require.Equal(t, []string{MFAFactorTOTP}, methodsOf(first))
	require.Equal(t, MFAUnavailablePasskeyOtherDomain, first.MFAUnavailableReason)
	raw, err := json.Marshal(first)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"mfa_unavailable_reason":"passkey_registered_elsewhere"`)

	// 只有驗證器 App、沒有 passkey 的帳號：不帶原因
	plain := seedPasswordUser(t, e.db, "sig-totp-only")
	e.enableTOTPFor(t, plain.ID)
	first = e.pendingLogin(t, "sig-totp-only")
	require.Equal(t, []string{MFAFactorTOTP}, methodsOf(first))
	require.Empty(t, first.MFAUnavailableReason)

	// 功能不可用（對外位址未設定）時 passkey 是否在別處無從判斷：有驗證器 App 即不帶原因（維持原行為）
	e.auth.SetPasskeyPublicBaseURL("")
	first = e.pendingLogin(t, "sig-both")
	require.Equal(t, []string{MFAFactorTOTP}, methodsOf(first))
	require.Empty(t, first.MFAUnavailableReason)
}

// TestEnrollmentTOTPRequiredSignal 強制註冊：受約束而只列驗證器 App 時帶 enrollment_totp_required；
// 一般使用者與功能不可用時不出現這個鍵。
func TestEnrollmentTOTPRequiredSignal(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	_, err := e.policies.Update(policy.PolicyMFARequired, policy.MFARequiredAll, "admin")
	require.NoError(t, err)
	admin := seedPasswordUser(t, e.db, "sig-admin")
	seedPasswordUser(t, e.db, "sig-plain")
	e.auth.SetTOTPRequirementResolver(fixedConstraint{admin.ID: true})

	first, err := e.auth.Login(&LoginRequest{Username: "sig-admin", Password: "right-pass-1"})
	require.NoError(t, err)
	require.True(t, first.MFAEnrollmentRequired)
	require.Equal(t, []string{MFAFactorTOTP}, first.EnrollmentMethods)
	require.True(t, first.EnrollmentTOTPRequired)
	raw, _ := json.Marshal(first)
	require.Contains(t, string(raw), `"enrollment_totp_required":true`)

	first, err = e.auth.Login(&LoginRequest{Username: "sig-plain", Password: "right-pass-1"})
	require.NoError(t, err)
	require.Equal(t, []string{MFAFactorTOTP, MFAFactorPasskey}, first.EnrollmentMethods)
	require.False(t, first.EnrollmentTOTPRequired)
	raw, _ = json.Marshal(first)
	require.NotContains(t, string(raw), "enrollment_totp_required")

	// 功能不可用：只列驗證器 App 的原因是功能不可用，不是約束，不帶這個鍵
	e.auth.SetPasskeyPublicBaseURL("")
	first, err = e.auth.Login(&LoginRequest{Username: "sig-admin", Password: "right-pass-1"})
	require.NoError(t, err)
	require.Equal(t, []string{MFAFactorTOTP}, first.EnrollmentMethods)
	require.False(t, first.EnrollmentTOTPRequired)
}

// TestOwnPasskeyListCarriesOrigin 清單結果帶與選項端點相同的來源；功能不可用時為空。
func TestOwnPasskeyListCarriesOrigin(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "sig-list")
	e.addKey(t, u, "k")

	res, err := e.auth.ListOwnPasskeys(u.ID)
	require.NoError(t, err)
	require.True(t, res.Available)
	require.Equal(t, e.auth.PasskeyRelyingParty().Origin, res.Origin)
	require.NotEmpty(t, res.Origin)

	p := e.pendingLogin(t, "sig-list")
	opts, err := e.auth.PasskeyLoginOptions(p.PendingToken)
	require.NoError(t, err)
	require.Equal(t, opts.Origin, res.Origin, "與選項端點回的是同一個值")

	e.auth.SetPasskeyPublicBaseURL("")
	res, err = e.auth.ListOwnPasskeys(u.ID)
	require.NoError(t, err)
	require.False(t, res.Available)
	require.Empty(t, res.Origin)
}
