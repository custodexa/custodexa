package identity

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
)

// 登錄確認的判定來源、名稱的唯一性與格式字元、刪除帳號的清理、註冊憑證的世代閘、來源的預設埠、
// 簽章計數器的原子提交。交錯一律以固定同步點製造，不依賴時間差。

// stageOnce 在指定的觀測點執行一次 fn（之後同名觀測點不再觸發）。
func stageOnce(e *pkFlowEnv, stage string, fn func()) {
	var once sync.Once
	e.auth.mfaStageHook = func(s string) {
		if s == stage {
			once.Do(fn)
		}
	}
}

// TestRegistrationConfirmedOnlyByActualConfirmation 清單讀取之後最後一把被刪除：這次取選項沒有做任何確認，
// 發出的挑戰值不得算已確認；之後帳號又有了因子，完成時鎖內重查拒絕。
func TestRegistrationConfirmedOnlyByActualConfirmation(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "ir01")
	k := e.addKey(t, u, "only key")
	t.Cleanup(func() { e.auth.mfaStageHook = nil })

	// 本人刪除最後一把所需的確認（以同一把簽章）
	dopts, err := e.auth.BeginPasskeyConfirmation(u.ID, "sess-owner", PasskeyConfirmForDelete, &k.row.ID)
	require.NoError(t, err)
	dsig := e.sign(t, dopts, k)

	// 取選項的請求讀完清單（仍有一把）之後、確認之前，本人刪掉最後一把
	stageOnce(e, "passkey-register-listed", func() {
		_, err := e.auth.DeleteOwnPasskey(u.ID, k.row.ID, "sess-owner", PasskeyConfirmation{PasskeyAssertion: dsig})
		require.NoError(t, err)
	})
	opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-other", PasskeyConfirmation{})
	require.NoError(t, err, "確認時帳號已沒有任何因子：免確認發出")
	e.auth.mfaStageHook = nil
	require.Zero(t, e.passkeyCount(t, u.ID))

	// 本人以另一個會話重新加入一把
	_, err = e.registerOwn(t, u.ID, "sess-owner-2", "new own key", PasskeyConfirmation{})
	require.NoError(t, err)

	// 免確認發出的挑戰值：帳號已有因子，鎖內拒絕
	body, _ := e.attest(t, opts, nil)
	_, err = e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-other", "planted", body)
	require.ErrorIs(t, err, ErrPasskeyConfirmationRequired)
	require.Equal(t, int64(1), e.passkeyCount(t, u.ID), "沒有完成確認的請求不得加入因子")
}

// passkeyRaceGate 交錯偵測：第一個走到寫入前同步點的請求停住；之後第二個請求若同樣走到寫入前同步點
// （＝判定與寫入沒有被序列化），或改在使用者級鎖前等待，各自發出訊號。
type passkeyRaceGate struct {
	firstAtWrite  chan struct{}
	secondAtWrite chan struct{}
	waitingLock   chan struct{}
	release       chan struct{}
	armed         atomic.Bool
	arrivals      atomic.Int32
	freed         sync.Once
	lockSeen      sync.Once
}

func newPasskeyRaceGate(t *testing.T, userID uint) *passkeyRaceGate {
	t.Helper()
	g := &passkeyRaceGate{
		firstAtWrite: make(chan struct{}), secondAtWrite: make(chan struct{}),
		waitingLock: make(chan struct{}), release: make(chan struct{}),
	}
	userCredentialPreWriteHook = func() {
		switch g.arrivals.Add(1) {
		case 1:
			close(g.firstAtWrite)
		case 2:
			close(g.secondAtWrite)
		}
		<-g.release
	}
	restore := SetUserMutexAcquireHookForTest(func(id uint) {
		if id == userID && g.armed.Load() {
			g.lockSeen.Do(func() { close(g.waitingLock) })
		}
	})
	t.Cleanup(func() {
		g.open()
		userCredentialPreWriteHook = nil
		restore()
	})
	return g
}

func (g *passkeyRaceGate) open() { g.freed.Do(func() { close(g.release) }) }

// run 先讓 first 停在寫入前，再送出 second；回傳兩者的錯誤與 second 是否在 first 寫入前也走到了寫入前。
func (g *passkeyRaceGate) run(t *testing.T, first, second func() error) (errs [2]error, interleaved bool) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); errs[0] = first() }()
	select {
	case <-g.firstAtWrite:
	case <-time.After(10 * time.Second):
		g.open()
		t.Fatal("第一個請求沒有走到寫入前同步點")
	}
	g.armed.Store(true)
	go func() { defer wg.Done(); errs[1] = second() }()
	select {
	case <-g.secondAtWrite:
		interleaved = true
	case <-g.waitingLock:
	case <-time.After(10 * time.Second):
		g.open()
		t.Fatal("第二個請求既沒有走到寫入前，也沒有在使用者級鎖前等待")
	}
	g.open()
	wg.Wait()
	return errs, interleaved
}

func (e *pkFlowEnv) namesFold(t *testing.T, userID uint, name string) int {
	t.Helper()
	all, err := ListPasskeys(e.db, userID)
	require.NoError(t, err)
	n := 0
	for _, c := range all {
		if strings.EqualFold(c.Name, name) {
			n++
		}
	}
	return n
}

// TestPasskeyRenameSerialized 並行改名、改名與登錄並行：第二個請求在第一個的判定與寫入之間不得通過名稱判定，
// 結束後同一帳號不分大小寫至多一個同名。
func TestPasskeyRenameSerialized(t *testing.T) {
	t.Run("兩個改名", func(t *testing.T) {
		e := passkeyConcurrentEnv(t)
		u := seedConcurrentUser(t, e, "ren-ren")
		k1 := e.addKey(t, u, "k1")
		k2 := e.addKey(t, u, "k2")
		g := newPasskeyRaceGate(t, u.ID)
		errs, interleaved := g.run(t,
			func() error { _, err := e.auth.RenameOwnPasskey(u.ID, k1.row.ID, "DupN"); return err },
			func() error { _, err := e.auth.RenameOwnPasskey(u.ID, k2.row.ID, "dupn"); return err },
		)
		require.False(t, interleaved, "第二個改名在第一個寫入前就通過了名稱判定（errs=%v）", errs)
		require.NoError(t, errs[0])
		require.ErrorIs(t, errs[1], ErrPasskeyNameTaken)
		require.Equal(t, 1, e.namesFold(t, u.ID, "dupn"))
	})

	t.Run("登錄與改名", func(t *testing.T) {
		e := passkeyConcurrentEnv(t)
		u := seedConcurrentUser(t, e, "reg-ren")
		k1 := e.addKey(t, u, "k1")
		copts, err := e.auth.BeginPasskeyConfirmation(u.ID, "sess-r", PasskeyConfirmForRegister, nil)
		require.NoError(t, err)
		opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-r", PasskeyConfirmation{PasskeyAssertion: e.sign(t, copts, k1)})
		require.NoError(t, err)
		body, _ := e.attest(t, opts, nil)

		g := newPasskeyRaceGate(t, u.ID)
		errs, interleaved := g.run(t,
			func() error {
				_, err := e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-r", "Shared", body)
				return err
			},
			func() error { _, err := e.auth.RenameOwnPasskey(u.ID, k1.row.ID, "shared"); return err },
		)
		require.False(t, interleaved, "改名在登錄寫入前就通過了名稱判定（errs=%v）", errs)
		require.NoError(t, errs[0])
		require.ErrorIs(t, errs[1], ErrPasskeyNameTaken)
		require.Equal(t, 1, e.namesFold(t, u.ID, "shared"))
	})
}

// TestDeleteUserRemovesPasskeysAndChallenges 經產品的刪除帳號服務（軟刪除）後，該帳號的 passkey 與未用完的
// 挑戰值都不在資料表中；其他帳號的不受影響。
func TestDeleteUserRemovesPasskeysAndChallenges(t *testing.T) {
	e := newLifecycleEnv(t)
	victim := e.mkUser(t, "pk-deleted")
	other := e.mkUser(t, "pk-kept")
	now := time.Now()
	for i, uid := range []uint{victim, victim, other} {
		require.NoError(t, e.db.Create(&model.WebAuthnCredential{UserID: uid, Name: "k" + string(rune('a'+i)),
			CredentialID: []byte{byte(uid), byte(i), 7}, PublicKey: []byte{1}, RPID: "bastion.example.com", CreatedAt: now}).Error)
		require.NoError(t, e.db.Create(&model.WebAuthnChallenge{ChallengeHash: strings.Repeat(string(rune('a'+i)), 64),
			UserID: uid, FlowBinding: "flow-" + string(rune('a'+i)), Purpose: model.WebAuthnPurposeRegister,
			SessionData: "{}", RPID: "bastion.example.com", ExpiresAt: now.Add(5 * time.Minute), CreatedAt: now}).Error)
	}

	_, err := e.users.DeleteWithSummaryBy(e.op(e.admin), victim)
	require.NoError(t, err)

	var u model.User
	require.NoError(t, e.db.Unscoped().First(&u, victim).Error)
	require.True(t, u.DeletedAt.Valid, "帳號為軟刪除")
	count := func(m any, uid uint) int64 {
		var n int64
		require.NoError(t, e.db.Model(m).Where("user_id = ?", uid).Count(&n).Error)
		return n
	}
	require.Zero(t, count(&model.WebAuthnCredential{}, victim), "被刪帳號的 passkey 應一併刪除")
	require.Zero(t, count(&model.WebAuthnChallenge{}, victim), "被刪帳號未用完的挑戰值應一併刪除")
	require.Equal(t, int64(1), count(&model.WebAuthnCredential{}, other))
	require.Equal(t, int64(1), count(&model.WebAuthnChallenge{}, other))
}

// bumpEpoch 推進帳號的憑證世代（與管理動作使既有憑證失效同一個欄位）。
func (e *pkFlowEnv) bumpEpoch(t *testing.T, uid uint) {
	t.Helper()
	require.NoError(t, e.db.Model(&model.User{}).Where("id = ?", uid).
		UpdateColumn("credential_epoch", gorm.Expr("credential_epoch + 1")).Error)
}

type challengeSnapshot struct {
	Hash      string
	ExpiresAt time.Time
}

func (e *pkFlowEnv) challenges(t *testing.T, uid uint) []challengeSnapshot {
	t.Helper()
	var rows []model.WebAuthnChallenge
	require.NoError(t, e.db.Where("user_id = ?", uid).Order("id").Find(&rows).Error)
	out := make([]challengeSnapshot, 0, len(rows))
	for _, r := range rows {
		out = append(out, challengeSnapshot{Hash: r.ChallengeHash, ExpiresAt: r.ExpiresAt})
	}
	return out
}

// TestEnrollmentEntriesCheckGenerationBeforeWrite 第一次註冊與補綁的憑證在世代推進後，呼叫驗證器 App 設定與
// passkey 強制註冊選項都被拒，待確認的密鑰與挑戰值完全不變。
func TestEnrollmentEntriesCheckGenerationBeforeWrite(t *testing.T) {
	t.Run("第一次註冊的憑證", func(t *testing.T) {
		e := setupPasskeyFlowEnv(t)
		_, err := e.policies.Update(policy.PolicyMFARequired, policy.MFARequiredAll, "admin")
		require.NoError(t, err)
		u := seedPasswordUser(t, e.db, "ir04-enroll")
		first, err := e.auth.Login(&LoginRequest{Username: "ir04-enroll", Password: "right-pass-1"})
		require.NoError(t, err)
		require.True(t, first.MFAEnrollmentRequired)
		tok := first.EnrollmentToken

		_, err = e.auth.EnrollmentSetup(tok)
		require.NoError(t, err)
		_, err = e.auth.EnrollmentPasskeyOptions(tok)
		require.NoError(t, err)
		secret := e.userRow(t, u.ID).TOTPSecretEnc
		chs := e.challenges(t, u.ID)
		require.NotEmpty(t, secret)
		require.Len(t, chs, 1)

		e.bumpEpoch(t, u.ID)
		s, err := e.auth.EnrollmentSetup(tok)
		require.ErrorIs(t, err, ErrMFAPendingTokenInvalid)
		require.Nil(t, s)
		_, err = e.auth.EnrollmentPasskeyOptions(tok)
		require.ErrorIs(t, err, ErrMFAPendingTokenInvalid)
		require.Equal(t, secret, e.userRow(t, u.ID).TOTPSecretEnc, "待確認的密鑰不得被替換")
		require.Equal(t, chs, e.challenges(t, u.ID), "挑戰值不得被寫入或替換")
	})

	t.Run("補綁驗證器 App 的憑證", func(t *testing.T) {
		e := setupPasskeyFlowEnv(t)
		u := seedPasswordUser(t, e.db, "ir04-bind")
		k := e.addKey(t, u, "k")
		e.auth.SetTOTPRequirementResolver(fixedConstraint{u.ID: true})
		p := e.pendingLogin(t, "ir04-bind")
		resp, err := e.passkeyLogin(t, p.PendingToken, k)
		require.NoError(t, err)
		bind := resp.TOTPBindToken
		require.NotEmpty(t, bind)
		_, err = e.auth.EnrollmentSetup(bind)
		require.NoError(t, err)
		secret := e.userRow(t, u.ID).TOTPSecretEnc
		chs := e.challenges(t, u.ID)
		require.NotEmpty(t, secret)

		e.bumpEpoch(t, u.ID)
		s, err := e.auth.EnrollmentSetup(bind)
		require.ErrorIs(t, err, ErrMFAPendingTokenInvalid)
		require.Nil(t, s)
		require.Equal(t, secret, e.userRow(t, u.ID).TOTPSecretEnc, "待確認的密鑰不得被替換")
		require.Equal(t, chs, e.challenges(t, u.ID))
	})
}

// TestPasskeyOriginDropsDefaultPort 對外位址明寫協定的預設埠時，允許的來源與瀏覽器序列化的來源相同
// （去掉預設埠、保留非預設埠）；清單與選項回的 origin 是正規化後的值；瀏覽器送來的來源能完成登錄。
func TestPasskeyOriginDropsDefaultPort(t *testing.T) {
	cases := []struct{ raw, origin string }{
		{"https://bastion.example.com:443", "https://bastion.example.com"},
		{"https://Bastion.Example.com:443/console/", "https://bastion.example.com"},
		{"http://localhost:80", "http://localhost"},
		{"https://bastion.example.com:8443", "https://bastion.example.com:8443"},
		{"https://bastion.example.com:80", "https://bastion.example.com:80"},
		{"http://localhost:3000", "http://localhost:3000"},
		{"http://localhost:443", "http://localhost:443"},
		{"https://bastion.example.com", "https://bastion.example.com"},
	}
	for _, c := range cases {
		rp := DerivePasskeyRelyingParty(c.raw)
		require.True(t, rp.Available, c.raw)
		require.Equal(t, c.origin, rp.Origin, c.raw)
	}

	e := setupPasskeyFlowEnv(t)
	e.auth.SetPasskeyPublicBaseURL("https://bastion.example.com:443")
	u := seedPasswordUser(t, e.db, "ir06")
	list, err := e.auth.ListOwnPasskeys(u.ID)
	require.NoError(t, err)
	require.Equal(t, "https://bastion.example.com", list.Origin)
	opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-o", PasskeyConfirmation{})
	require.NoError(t, err)
	require.Equal(t, "https://bastion.example.com", opts.Origin)

	// 瀏覽器在 https://bastion.example.com:443 送出的 clientData.origin 不含預設埠
	raw, _ := json.Marshal(opts.PublicKey)
	aopts, err := virtualwebauthn.ParseAttestationOptions(string(raw))
	require.NoError(t, err)
	authn := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserNotVerified: true})
	key := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	authn.AddCredential(key)
	browser := virtualwebauthn.RelyingParty{ID: "bastion.example.com", Name: passkeyRPDisplayName, Origin: "https://bastion.example.com"}
	body := []byte(virtualwebauthn.CreateAttestationResponse(browser, authn, key, *aopts))
	_, err = e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-o", "default port", body)
	require.NoError(t, err, "瀏覽器序列化的來源應被接受")
}

// verifyConcurrently 讓兩次驗證都通過函式庫驗證（都讀到同一個舊計數）之後才進入提交點。
func (e *pkFlowEnv) verifyConcurrently(t *testing.T, user *model.User, a, b [2]any) [2]error {
	t.Helper()
	var arrived atomic.Int32
	both := make(chan struct{})
	e.auth.mfaStageHook = func(s string) {
		if s != "passkey-verified-before-write" {
			return
		}
		if arrived.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
		case <-time.After(10 * time.Second):
		}
	}
	defer func() { e.auth.mfaStageHook = nil }()
	errs := runBoth(
		func() error {
			_, err := e.auth.verifyPasskeyAssertion(user, a[0].(string), model.WebAuthnPurposeConfirmRegister, a[1].([]byte), nil)
			return err
		},
		func() error {
			_, err := e.auth.verifyPasskeyAssertion(user, b[0].(string), model.WebAuthnPurposeConfirmRegister, b[1].([]byte), nil)
			return err
		},
	)
	require.Equal(t, int32(2), arrived.Load(), "兩次驗證都應走到提交點")
	return errs
}

// TestPasskeyCounterCommitIsAtomic 同一把金鑰兩個不同挑戰值的驗證並行、都讀到舊計數、送同一個計數：只有一次成立。
// 驗簽之後憑證被刪除：這次不成立。雙方皆為零（不支援計數的金鑰）照舊接受；先高後低照舊拒絕。
func TestPasskeyCounterCommitIsAtomic(t *testing.T) {
	e := passkeyConcurrentEnv(t)
	u := seedConcurrentUser(t, e, "ir07")
	k := e.addKey(t, u, "k")
	signed := func(sess string, counter uint32) [2]any {
		copts, err := e.auth.BeginPasskeyConfirmation(u.ID, sess, PasskeyConfirmForRegister, nil)
		require.NoError(t, err)
		k.key.Counter = counter
		return [2]any{sess, e.sign(t, copts, k)}
	}
	signCount := func() int64 {
		var row model.WebAuthnCredential
		require.NoError(t, e.db.First(&row, k.row.ID).Error)
		return row.SignCount
	}
	user := e.userRow(t, u.ID)

	// 雙方皆為零：並行兩次都接受
	errs := e.verifyConcurrently(t, &user, signed("z1", 0), signed("z2", 0))
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	require.Zero(t, signCount())

	// 推進到 5
	a := signed("s5", 5)
	_, err := e.auth.verifyPasskeyAssertion(&user, a[0].(string), model.WebAuthnPurposeConfirmRegister, a[1].([]byte), nil)
	require.NoError(t, err)
	require.Equal(t, int64(5), signCount())

	// 兩個不同挑戰值、同一個計數 6
	errs = e.verifyConcurrently(t, &user, signed("c1", 6), signed("c2", 6))
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
			continue
		}
		require.ErrorIs(t, err, ErrPasskeyVerifyFailed)
		require.Equal(t, PasskeyFailCounterRegressed, PasskeyFailureReason(err))
	}
	require.Equal(t, 1, ok, "同一個計數只能成立一次：%v", errs)
	require.Equal(t, int64(6), signCount())

	// 先高後低
	lo := signed("lo", 4)
	_, err = e.auth.verifyPasskeyAssertion(&user, lo[0].(string), model.WebAuthnPurposeConfirmRegister, lo[1].([]byte), nil)
	require.ErrorIs(t, err, ErrPasskeyVerifyFailed)
	require.Equal(t, int64(6), signCount())

	// 驗簽之後、提交之前憑證被刪除
	d := signed("del", 9)
	stageOnce(e, "passkey-verified-before-write", func() {
		require.NoError(t, e.db.Where("id = ?", k.row.ID).Delete(&model.WebAuthnCredential{}).Error)
	})
	defer func() { e.auth.mfaStageHook = nil }()
	_, err = e.auth.verifyPasskeyAssertion(&user, d[0].(string), model.WebAuthnPurposeConfirmRegister, d[1].([]byte), nil)
	require.Error(t, err, "憑證已不存在時這次驗證不得成立")
	require.True(t, errors.Is(err, ErrPasskeyVerifyFailed), "got %v", err)
}

// TestPasskeyNameRejectsFormatCharacters 名稱含格式類字元（方向覆寫、零寬字元等）時拒絕；登錄與改名一致。
func TestPasskeyNameRejectsFormatCharacters(t *testing.T) {
	bad := []string{
		"\u202egpj.yek", // 由右至左覆寫
		"key\u200b",     // 零寬空白
		"a\u200db",      // 零寬連接
		"\u2066key\u2069",
		"\ufeffkey",
		"key\u00ad",
	}
	for _, n := range bad {
		_, err := NormalizePasskeyName(n)
		require.ErrorIs(t, err, ErrPasskeyNameInvalid, "%q", n)
	}
	for _, n := range []string{"辦公室金鑰", "YubiKey 5C", "鍵・テスト", "Ключ"} {
		_, err := NormalizePasskeyName(n)
		require.NoError(t, err, n)
	}

	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "l4")
	k := e.addKey(t, u, "plain")
	_, err := e.auth.RenameOwnPasskey(u.ID, k.row.ID, "\u202egpj.yek")
	require.ErrorIs(t, err, ErrPasskeyNameInvalid)

	copts, err := e.auth.BeginPasskeyConfirmation(u.ID, "sess-l4", PasskeyConfirmForRegister, nil)
	require.NoError(t, err)
	opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-l4", PasskeyConfirmation{PasskeyAssertion: e.sign(t, copts, k)})
	require.NoError(t, err)
	body, _ := e.attest(t, opts, nil)
	_, err = e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-l4", "new\u200bkey", body)
	require.ErrorIs(t, err, ErrPasskeyNameInvalid)
	require.Equal(t, int64(1), e.passkeyCount(t, u.ID))
	require.Equal(t, "plain", e.userPasskeyName(t, k.row.ID))
}

func (e *pkFlowEnv) userPasskeyName(t *testing.T, id uint) string {
	t.Helper()
	var row model.WebAuthnCredential
	require.NoError(t, e.db.First(&row, id).Error)
	return row.Name
}
