package identity

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/keyvault"
	"github.com/custodexa/backend/internal/modules/policy"
)

// 第三段：須保留驗證器 App 的規則（真實判定）、管理端清除全部第二因子、改變第二因子的操作逐一執行。

// migrateAuthzResolveTables 讓真實的有效權限解析在 passkey 測試環境可用。
func migrateAuthzResolveTables(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, db.AutoMigrate(&model.RolePermission{}, &model.UserGroup{}, &model.UserGroupMember{},
		&model.UserGroupRole{}, &model.RoleBindingNode{}))
}

// identityAdminRole 建一個內建身分管理員角色（有效權限含帳號管理）。
func identityAdminRole(t *testing.T, db *gorm.DB) uint {
	t.Helper()
	key := model.BuiltinIdentityAdmin
	r := model.Role{Name: "identity-admin-test", BuiltinKey: &key}
	require.NoError(t, db.Create(&r).Error)
	return r.ID
}

// grantVia 以三種來源之一授予角色：direct（管理者指派）、group（群組）、mapped（外部群組映射）。
func grantVia(t *testing.T, db *gorm.DB, via string, userID, roleID uint) {
	t.Helper()
	switch via {
	case "direct":
		require.NoError(t, db.Create(&model.UserRole{UserID: userID, RoleID: roleID, Source: model.RoleSourceManual, ScopeKind: model.ScopeKindGlobal}).Error)
	case "mapped":
		require.NoError(t, db.Create(&model.UserRole{UserID: userID, RoleID: roleID, Source: model.RoleSourceMapped, ScopeKind: model.ScopeKindGlobal}).Error)
	case "group":
		g := model.UserGroup{Name: "g-" + time.Now().Format("150405.000000000")}
		require.NoError(t, db.Create(&g).Error)
		require.NoError(t, db.Create(&model.UserGroupMember{UserGroupID: g.ID, UserID: userID, Manual: true}).Error)
		require.NoError(t, db.Create(&model.UserGroupRole{UserGroupID: g.ID, RoleID: roleID, ScopeKind: model.ScopeKindGlobal, CreatedAt: time.Now()}).Error)
	default:
		t.Fatalf("unknown via %q", via)
	}
}

// enableTOTPFor 讓帳號啟用驗證器 App（密鑰為 testTOTPSecret）。
func (e *pkFlowEnv) enableTOTPFor(t *testing.T, uid uint) {
	t.Helper()
	enc, err := e.auth.mfaCrypto.EncryptFor(context.Background(), keyvault.RefUserTOTPSecret, testTOTPSecret)
	require.NoError(t, err)
	require.NoError(t, e.db.Model(&model.User{}).Where("id = ?", uid).
		Updates(map[string]any{"totp_secret_enc": enc, "totp_enabled": true}).Error)
}

func (e *pkFlowEnv) userRow(t *testing.T, uid uint) model.User {
	t.Helper()
	var u model.User
	require.NoError(t, e.db.First(&u, uid).Error)
	return u
}

// registerOwn 以自助登錄完成一把 passkey（conf 依帳號現況）。
func (e *pkFlowEnv) registerOwn(t *testing.T, uid uint, sess, name string, conf PasskeyConfirmation) (*model.WebAuthnCredential, error) {
	t.Helper()
	opts, err := e.auth.BeginOwnPasskeyRegistration(uid, sess, conf)
	if err != nil {
		return nil, err
	}
	body, _ := e.attest(t, opts, nil)
	return e.auth.FinishOwnPasskeyRegistration(uid, sess, name, body)
}

// TestTOTPRequirementResolverSources 真實判定：帳號管理權限來自直接指派、群組、外部群組映射都受約束；
// 一般使用者不受約束；帳號不存在時回錯誤（呼叫端拒絕）。
func TestTOTPRequirementResolverSources(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	migrateAuthzResolveTables(t, e.db)
	role := identityAdminRole(t, e.db)
	r := AuthzTOTPRequirement{}
	for _, via := range []string{"direct", "group", "mapped"} {
		u := seedPasswordUser(t, e.db, "constrained-"+via)
		grantVia(t, e.db, via, u.ID, role)
		got, err := r.RequiresTOTP(e.db, u.ID)
		require.NoError(t, err, via)
		require.True(t, got, "權限來自 %s 應受約束", via)
	}
	plain := seedPasswordUser(t, e.db, "plain-user")
	got, err := r.RequiresTOTP(e.db, plain.ID)
	require.NoError(t, err)
	require.False(t, got, "一般使用者不受約束")
	_, err = r.RequiresTOTP(e.db, 999999)
	require.Error(t, err, "帳號不存在應回錯誤")
}

// TestConstrainedAccountExecutionPoints 五個執行點以真實判定走一次（三種權限來源輪流），強制政策關閉時亦適用；
// 一般使用者不受限。
func TestConstrainedAccountExecutionPoints(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	migrateAuthzResolveTables(t, e.db)
	e.auth.SetTOTPRequirementResolver(AuthzTOTPRequirement{})
	role := identityAdminRole(t, e.db)
	if _, err := e.policies.Update(policy.PolicyMFARequired, "off", "admin"); err != nil {
		t.Fatalf("policy off: %v", err)
	}

	t.Run("登錄 passkey：未啟用驗證器 App 被拒（直接指派）", func(t *testing.T) {
		u := seedPasswordUser(t, e.db, "ep-register")
		grantVia(t, e.db, "direct", u.ID, role)
		_, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-r", PasskeyConfirmation{})
		require.ErrorIs(t, err, ErrPasskeyRequiresTOTP)
		require.Zero(t, e.passkeyCount(t, u.ID))
	})

	t.Run("自助停用驗證器 App 與重設密鑰：有 passkey 時被拒（群組）", func(t *testing.T) {
		u := seedPasswordUser(t, e.db, "ep-disable")
		grantVia(t, e.db, "group", u.ID, role)
		e.enableTOTPFor(t, u.ID)
		e.addKey(t, u, "k1")
		before := e.userRow(t, u.ID)

		require.ErrorIs(t, e.auth.DisableMFA(u.ID, "right-pass-1"), ErrPasskeysBlockTOTPRemoval)
		code, err := totp.GenerateCode(testTOTPSecret, time.Now())
		require.NoError(t, err)
		_, err = e.auth.GenerateMFASetup(u.ID, code)
		require.ErrorIs(t, err, ErrPasskeysBlockTOTPRemoval)

		after := e.userRow(t, u.ID)
		require.True(t, after.TOTPEnabled, "驗證器 App 維持啟用")
		require.Equal(t, before.TOTPSecretEnc, after.TOTPSecretEnc, "密鑰不變")
		require.Equal(t, int64(1), e.passkeyCount(t, u.ID))
	})

	t.Run("登入：只有 passkey 的管理者以 passkey 通過後只拿到補綁憑證（外部群組映射）", func(t *testing.T) {
		u := seedPasswordUser(t, e.db, "ep-login")
		k := e.addKey(t, u, "k1")
		grantVia(t, e.db, "mapped", u.ID, role)
		first := e.pendingLogin(t, "ep-login")
		resp, err := e.passkeyLogin(t, first.PendingToken, k)
		require.NoError(t, err)
		require.True(t, resp.MFATOTPBindRequired)
		require.NotEmpty(t, resp.TOTPBindToken)
		require.Empty(t, resp.Token, "不發正式會話")
	})

	t.Run("強制註冊只列驗證器 App", func(t *testing.T) {
		u := seedPasswordUser(t, e.db, "ep-enroll")
		grantVia(t, e.db, "direct", u.ID, role)
		methods, totpRequired, err := e.auth.enrollmentMethods(u)
		require.NoError(t, err)
		require.Equal(t, []string{MFAFactorTOTP}, methods)
		require.True(t, totpRequired, "受約束而只列驗證器 App 時帶 enrollment_totp_required")
	})

	t.Run("一般使用者：可只綁 passkey、可自助停用驗證器 App 且 passkey 保留", func(t *testing.T) {
		u := seedPasswordUser(t, e.db, "ep-plain")
		e.enableTOTPFor(t, u.ID)
		e.addKey(t, u, "k1")
		require.NoError(t, e.auth.DisableMFA(u.ID, "right-pass-1"))
		require.False(t, e.userRow(t, u.ID).TOTPEnabled)
		require.Equal(t, int64(1), e.passkeyCount(t, u.ID), "自助停用驗證器 App 不動 passkey")
	})

	t.Run("判定失敗時拒絕", func(t *testing.T) {
		u := seedPasswordUser(t, e.db, "ep-fail")
		e.auth.SetTOTPRequirementResolver(failingConstraint{})
		defer e.auth.SetTOTPRequirementResolver(AuthzTOTPRequirement{})
		_, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-f", PasskeyConfirmation{})
		require.Error(t, err)
		require.Zero(t, e.passkeyCount(t, u.ID))
	})
}

// TestAdminClearPathsRemoveAllFactors 管理端清除的每一條路徑都清掉驗證器 App、全部 passkey 與未用完的挑戰值。
func TestAdminClearPathsRemoveAllFactors(t *testing.T) {
	t.Run("不帶操作者的入口：只有 passkey 的帳號", func(t *testing.T) {
		e := setupPasskeyFlowEnv(t)
		u := seedPasswordUser(t, e.db, "clear-noop")
		e.addKey(t, u, "k1")
		e.addKey(t, u, "k2")
		first := e.pendingLogin(t, "clear-noop")
		if _, err := e.auth.PasskeyLoginOptions(first.PendingToken); err != nil {
			t.Fatal(err)
		}
		require.NoError(t, e.auth.AdminDisableMFA(u.ID))
		require.Zero(t, e.passkeyCount(t, u.ID))
		var n int64
		require.NoError(t, e.db.Model(&model.WebAuthnChallenge{}).Where("user_id = ?", u.ID).Count(&n).Error)
		require.Zero(t, n, "未用完的挑戰值一併作廢")
		resp, err := e.auth.Login(&LoginRequest{Username: "clear-noop", Password: "right-pass-1"})
		require.NoError(t, err)
		require.False(t, resp.MFARequired, "清除後下次登入不需第二步")
	})

	t.Run("帶操作者的入口：回傳移除數量；以 token 對本人只有 passkey 的帳號被拒", func(t *testing.T) {
		e := newSelfEnv(t)
		owner := e.mkUser(t, "pk-owner", "identity_admin")
		other := e.mkUser(t, "pk-other")
		for _, uid := range []uint{owner, other} {
			require.NoError(t, e.db.Create(&model.WebAuthnCredential{UserID: uid, Name: "k", CredentialID: []byte{byte(uid), 1},
				PublicKey: []byte{1}, RPID: "bastion.example.com", CreatedAt: time.Now()}).Error)
		}
		token := e.tokenOp(t, owner, e.roles["identity_admin"])
		_, err := e.auth.AdminDisableMFAByCount(token, owner)
		assertSelfDenied(t, err)
		n, err := CountPasskeys(e.db, owner)
		require.NoError(t, err)
		require.Equal(t, int64(1), n, "被拒時 passkey 不變")

		res, err := e.auth.AdminDisableMFAByCount(e.op(e.admin), other)
		require.NoError(t, err)
		require.Equal(t, int64(1), res.PasskeysRemoved)
		require.False(t, res.TOTPCleared)
		var target model.User
		require.NoError(t, e.db.First(&target, other).Error)
		require.NotEmpty(t, target.Username)
		require.Equal(t, target.Username, res.TargetUsername, "結果帶目標帳號名稱（審計列的 target_username）")
		n, err = CountPasskeys(e.db, other)
		require.NoError(t, err)
		require.Zero(t, n)
	})

	t.Run("帶操作者的入口：超管目標由非超管操作被拒，passkey 不變", func(t *testing.T) {
		e := newAcctEnv(t, nil)
		ida := e.mkUser(t, "ida", "identity_admin")
		sa := e.mkUser(t, "sa", "admin")
		require.NoError(t, e.db.Create(&model.WebAuthnCredential{UserID: sa, Name: "k", CredentialID: []byte{9, 9},
			PublicKey: []byte{1}, RPID: "bastion.example.com", CreatedAt: time.Now()}).Error)
		_, err := e.auth.AdminDisableMFAByCount(e.op(ida), sa)
		require.Error(t, err)
		n, err := CountPasskeys(e.db, sa)
		require.NoError(t, err)
		require.Equal(t, int64(1), n)
	})
}

// TestAdminClearThenEnforcedReEnrollment 管理端清除第二因子之後再登入：受強制政策約束的帳號被要求重新綁定、
// 不發正式會話；同一政策下不受約束的帳號直接取得正式會話。三種清除前的狀態（只有 passkey、只有驗證器 App、
// 兩者皆有）都適用；政策為所有使用者時一般帳號同樣被要求重新綁定。
func TestAdminClearThenEnforcedReEnrollment(t *testing.T) {
	type seedFn func(e *pkFlowEnv, t *testing.T, u *model.User)
	seeds := map[string]seedFn{
		"只有 passkey":        func(e *pkFlowEnv, t *testing.T, u *model.User) { e.addKey(t, u, "k1"); e.addKey(t, u, "k2") },
		"只有驗證器 App":         func(e *pkFlowEnv, t *testing.T, u *model.User) { e.enableTOTPFor(t, u.ID) },
		"驗證器 App 與 passkey": func(e *pkFlowEnv, t *testing.T, u *model.User) { e.enableTOTPFor(t, u.ID); e.addKey(t, u, "k1") },
	}
	mkUser := func(t *testing.T, e *pkFlowEnv, name, role string) *model.User {
		t.Helper()
		u := seedPasswordUser(t, e.db, name)
		r := &model.Role{Name: role}
		require.NoError(t, e.db.Where("name = ?", role).FirstOrCreate(r).Error)
		require.NoError(t, e.db.Exec("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", u.ID, r.ID).Error)
		return u
	}
	login := func(t *testing.T, e *pkFlowEnv, name string) *LoginResponse {
		t.Helper()
		resp, err := e.auth.Login(&LoginRequest{Username: name, Password: "right-pass-1"})
		require.NoError(t, err)
		return resp
	}
	requireReEnroll := func(t *testing.T, resp *LoginResponse, who string) {
		t.Helper()
		require.True(t, resp.MFAEnrollmentRequired, "%s：清除後受強制者應被要求重新綁定", who)
		require.NotEmpty(t, resp.EnrollmentToken, who)
		require.Empty(t, resp.Token, "%s：綁定前不發正式會話", who)
		require.False(t, resp.MFARequired, "%s：已沒有可用的第二因子，不應走第二步", who)
	}

	for name, seed := range seeds {
		t.Run("僅管理員檔位："+name, func(t *testing.T) {
			e := setupPasskeyFlowEnv(t)
			_, err := e.policies.Update(policy.PolicyMFARequired, policy.MFARequiredAdminOnly, "admin")
			require.NoError(t, err)
			admin := mkUser(t, e, "re-admin", "admin")
			plain := mkUser(t, e, "re-plain", "user")
			seed(e, t, admin)
			seed(e, t, plain)
			for _, n := range []string{"re-admin", "re-plain"} {
				before := login(t, e, n)
				require.True(t, before.MFARequired, "%s：清除前有第二因子，應走第二步", n)
				require.Empty(t, before.Token)
			}

			require.NoError(t, e.auth.AdminDisableMFA(admin.ID))
			require.NoError(t, e.auth.AdminDisableMFA(plain.ID))
			require.Zero(t, e.passkeyCount(t, admin.ID))
			require.False(t, e.userRow(t, admin.ID).TOTPEnabled)

			requireReEnroll(t, login(t, e, "re-admin"), "受強制的管理員")
			got := login(t, e, "re-plain")
			require.False(t, got.MFAEnrollmentRequired, "不受強制者不被要求綁定")
			require.False(t, got.MFARequired)
			require.NotEmpty(t, got.Token, "不受強制者直接取得正式會話")
		})
	}

	t.Run("所有使用者檔位：一般帳號只有 passkey", func(t *testing.T) {
		e := setupPasskeyFlowEnv(t)
		_, err := e.policies.Update(policy.PolicyMFARequired, policy.MFARequiredAll, "admin")
		require.NoError(t, err)
		u := mkUser(t, e, "re-all", "user")
		e.addKey(t, u, "k1")
		require.True(t, login(t, e, "re-all").MFARequired, "清除前已滿足政策，走第二步")
		require.NoError(t, e.auth.AdminDisableMFA(u.ID))
		requireReEnroll(t, login(t, e, "re-all"), "所有使用者檔位的一般帳號")
	})
}

// TestUnconfirmedRegistrationRecheckedInLock 免確認發出的登錄挑戰值：完成前帳號已加了其他因子時拒絕，請使用者重來。
func TestUnconfirmedRegistrationRecheckedInLock(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "unconfirmed")
	opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-u", PasskeyConfirmation{})
	require.NoError(t, err, "沒有任何第二因子時免確認")
	// 之後在別處啟用了驗證器 App
	e.enableTOTPFor(t, u.ID)
	body, _ := e.attest(t, opts, nil)
	_, err = e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-u", "late key", body)
	require.ErrorIs(t, err, ErrPasskeyConfirmationRequired)
	require.Zero(t, e.passkeyCount(t, u.ID))
}

// TestPendingTOTPSecretCannotBypassPasskeyConfirmation 先取得驗證器 App 的密鑰（免確認）、再加 passkey、
// 再以舊密鑰的驗證碼啟用：被拒，帳號仍只有 passkey。
func TestPendingTOTPSecretCannotBypassPasskeyConfirmation(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	u := seedPasswordUser(t, e.db, "pending-secret")
	setup, err := e.auth.GenerateMFASetup(u.ID, "")
	require.NoError(t, err)
	require.NotEmpty(t, setup.Secret)

	_, err = e.registerOwn(t, u.ID, "sess-p", "first key", PasskeyConfirmation{})
	require.NoError(t, err)
	require.Empty(t, e.userRow(t, u.ID).TOTPSecretEnc, "新增 passkey 的交易清掉未啟用的密鑰")

	code, err := totp.GenerateCode(setup.Secret, time.Now())
	require.NoError(t, err)
	err = e.auth.EnableMFA(u.ID, code)
	require.Error(t, err)
	row := e.userRow(t, u.ID)
	require.False(t, row.TOTPEnabled, "未經 passkey 確認的密鑰不得啟用")
	require.Equal(t, int64(1), e.passkeyCount(t, u.ID))
}

// --- 並發：改變第二因子的操作逐一執行 ---

// passkeyConcurrentEnv 檔案型 sqlite、兩條連線（單連線會把兩個請求的一切存取序列化，交錯無法重現）。
func passkeyConcurrentEnv(t *testing.T) *pkFlowEnv {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "passkey-concurrent.db") + "?_pragma=busy_timeout(5000)"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	seedAuthzState(t, db)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(2)
	require.NoError(t, db.AutoMigrate(&model.User{}, &model.Role{}, &model.SecurityPolicy{}, &model.PasswordHistory{},
		&model.RefreshToken{}, &model.WebAuthnCredential{}, &model.WebAuthnChallenge{}, &model.UserRoleMappingRuleSupport{},
		&model.UserGroupMappingRuleSupport{}, &model.UserChannelObservation{}, &model.AuditLog{}, &model.UserRole{}, &model.OIDCProvider{}))
	oldDB := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = oldDB })
	auth, err := NewAuthServiceWithMFA("secret", 15*time.Minute, aesColumnCodec(t, testMFAKey))
	require.NoError(t, err)
	policies := policy.NewSecurityPolicyService(db)
	auth.SetSecurityPolicies(policies)
	auth.SetPasskeyPublicBaseURL(pkFlowBase)
	return &pkFlowEnv{auth: auth, policies: policies, db: db}
}

// runSerializedByUserLock 以固定同步點檢查兩個改變第二因子的請求被同一位使用者的使用者級鎖逐一執行：
//
//  1. first 走到「鎖內判定通過、寫入之前」（userCredentialPreWriteHook）後停住；
//  2. 才送出 second，second 必須在同一位使用者的使用者級鎖前等待（取鎖掛勾看得到），
//     而且在 first 放行之前不得走到寫入前。
//
// 兩項都以掛勾觀測，不看資料庫的錯誤形狀：sqlite 一次只准一個寫入者，first 若已寫過資料，second 的寫入
// 會被資料庫擋下而不是被鎖擋下，這種情形以「second 沒有在使用者級鎖前等待」判失敗。
// 任一項不成立即判失敗並說明是哪一項；都成立時放行 first，回傳兩者的錯誤供呼叫端斷言結果。
func runSerializedByUserLock(t *testing.T, userID uint, first, second func() error) [2]error {
	t.Helper()
	var (
		arrivals                    atomic.Int32
		armed                       atomic.Bool
		lockSeen, freed             sync.Once
		errs                        [2]error
		firstAtWrite, secondAtWrite = make(chan struct{}), make(chan struct{})
		secondAtLock, release       = make(chan struct{}), make(chan struct{})
		firstDone, secondDone       = make(chan struct{}), make(chan struct{})
	)
	open := func() { freed.Do(func() { close(release) }) }
	userCredentialPreWriteHook = func() {
		switch arrivals.Add(1) {
		case 1:
			close(firstAtWrite)
		case 2:
			close(secondAtWrite)
		}
		<-release
	}
	restore := SetUserMutexAcquireHookForTest(func(id uint) {
		if id == userID && armed.Load() {
			lockSeen.Do(func() { close(secondAtLock) })
		}
	})
	t.Cleanup(func() {
		open()
		userCredentialPreWriteHook = nil
		restore()
	})

	go func() { defer close(firstDone); errs[0] = first() }()
	select {
	case <-firstAtWrite:
	case <-firstDone:
		t.Fatalf("第一個請求沒有走到寫入前同步點就結束了：%v", errs[0])
	case <-time.After(10 * time.Second):
		open()
		<-firstDone
		t.Fatalf("第一個請求在 10 秒內沒有走到寫入前同步點（err=%v）", errs[0])
	}

	armed.Store(true)
	go func() { defer close(secondDone); errs[1] = second() }()
	waitedOnLock, interleaved := false, false
	select {
	case <-secondAtLock:
		waitedOnLock = true
	case <-secondAtWrite:
		interleaved = true
	case <-secondDone:
	case <-time.After(10 * time.Second):
	}
	if waitedOnLock {
		// 取鎖掛勾在真正取鎖之前呼叫：再給一段時間，確認 second 確實被鎖擋住、沒有接著走到寫入前
		select {
		case <-secondAtWrite:
			interleaved = true
		case <-time.After(1500 * time.Millisecond):
		}
	}
	open()
	<-firstDone
	<-secondDone

	if interleaved {
		t.Fatalf("第一個請求停在使用者級鎖內（寫入前）時，第二個請求也通過了判定、走到寫入前："+
			"兩者沒有被使用者級鎖逐一執行（errs=%v）", errs)
	}
	if !waitedOnLock {
		t.Fatalf("第一個請求停在使用者級鎖內（寫入前）時，第二個請求沒有在同一位使用者的使用者級鎖前等待："+
			"其中一條路徑沒有取使用者級鎖（errs=%v）", errs)
	}
	return errs
}

func runBoth(a, b func() error) [2]error {
	var wg sync.WaitGroup
	var errs [2]error
	wg.Add(2)
	go func() { defer wg.Done(); errs[0] = a() }()
	go func() { defer wg.Done(); errs[1] = b() }()
	wg.Wait()
	return errs
}

func seedConcurrentUser(t *testing.T, e *pkFlowEnv, name string) *model.User {
	t.Helper()
	hash, _ := bcrypt.GenerateFromPassword([]byte("right-pass-1"), bcrypt.MinCost)
	u := &model.User{Username: name, Password: string(hash), Active: true}
	require.NoError(t, e.db.Create(u).Error)
	return u
}

// TestConcurrentInterleavePasskeyRegisterAndTOTPDisable 須保留驗證器 App、已啟用驗證器 App、沒有 passkey 的帳號：
// 登錄完成與停用驗證器 App 同時送出，兩種先後都以固定同步點重現：後到的一方在使用者級鎖前等待，
// 放行後重查前提而被拒，帳號不會成為有 passkey 而未啟用驗證器 App。
func TestConcurrentInterleavePasskeyRegisterAndTOTPDisable(t *testing.T) {
	setup := func(t *testing.T) (e *pkFlowEnv, uid uint, finish, disable func() error) {
		e = passkeyConcurrentEnv(t)
		u := seedConcurrentUser(t, e, "c-admin")
		e.auth.SetTOTPRequirementResolver(fixedConstraint{u.ID: true})
		e.enableTOTPFor(t, u.ID)
		code, err := totp.GenerateCode(testTOTPSecret, time.Now())
		require.NoError(t, err)
		opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-c", PasskeyConfirmation{Code: code})
		require.NoError(t, err)
		body, _ := e.attest(t, opts, nil)
		finish = func() error {
			_, err := e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-c", "new key", body)
			return err
		}
		disable = func() error { return e.auth.DisableMFA(u.ID, "right-pass-1") }
		return e, u.ID, finish, disable
	}

	t.Run("登錄先進入鎖內", func(t *testing.T) {
		e, uid, finish, disable := setup(t)
		errs := runSerializedByUserLock(t, uid, finish, disable)
		require.NoError(t, errs[0], "先進入鎖內的登錄成立")
		require.ErrorIs(t, errs[1], ErrPasskeysBlockTOTPRemoval, "停用在鎖內重查到新 passkey 而被拒")
		require.Equal(t, int64(1), e.passkeyCount(t, uid))
		require.True(t, e.userRow(t, uid).TOTPEnabled, "不得成為有 passkey 而未啟用驗證器 App")
	})

	t.Run("停用先進入鎖內", func(t *testing.T) {
		e, uid, finish, disable := setup(t)
		errs := runSerializedByUserLock(t, uid, disable, finish)
		require.NoError(t, errs[0], "先進入鎖內的停用成立")
		require.ErrorIs(t, errs[1], ErrPasskeyRequiresTOTP, "登錄在鎖內重查到驗證器 App 已停用而被拒")
		require.Zero(t, e.passkeyCount(t, uid))
		require.False(t, e.userRow(t, uid).TOTPEnabled)
	})
}

// TestConcurrentInterleaveRegisterFinishAndAdminClear 登錄完成與管理端清除交錯：兩種先後都以固定同步點重現，
// 結束後帳號沒有任何 passkey。另驗依序的情形：取得挑戰值並完成驗證器操作後被管理端清除，之後送達的完成請求不成立。
func TestConcurrentInterleaveRegisterFinishAndAdminClear(t *testing.T) {
	setup := func(t *testing.T) (e *pkFlowEnv, uid uint, finish, adminClear func() error) {
		e = passkeyConcurrentEnv(t)
		u := seedConcurrentUser(t, e, "c-clear")
		opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-1", PasskeyConfirmation{})
		require.NoError(t, err)
		body, _ := e.attest(t, opts, nil)
		finish = func() error { _, err := e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-1", "k1", body); return err }
		adminClear = func() error { return e.auth.AdminDisableMFA(u.ID) }
		return e, u.ID, finish, adminClear
	}

	t.Run("登錄先進入鎖內", func(t *testing.T) {
		e, uid, finish, adminClear := setup(t)
		errs := runSerializedByUserLock(t, uid, finish, adminClear)
		require.NoError(t, errs[0], "先進入鎖內的登錄成立")
		require.NoError(t, errs[1], "管理端清除應成立")
		require.Zero(t, e.passkeyCount(t, uid), "清除在登錄寫入之後執行，帳號不得留有 passkey")
	})

	t.Run("清除先進入鎖內", func(t *testing.T) {
		e, uid, finish, adminClear := setup(t)
		errs := runSerializedByUserLock(t, uid, adminClear, finish)
		require.NoError(t, errs[0], "管理端清除應成立")
		require.ErrorIs(t, errs[1], ErrPasskeyChallengeExpired, "清除作廢了挑戰值，之後取得鎖的登錄不成立")
		require.Zero(t, e.passkeyCount(t, uid), "清除之後不得有 passkey")
	})

	t.Run("依序：清除之後送達的完成請求", func(t *testing.T) {
		e := passkeyConcurrentEnv(t)
		u := seedConcurrentUser(t, e, "c-clear-seq")
		opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, "sess-2", PasskeyConfirmation{})
		require.NoError(t, err)
		body, _ := e.attest(t, opts, nil)
		require.NoError(t, e.auth.AdminDisableMFA(u.ID))
		_, err = e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-2", "k2", body)
		require.ErrorIs(t, err, ErrPasskeyChallengeExpired)
		require.Zero(t, e.passkeyCount(t, u.ID))
	})
}

// TestConcurrentInterleaveRegisterOverLimit 已有 9 把，兩個登錄完成同時送出：以固定同步點重現，
// 後到的一方在使用者級鎖前等待，放行後在鎖內重查到已達上限而被拒，帳號恰好 10 把。
func TestConcurrentInterleaveRegisterOverLimit(t *testing.T) {
	e := passkeyConcurrentEnv(t)
	u := seedConcurrentUser(t, e, "c-limit")
	var first *vKey
	for i := 0; i < PasskeysPerUser-1; i++ {
		k := e.addKey(t, u, "k"+string(rune('a'+i)))
		if first == nil {
			first = k
		}
	}
	prepare := func(sess string) []byte {
		copts, err := e.auth.BeginPasskeyConfirmation(u.ID, sess, PasskeyConfirmForRegister, nil)
		require.NoError(t, err)
		opts, err := e.auth.BeginOwnPasskeyRegistration(u.ID, sess, PasskeyConfirmation{PasskeyAssertion: e.sign(t, copts, first)})
		require.NoError(t, err)
		body, _ := e.attest(t, opts, nil)
		return body
	}
	b1 := prepare("sess-a")
	b2 := prepare("sess-b")

	errs := runSerializedByUserLock(t, u.ID,
		func() error { _, err := e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-a", "new-a", b1); return err },
		func() error { _, err := e.auth.FinishOwnPasskeyRegistration(u.ID, "sess-b", "new-b", b2); return err },
	)
	require.NoError(t, errs[0], "先進入鎖內的登錄成立")
	require.ErrorIs(t, errs[1], ErrPasskeyLimitReached, "後到的登錄在鎖內重查到上限而被拒")
	require.Equal(t, int64(PasskeysPerUser), e.passkeyCount(t, u.ID))
}

// TestSecondFactorFlagsOnUserProjection 授予帳號管理權限不因對象只有 passkey 而被拒；清單與詳情標示
// 「具帳號管理權限、有 passkey、未啟用驗證器 App」，啟用驗證器 App、失去權限或不再有 passkey 後不再標示。
func TestSecondFactorFlagsOnUserProjection(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	migrateAuthzResolveTables(t, e.db)
	require.NoError(t, e.db.AutoMigrate(&model.UserExternalIdentity{}, &model.OIDCProvider{}))
	role := identityAdminRole(t, e.db)
	users := NewUserService(e.db, nil)
	u := seedPasswordUser(t, e.db, "flag-admin")
	e.addKey(t, u, "k1")
	plain := seedPasswordUser(t, e.db, "flag-plain")
	e.addKey(t, plain, "k1")

	// 授予權限照常成功（直接寫入指派，與授予路徑無關）
	grantVia(t, e.db, "direct", u.ID, role)

	flag := func(uid uint) (int64, bool) {
		t.Helper()
		row, err := users.GetByID(uid)
		require.NoError(t, err)
		require.NoError(t, users.MarkSecondFactor(row))
		require.NotNil(t, row.PasskeyCount)
		require.NotNil(t, row.TOTPRequiredMissing)
		return *row.PasskeyCount, *row.TOTPRequiredMissing
	}
	n, missing := flag(u.ID)
	require.Equal(t, int64(1), n)
	require.True(t, missing, "只有 passkey 的管理者應被標示")
	_, missing = flag(plain.ID)
	require.False(t, missing, "一般使用者不標示")

	list, err := users.List(&ListUsersRequest{Page: 1, PageSize: 50})
	require.NoError(t, err)
	seen := false
	for _, row := range list.Data {
		if row.ID == u.ID {
			seen = true
			require.NotNil(t, row.TOTPRequiredMissing)
			require.True(t, *row.TOTPRequiredMissing, "清單同一個判定")
		}
	}
	require.True(t, seen)

	// 補綁驗證器 App 後結案
	e.enableTOTPFor(t, u.ID)
	_, missing = flag(u.ID)
	require.False(t, missing, "啟用驗證器 App 後不再標示")
}

// TestUserDetailPasskeyList 帳號詳情的逐把 passkey：名稱、加入與最後使用時間、目前是否可用（與本人清單同一判定），
// 不含任何憑證材料；沒有 passkey 時為空陣列；使用者清單不帶這個欄位。
func TestUserDetailPasskeyList(t *testing.T) {
	e := setupPasskeyFlowEnv(t)
	migrateAuthzResolveTables(t, e.db)
	require.NoError(t, e.db.AutoMigrate(&model.UserExternalIdentity{}, &model.OIDCProvider{}))
	users := NewUserService(e.db, nil)
	users.SetPasskeyRelyingParty(e.auth.PasskeyRelyingParty)

	u := seedPasswordUser(t, e.db, "detail-subject")
	e.addKey(t, u, "current key")
	seedPasskeyRow(t, e.db, u.ID, "old site key", "old.example.com")
	empty := seedPasswordUser(t, e.db, "detail-empty")

	detail := func(svc *UserService, uid uint) *model.User {
		t.Helper()
		row, err := svc.GetByID(uid)
		require.NoError(t, err)
		require.NoError(t, svc.MarkSecondFactor(row))
		return row
	}
	row := detail(users, u.ID)
	require.NotNil(t, row.Passkeys)
	require.Len(t, *row.Passkeys, 2)
	own, err := e.auth.ListOwnPasskeys(u.ID)
	require.NoError(t, err)
	require.Equal(t, own.Passkeys, *row.Passkeys, "與本人清單同一投影與判定")
	byName := map[string]model.PasskeyView{}
	for _, v := range *row.Passkeys {
		byName[v.Name] = v
	}
	require.True(t, byName["current key"].UsableNow)
	require.False(t, byName["old site key"].UsableNow, "登錄於另一個網域：目前無法使用")
	require.Equal(t, int64(2), *row.PasskeyCount)

	// 序列化：每項只有五個鍵，不含憑證識別碼、公鑰、網域或計數器
	b, err := json.Marshal(row)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	items, ok := m["passkeys"].([]any)
	require.True(t, ok, "passkeys 應為陣列：%s", b)
	for _, it := range items {
		obj := it.(map[string]any)
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		require.ElementsMatch(t, []string{"id", "name", "created_at", "last_used_at", "usable_now"}, keys)
	}

	// 沒有 passkey：空陣列（鍵出現）
	b, err = json.Marshal(detail(users, empty.ID))
	require.NoError(t, err)
	require.Contains(t, string(b), `"passkeys":[]`)

	// 未注入設定來源：視為功能不可用，每一把都標示目前無法使用
	bare := NewUserService(e.db, nil)
	for _, v := range *detail(bare, u.ID).Passkeys {
		require.False(t, v.UsableNow)
	}

	// 使用者清單不帶這個欄位
	list, err := users.List(&ListUsersRequest{Page: 1, PageSize: 50})
	require.NoError(t, err)
	for _, r := range list.Data {
		require.Nil(t, r.Passkeys)
	}
	b, err = json.Marshal(list.Data)
	require.NoError(t, err)
	require.NotContains(t, string(b), `"passkeys"`)
}
