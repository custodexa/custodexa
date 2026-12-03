package identity

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/pkg/crypto"
)

// TestAdminDisableMFAEndsSessions 管理端停用多因素驗證實際清除了因子時，該帳號既有的會話一併失效：
// 憑證世代推進（既簽的 access 憑證被世代閘拒絕）、refresh 憑證撤銷。帳號本來就沒有任何因子時不動。
func TestAdminDisableMFAEndsSessions(t *testing.T) {
	seed := func(t *testing.T, e *selfEnv, uid uint, withPasskey bool) (before model.User, refreshID uint) {
		t.Helper()
		require.NoError(t, e.db.AutoMigrate(&model.RefreshToken{}))
		if withPasskey {
			require.NoError(t, e.db.Create(&model.WebAuthnCredential{UserID: uid, Name: "k", CredentialID: []byte{byte(uid), 9},
				PublicKey: []byte{1}, RPID: "bastion.example.com", CreatedAt: time.Now()}).Error)
		}
		now := time.Now()
		rt := model.RefreshToken{UserID: uid, TokenHash: "h-" + time.Now().Format("150405.000000000") + string(rune('a'+uid%26)),
			SessionStartedAt: now, ExpiresAt: now.Add(time.Hour), LastUsedAt: now}
		require.NoError(t, e.db.Create(&rt).Error)
		require.NoError(t, e.db.First(&before, uid).Error)
		return before, rt.ID
	}
	check := func(t *testing.T, e *selfEnv, before model.User, refreshID uint, ended bool) {
		t.Helper()
		var after model.User
		require.NoError(t, e.db.First(&after, before.ID).Error)
		var rt model.RefreshToken
		require.NoError(t, e.db.First(&rt, refreshID).Error)
		oldCtx := crypto.AuthContext{CredEpoch: before.CredentialEpoch}
		if !ended {
			require.Equal(t, before.CredentialEpoch, after.CredentialEpoch, "沒有實際變更時不推進憑證世代")
			require.Nil(t, rt.RevokedAt, "沒有實際變更時不撤銷 refresh 憑證")
			require.NoError(t, e.auth.VerifyCredentialGeneration(oldCtx, &after))
			return
		}
		require.Equal(t, before.CredentialEpoch+1, after.CredentialEpoch, "憑證世代應推進一次")
		require.NotNil(t, rt.RevokedAt, "refresh 憑證應被撤銷")
		require.Equal(t, model.RefreshRevokeCredentialEpoch, rt.RevokedReason)
		require.ErrorIs(t, e.auth.VerifyCredentialGeneration(oldCtx, &after), ErrCredentialGenerationStale,
			"停用前簽出的憑證應被世代閘拒絕")
	}

	t.Run("帶操作者的入口：有因子時會話失效", func(t *testing.T) {
		e := newSelfEnv(t)
		e.auth.SetEpochGateDB(e.db)
		uid := e.mkUser(t, "signout-pk")
		before, rid := seed(t, e, uid, true)
		res, err := e.auth.AdminDisableMFAByCount(e.op(e.admin), uid)
		require.NoError(t, err)
		require.Equal(t, int64(1), res.PasskeysRemoved)
		check(t, e, before, rid, true)
	})

	t.Run("帶操作者的入口：帳號沒有任何因子時不動", func(t *testing.T) {
		e := newSelfEnv(t)
		e.auth.SetEpochGateDB(e.db)
		uid := e.mkUser(t, "signout-none")
		before, rid := seed(t, e, uid, false)
		_, err := e.auth.AdminDisableMFAByCount(e.op(e.admin), uid)
		require.NoError(t, err)
		check(t, e, before, rid, false)
	})

	t.Run("不帶操作者的入口比照", func(t *testing.T) {
		e := newSelfEnv(t)
		e.auth.SetEpochGateDB(e.db)
		// 這個入口讀寫全域資料庫
		old := database.DB
		database.DB = e.db
		t.Cleanup(func() { database.DB = old })
		with := e.mkUser(t, "signout-plain-pk")
		without := e.mkUser(t, "signout-plain-none")
		b1, r1 := seed(t, e, with, true)
		b2, r2 := seed(t, e, without, false)
		require.NoError(t, e.auth.AdminDisableMFA(with))
		require.NoError(t, e.auth.AdminDisableMFA(without))
		check(t, e, b1, r1, true)
		check(t, e, b2, r2, false)
	})
}
