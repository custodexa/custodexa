package identity

import (
	"errors"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// 背景工作以識別重驗 token：條件與請求時相同，只略過來源；讀不到與失效分開；不更新最近使用時間。

func (e *tokenEnv) check(t *testing.T, id uint) (APITokenRecheck, error) {
	t.Helper()
	return CheckAPITokenByID(e.db, func(*gorm.DB) (string, error) { return *e.gen, nil }, id)
}

func TestAPITokenValidityByID(t *testing.T) {
	setUser := func(col string, v any) func(*testing.T, *tokenEnv, uint, uint) {
		return func(t *testing.T, e *tokenEnv, owner, _ uint) {
			require.NoError(t, e.db.Model(&model.User{}).Where("id = ?", owner).Update(col, v).Error)
		}
	}
	setToken := func(col string, v any) func(*testing.T, *tokenEnv, uint, uint) {
		return func(t *testing.T, e *tokenEnv, _, id uint) {
			require.NoError(t, e.db.Model(&model.APIToken{}).Where("id = ?", id).Update(col, v).Error)
		}
	}
	for name, tc := range map[string]struct {
		change func(*testing.T, *tokenEnv, uint, uint)
		want   string
	}{
		"有效":    {func(*testing.T, *tokenEnv, uint, uint) {}, ""},
		"已撤銷":   {setToken("revoked_at", time.Now()), APITokenReasonRevoked},
		"已到期":   {setToken("expires_at", time.Now().Add(-time.Second)), APITokenReasonExpired},
		"還沒到期":  {setToken("expires_at", time.Now().Add(time.Hour)), ""},
		"還原世代":  {func(_ *testing.T, e *tokenEnv, _, _ uint) { *e.gen = "gen-restored" }, APITokenReasonRestoreInvalidated},
		"帳號停用":  {setUser("active", false), APITokenReasonAccountDisabled},
		"帳號刪除":  {setUser("deleted_at", time.Now()), APITokenReasonAccountDeleted},
		"不是人類":  {setUser("kind", model.KindAgent), APITokenReasonAccountNotHuman},
		"帳號被鎖定": {setUser("locked_until", time.Now().Add(time.Hour)), ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAuthTokenEnv(t)
			owner := e.mkUser(t, "owner", "identity_admin")
			plain, id := e.issue(t, owner, "n", e.roles["identity_admin"])
			tc.change(t, e, owner, id)
			got, err := e.check(t, id)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.InvalidReason)
			require.NotNil(t, got.Identity, "失效時照樣帶回授權角色")
			assert.Equal(t, owner, got.Identity.UserID)
			assert.Equal(t, []uint{e.roles["identity_admin"]}, got.Identity.RoleIDsCounted(false))

			var row model.APIToken
			require.NoError(t, e.db.First(&row, id).Error)
			assert.Nil(t, row.LastUsedAt, "重驗不改最近使用時間")

			_, reason, _ := e.auth.ValidateAPIToken(plain, tokenTestIP)
			assert.Equal(t, tc.want, reason, "請求時的結論相同")
		})
	}

	t.Run("來源不在允許範圍仍有效", func(t *testing.T) {
		e := newAuthTokenEnv(t)
		owner := e.mkUser(t, "owner", "identity_admin")
		_, id := e.issue(t, owner, "n", e.roles["identity_admin"])
		for _, cidrs := range []string{"10.0.0.0/8", "not-a-list"} {
			setUser("allowed_cidrs", cidrs)(t, e, owner, id)
			got, err := e.check(t, id)
			require.NoError(t, err)
			assert.Empty(t, got.InvalidReason)
		}
	})
	t.Run("紀錄不存在", func(t *testing.T) {
		e := newAuthTokenEnv(t)
		got, err := e.check(t, 9999)
		require.NoError(t, err)
		assert.Equal(t, APITokenRecheck{InvalidReason: APITokenReasonNotFound}, got)
	})
	t.Run("唯讀層級的角色不計入讀寫", func(t *testing.T) {
		e := newAuthTokenEnv(t)
		owner := e.mkUser(t, "owner", "identity_admin", "security_admin")
		_, id := e.issue(t, owner, "n", e.roles["identity_admin"], e.roles["security_admin"])
		require.NoError(t, e.db.Model(&model.APITokenRole{}).Where("api_token_id = ? AND role_id = ?", id, e.roles["security_admin"]).
			Update("level", model.APITokenLevelRead).Error)
		got, err := e.check(t, id)
		require.NoError(t, err)
		assert.Equal(t, []uint{e.roles["identity_admin"]}, got.Identity.RoleIDsCounted(false))
	})
	for name, src := range map[string]struct {
		drop string
		gen  RestoreGenerationSource
	}{
		"讀不到 token": {"api_tokens", func(*gorm.DB) (string, error) { return "", nil }},
		"讀不到帳號":     {"users", func(*gorm.DB) (string, error) { return "", nil }},
		"讀不到授權角色":   {"api_token_roles", nil},
		"讀不到還原世代":   {"", func(*gorm.DB) (string, error) { return "", errors.New("gone") }},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAuthTokenEnv(t)
			owner := e.mkUser(t, "owner", "identity_admin")
			_, id := e.issue(t, owner, "n", e.roles["identity_admin"])
			if src.drop != "" {
				require.NoError(t, e.db.Migrator().RenameTable(src.drop, src.drop+"_gone"))
			}
			got, err := CheckAPITokenByID(e.db, src.gen, id)
			require.Error(t, err)
			assert.Equal(t, APITokenRecheck{}, got, "讀不到不是失效")
		})
	}
}
