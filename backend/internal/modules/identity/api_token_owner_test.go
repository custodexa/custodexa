package identity

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 所屬帳號以 token 的識別查：token 已撤銷、帳號已刪除時照樣查得到，沒有這把 token 時回空字串。
func TestAPITokenOwnerName(t *testing.T) {
	e := newTokenEnv(t)
	e.mkUser(t, "other", "identity_admin")
	owner := e.mkUser(t, "owner", "identity_admin")
	id := e.mustCreate(t, owner, "terraform", e.roles["identity_admin"]).View.ID
	check := func(id uint, want string) {
		t.Helper()
		got, err := APITokenOwnerName(e.db, id)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	check(id, "owner")
	require.NoError(t, e.db.Model(&model.APIToken{}).Where("id = ?", id).Update("revoked_at", e.clock).Error)
	require.NoError(t, e.db.Delete(&model.User{}, owner).Error)
	check(id, "owner")
	check(id+100, "")
	require.NoError(t, e.db.Migrator().DropTable(&model.APIToken{}))
	_, err := APITokenOwnerName(e.db, id)
	require.Error(t, err)
}
