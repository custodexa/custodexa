package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 專用帳號掛載的移除是軟刪除，佈署紀錄外鍵上的連帶刪除不會觸發；清除、更換與整筆資產刪除
// 三條路徑都要在同一交易內明確刪除該掛載的佈署紀錄，其他資產的紀錄不受影響。
func TestExecutorHostProvisionRemovedWithBinding(t *testing.T) {
	db := setupCredentialDB(t)
	f := newExecutorFixture(t, db)
	ctx := adminCtx()

	setGenerate := func(t *testing.T, assetID, expected uint) uint {
		t.Helper()
		got, err := f.exec.Set(ctx, assetID, &SetExecutorRequest{Source: ExecutorSourceGenerate, Username: "cx-exec",
			ExpectedAccountID: uptr(expected)})
		require.NoError(t, err)
		return got.AccountID
	}
	record := func(t *testing.T, accountID uint) {
		t.Helper()
		require.NoError(t, db.Create(&model.ExecutorHostProvision{
			AssetAccountID: accountID, Origin: model.ExecutorHostOriginCreated,
			Marker: "00112233445566778899aabbccddeeff", State: model.ExecutorHostStateDeployed,
		}).Error)
	}
	exists := func(t *testing.T, accountID uint) bool {
		t.Helper()
		var n int64
		require.NoError(t, db.Model(&model.ExecutorHostProvision{}).Where("asset_account_id = ?", accountID).Count(&n).Error)
		return n > 0
	}

	// 對照組：另一台資產的佈署紀錄在三條路徑之後都要還在
	other := f.host(t, "provision-other", model.ProtocolSSH)
	otherID := setGenerate(t, other.ID, 0)
	record(t, otherID)

	t.Run("clear", func(t *testing.T) {
		a := f.host(t, "provision-clear", model.ProtocolSSH)
		id := setGenerate(t, a.ID, 0)
		record(t, id)
		require.NoError(t, f.exec.Clear(ctx, a.ID, uptr(id)))
		assert.False(t, exists(t, id), "清除後佈署紀錄應一併刪除")
		assert.True(t, exists(t, otherID), "其他資產的佈署紀錄不受影響")
	})

	t.Run("replace", func(t *testing.T) {
		a := f.host(t, "provision-replace", model.ProtocolSSH)
		id := setGenerate(t, a.ID, 0)
		record(t, id)
		newID := setGenerate(t, a.ID, id)
		require.NotEqual(t, id, newID)
		assert.False(t, exists(t, id), "更換後舊掛載的佈署紀錄應一併刪除")
		assert.True(t, exists(t, otherID), "其他資產的佈署紀錄不受影響")
	})

	t.Run("delete_asset", func(t *testing.T) {
		a := f.host(t, "provision-delete", model.ProtocolSSH)
		id := setGenerate(t, a.ID, 0)
		record(t, id)
		f.assets.SetAuthorizationRevoker(&fakeAuthzRevoker{})
		require.NoError(t, f.assets.Delete(WithSystemCaller(context.Background()), a.ID))
		assert.False(t, exists(t, id), "整筆資產刪除後佈署紀錄應一併刪除")
		assert.True(t, exists(t, otherID), "其他資產的佈署紀錄不受影響")
	})
}
