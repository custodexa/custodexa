package asset_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
)

// 直接發起的測試登入受理之後要等同一個專用帳號的互斥。等候期間 token 失效、帳號停用或授權撤回，取得互斥之後
// 不取用憑證、不連線。token、角色與範圍都是真的判定，互斥也真的被別人佔住。

type loginCheckWait struct {
	*scopedJobs
	op    *tokenOperator
	id    uint
	check *asset.ExternalLoginCheck
}

func newLoginCheckWait(t *testing.T) *loginCheckWait {
	e := newScopedJobs(t)
	w := &loginCheckWait{scopedJobs: e, op: e.tokenOperator("chk-op", hostJobPerms...), id: e.target("chk", "sw-a")}
	w.submit(w.op.ctx(), provisionFor(w.id))
	w.drain()
	require.EqualValues(t, 1, w.executors(w.id))
	w.check = asset.NewLoginCheckForExternalTest(t, w.db, w.id)
	w.check.UseInitiatorRecheck(identity.NewAPITokenRechecker(authz.RestoreGeneration), w.scope)
	return w
}

func (w *loginCheckWait) human() asset.InventoryActor {
	return asset.InventoryActor{UserID: w.op.user, Username: "chk-op"}
}

// run 佔住互斥、送出測試登入，在它受理並開始等候之後執行 change，再放開互斥。
func (w *loginCheckWait) run(actor asset.InventoryActor, change func()) (*asset.ExecutorLoginCheckResult, error) {
	w.t.Helper()
	var account model.AssetAccount
	require.NoError(w.t, w.db.Where("asset_id = ? AND purpose = ?", w.id, model.AccountPurposeExecutor).First(&account).Error)
	unlock, err := asset.LockAccountForExternalTest(w.t.Context(), account.ID)
	require.NoError(w.t, err)
	accepted, done := make(chan struct{}), make(chan error, 1)
	w.check.Accepted(func() { close(accepted) })
	var res *asset.ExecutorLoginCheckResult
	go func() {
		var err error
		res, err = w.check.Run(context.Background(), w.id, actor)
		done <- err
	}()
	<-accepted
	time.Sleep(200 * time.Millisecond) // 已在等互斥：取鎖之前才看的判定，這時已經看過
	select {
	case err := <-done:
		w.t.Fatalf("互斥還沒放開就結束了: %v", err)
	default:
	}
	assert.Zero(w.t, w.check.Resolved())
	if change != nil {
		change()
	}
	unlock()
	return res, <-done
}

// ends 結束稽核的結果，並核對每一筆開始都有對應的結束。
func (w *loginCheckWait) ends() (out []string) {
	w.t.Helper()
	var starts int64
	require.NoError(w.t, w.db.Model(&model.AuditLog{}).Where("action = ?", model.ActionExecutorLoginCheck).Count(&starts).Error)
	var rows []model.AuditLog
	require.NoError(w.t, w.db.Where("action = ?", model.ActionExecutorLoginCheckDone).Order("id").Find(&rows).Error)
	require.EqualValues(w.t, starts, len(rows))
	for _, r := range rows {
		var d struct {
			Result string `json:"result"`
		}
		require.NoError(w.t, json.Unmarshal([]byte(r.Details), &d))
		out = append(out, d.Result)
	}
	return out
}

func (w *loginCheckWait) assertNotConnected() {
	w.t.Helper()
	assert.Zero(w.t, w.check.Logins(), "登入次數")
	assert.Zero(w.t, w.check.Connections(), "連線次數")
	assert.Zero(w.t, w.check.Resolved(), "憑證取用次數")
	var results int64
	require.NoError(w.t, w.db.Model(&model.ExecutorLoginCheck{}).Where("asset_id = ?", w.id).Count(&results).Error)
	assert.Zero(w.t, results, "沒有連線就不更新最近一次結果")
}

func moveOut(w *loginCheckWait) {
	require.NoError(w.t, w.db.Model(&model.AssetNode{}).Where("asset_id = ?", w.id).Update("node_id", w.nodes["sw-b"]).Error)
}

func TestLoginCheckTokenRecheckedAfterLock(t *testing.T) {
	for _, tc := range []struct {
		name, end string
		change    func(*loginCheckWait)
		// invalid 為真時錯誤是「token 已不能再使用」，否則是範圍判定的拒絕
		invalid bool
	}{
		{"撤銷 token", model.ExecutorHostTokenRevoked, func(w *loginCheckWait) { w.op.setToken("revoked_at", time.Now()) }, true},
		{"token 到期", model.ExecutorHostTokenExpired, func(w *loginCheckWait) { w.op.setToken("expires_at", time.Now().Add(-time.Second)) }, true},
		{"token 的列已刪除", model.ExecutorHostTokenRevoked, func(w *loginCheckWait) {
			require.NoError(w.t, w.db.Unscoped().Delete(&model.APIToken{}, w.op.token).Error)
		}, true},
		{"停用所屬帳號", model.ExecutorHostTokenOwnerDisabled, func(w *loginCheckWait) { w.op.setUser("active", false) }, true},
		// 所屬帳號經另一個全域角色仍有同樣的能力，所以拒絕只會來自 token 自己的授權
		{"授權角色失去專用帳號管理", model.ExecutorHostTokenScopeLost, func(w *loginCheckWait) {
			w.op.drop(w.op.granted, authz.PermAssetExecutorManage)
		}, false},
		{"所屬帳號不再有授權角色", model.ExecutorHostTokenScopeLost, func(w *loginCheckWait) {
			require.NoError(w.t, w.db.Where("user_id = ? AND role_id = ?", w.op.user, w.op.granted).Delete(&model.UserRole{}).Error)
		}, false},
		{"資產移出 token 的範圍", model.ExecutorHostTokenScopeLost, moveOut, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newLoginCheckWait(t)
			res, err := w.run(w.op.scanActor(), func() { tc.change(w) })
			require.Error(t, err)
			assert.Nil(t, res)
			assert.Equal(t, tc.invalid, errors.Is(err, asset.ErrExecutorCheckAPITokenInvalid), err)
			assert.NotErrorIs(t, err, asset.ErrExecutorCheckInternal)
			w.assertNotConnected()
			assert.Equal(t, []string{tc.end}, w.ends())
		})
	}
	t.Run("沒有變更時照常登入", func(t *testing.T) {
		w := newLoginCheckWait(t)
		res, err := w.run(w.op.scanActor(), nil)
		require.NoError(t, err)
		assert.True(t, res.Success, res.Code)
		assert.Equal(t, []int{1, 1}, []int{w.check.Logins(), w.check.Resolved()})
		assert.Equal(t, []string{""}, w.ends())
	})
	t.Run("讀不到 token 時不連線", func(t *testing.T) {
		w := newLoginCheckWait(t)
		_, err := w.run(w.op.scanActor(), func() { require.NoError(t, w.db.Migrator().RenameTable("api_tokens", "api_tokens_gone")) })
		assert.ErrorIs(t, err, asset.ErrExecutorCheckInternal)
		w.assertNotConnected()
		assert.Equal(t, []string{model.ExecutorCheckEndInterrupted}, w.ends())
	})
}

// 由人發起的以帳號當下的授權做同一個判定；另一個角色仍涵蓋時照常登入。
func TestLoginCheckHumanRecheckedAfterLock(t *testing.T) {
	for name, change := range map[string]func(*loginCheckWait){
		"停用帳號": func(w *loginCheckWait) { w.op.setUser("active", false) },
		"兩個角色都失去專用帳號管理": func(w *loginCheckWait) {
			w.op.drop(w.op.granted, authz.PermAssetExecutorManage)
			w.op.drop(w.op.other, authz.PermAssetExecutorManage)
		},
		"只剩的節點角色不再涵蓋資產": func(w *loginCheckWait) {
			w.op.drop(w.op.other, authz.PermAssetExecutorManage)
			moveOut(w)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newLoginCheckWait(t)
			_, err := w.run(w.human(), func() { change(w) })
			require.Error(t, err)
			assert.NotErrorIs(t, err, asset.ErrExecutorCheckInternal)
			assert.NotErrorIs(t, err, asset.ErrExecutorCheckAPITokenInvalid)
			w.assertNotConnected()
			assert.Equal(t, []string{model.ExecutorHostAuthorizationRevoked}, w.ends())
		})
	}
	t.Run("另一個角色仍涵蓋", func(t *testing.T) {
		w := newLoginCheckWait(t)
		res, err := w.run(w.human(), func() { w.op.drop(w.op.granted, authz.PermAssetExecutorManage) })
		require.NoError(t, err)
		assert.True(t, res.Success, res.Code)
		assert.Equal(t, 1, w.check.Logins())
	})
}

// 主機動作的工作在每一台開始之前已重驗，開始之後照既定步驟做完，這裡不再判定。
func TestLoginCheckForJobNotRechecked(t *testing.T) {
	w := newLoginCheckWait(t)
	w.op.setToken("revoked_at", time.Now())
	res, err := w.check.RunForJob(t.Context(), w.id, w.op.scanActor(), 1)
	require.NoError(t, err)
	assert.True(t, res.Success, res.Code)
	assert.Equal(t, 1, w.check.Logins())
}

type brokenScope struct{}

func (brokenScope) AuthorizeExecutorManage(context.Context, *gorm.DB, uint) error {
	return errors.New("連不到資料庫")
}

// 沒有注入判定、或判定讀取失敗：不取用憑證、不連線，不當成有權，也不說成撤回。
func TestLoginCheckRecheckUnavailable(t *testing.T) {
	tokens := identity.NewAPITokenRechecker(authz.RestoreGeneration)
	for name, tc := range map[string]struct {
		tokens asset.APITokenRecheckPort
		scope  func(*loginCheckWait) asset.ExecutorScopePort
		human  bool
	}{
		"人，沒有範圍判定":          {tokens, func(*loginCheckWait) asset.ExecutorScopePort { return nil }, true},
		"token，沒有範圍判定":      {tokens, func(*loginCheckWait) asset.ExecutorScopePort { return nil }, false},
		"token，沒有 token 重驗": {nil, func(w *loginCheckWait) asset.ExecutorScopePort { return w.scope }, false},
		"範圍讀取失敗":            {tokens, func(*loginCheckWait) asset.ExecutorScopePort { return brokenScope{} }, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newLoginCheckWait(t)
			w.check.UseInitiatorRecheck(tc.tokens, tc.scope(w))
			actor := w.op.scanActor()
			if tc.human {
				actor = w.human()
			}
			_, err := w.check.Run(t.Context(), w.id, actor)
			assert.ErrorIs(t, err, asset.ErrExecutorCheckInternal)
			w.assertNotConnected()
			assert.Equal(t, []string{model.ExecutorCheckEndInterrupted}, w.ends())
		})
	}
}
