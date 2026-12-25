package asset

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 移除的確認綁定佈署紀錄：台數相同而對象換過，同樣要重新確認。

// rebuild 同一台清除之後再由平台建立一次：專用帳號、鑰匙與標記都是新的，名稱與來源相同。
func (e *jobEnv) rebuild(assetID uint, mark string) uint {
	e.t.Helper()
	require.NoError(e.t, e.exec.Clear(adminCtx(), assetID, nil))
	id := e.executor(assetID, deployed(""))
	e.provision(id, "marker", strings.Repeat(mark, 16))
	return id
}

func (e *jobEnv) provision(accountID uint, column, value string) {
	e.t.Helper()
	res := e.db.Model(&model.ExecutorHostProvision{}).Where("asset_account_id = ?", accountID).Update(column, value)
	require.NoError(e.t, res.Error)
	require.EqualValues(e.t, 1, res.RowsAffected)
}

func TestExecutorHostRemoveConfirmationBindsRecord(t *testing.T) {
	setup := func(t *testing.T) (*jobEnv, []uint, []uint, func(ExecutorHostRemoveSummary) error) {
		e := newJobEnv(t, setupCredentialDB(t))
		ids := e.hosts("bind", 2)
		accounts := []uint{e.executor(ids[0], deployed("")), e.executor(ids[1], adoptedProvision())}
		return e, ids, accounts, func(seen ExecutorHostRemoveSummary) error {
			req := removeReq(ids...)
			req.ConfirmedRemove = confirmRemove(seen.Created, seen.Adopted, seen.Confirmation)
			_, err := e.jobs.SubmitJob(adminCtx(), req)
			return err
		}
	}
	for name, change := range map[string]func(e *jobEnv, ids, accounts []uint){
		"同一台移除後又建立": func(e *jobEnv, ids, _ []uint) { e.rebuild(ids[0], "cd") },
		"兩台的來源互換": func(e *jobEnv, _, accounts []uint) {
			e.setOrigin(accounts[0], model.ExecutorHostOriginAdopted)
			e.setOrigin(accounts[1], model.ExecutorHostOriginCreated)
		},
		"專用帳號改名": func(e *jobEnv, _, accounts []uint) {
			e.rename(e.t, accounts[1], "someone")
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, ids, accounts, send := setup(t)
			seen := e.removalNow(ids...)
			change(e, ids, accounts)
			before := e.tableCounts()
			assertRemoveCount(t, send(seen), 1, 1)
			assert.Equal(t, before, e.tableCounts(), "沒有建立工作")
			assert.Empty(t, e.dials())
			now := e.removalNow(ids...)
			assert.NotEqual(t, seen.Confirmation, now.Confirmation)
			require.NoError(t, send(now))
		})
	}
	t.Run("輪替更新公鑰、選取的次序不影響", func(t *testing.T) {
		e, ids, accounts, send := setup(t)
		seen := e.removalNow(ids...)
		for _, id := range accounts {
			e.provision(id, "deployed_public_key", "ssh-ed25519 "+strings.Repeat("A", 68))
			require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("id = ?", id).Update("effective_version_id", nil).Error)
		}
		assert.Equal(t, seen, e.removalNow(ids[1], ids[0]))
		require.NoError(t, send(seen))
	})
	t.Run("不帶出標記", func(t *testing.T) {
		e, ids, _, _ := setup(t)
		pre, err := e.jobs.Precheck(adminCtx(), removeReq(ids...))
		require.NoError(t, err)
		raw, err := json.Marshal(pre)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), strings.Repeat("ab", 16))
	})
}

// 重試分組：對象換過而台數不變要擋下；這次會被略過的那幾台不會讓整組一直無法重試。
func TestExecutorHostRemoveRetryBindsRecord(t *testing.T) {
	setup := func(t *testing.T) (*jobEnv, []uint, uint, func() ExecutorHostRemoveSummary, func(ExecutorHostRemoveSummary) (*ExecutorHostRetrySubmission, error)) {
		e := newJobEnv(t, setupCredentialDB(t))
		ids := e.hosts("bind-retry", 2)
		for _, id := range ids {
			e.executor(id, deployed(""))
		}
		out := e.submit(removeReq(ids...))
		_, err := e.jobs.Cancel(adminCtx(), out.ID)
		require.NoError(t, err)
		return e, ids, out.ID, func() ExecutorHostRemoveSummary { return *e.summary(out.ID).RetryGroups[0].Remove },
			func(seen ExecutorHostRemoveSummary) (*ExecutorHostRetrySubmission, error) {
				req := pickGroups(ExecutorHostRetryKey{ExecutorHostRetryNotStarted, model.ExecutorHostCancelledByUser})
				req.ConfirmedRemove = confirmRemove(seen.Created, seen.Adopted, seen.Confirmation)
				return e.jobs.Retry(adminCtx(), out.ID, req)
			}
	}
	t.Run("同一台移除後又建立", func(t *testing.T) {
		e, ids, _, now, retry := setup(t)
		seen := now()
		e.rebuild(ids[1], "cd")
		_, err := retry(seen)
		assertRemoveCount(t, err, 2, 0)
		_, err = retry(now())
		require.NoError(t, err)
		e.drain()
		assert.ElementsMatch(t, ids, e.dials())
	})
	t.Run("其中一台會被略過", func(t *testing.T) {
		e, ids, _, now, retry := setup(t)
		login := e.loginOf(ids[0])
		require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("id = ?", login.ID).Update("is_default", false).Error)
		assert.Equal(t, 2, now().Created)
		out, err := retry(now())
		require.NoError(t, err)
		e.drain()
		assert.Equal(t, []uint{ids[1]}, e.dials())
		skipped := e.itemsOf(out.ID)[ids[0]]
		assert.Equal(t, []string{model.ExecutorHostItemSkipped, model.ExecutorHostSkipNoLoginAccount, ""}, []string{skipped.Status, skipped.ReasonCode, skipped.ProvisionRef})
	})
}

// 排隊期間佈署紀錄換過或帳號改名：那一台停下、不連線；只更新公鑰的照做。
func TestExecutorHostRemoveRecordReplacedWhileQueued(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(e *jobEnv, assetID, account uint)
		stops  bool
	}{
		"換成另一份紀錄": {func(e *jobEnv, _, account uint) { e.provision(account, "marker", strings.Repeat("cd", 16)) }, true},
		"清除後又建立":  {func(e *jobEnv, assetID, _ uint) { e.rebuild(assetID, "cd") }, true},
		"專用帳號改名": {func(e *jobEnv, _, account uint) {
			e.rename(e.t, account, "someone")
		}, true},
		"輪替更新公鑰": {func(e *jobEnv, _, account uint) {
			e.provision(account, "deployed_public_key", "ssh-ed25519 "+strings.Repeat("A", 68))
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			id := e.hosts("bind-queue", 1)[0]
			account := e.executor(id, deployed(""))
			out := e.submit(removeReq(id))
			tc.change(e, id, account)
			e.drain()
			item := e.itemsOf(out.ID)[id]
			if !tc.stops {
				assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
				return
			}
			assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostProvisionOriginChanged}, []string{item.Status, item.ReasonCode})
			assert.Empty(t, e.dials(), "沒有連線")
			exec, err := findExecutor(e.db, id)
			require.NoError(t, err)
			assert.NotNil(t, exec, "平台上的設定不動")
			assert.Equal(t, model.ExecutorHostItemSucceeded, e.retryAll(out.ID)[id].Status)
		})
	}
}

// 逐台結果帶主機實際回報的來源，不是送出時的紀錄；沒有回報時是空字串。只剩清除平台設定的重試沿用先前那一次的。
func TestExecutorHostItemReportsHostOrigin(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("reported", 4)
	reported := map[uint]string{ids[0]: model.ExecutorHostOriginCreated, ids[1]: model.ExecutorHostOriginAdopted, ids[2]: ""}
	for _, id := range ids {
		e.executor(id, adoptedProvision())
	}
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		if id == ids[3] {
			return hostFailure(model.ExecutorHostConnectionFailed)
		}
		return hostOK(reported[id], 1005)
	}
	origins := func(jobID uint) map[uint]string {
		rows, _ := e.read(adminCtx(), jobID, ExecutorHostItemQuery{})
		out := map[uint]string{}
		for _, r := range rows {
			out[r.Asset.ID] = r.HostOrigin
		}
		return out
	}
	stop := e.failClears()
	out := e.submit(removeReq(ids...))
	e.drain()
	stop()
	want := map[uint]string{ids[0]: "created", ids[1]: "adopted", ids[2]: "", ids[3]: ""}
	assert.Equal(t, want, origins(out.ID))

	again, err := e.jobs.Retry(adminCtx(), out.ID, func() *ExecutorHostRetryRequest {
		groups := e.summary(out.ID).RetryGroups
		g := groups[slices.IndexFunc(groups, func(g ExecutorHostRetryGroup) bool { return g.ReasonCode == model.ExecutorHostClearFailed })]
		req := pickGroups(ExecutorHostRetryKey{g.Category, g.ReasonCode})
		req.ConfirmedRemove = confirmRemove(0, 0, g.Remove.Confirmation)
		return req
	}())
	require.NoError(t, err)
	dialed := len(e.dials())
	e.drain()
	assert.Len(t, e.dials(), dialed)
	delete(want, ids[3])
	assert.Equal(t, want, origins(again.ID), fmt.Sprint(countReasons(e.itemsOf(again.ID))))
}
