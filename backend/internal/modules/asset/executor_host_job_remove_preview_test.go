package asset

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 移除時畫面上的預覽、送出時的確認與實際連線的主機要是同一批。

// 同一份確認送兩次只執行一次：第一次還在排隊時、做完之後再送，都要重新確認，不留下新的工作。
func TestExecutorHostRemoveConfirmedTwiceRunsOnce(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("twice", 1)[0]
	e.executor(id, deployed(""))
	seen := e.removalNow(id)
	require.Equal(t, 1, seen.Created)
	send := func() (*ExecutorHostSubmission, error) {
		req := removeReq(id)
		req.ConfirmedRemove = confirmRemove(seen.Created, seen.Adopted, seen.Confirmation)
		return e.jobs.SubmitJob(adminCtx(), req)
	}
	first, err := send()
	require.NoError(t, err)
	_, err = send()
	assertRemoveCount(t, err, 0, 0)
	assert.EqualValues(t, 1, e.jobCount())

	e.drain()
	assert.Equal(t, []uint{id}, e.dials())
	assert.Equal(t, model.ExecutorHostItemSucceeded, e.itemsOf(first.ID)[id].Status)
	_, err = send()
	assertRemoveCount(t, err, 0, 0)
	assert.EqualValues(t, 1, e.jobCount())
	assert.Len(t, e.dials(), 1)
}

// 重試分組與預覽相符：同一類別有兩種原因時，各組的台數與確認值要分開；照畫面送出會被接受，少一組或
// 值對不上都不行，而且真正連線的主機就是預覽列為要移除的那些。
func TestExecutorHostRetryGroupsMatchPreview(t *testing.T) {
	const failed, clearOnly, cleared, renamed, replaced, noLogin = "主機失敗", "只剩清除", "已清除", "改名", "更換", "沒有登入帳號"
	kinds := []string{failed, clearOnly, cleared, renamed, replaced, noLogin}
	reasons := []string{model.ExecutorHostConnectionFailed, model.ExecutorHostRuleFileConflict}
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("parity", len(kinds)*len(reasons))
	kindOf, reasonOf, accounts := map[uint]string{}, map[uint]string{}, map[uint]uint{}
	for n, id := range ids {
		p := deployed("")
		if n%4 == 1 {
			p = adoptedProvision()
		}
		kindOf[id], reasonOf[id], accounts[id] = kinds[n%len(kinds)], reasons[n/len(kinds)], e.executor(id, p)
	}
	stop := e.failClears()
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		if kindOf[id] == clearOnly {
			return hostOK(model.ExecutorHostOriginCreated, 1005)
		}
		return hostFailure(reasonOf[id])
	}
	out := e.submit(removeReq(ids...))
	e.drain()
	stop()
	for id, account := range accounts {
		switch kindOf[id] {
		case cleared:
			require.NoError(t, e.exec.Clear(adminCtx(), id, &account))
		case renamed:
			e.rename(t, account, "cx-next")
		case replaced:
			e.replace(t, id, account, "cx-next")
		case noLogin:
			require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("id = ?", e.loginOf(id).ID).Update("is_default", false).Error)
		}
	}

	var keys []ExecutorHostRetryKey
	var values []string
	created, adopted, removes := 0, 0, map[string]int{}
	for _, g := range e.summary(out.ID).RetryGroups {
		require.NotNil(t, g.Remove)
		require.NotContains(t, removes, g.ReasonCode, "一種原因一組")
		keys, values = append(keys, ExecutorHostRetryKey{g.Category, g.ReasonCode}), append(values, g.Remove.Confirmation)
		created, adopted = created+g.Remove.Created, adopted+g.Remove.Adopted
		removes[g.ReasonCode] = g.Remove.Created + g.Remove.Adopted
	}
	// 主機失敗、改名、沒有登入帳號的三台都還有佈署紀錄；其餘在主機上沒有要移除的
	require.Equal(t, map[string]int{reasons[0]: 3, reasons[1]: 3, model.ExecutorHostClearFailed: 0}, removes)

	send := func(values ...string) (*ExecutorHostRetrySubmission, error) {
		req := pickGroups(keys...)
		req.ConfirmedRemove = confirmRemove(created, adopted, values...)
		return e.jobs.Retry(adminCtx(), out.ID, req)
	}
	before, dialed := e.jobCount(), len(e.dials())
	for n := range values {
		_, err := send(slices.Delete(slices.Clone(values), n, n+1)...)
		assertRemoveCount(t, err, created, adopted)
		repeated := slices.Clone(values)
		repeated[n] = values[(n+1)%len(values)]
		_, err = send(repeated...)
		assertRemoveCount(t, err, created, adopted)
	}
	assert.Equal(t, before, e.jobCount(), "被拒的都沒有留下工作")

	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	again, err := send(values...)
	require.NoError(t, err, "沒有變動，照畫面送出不能被拒")
	e.drain()
	// 連線的只有預覽列出、而且這次能登入的
	want := map[string]struct {
		result string
		dial   bool
	}{
		failed:    {model.ExecutorHostItemSucceeded, true},
		renamed:   {model.ExecutorHostItemSucceeded, true},
		clearOnly: {model.ExecutorHostItemSucceeded, false},
		cleared:   {model.ExecutorHostItemSkipped + ":" + model.ExecutorHostSkipNoExecutor, false},
		replaced:  {model.ExecutorHostItemSkipped + ":" + model.ExecutorHostSkipNoProvisionRecord, false},
		noLogin:   {model.ExecutorHostItemSkipped + ":" + model.ExecutorHostSkipNoLoginAccount, false},
	}
	var expected []uint
	results := e.itemsOf(again.ID)
	for _, id := range ids {
		w, item := want[kindOf[id]], results[id]
		assert.Equal(t, w.result, strings.TrimSuffix(item.Status+":"+item.ReasonCode, ":"), "%s %s", kindOf[id], reasonOf[id])
		if w.dial {
			expected = append(expected, id)
		}
	}
	assert.ElementsMatch(t, expected, e.dials()[dialed:])
}
