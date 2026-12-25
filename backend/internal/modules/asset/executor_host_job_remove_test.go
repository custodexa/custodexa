package asset

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 移除要核對操作者確認過的台數：由平台建立的會連家目錄一起刪，接管的只收回平台加上的部分，兩種分開核對。

func (e *jobEnv) setOrigin(accountID uint, origin string) {
	e.t.Helper()
	require.NoError(e.t, e.db.Model(&model.ExecutorHostProvision{}).Where("asset_account_id = ?", accountID).Update("origin", origin).Error)
}

// failClears 清除平台設定一律失敗，直到呼叫回傳的函式。
func (e *jobEnv) failClears() (stop func()) {
	e.t.Helper()
	require.NoError(e.t, e.db.Callback().Delete().Before("gorm:delete").Register("down", func(tx *gorm.DB) { _ = tx.AddError(errors.New("down")) }))
	return func() { require.NoError(e.t, e.db.Callback().Delete().Remove("down")) }
}

func adoptedProvision() *model.ExecutorHostProvision {
	p := deployed("")
	p.Origin = model.ExecutorHostOriginAdopted
	return p
}

func assertField(t *testing.T, err error, field string) {
	t.Helper()
	var got *ExecutorHostJobFieldError
	if assert.ErrorAs(t, err, &got) {
		assert.Equal(t, field, got.Field)
	}
}

func assertRemoveCount(t *testing.T, err error, created, adopted int) {
	t.Helper()
	var got *ExecutorHostRemoveCountError
	if assert.ErrorAs(t, err, &got) {
		assert.Equal(t, ExecutorHostRemoveCountError{Created: created, Adopted: adopted}, *got)
	}
}

func TestExecutorHostRemoveConfirmed(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("rm", 4)
	first := e.executor(ids[0], deployed(""))
	e.executor(ids[1], deployed(""))
	e.executor(ids[2], adoptedProvision())
	send := func(c *ExecutorHostRemoveInput, ids ...uint) error {
		req := removeReq(ids...)
		req.ConfirmedRemove = c
		_, err := e.jobs.SubmitJob(adminCtx(), req)
		return err
	}

	pre, err := e.jobs.Precheck(adminCtx(), removeReq(ids...))
	require.NoError(t, err, "預檢可以不帶")
	require.NotEmpty(t, pre.Remove.Confirmation)
	value := pre.Remove.Confirmation
	assert.Equal(t, &ExecutorHostRemoveSummary{Created: 2, Adopted: 1, Confirmation: value}, pre.Remove, "略過的那一台不算")
	var names []string
	for _, i := range pre.Items {
		names = append(names, i.ExecutorUsername)
	}
	assert.Equal(t, []string{"cx-exec", "cx-exec", "cx-exec", ""}, names)

	before := e.tableCounts()
	one, minus := 1, -1
	values := []string{value}
	for _, c := range []*ExecutorHostRemoveInput{nil, {}, {Created: &one, Confirmations: values}, {Adopted: &one, Confirmations: values},
		{Created: &minus, Adopted: &one, Confirmations: values}, confirmRemove(2, 1), confirmRemove(2, 1, []string{}...)} {
		assertField(t, send(c, ids...), "confirmed_remove")
	}
	other := redeployReq(ids[0])
	other.ConfirmedRemove = confirmRemove(1, 0, value)
	_, err = e.jobs.SubmitJob(adminCtx(), other)
	assertField(t, err, "confirmed_remove")
	assertRemoveCount(t, send(confirmRemove(3, 0, value), ids...), 2, 1)

	// 確認之後其中一台改成接管的：總數沒有變，也要擋下
	e.setOrigin(first, model.ExecutorHostOriginAdopted)
	assertRemoveCount(t, send(confirmRemove(2, 1, value), ids...), 1, 2)
	assert.Equal(t, before, e.tableCounts(), "沒有建立工作")
	assert.Empty(t, e.dials())

	value = e.removalNow(ids...).Confirmation
	assertRemoveCount(t, send(confirmRemove(1, 2, value, value), ids...), 1, 2)
	require.NoError(t, send(confirmRemove(1, 2, value), ids...))
	e.drain()
	assert.Len(t, e.dials(), 3)
	// 都清除之後，用先前確認的數字再送：現在一台也不會執行
	assertRemoveCount(t, send(confirmRemove(1, 0, value), ids[0]), 0, 0)
}

// 重試同樣要重新確認：只算主機上會執行移除的，主機上已移除、只剩清除平台設定的不算。
func TestExecutorHostRemoveRetryConfirmed(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("rm-retry", 3)
	e.executor(ids[0], deployed(""))
	e.executor(ids[1], deployed(""))
	third := e.executor(ids[2], adoptedProvision())
	stop := e.failClears()
	out := e.submit(removeReq(ids...))
	_, err := e.jobs.step(false)
	require.NoError(t, err)
	stop()
	_, err = e.jobs.Cancel(adminCtx(), out.ID)
	require.NoError(t, err)

	got := map[string]ExecutorHostRetryGroup{}
	for _, g := range e.summary(out.ID).RetryGroups {
		got[g.ReasonCode] = g
	}
	values := []string{got[model.ExecutorHostCancelledByUser].Remove.Confirmation, got[model.ExecutorHostClearFailed].Remove.Confirmation}
	assert.NotContains(t, values, "")
	assert.Equal(t, &ExecutorHostRemoveSummary{Created: 1, Adopted: 1, Confirmation: values[0]}, got[model.ExecutorHostCancelledByUser].Remove)
	assert.Equal(t, &ExecutorHostRemoveSummary{Confirmation: values[1]}, got[model.ExecutorHostClearFailed].Remove, "主機上已移除")
	assert.Equal(t, 1, got[model.ExecutorHostClearFailed].ClearOnlyCount)

	retry := func(c *ExecutorHostRemoveInput) error {
		req := pickGroups(ExecutorHostRetryKey{ExecutorHostRetryNotStarted, model.ExecutorHostCancelledByUser}, ExecutorHostRetryKey{ExecutorHostRetryReady, model.ExecutorHostClearFailed})
		req.ConfirmedRemove = c
		_, err := e.jobs.Retry(adminCtx(), out.ID, req)
		return err
	}
	before := e.tableCounts()
	assertField(t, retry(nil), "confirmed_remove")
	assertRemoveCount(t, retry(confirmRemove(2, 1, values...)), 1, 1)
	e.setOrigin(third, model.ExecutorHostOriginCreated)
	assertRemoveCount(t, retry(confirmRemove(1, 1, values...)), 2, 0)
	assertRemoveCount(t, retry(confirmRemove(2, 0, values...)), 2, 0)
	for _, g := range e.summary(out.ID).RetryGroups {
		values[map[string]int{model.ExecutorHostCancelledByUser: 0, model.ExecutorHostClearFailed: 1}[g.ReasonCode]] = g.Remove.Confirmation
	}
	for _, c := range [][]string{values[:1], values[1:], {values[0], values[0]}, {values[0], values[1], values[1]}} {
		assertRemoveCount(t, retry(confirmRemove(2, 0, c...)), 2, 0)
	}
	assert.Equal(t, before, e.tableCounts())
	dialed := len(e.dials())
	slices.Reverse(values)
	require.NoError(t, retry(confirmRemove(2, 0, values...)), "次序不拘")
	e.drain()
	assert.Len(t, e.dials(), dialed+2, "只有兩台連主機")
	for _, id := range ids {
		exec, err := findExecutor(e.db, id)
		require.NoError(t, err)
		assert.Nil(t, exec)
	}

	// 其他動作的工作不收
	verify := e.submit(&ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: ids[:1], AccountName: "cx-exec",
		KeySource: model.ExecutorHostKeySourceGenerate, SourceMode: model.ExecutorHostSourceNone})
	_, err = e.jobs.Cancel(adminCtx(), verify.ID)
	require.NoError(t, err)
	req := pickGroups(ExecutorHostRetryKey{ExecutorHostRetryNotStarted, model.ExecutorHostCancelledByUser})
	req.ConfirmedRemove = confirmRemove(1, 0, values...)
	_, err = e.jobs.Retry(adminCtx(), verify.ID, req)
	assertField(t, err, "confirmed_remove")
	assert.Nil(t, e.summary(verify.ID).RetryGroups[0].Remove)
}

// 排隊期間佈署紀錄的來源變了：那一台停下、不連線，重試時以新的來源重新確認。
func TestExecutorHostRemoveOriginChangedWhileQueued(t *testing.T) {
	for _, from := range []string{model.ExecutorHostOriginCreated, model.ExecutorHostOriginAdopted} {
		t.Run(from, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			id := e.hosts("rm-queue", 1)[0]
			p, to := deployed(""), model.ExecutorHostOriginAdopted
			if p.Origin = from; from == to {
				to = model.ExecutorHostOriginCreated
			}
			account := e.executor(id, p)
			out := e.submit(removeReq(id))
			assert.Equal(t, from, e.itemsOf(out.ID)[id].ProvisionOrigin)
			e.setOrigin(account, to)
			e.drain()
			item := e.itemsOf(out.ID)[id]
			assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostProvisionOriginChanged}, []string{item.Status, item.ReasonCode})
			assert.Empty(t, e.dials(), "沒有連線")
			exec, err := findExecutor(e.db, id)
			require.NoError(t, err)
			require.NotNil(t, exec)
			assert.Equal(t, account, exec.ID)
			var audits []model.AuditLog
			require.NoError(t, e.db.Where("details LIKE ?", "%executor_host_done%").Find(&audits).Error)
			if assert.Len(t, audits, 1) {
				assert.Equal(t, model.StatusFailure, audits[0].Status)
				assert.True(t, strings.Contains(audits[0].Details, model.ExecutorHostProvisionOriginChanged))
			}
			second := e.retryAll(out.ID)[id]
			assert.Equal(t, []string{model.ExecutorHostItemSucceeded, to}, []string{second.Status, second.ProvisionOrigin}, second.ReasonCode)
		})
	}
}

// 送出時是「只剩清除平台設定」，執行時卻發現主機又動過：操作者沒有確認過要刪主機上的帳號，停下。
func TestExecutorHostRemoveClearOnlyDoesNotRemoveHost(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("rm-clear", 1)[0]
	e.executor(id, deployed(""))
	stop := e.failClears()
	out := e.submit(removeReq(id))
	e.drain()
	stop()
	req := &ExecutorHostRetryRequest{ConfirmedRemove: confirmRemove(0, 0, e.summary(out.ID).RetryGroups[0].Remove.Confirmation)}
	again, err := e.jobs.Retry(adminCtx(), out.ID, req)
	require.NoError(t, err)
	assert.Empty(t, e.itemsOf(again.ID)[id].ProvisionOrigin)
	assert.NotEmpty(t, e.itemsOf(again.ID)[id].ProvisionRef, "清除之前仍要核對是哪一個")
	// 先前那一次的主機步驟不再成立
	require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("job_id = ?", out.ID).UpdateColumn("step_results", "[]").Error)
	dialed := len(e.dials())
	e.drain()
	assert.Equal(t, model.ExecutorHostProvisionOriginChanged, e.itemsOf(again.ID)[id].ReasonCode)
	assert.Len(t, e.dials(), dialed)
}

// 以資產查項目：不受頁次影響；範圍外、不存在與不在這個工作裡的都是空清單。
func TestExecutorHostJobItemAssetFilter(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("one", 4)
	out := e.submit(provisionReq(ids[:3]...))
	e.drain()
	for _, id := range ids[:3] {
		rows, total := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{PageSize: 1, AssetID: id})
		assert.Equal(t, []uint{id}, itemNames(rows))
		assert.EqualValues(t, 1, total)
	}
	const limited = 2
	e.scope.limited[limited] = true
	e.scope.set(ids[2], true)
	for name, id := range map[string]uint{"範圍外": ids[2], "不在這個工作裡": ids[3], "不存在": 99999} {
		rows, total := e.read(userCtx(limited, "u-2"), out.ID, ExecutorHostItemQuery{AssetID: id})
		assert.NotNil(t, rows, name)
		assert.Empty(t, rows, name)
		assert.Zero(t, total, name)
	}
	rows, _ := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{AssetID: ids[0], Statuses: []string{model.ExecutorHostItemFailed}})
	assert.Empty(t, rows, "與其他條件一起套用")
}

// 最近一次主機動作帶回原工作對「不知道目前設定」的選擇，單台重試才沿用得到。
func TestExecutorHostLatestItemUnknownMode(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("unknown-mode", 2)
	for n, mode := range []string{model.ExecutorHostSourceApply, model.ExecutorHostSourceNone} {
		e.executor(ids[n], nil)
		req := redeployReq(ids[n])
		req.SourceMode, req.SourceUnknownMode = model.ExecutorHostSourceKeep, mode
		e.submit(req)
		got, err := e.jobs.AssetState(adminCtx(), ids[n])
		require.NoError(t, err)
		require.NotNil(t, got.LatestItem)
		assert.Equal(t, []string{model.ExecutorHostSourceKeep, mode}, []string{got.LatestItem.SourceMode, got.LatestItem.SourceUnknownMode})
	}
}
