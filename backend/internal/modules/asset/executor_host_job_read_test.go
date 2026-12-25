package asset

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 工作的讀取與資產上的佈署摘要：讀得到誰的、範圍外的只給台數、看不到的憑證不洩漏，以及主機訊息的保存期限。

type sharedVisible struct{ ids map[uint]bool }

func (v sharedVisible) SharedCredentialVisible(_ context.Context, id uint) (bool, error) {
	return v.ids[id], nil
}

func itemNames(rows []ExecutorHostItemView) []uint {
	out := make([]uint, len(rows))
	for i := range rows {
		out[i] = rows[i].Asset.ID
	}
	return out
}

func (e *jobEnv) read(ctx context.Context, jobID uint, q ExecutorHostItemQuery) ([]ExecutorHostItemView, int64) {
	e.t.Helper()
	if q.Page == 0 {
		q.Page, q.PageSize = 1, 100
	}
	rows, total, err := e.jobs.Items(ctx, jobID, q)
	require.NoError(e.t, err)
	return rows, total
}

func outOfScope(r ExecutorHostJobRow) int {
	n, _ := r.OutOfScopeAssetCount.DisclosedCount()
	return n
}

// 全域持有者看得到全部；只管理部分資產的人看得到有交集的工作，範圍外的只有台數，其他數字不含它們；
// 沒有交集的與不存在相同；自己發起的一直看得到。
func TestExecutorHostJobReadScope(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("read", 4)
	const limited = 2
	e.scope.limited[limited] = true
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		switch id {
		case ids[1]:
			return hostRunResult{Reason: model.ExecutorHostHostKeyMismatch, Diagnostic: "inside"}
		case ids[2], ids[3]:
			r := hostEnded("write", model.ExecutorHostRuleWriteFailed)
			r.Diagnostic, r.Flags = "outside", []string{model.ExecutorHostFlagRuleRestoreFailed}
			return r
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	mixed, own := e.submit(provisionReq(ids[:3]...)), e.submit(provisionReq(ids[3]))
	e.drain()
	mine, err := e.jobs.SubmitJob(userCtx(limited, "u-2"), redeployReq(ids[2]))
	require.NoError(t, err)
	e.drain()
	e.scope.set(ids[2], true)
	e.scope.set(ids[3], true)

	all, total, err := e.jobs.List(adminCtx(), 1, 20)
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)
	assert.Equal(t, []uint{mine.ID, own.ID, mixed.ID}, []uint{all[0].ID, all[1].ID, all[2].ID}, "新的在前")
	assert.Equal(t, ids[3], all[1].SingleAsset.ID)
	assert.Equal(t, ExecutorHostItemCounts{Succeeded: 1, Failed: 2}, all[2].Counts)
	paged, total, err := e.jobs.List(adminCtx(), 2, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)
	assert.Equal(t, []uint{mixed.ID}, []uint{paged[0].ID})

	ctx := userCtx(limited, "u-2")
	rows, total, err := e.jobs.List(ctx, 1, 20)
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	require.Len(t, rows, 2)
	assert.Equal(t, []any{mine.ID, 0, 1, (*ExecutorHostAssetRef)(nil), ExecutorHostItemCounts{}}, []any{rows[0].ID, rows[0].ItemCount, outOfScope(rows[0]), rows[0].SingleAsset, rows[0].Counts})
	assert.Equal(t, []any{mixed.ID, 2, 1, ExecutorHostItemCounts{Succeeded: 1, Failed: 1}}, []any{rows[1].ID, rows[1].ItemCount, outOfScope(rows[1]), rows[1].Counts})

	for _, id := range []uint{own.ID, 9999} {
		_, err = e.jobs.Get(ctx, id)
		assert.ErrorIs(t, err, ErrExecutorHostJobNotFound)
		_, _, err = e.jobs.Items(ctx, id, ExecutorHostItemQuery{Page: 1, PageSize: 50})
		assert.ErrorIs(t, err, ErrExecutorHostJobNotFound)
	}
	sum, err := e.jobs.Get(ctx, mixed.ID)
	require.NoError(t, err)
	assert.Equal(t, []ExecutorHostReasonCount{{model.ExecutorHostItemFailed, model.ExecutorHostHostKeyMismatch, 1}}, sum.Reasons)
	require.Len(t, sum.RetryGroups, 1)
	assert.Equal(t, 1, sum.RetryGroups[0].Count)
	assert.Zero(t, sum.Notices.RuleRestoreFailed.Count)
	assert.Zero(t, sum.Notices.NotReady.Count)
	assert.False(t, sum.CanRetry, "看得到但不能動別人的工作")
	items, n := e.read(ctx, mixed.ID, ExecutorHostItemQuery{})
	assert.EqualValues(t, 2, n)
	assert.Equal(t, []uint{ids[1], ids[0]}, itemNames(items))
	assert.Equal(t, "inside", items[0].Diagnostic)
	raw, err := json.Marshal([]any{rows, sum, items})
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "outside")
	assert.NotContains(t, string(raw), "read-2", "範圍外的名稱不出現")

	sum = e.summary(mixed.ID)
	assert.Equal(t, []int{3, 0, 1, 1}, []int{sum.ItemCount, outOfScope(sum.ExecutorHostJobRow), sum.Notices.RuleRestoreFailed.Count, sum.Notices.NotReady.Count})
	assert.Equal(t, ids[2], sum.Notices.RuleRestoreFailed.Assets[0].ID)
	assert.True(t, sum.CanRetry)

	_, err = e.jobs.Get(context.Background(), mixed.ID)
	assert.Error(t, err, "沒有主體")
}

// 共用鑰匙的識別、名稱與確認過的總台數，看不到這一筆的人讀不到，但知道用的是共用的。
func TestExecutorHostJobReadSharedCredential(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("shared", 1)[0]
	cred := e.sharedKey("fleet-key", "svc-x")
	visible := sharedVisible{map[uint]bool{}}
	e.exec.credVisibility = visible
	req := provisionReq(id)
	req.AccountName, req.KeySource, req.SharedCredentialID, req.ConfirmedTotal = "", model.ExecutorHostKeySourceShared, &cred, iptr(1)
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
	}
	out := e.submit(req)
	e.drain()
	e.scope.limited[2] = true
	sum, err := e.jobs.Get(userCtx(2, "u-2"), out.ID)
	require.NoError(t, err)
	assert.Equal(t, []any{(*ExecutorHostCredentialRef)(nil), true, (*int)(nil), ""}, []any{sum.SharedCredential, sum.SharedCredentialHidden, sum.ConfirmedTotal, sum.AccountName})
	raw, err := json.Marshal(sum)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "fleet-key")
	assert.NotContains(t, string(raw), "svc-x")
	items, _ := e.read(userCtx(2, "u-2"), out.ID, ExecutorHostItemQuery{})
	assert.Equal(t, "svc-x", items[0].ExecutorUsername, "這台掛過的專用帳號名，管理這台的人本來就讀得到")

	visible.ids[cred] = true
	sum = e.summary(out.ID)
	assert.Equal(t, []any{ExecutorHostCredentialRef{cred, "fleet-key"}, false, 1, "svc-x"}, []any{*sum.SharedCredential, sum.SharedCredentialHidden, *sum.ConfirmedTotal, sum.AccountName})
	e.auth.denyFor(1, CredCapView)
	assert.True(t, e.summary(out.ID).SharedCredentialHidden, "沒有憑證檢視能力也看不到")
}

// 主機訊息滿 30 天就不給，並由工作者清空；已清除的與當時就沒有訊息的分得出來。
func TestExecutorHostJobDiagnosticRetention(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("diag", 3)
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		r := hostEnded("check", model.ExecutorHostSudoersInvalid)
		if id != ids[2] {
			r.Diagnostic = "syntax error"
		}
		return r
	}
	out := e.submit(provisionReq(ids...))
	e.drain()
	age := func(id uint, d time.Duration) {
		require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("asset_id = ?", id).UpdateColumn("ended_at", time.Now().Add(-d)).Error)
	}
	age(ids[0], 30*24*time.Hour+time.Minute)
	age(ids[1], 30*24*time.Hour-time.Hour)
	age(ids[2], 60*24*time.Hour)
	check := func() {
		rows, _ := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{})
		got := map[uint][2]any{}
		for _, r := range rows {
			got[r.Asset.ID] = [2]any{r.Diagnostic, r.DiagnosticExpired}
		}
		assert.Equal(t, map[uint][2]any{ids[0]: {"", true}, ids[1]: {"syntax error", false}, ids[2]: {"", false}}, got)
	}
	check()
	assert.Equal(t, "syntax error", e.itemsOf(out.ID)[ids[0]].Diagnostic, "還沒清")
	e.start()
	require.Eventually(t, func() bool { return e.itemsOf(out.ID)[ids[0]].Diagnostic == "" }, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, "syntax error", e.itemsOf(out.ID)[ids[1]].Diagnostic)
	check()
}

// 項目的排序、篩選與分頁；進行中的工作不套用重試類別。
func TestExecutorHostJobItemQuery(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("query", 7)
	e.submit(provisionReq(ids[6]))
	c, err := e.jobs.claim(false)
	require.NoError(t, err)
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		switch id {
		case ids[1]:
			return hostRunResult{Reason: model.ExecutorHostHostKeyMismatch}
		case ids[2]:
			return hostLost("write", model.ExecutorHostTimeout)
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	out := e.submit(provisionReq(ids...))
	for range 4 {
		_, err := e.jobs.step(false)
		require.NoError(t, err)
	}
	running, err := e.jobs.claim(false)
	require.NoError(t, err)
	require.Equal(t, out.ID, running.jobID)
	base := time.Now()
	for n, id := range ids[:4] {
		require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("asset_id = ?", id).UpdateColumn("ended_at", base.Add(time.Duration(n)*time.Second)).Error)
	}
	require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("job_id = ? AND asset_id = ?", out.ID, ids[1]).UpdateColumn("status", model.ExecutorHostItemInterrupted).Error)

	list := func(q ExecutorHostItemQuery) []uint { rows, _ := e.read(adminCtx(), out.ID, q); return itemNames(rows) }
	assert.Equal(t, []uint{ids[4], ids[2], ids[1], ids[3], ids[0], ids[5], ids[6]}, list(ExecutorHostItemQuery{}), "執行中、失敗與中斷、成功、排隊中、略過")
	assert.Equal(t, []uint{ids[2], ids[1], ids[6]}, list(ExecutorHostItemQuery{Statuses: []string{model.ExecutorHostItemInterrupted, model.ExecutorHostItemSkipped}}))
	assert.Equal(t, []uint{ids[2]}, list(ExecutorHostItemQuery{ReasonCode: model.ExecutorHostTimeout}))
	assert.Len(t, list(ExecutorHostItemQuery{Category: ExecutorHostRetryHostCheck}), 7, "進行中不套用")
	rows, total := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{Page: 2, PageSize: 3})
	assert.EqualValues(t, 7, total)
	assert.Equal(t, []uint{ids[3], ids[0], ids[5]}, itemNames(rows))
	rows, _ = e.read(adminCtx(), out.ID, ExecutorHostItemQuery{Page: 9, PageSize: 3})
	assert.NotNil(t, rows)
	assert.Empty(t, rows)
	for _, q := range []ExecutorHostItemQuery{{Statuses: []string{"done"}}, {Category: "later"}} {
		_, _, err := e.jobs.Items(adminCtx(), out.ID, q)
		assert.ErrorIs(t, err, ErrExecutorHostJobFilter)
	}
	e.jobs.execute(running)
	e.jobs.execute(c)
	e.drain()
	assert.Equal(t, []uint{ids[2], ids[1]}, list(ExecutorHostItemQuery{Category: ExecutorHostRetryReady}))
	assert.Empty(t, list(ExecutorHostItemQuery{Category: ExecutorHostRetryHostCheck}))
}

// 已設定專用帳號但還不能用的台數照現在算：原本三種原因各一台，之後在別的工作做成功的不再提示。
func TestExecutorHostJobNotReadyIsCurrent(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("ready", 3)
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		switch id {
		case ids[0]:
			return hostEnded("write", model.ExecutorHostRuleWriteFailed)
		case ids[1]:
			return hostLost("write", model.ExecutorHostTimeout)
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.check = func(uint) *ExecutorLoginCheckResult { return checkRejected(model.ExecutorHostSecretKey) }
	out := e.submit(provisionReq(ids...))
	e.drain()
	assert.Equal(t, ExecutorHostNotReady{Count: 3, HostFailed: 1, Interrupted: 1, LoginCheckFailed: 1}, e.summary(out.ID).Notices.NotReady)
	rows, _ := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{Statuses: []string{model.ExecutorHostItemInterrupted}})
	assert.True(t, rows[0].OutcomeUnknown)
	assert.True(t, rows[0].NotReady)

	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.check = func(uint) *ExecutorLoginCheckResult { return checkPassed() }
	e.retryAll(out.ID)
	exec, err := findExecutor(e.db, ids[2])
	require.NoError(t, err)
	require.NoError(t, e.db.Create(&model.ExecutorLoginCheck{AssetAccountID: exec.ID, AssetID: ids[2], CredentialID: exec.CredentialID,
		CredentialVersionID: *exec.EffectiveVersionID, CheckedAt: time.Now()}).Error)
	assert.Zero(t, e.summary(out.ID).Notices.NotReady)
}

// 測試登入沒有真的做時，沒有依據說專用帳號不能用：不算進「還不能用」，也不標在項目與重試分組上。真的登入過而失敗的才算。
func TestExecutorHostJobNotReadyNeedsLoginAttempt(t *testing.T) {
	failed := func(code string) func(uint) (*ExecutorLoginCheckResult, error) {
		return func(uint) (*ExecutorLoginCheckResult, error) { return &ExecutorLoginCheckResult{Code: code}, nil }
	}
	refused := func(err error) func(uint) (*ExecutorLoginCheckResult, error) {
		return func(uint) (*ExecutorLoginCheckResult, error) { return nil, err }
	}
	for name, tc := range map[string]struct {
		check func(uint) (*ExecutorLoginCheckResult, error)
		count int
	}{
		"次數已滿":       {refused(ErrExecutorCheckRateLimited), 0},
		"帳號忙碌":       {refused(ErrExecutorCheckBusy), 0},
		"服務錯誤":       {refused(ErrExecutorCheckInternal), 0},
		"正在改密，沒有登入":  {failed(model.ExecCheckRotationPending), 0},
		"秘密取不出，沒有登入": {failed(model.ExecCheckUnavailable), 0},
		"登入被拒":       {failed(model.ExecCheckLoginFailed), 1},
		"連不上":        {failed(model.ExecCheckConnectionFailed), 1},
		"不能提權":       {failed(model.ExecCheckEscalationDenied), 1},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			e.checkErr = tc.check
			out := e.submit(provisionReq(e.hosts("tried", 1)...))
			e.drain()
			sum := e.summary(out.ID)
			assert.Equal(t, ExecutorHostNotReady{Count: tc.count, LoginCheckFailed: tc.count}, sum.Notices.NotReady)
			require.Len(t, sum.RetryGroups, 1)
			assert.Equal(t, []int{tc.count, 1}, []int{sum.RetryGroups[0].NotReadyCount, sum.RetryGroups[0].CheckOnlyCount})
			rows, _ := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{})
			assert.Equal(t, model.ExecutorHostStepLoginCheck, rows[0].FailedStep)
			assert.Equal(t, tc.count == 1, rows[0].NotReady)
		})
	}
}

// 佈署摘要三種狀態各一，來源限定與安全政策現在的清單相比；不含標記、位址、uid 與家目錄。
func TestExecutorHostAssetStateDeployment(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("state", 7)
	at := time.Now().Add(-time.Hour)
	provision := func(sources string, change func(p *model.ExecutorHostProvision)) *model.ExecutorHostProvision {
		p := deployed(sources)
		if p.DeployedAt = &at; change != nil {
			change(p)
		}
		return p
	}
	e.executor(ids[0], nil)
	e.executor(ids[1], provision(itemTestSources, nil))
	e.executor(ids[2], provision("198.51.100.7", func(p *model.ExecutorHostProvision) { p.Origin = model.ExecutorHostOriginAdopted }))
	e.executor(ids[3], provision("", nil))
	e.executor(ids[4], provision("198.51.100.7", func(p *model.ExecutorHostProvision) { p.SourceUncertain = true }))
	e.pending(ids[5], 0)
	n := len(splitSources(itemTestSources))
	want := []*ExecutorHostDeployment{{Status: "none"}, {Status: "deployed", Origin: "created", DeployedAt: &at, SourceState: "restricted", SourceCount: n},
		{Status: "deployed", Origin: "adopted", DeployedAt: &at, SourceState: "restricted", SourceCount: 1, SourceOutdated: true},
		{Status: "deployed", Origin: "created", DeployedAt: &at, SourceState: "unrestricted"},
		{Status: "deployed", Origin: "created", DeployedAt: &at, SourceState: "uncertain"}, {Status: "pending", Origin: "created"}, nil}
	for i, id := range ids {
		got, err := e.jobs.AssetState(adminCtx(), id)
		require.NoError(t, err)
		assert.Nil(t, got.LatestItem)
		if want[i] == nil {
			assert.Nil(t, got.Deployment, "沒有設定專用帳號")
			continue
		}
		if want[i].DeployedAt != nil {
			require.NotNil(t, got.Deployment.DeployedAt)
			assert.WithinDuration(t, at, *got.Deployment.DeployedAt, time.Second)
			got.Deployment.DeployedAt = want[i].DeployedAt
		}
		assert.Equal(t, want[i], got.Deployment, "第 %d 台", i)
		raw, err := json.Marshal(got)
		require.NoError(t, err)
		for _, hidden := range append(splitSources(itemTestSources), "198.51.100.7", "abab", "1005", "/home/") {
			assert.NotContains(t, string(raw), hidden)
		}
	}
}

// 排隊期間改了清單：同一批前後兩台寫入主機的限制相同（送出當下的快照），而且都看得出與現在的設定不同。
func TestExecutorHostSourceListChangedWhileQueued(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("list", 2)
	req := provisionReq(ids...)
	req.SourceMode = model.ExecutorHostSourceApply
	var written []string
	e.host = func(_ context.Context, _ uint, q hostRequest) hostRunResult {
		written = append(written, splitSources(q.deploy.SourceRestriction)...)
		e.policy.list = "198.51.100.7"
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.submit(req)
	e.drain()
	want := splitSources(itemTestSources)
	assert.Equal(t, slices.Concat(want, want), written)
	for _, id := range ids {
		got, err := e.jobs.AssetState(adminCtx(), id)
		require.NoError(t, err)
		assert.Equal(t, []any{"restricted", len(want), true}, []any{got.Deployment.SourceState, got.Deployment.SourceCount, got.Deployment.SourceOutdated})
	}
}

// 資產上最近一次主機動作：還沒結束的、或以失敗結束而專用帳號還是當時留下的樣子。
func TestExecutorHostAssetStateLatestItem(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("latest", 1)[0]
	latest := func() *ExecutorHostLatestItem {
		got, err := e.jobs.AssetState(adminCtx(), id)
		require.NoError(t, err)
		return got.LatestItem
	}
	result := hostEnded("write", model.ExecutorHostRuleWriteFailed)
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return result }
	out := e.submit(provisionReq(id))
	require.NotNil(t, latest())
	assert.Equal(t, []any{out.ID, model.ExecutorHostItemQueued, model.ExecutorHostActionProvision, model.ExecutorHostSourceNone},
		[]any{latest().JobID, latest().Status, latest().Action, latest().SourceMode})
	e.drain()
	require.NotNil(t, latest())
	assert.Equal(t, model.ExecutorHostRuleWriteFailed, latest().ReasonCode)
	raw, err := json.Marshal(latest())
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"asset":{"id":`, "形狀同逐台項目")

	exec, err := findExecutor(e.db, id)
	require.NoError(t, err)
	require.NoError(t, e.exec.Clear(adminCtx(), id, &exec.ID))
	assert.Nil(t, latest(), "專用帳號之後被清除")

	result = hostRunResult{Reason: model.ExecutorHostHostKeyMismatch}
	e.submit(provisionReq(id))
	e.drain()
	require.NotNil(t, latest(), "登錄已退回，照樣要能看到失敗")
	assert.True(t, latest().Reverted)
	e.executor(id, nil)
	assert.Nil(t, latest(), "之後另行設定")

	skipped := e.submit(provisionReq(id))
	require.Equal(t, model.ExecutorHostItemSkipped, e.itemsOf(skipped.ID)[id].Status)
	assert.Nil(t, latest(), "略過的沒有動過這台")

	e.scope.set(id, true)
	_, err = NewExecutorHostJobService(e.db, ExecutorHostJobDeps{Executors: NewAssetExecutorService(e.accounts, onlyAssetsExecutorScope{}), Scope: e.scope, Policies: e.policy}).AssetState(adminCtx(), id)
	assert.ErrorIs(t, err, ErrAssetNotFound)
}
