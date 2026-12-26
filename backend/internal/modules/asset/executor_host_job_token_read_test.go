package asset_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/testgate"
)

// 以 API token 讀取主機動作的工作。

// 主機回報的訊息只給登入操作的人；以 token 讀取時兩個出口都沒有，也不說成已清除。
func TestExecutorHostJobTokenReadsNoDiagnostic(t *testing.T) {
	e := newScopedJobs(t)
	o := e.tokenOperator("diag-op", hostJobPerms...)
	readOnly := o.issueAt(o.granted, model.APITokenLevelRead)
	id := e.target("diag", "sw-a")
	e.host.Diagnostic = "useradd: known-diagnostic"
	job := e.submit(o.ctx(), provisionFor(id))
	e.drain()
	require.Equal(t, "useradd: known-diagnostic", e.itemOf(job, id).Diagnostic)

	for name, tc := range map[string]struct {
		token uint
		want  string
	}{"登入操作的人": {0, "useradd: known-diagnostic"}, "讀寫 token": {o.token, ""}, "全唯讀 token": {readOnly, ""}} {
		ctx := e.ctx(o.user)
		if tc.token != 0 {
			ctx = o.ctxOf(tc.token, o.granted)
		}
		items, _, err := e.jobs.Items(ctx, job, asset.ExecutorHostItemQuery{Page: 1, PageSize: 50})
		require.NoError(t, err)
		require.Len(t, items, 1)
		state, err := e.jobs.AssetState(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, state.LatestItem)
		for exit, i := range map[string]asset.ExecutorHostItemView{"工作的項目": items[0], "讀取專用帳號": state.LatestItem.ExecutorHostItemView} {
			assert.Equal(t, []any{tc.want, false}, []any{i.Diagnostic, i.DiagnosticExpired}, "%s，%s", name, exit)
			assert.Equal(t, model.ExecutorHostSudoersInvalid, i.ReasonCode)
			assert.NotEmpty(t, i.Steps)
		}
	}
}

// wideToken 另一把 token，授權帳號的全域角色。全域角色本身看不到資產，另外帶一個指派到各節點、只有檢視的角色。
type wideToken struct {
	o        *tokenOperator
	id, view uint
}

func (o *tokenOperator) wideToken() *wideToken {
	w := &wideToken{o: o, view: o.e.role(authz.PermAssetView)}
	o.e.grantNodes(o.user, w.view, "sw-a", "sw-b", "sw-c")
	w.id = o.issue(o.other)
	require.NoError(o.e.t, o.e.db.Create(&model.APITokenRole{APITokenID: w.id, RoleID: w.view, Level: model.APITokenLevelRead}).Error)
	return w
}

func (w *wideToken) ctx() context.Context { return w.o.ctxOf(w.id, w.o.other, w.view) }

func (e *scopedJobs) summary(ctx context.Context, job uint) *asset.ExecutorHostJobSummary {
	e.t.Helper()
	out, err := e.jobs.Get(ctx, job)
	require.NoError(e.t, err)
	return out
}

func (e *scopedJobs) row(ctx context.Context, job uint) asset.ExecutorHostJobRow {
	e.t.Helper()
	rows, _, err := e.jobs.List(ctx, 1, 50)
	require.NoError(e.t, err)
	for _, r := range rows {
		if r.ID == job {
			return r
		}
	}
	e.t.Fatalf("清單裡沒有工作 %d", job)
	return asset.ExecutorHostJobRow{}
}

func TestExecutorHostJobTokenNames(t *testing.T) {
	e := newScopedJobs(t)
	o := e.tokenOperator("name-op", hostJobPerms...)
	id := e.target("name", "sw-a")
	e.host.Diagnostic = "useradd: failed"
	first := e.submit(o.ctx(), provisionFor(id))
	e.drain()
	mine := &asset.APITokenLabel{ID: o.token, Name: "ci-deploy"}
	// 名稱是送出當時的，之後改名不影響
	o.setToken("name", "renamed")
	for name, row := range map[string]asset.ExecutorHostJobRow{"清單": e.row(e.ctx(o.user), first), "摘要": e.summary(o.ctx(), first).ExecutorHostJobRow} {
		assert.Equal(t, mine, row.APIToken, name)
		assert.Nil(t, row.RetryOfAPIToken, name)
	}

	// 由人重試 token 送出的工作：這次的發起是人，原工作的那一把另外標示
	person := e.user("name-person")
	role := e.role(hostJobPerms...)
	e.grantGlobal(person, role)
	e.grantNodes(person, e.role(authz.PermAssetView), "sw-a")
	groups := e.summary(e.ctx(person), first).RetryGroups
	require.Len(t, groups, 1)
	pick := []asset.ExecutorHostRetryKey{{Category: groups[0].Category, ReasonCode: groups[0].ReasonCode}}
	again, err := e.jobs.Retry(e.ctx(person), first, &asset.ExecutorHostRetryRequest{Groups: &pick})
	require.NoError(t, err)
	e.drain()
	check := func(origin *uint) {
		t.Helper()
		for name, row := range map[string]asset.ExecutorHostJobRow{"清單": e.row(e.ctx(person), again.ID), "摘要": e.summary(e.ctx(person), again.ID).ExecutorHostJobRow} {
			assert.Nil(t, row.APIToken, name)
			assert.Equal(t, mine, row.RetryOfAPIToken, name)
			assert.Equal(t, origin, row.RetryOfJobID, name)
		}
	}
	check(&first)
	// 失去範圍之後只看得到自己送出的這一個：原工作的編號不給，標示照給
	require.NoError(t, e.db.Where("user_id = ?", person).Delete(&model.UserRole{}).Error)
	_, err = e.jobs.Get(e.ctx(person), first)
	require.ErrorIs(t, err, asset.ErrExecutorHostJobNotFound)
	check(nil)
}

// 停下的說明只計讀取者範圍內的；停止當時正在執行的照常做完並另外計數。
func TestExecutorHostJobTokenStopSummary(t *testing.T) {
	e := newScopedJobs(t)
	o := e.tokenOperator("stop-op", hostJobPerms...)
	wide := o.wideToken()
	near, far, done := e.targets("stop", 3, "sw-a"), e.target("stop-far", "sw-b"), e.target("stop-done", "sw-c")
	job := e.submit(wide.ctx(), provisionFor(append([]uint{done, near[0]}, near[1], near[2], far)...))
	e.step()
	var once sync.Once
	e.host.BeforeRegister = func() {
		once.Do(func() {
			require.NoError(t, e.db.Model(&model.APIToken{}).Where("id = ?", wide.id).Update("revoked_at", time.Now()).Error)
			e.step() // 另一個工作者偵測到失效，取消其餘排隊中的
		})
	}
	e.step()
	stop := func(user uint) *asset.ExecutorHostTokenStop {
		sum := e.summary(e.ctx(user), job)
		assert.Equal(t, model.ExecutorHostTokenRevoked, sum.StopReason)
		assert.Equal(t, model.ExecutorHostTokenRevoked, e.row(e.ctx(user), job).StopReason)
		assert.Nil(t, sum.AutoStop)
		return sum.TokenStop
	}
	reader := func(name, node string) uint {
		u := e.user(name)
		e.grantNodes(u, e.role(authz.PermAssetView, authz.PermAssetExecutorManage), node)
		return u
	}
	for name, tc := range map[string]struct {
		user                uint
		cancelled, inFlight int
	}{"全域": {e.super, 3, 1}, "只管 sw-a": {reader("stop-a", "sw-a"), 2, 1}, "只管 sw-b": {reader("stop-b", "sw-b"), 1, 0}} {
		got := stop(tc.user)
		require.NotNil(t, got, name)
		assert.Equal(t, []any{model.ExecutorHostTokenRevoked, tc.cancelled, tc.inFlight, 0},
			[]any{got.ReasonCode, got.CancelledCount, got.InFlightCount, got.InFlightFailed}, name)
		assert.False(t, got.At.IsZero())
	}
	assert.Nil(t, stop(reader("stop-c", "sw-c")), "範圍內沒有被取消的")

	require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("job_id = ? AND asset_id = ?", job, near[0]).Update("status", model.ExecutorHostItemFailed).Error)
	assert.Equal(t, 1, stop(e.super).InFlightFailed)
}

// 以 token 取消：它當下的範圍要涵蓋排隊中的全部項目，不涵蓋時與工作不存在同樣回應。
func TestExecutorHostJobTokenCancelScope(t *testing.T) {
	const missing = 990001
	total := 7
	for _, by := range []string{"本人登入送出", "另一把 token 送出"} {
		for _, partial := range []bool{false, true} {
			t.Run(by+map[bool]string{false: "，範圍全涵蓋", true: "，範圍只涵蓋一部分"}[partial], func(t *testing.T) {
				e := newScopedJobs(t)
				o := e.tokenOperator("cancel-op", hostJobPerms...)
				wide := o.wideToken()
				ids := e.targets("cc", 2, "sw-a")
				if partial {
					ids = append(ids, e.target("cc-far", "sw-b"))
				}
				from := e.ctx(o.user)
				if by != "本人登入送出" {
					from = wide.ctx()
				}
				job := e.submit(from, provisionFor(ids...))
				require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id = ?", job).Update("confirmed_total", total).Error)

				sum := e.summary(o.ctx(), job)
				assert.Equal(t, !partial, sum.CanCancel)
				assert.Equal(t, !partial, sum.ConfirmedTotal != nil)
				for name, ctx := range map[string]context.Context{"本人登入": e.ctx(o.user), "全域 token": wide.ctx()} {
					all := e.summary(ctx, job)
					assert.True(t, all.CanCancel, name)
					assert.Equal(t, &total, all.ConfirmedTotal, name)
				}
				readOnly := o.issueAt(o.other, model.APITokenLevelRead)
				ro := e.summary(o.ctxOf(readOnly, o.other), job)
				assert.False(t, ro.CanCancel, "唯讀 token 不能取消")
				assert.Equal(t, &total, ro.ConfirmedTotal, "總台數看讀取的範圍")
				_, err := e.jobs.Cancel(o.ctxOf(readOnly, o.other), job)
				require.Equal(t, asset.ErrExecutorHostJobNotFound, err)

				out, err := e.jobs.Cancel(o.ctx(), job)
				if !partial {
					require.NoError(t, err)
					assert.Equal(t, len(ids), out.CancelledCount)
					return
				}
				_, none := e.jobs.Cancel(o.ctx(), missing)
				require.Equal(t, asset.ErrExecutorHostJobNotFound, none)
				assert.Equal(t, none, err, "與工作不存在相同")
				queued := make([]string, len(ids))
				for i := range queued {
					queued[i] = model.ExecutorHostItemQueued
				}
				assert.Equal(t, queued, e.outcomes(job, ids...), "一個項目都不取消")
				assert.Empty(t, e.audits(job, "executor_host_job_cancel"))
				out, err = e.jobs.Cancel(e.ctx(o.user), job)
				require.NoError(t, err, "本人登入照常")
				assert.Equal(t, len(ids), out.CancelledCount)
			})
		}
	}
	t.Run("範圍外的已完成", func(t *testing.T) {
		e := newScopedJobs(t)
		o := e.tokenOperator("cancel-op", hostJobPerms...)
		o.wideToken()
		far, near := e.target("cd-far", "sw-b"), e.targets("cd", 2, "sw-a")
		job := e.submit(e.ctx(o.user), provisionFor(append([]uint{far}, near...)...))
		require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id = ?", job).Update("confirmed_total", total).Error)
		e.step()
		require.Equal(t, []string{model.ExecutorHostItemSucceeded}, e.outcomes(job, far))
		sum := e.summary(o.ctx(), job)
		assert.True(t, sum.CanCancel)
		assert.Nil(t, sum.ConfirmedTotal)
		out, err := e.jobs.Cancel(o.ctx(), job)
		require.NoError(t, err)
		assert.Equal(t, 2, out.CancelledCount)
		ended := e.summary(o.ctx(), job)
		assert.Nil(t, ended.ConfirmedTotal, "已結束的工作同樣讀不到")
		assert.False(t, ended.CanCancel)
		assert.Equal(t, &total, e.summary(e.ctx(o.user), job).ConfirmedTotal)
	})
	t.Run("送出之後資產移出範圍", func(t *testing.T) {
		e := newScopedJobs(t)
		o := e.tokenOperator("cancel-op", hostJobPerms...)
		ids := e.targets("mv", 2, "sw-a")
		job := e.submit(o.ctx(), provisionFor(ids...))
		require.NoError(t, e.setNodes(e.super, ids[1], "sw-b")())
		assert.False(t, e.summary(o.ctx(), job).CanCancel)
		_, err := e.jobs.Cancel(o.ctx(), job)
		require.Equal(t, asset.ErrExecutorHostJobNotFound, err)
	})
	t.Run("讀不到 token 時是錯誤，不是沒有範圍", func(t *testing.T) {
		e := newScopedJobs(t)
		o := e.tokenOperator("cancel-op", hostJobPerms...)
		job := e.submit(o.ctx(), provisionFor(e.target("er", "sw-a")))
		require.NoError(t, e.db.Migrator().DropTable("api_token_roles"))
		_, err := e.jobs.Cancel(o.ctx(), job)
		require.Error(t, err)
		assert.NotErrorIs(t, err, asset.ErrExecutorHostJobNotFound)
		_, err = e.jobs.Get(o.ctx(), job)
		require.Error(t, err)
	})
}

// 判定與改狀態在同一個交易內：判定之後、改狀態之前，工作者領不走項目，節點範圍的變更排在後面。
func TestExecutorHostJobTokenCancelSameTxPG(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN)
	e := newScopedJobs(t)
	o := e.tokenOperator("same-tx", hostJobPerms...)
	ids := e.targets("tx", 3, "sw-a")
	job := e.submit(o.ctx(), provisionFor(ids...))

	var once sync.Once
	claimed, moved := make(chan error, 1), make(chan error, 1)
	require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("test:between", func(tx *gorm.DB) {
		if tx.Statement.Table != "executor_host_job_items" {
			return
		}
		once.Do(func() {
			var pid int
			assert.NoError(t, tx.Statement.ConnPool.QueryRowContext(tx.Statement.Context, "SELECT pg_backend_pid()").Scan(&pid))
			go func() { _, err := e.jobs.StepForExternalTest(); claimed <- err }()
			go func() { moved <- e.setNodes(e.super, ids[0], "sw-b")() }()
			assert.Eventually(t, func() bool {
				var n int
				return e.db.Raw("SELECT count(*) FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))", pid).Scan(&n).Error == nil && n == 2
			}, 15*time.Second, 10*time.Millisecond, "認領與節點變更都在等取消的交易")
		})
	}))
	out, err := e.jobs.Cancel(o.ctx(), job)
	require.NoError(t, err)
	assert.Equal(t, 3, out.CancelledCount)
	require.NoError(t, <-claimed)
	require.NoError(t, <-moved)
	by := model.ExecutorHostItemCancelled + " " + model.ExecutorHostCancelledByUser
	assert.Equal(t, []string{by, by, by}, e.outcomes(job, ids...))
	assert.Empty(t, e.host.Dialed)
	assert.Equal(t, []string{"sw-b"}, e.mounted(ids[0]))
}
