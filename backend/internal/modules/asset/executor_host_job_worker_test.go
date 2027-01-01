package asset

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
)

// 工作者：認領、同時執行數、期限、開始前重新判定、連續驗證失敗與重試。

// 密碼被拒會累積對方主機的錯誤次數，連續幾台就停；金鑰被拒不會，全部做完才知道哪幾台還沒準備好。
func TestExecutorHostStopsAfterConsecutiveAuthFailures(t *testing.T) {
	const n = 12
	refused := func(reason string) hostRunResult {
		return hostRunResult{Reason: reason, Secret: model.ExecutorHostSecretPassword}
	}
	for _, tc := range []struct {
		name  string
		host  hostRunResult
		check *ExecutorLoginCheckResult
		stops bool
	}{
		{"測試登入的密碼被拒", hostOK(model.ExecutorHostOriginCreated, 1005), checkRejected(model.ExecutorHostSecretPassword), true},
		{"測試登入的金鑰被拒", hostOK(model.ExecutorHostOriginCreated, 1005), checkRejected(model.ExecutorHostSecretKey), false},
		{"登入帳號被拒", refused(model.ExecutorHostLoginFailed), checkPassed(), true},
		{"提權密碼被拒", refused(model.ExecutorHostEscalationPasswordRejected), checkPassed(), true},
		{"連線失敗", refused(model.ExecutorHostConnectionFailed), checkPassed(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			ids := e.hosts("auth", n)
			e.host = func(context.Context, uint, hostRequest) hostRunResult { return tc.host }
			e.check = func(uint) *ExecutorLoginCheckResult { return tc.check }
			out := e.submit(provisionReq(ids...))
			e.start()
			job := e.wait(out.ID)
			assert.Equal(t, model.ExecutorHostJobCompleted, job.Status, "自動停下不是有人取消")
			got := countReasons(e.itemsOf(out.ID))
			stopped := got[model.ExecutorHostItemCancelled+":"+model.ExecutorHostConsecutiveAuthFailures]
			if !tc.stops {
				assert.Zero(t, stopped, got)
				assert.Len(t, e.dials(), n)
				return
			}
			assert.GreaterOrEqual(t, stopped, n-hostAuthFailureLimit-hostJobWorkerCount+1, got)
			assert.Len(t, e.dials(), n-stopped)

			// 停下的可以重試
			var items []model.ExecutorHostJobItem
			require.NoError(t, e.db.Where("job_id = ? AND status = ?", out.ID, model.ExecutorHostItemCancelled).Find(&items).Error)
			e.host = func(context.Context, uint, hostRequest) hostRunResult {
				return hostOK(model.ExecutorHostOriginCreated, 1005)
			}
			e.check = func(uint) *ExecutorLoginCheckResult { return checkPassed() }
			again := e.retry(out.ID, items)
			e.wait(again.ID)
			assert.Equal(t, map[string]int{model.ExecutorHostItemSucceeded: stopped}, countReasons(e.itemsOf(again.ID)))
		})
	}
}

// 中間有一台不是驗證失敗，就不算連續。
func TestExecutorHostAuthFailureRunIsBroken(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("broken", 9)
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		if id == ids[4] {
			return hostOK(model.ExecutorHostOriginCreated, 1005)
		}
		return hostRunResult{Reason: model.ExecutorHostLoginFailed, Secret: model.ExecutorHostSecretPassword}
	}
	out := e.submit(provisionReq(ids...))
	for range ids {
		_, err := e.jobs.step(false)
		require.NoError(t, err)
	}
	assert.Equal(t, map[string]int{"failed:" + model.ExecutorHostLoginFailed: 8, model.ExecutorHostItemSucceeded: 1}, countReasons(e.itemsOf(out.ID)))
}

func (e *jobEnv) retry(jobID uint, items []model.ExecutorHostJobItem) *ExecutorHostSubmission {
	e.t.Helper()
	job := e.job(jobID)
	spec, err := retrySpec(&job, items)
	require.NoError(e.t, err)
	out, err := e.jobs.submit(adminCtx(), spec)
	require.NoError(e.t, err)
	assert.Equal(e.t, jobID, *e.job(out.ID).RetryOfJobID)
	return out
}

func TestExecutorHostConcurrencyAndReservedWorker(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	var running, peak atomic.Int32
	release := make(chan struct{})
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		now := running.Add(1)
		defer running.Add(-1)
		for old := peak.Load(); now > old && !peak.CompareAndSwap(old, now); old = peak.Load() {
		}
		<-release
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	big := e.submit(provisionReq(e.hosts("big", 30)...))
	e.start()
	require.Eventually(t, func() bool { return running.Load() == hostJobWorkerCount-1 }, 10*time.Second, 5*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	assert.EqualValues(t, hostJobWorkerCount-1, running.Load(), "大工作用不到保留的那一個")

	// 大工作的幾台都卡著，單台照樣馬上開始
	small := e.submit(provisionReq(e.hosts("small", 1)...))
	require.Eventually(t, func() bool { return running.Load() == hostJobWorkerCount }, 10*time.Second, 5*time.Millisecond)
	for _, i := range e.itemsOf(small.ID) {
		assert.Equal(t, model.ExecutorHostItemRunning, i.Status)
	}
	extra := e.submit(provisionReq(e.hosts("extra", 3)...))
	time.Sleep(100 * time.Millisecond)
	assert.EqualValues(t, hostJobWorkerCount, running.Load())
	close(release)
	for _, id := range []uint{big.ID, small.ID, extra.ID} {
		e.wait(id)
	}
	assert.EqualValues(t, hostJobWorkerCount, peak.Load())
}

func TestExecutorHostDefaultAccountChanged(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("default", 2)
	old := map[uint]uint{}
	other := map[uint]uint{}
	for _, id := range ids {
		old[id] = e.loginOf(id).ID
	}
	specified := provisionReq(ids[1])
	specified.LoginAccountID = uptr(old[ids[1]])
	fromDefault, chosen := e.submit(provisionReq(ids[0])), e.submit(specified)
	for _, id := range ids {
		acc, err := e.accounts.Create(WithSystemCaller(adminCtx()), id, &CreateAssetAccountRequest{Username: "ops", Password: string(hostTestSecret())})
		require.NoError(t, err)
		other[id] = acc.ID
		require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id = ?", id).Update("is_default", false).Error)
		require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("id = ?", acc.ID).Update("is_default", true).Error)
	}
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
	}
	e.start()
	e.wait(fromDefault.ID)
	e.wait(chosen.ID)
	a, b := e.itemsOf(fromDefault.ID)[ids[0]], e.itemsOf(chosen.ID)[ids[1]]
	assert.Equal(t, model.ExecutorHostItemFailed, a.Status)
	assert.Equal(t, model.ExecutorHostDefaultAccountChanged, a.ReasonCode)
	assert.Equal(t, model.ExecutorHostConnectionFailed, b.ReasonCode, "操作者指定的照常執行")
	assert.Equal(t, []uint{ids[1]}, e.dials(), "預設換過的沒有撥號")

	// 重試：取自預設的用現在的預設，操作者指定的用原來的，來源不變。工作頁帶多項、資產詳情帶一項，走同一個入口
	for range 2 {
		ra, rb := e.retry(fromDefault.ID, []model.ExecutorHostJobItem{a}), e.retry(chosen.ID, []model.ExecutorHostJobItem{b})
		e.wait(ra.ID)
		e.wait(rb.ID)
		na, nb := e.itemsOf(ra.ID)[ids[0]], e.itemsOf(rb.ID)[ids[1]]
		assert.Equal(t, other[ids[0]], *na.SourceAccountID)
		assert.Equal(t, model.ExecutorHostAccountOriginDefault, na.SourceAccountOrigin)
		assert.Equal(t, a.ID, *na.RetryOfItemID)
		assert.Equal(t, old[ids[1]], *nb.SourceAccountID)
		assert.Equal(t, model.ExecutorHostAccountOriginSpecified, nb.SourceAccountOrigin)
	}
}

func TestExecutorHostLoginAccountRotatingNotDialed(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("rotating", 1)[0]
	out := e.submit(provisionReq(id))
	require.NoError(t, e.db.Model(&model.Credential{}).Where("id = ?", e.loginOf(id).CredentialID).Update("active_rotation_id", 9).Error)
	e.start()
	e.wait(out.ID)
	item := e.itemsOf(out.ID)[id]
	assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
	assert.Equal(t, model.ExecutorHostLoginAccountRotating, item.ReasonCode)
	assert.Empty(t, e.dials())
}

// 每帳號互斥與測試登入、盤點、代改用的是同一把：主機動作進行中別人拿不到，別人拿著時不撥號。
func TestExecutorHostAccountLocks(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("lock", 2)
	exec := e.executor(ids[0], deployed(""))
	e.executor(ids[1], deployed(""))
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		for _, id := range []uint{exec, e.loginOf(ids[0]).ID} {
			_, err := waitRotationAccountLock(context.Background(), id, 30*time.Millisecond)
			assert.ErrorIs(t, err, errExecutorLockBusy)
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	unlock, err := waitRotationAccountLock(t.Context(), e.loginOf(ids[1]).ID, time.Second)
	require.NoError(t, err)
	defer unlock()
	e.start()
	out := e.submit(redeployReq(ids...))
	e.wait(out.ID)
	items := e.itemsOf(out.ID)
	assert.Equal(t, model.ExecutorHostItemSucceeded, items[ids[0]].Status, items[ids[0]].ReasonCode)
	assert.Equal(t, model.ExecutorHostAccountBusy, items[ids[1]].ReasonCode)
	assert.Equal(t, []uint{ids[0]}, e.dials())
}

// 途中撤權：正在做的那一台做完，還沒開始的不再撥號。
func TestExecutorHostRevokedWhileQueued(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(e *jobEnv)
		status string
		reason string
	}{
		"撤銷專用帳號管理": {func(e *jobEnv) { e.auth.denyFor(1, CapExecutorManage) }, model.ExecutorHostItemCancelled, model.ExecutorHostAuthorizationRevoked},
		"撤銷建立憑證":   {func(e *jobEnv) { e.auth.denyFor(1, CredCapCreate) }, model.ExecutorHostItemCancelled, model.ExecutorHostAuthorizationRevoked},
		"資料還原過":    {func(e *jobEnv) { e.auth.setRestoreGeneration("restored") }, model.ExecutorHostItemCancelled, model.ExecutorHostAuthorizationRevoked},
		"一直讀不到權限":  {func(e *jobEnv) { e.auth.failFor(1, errors.New("db down")) }, model.ExecutorHostItemFailed, model.ExecutorHostUnexpected},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			e.jobs.workers.giveUp = 40 * time.Millisecond
			ids := e.hosts("revoke", 6)
			out := e.submit(provisionReq(ids...))
			e.host = func(context.Context, uint, hostRequest) hostRunResult {
				tc.change(e)
				return hostOK(model.ExecutorHostOriginCreated, 1005)
			}
			_, err := e.jobs.step(false)
			require.NoError(t, err)
			require.Len(t, e.dials(), 1)
			e.start()
			e.wait(out.ID)
			assert.Len(t, e.dials(), 1, "撤權之後沒有新的撥號")
			items := e.itemsOf(out.ID)
			assert.Equal(t, model.ExecutorHostItemSucceeded, items[ids[0]].Status, items[ids[0]].ReasonCode)
			assert.Equal(t, 5, countReasons(items)[tc.status+":"+tc.reason], countReasons(items))
		})
	}
}

// 一時讀不到權限：不當成撤權，也不把項目用掉，恢復之後照常執行。
func TestExecutorHostClaimWaitsOutTransientErrors(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("transient", 1)[0]
	out := e.submit(provisionReq(id))
	e.auth.failFor(1, errors.New("db down"))
	for range 5 {
		_, err := e.jobs.step(false)
		require.Error(t, err)
	}
	assert.Equal(t, model.ExecutorHostItemQueued, e.itemsOf(out.ID)[id].Status)
	e.auth.mu.Lock()
	e.auth.actorErr = nil
	e.auth.mu.Unlock()
	e.start()
	e.wait(out.ID)
	assert.Equal(t, model.ExecutorHostItemSucceeded, e.itemsOf(out.ID)[id].Status)
}

func TestExecutorHostItemDeadline(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("deadline", 2)
	out := e.submit(provisionReq(ids...))
	// 排隊排得比期限久，也不算在期限裡
	require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("job_id = ?", out.ID).Update("created_at", time.Now().Add(-time.Hour)).Error)
	e.jobs.workers.deadline = 4 * time.Second
	e.host = func(ctx context.Context, id uint, _ hostRequest) hostRunResult {
		until, ok := ctx.Deadline()
		assert.True(t, ok)
		assert.Greater(t, time.Until(until), time.Second, "期限自認領起算")
		if id == ids[1] {
			<-ctx.Done()
			return hostLost("write", model.ExecutorHostTimeout)
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.start()
	e.wait(out.ID)
	items := e.itemsOf(out.ID)
	assert.Equal(t, model.ExecutorHostItemSucceeded, items[ids[0]].Status, items[ids[0]].ReasonCode)
	assert.Equal(t, model.ExecutorHostItemInterrupted, items[ids[1]].Status)
	assert.Equal(t, model.ExecutorHostTimeout, items[ids[1]].ReasonCode)
	assert.Equal(t, 180*time.Second, newHostJobWorkers(nil).deadline)
}

// flakyRunner 第一次以 panic 或錯誤離開，之後交給真的流程。
type flakyRunner struct {
	next  hostItemRunner
	once  sync.Once
	first func() error
}

func (r *flakyRunner) Run(ctx context.Context, id uint) (err error) {
	first := false
	r.once.Do(func() { first = true })
	if first {
		return r.first()
	}
	return r.next.Run(ctx, id)
}

// 單台流程收不了尾，或工作者自己出意外：那一台收為中斷，其餘照做，工作者還在。
func TestExecutorHostWorkerSurvives(t *testing.T) {
	for name, first := range map[string]func() error{
		"panic": func() error { panic("boom") },
		"收不了尾":  func() error { return errors.New("db write failed") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			ids := e.hosts("survive", 6)
			e.jobs.workers.items = &flakyRunner{next: e.items, first: first}
			out := e.submit(provisionReq(ids...))
			for range 7 {
				_, _ = e.jobs.step(false)
			}
			assert.Equal(t, map[string]int{"interrupted:" + model.ExecutorHostInterrupted: 1, model.ExecutorHostItemSucceeded: 5},
				countReasons(e.itemsOf(out.ID)))
			assert.Equal(t, model.ExecutorHostJobCompleted, e.job(out.ID).Status)
		})
	}
}

// 已寫開始稽核之後在撥號中 panic，兩次收尾又都 panic：單台流程攔不住，由工作者收為中斷，並補上那一筆結束稽核。
func TestExecutorHostDoublePanicStillCloses(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("double", 2)
	var panics atomic.Int32
	require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("double", func(*gorm.DB) {
		if panics.Load() > 0 {
			panics.Add(-1)
			panic("again")
		}
	}))
	e.host = func(_ context.Context, id uint, q hostRequest) hostRunResult {
		if id == ids[0] {
			q.ready()
			panics.Store(2)
			panic("boom")
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	out := e.submit(provisionReq(ids...))
	_, err := e.jobs.step(false)
	require.Error(t, err, "逸出單台流程，由工作者攔下")
	assert.Zero(t, panics.Load())
	_, err = e.jobs.step(false)
	require.NoError(t, err)

	items := e.itemsOf(out.ID)
	assert.Equal(t, map[string]int{"interrupted:" + model.ExecutorHostInterrupted: 1, model.ExecutorHostItemSucceeded: 1}, countReasons(items))
	assert.Equal(t, model.ExecutorHostStepHost, items[ids[0]].FailedStep)
	assert.Equal(t, model.ExecutorHostJobCompleted, e.job(out.ID).Status)
	corr := items[ids[0]].CorrelationID
	require.NotEmpty(t, corr)
	assert.Len(t, e.auditsByCorrelation(model.AccountOpExecutorHostStart)[corr], 1)
	done := e.auditsByCorrelation(model.AccountOpExecutorHostDone)[corr]
	require.Len(t, done, 1)
	assert.Equal(t, model.StatusUnknown, done[0].row.Status)
}

// 主機已完成而平台連續兩次寫不進去：記為結果未知。這種項目可以重試；平台不知道主機做完了，所以會再連一次，
// 但沿用同一個專用帳號、鑰匙與標記，由主機端認出是自己建立的而接續，不會另建一份。
func TestExecutorHostRetryAfterUnknownResult(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("unknown", 1)[0]
	var failures atomic.Int32
	require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("twice", func(tx *gorm.DB) {
		if failures.Load() > 0 {
			failures.Add(-1)
			_ = tx.AddError(errors.New("down"))
		}
	}))
	var sent []hostRequest
	e.host = func(_ context.Context, _ uint, q hostRequest) hostRunResult {
		if sent = append(sent, q); len(sent) == 1 {
			failures.Store(2)
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	out := e.submit(provisionReq(id))
	_, err := e.jobs.step(false)
	require.NoError(t, err)
	first := e.itemsOf(out.ID)[id]
	require.Zero(t, failures.Load())
	require.Equal(t, model.ExecutorHostStepHost, first.FailedStep, first.Status)
	done := e.auditsByCorrelation(model.AccountOpExecutorHostDone)[first.CorrelationID]
	require.Len(t, done, 1)
	require.Equal(t, model.StatusUnknown, done[0].row.Status)
	before := e.tableCounts()

	retried := e.retry(out.ID, []model.ExecutorHostJobItem{first})
	_, err = e.jobs.step(false)
	require.NoError(t, err)
	second := e.itemsOf(retried.ID)[id]
	assert.Equal(t, model.ExecutorHostItemSucceeded, second.Status, second.ReasonCode)
	assert.Equal(t, *first.ExecutorAccountID, *second.ExecutorAccountID)
	require.Len(t, sent, 2)
	assert.Equal(t, sent[0].deploy.Marker, sent[1].deploy.Marker)
	assert.Equal(t, sent[0].deploy.PublicKey, sent[1].deploy.PublicKey)
	after := e.tableCounts()
	for _, table := range []string{"asset_accounts", "credentials", "credential_secret_versions", "executor_host_provisions"} {
		assert.Equal(t, before[table], after[table], table)
	}
}

// 主機那一步做完、只有測試登入沒過的，重試不再碰主機；停下的那一步標明有沒有主機的訊息。
func TestExecutorHostRetryKeepsDoneSteps(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("steps", 2)
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		if id == ids[1] {
			r := hostEnded("write", model.ExecutorHostKeyWriteFailed)
			r.Diagnostic = "mkdir: denied"
			return r
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.check = func(uint) *ExecutorLoginCheckResult { return checkRejected(model.ExecutorHostSecretKey) }
	e.start()
	out := e.submit(provisionReq(ids...))
	e.wait(out.ID)
	items := e.itemsOf(out.ID)
	assert.False(t, stepsOf(t, items[ids[0]])[model.ExecutorHostStepLoginCheck].HasDiagnostic)
	assert.True(t, stepsOf(t, items[ids[1]])[model.ExecutorHostStepHost].HasDiagnostic)
	assert.False(t, stepsOf(t, items[ids[1]])[model.ExecutorHostStepConnect].HasDiagnostic)

	e.check = func(uint) *ExecutorLoginCheckResult { return checkPassed() }
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	again := e.retry(out.ID, []model.ExecutorHostJobItem{items[ids[0]], items[ids[1]]})
	e.wait(again.ID)
	assert.Equal(t, map[string]int{model.ExecutorHostItemSucceeded: 2}, countReasons(e.itemsOf(again.ID)))
	assert.ElementsMatch(t, []uint{ids[0], ids[1], ids[1]}, e.dials(), "主機那一步做完的不再撥號")
}

func TestExecutorHostRecoverInterrupted(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("restart", 5)
	out := e.submit(provisionReq(ids...))

	// 兩台執行到一半，行程就沒了：一台停在主機步驟，一台主機做完、停在測試登入（結束稽核已寫）
	type crash struct{}
	halt := func(at uint, id uint) {
		defer func() { _ = recover() }()
		c, err := e.jobs.claim(false)
		require.NoError(t, err)
		require.Equal(t, at, c.itemID-e.itemsOf(out.ID)[ids[0]].ID)
		_ = e.items.Run(t.Context(), c.itemID)
	}
	freeze := func(id uint) {
		// 之後的收尾都寫不進去，等同行程已不在
		require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("crash", func(tx *gorm.DB) { _ = tx.AddError(errors.New("gone")) }))
	}
	thaw := func() { require.NoError(t, e.db.Callback().Update().Remove("crash")) }
	e.host = func(_ context.Context, id uint, q hostRequest) hostRunResult {
		if id == ids[0] {
			q.ready()
			freeze(id)
			panic(crash{})
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	halt(0, ids[0])
	thaw()
	e.check = func(uint) *ExecutorLoginCheckResult { freeze(ids[1]); panic(crash{}) }
	halt(1, ids[1])
	thaw()
	for _, id := range ids[:2] {
		require.Equal(t, model.ExecutorHostItemRunning, e.itemsOf(out.ID)[id].Status)
	}

	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.check = func(uint) *ExecutorLoginCheckResult { return checkPassed() }
	// 連續重啟兩次
	e.service()
	n, err := e.jobs.RecoverInterrupted()
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	e.service()
	n, err = e.jobs.RecoverInterrupted()
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Equal(t, 3, countReasons(e.itemsOf(out.ID))[model.ExecutorHostItemQueued], "排隊中的不動")
	e.start()
	e.wait(out.ID)

	items := e.itemsOf(out.ID)
	assert.Equal(t, map[string]int{"interrupted:" + model.ExecutorHostInterrupted: 2, model.ExecutorHostItemSucceeded: 3}, countReasons(items))
	assert.Equal(t, model.ExecutorHostStepHost, items[ids[0]].FailedStep)
	assert.Equal(t, model.ExecutorHostStepLoginCheck, items[ids[1]].FailedStep)
	assert.NotNil(t, items[ids[0]].EndedAt)

	start, done := e.auditsByCorrelation(model.AccountOpExecutorHostStart), e.auditsByCorrelation(model.AccountOpExecutorHostDone)
	require.Len(t, start, 5)
	for _, i := range items {
		require.Len(t, start[i.CorrelationID], 1)
		require.Len(t, done[i.CorrelationID], 1, "每個關聯識別恰有一筆結束")
	}
	unknown := done[items[ids[0]].CorrelationID][0]
	assert.Equal(t, model.StatusUnknown, unknown.row.Status)
	assert.EqualValues(t, 1, unknown.row.UserID)
	assert.Equal(t, model.ExecutorHostInterrupted, unknown.details.HostAction.ReasonCode)
	assert.Equal(t, model.ExecutorHostStepHost, unknown.details.HostAction.Step)
	assert.Equal(t, model.StatusSuccess, done[items[ids[1]].CorrelationID][0].row.Status, "主機已確認完成的不改成未知")
	// 除了結果，補記的內容與開始那一筆相同
	begin := start[items[ids[0]].CorrelationID][0].details
	got := unknown.details
	got.Operation, got.HostAction.Step, got.HostAction.ReasonCode = begin.Operation, "", ""
	assert.Equal(t, begin, got)
}

func (e *jobEnv) auditsByCorrelation(op string) map[string][]hostAuditRow {
	e.t.Helper()
	var rows []model.AuditLog
	require.NoError(e.t, e.db.Where("details LIKE ?", `%"operation":"`+op+`"%`).Order("id").Find(&rows).Error)
	out := map[string][]hostAuditRow{}
	for _, r := range rows {
		v := hostAuditRow{row: r}
		require.NoError(e.t, json.Unmarshal([]byte(r.Details), &v.details))
		out[v.details.CorrelationID] = append(out[v.details.CorrelationID], v)
	}
	return out
}

// 收束的結果寫進資料庫之後才記日誌；交易回滾時不能說結束稽核已寫入。
func TestExecutorHostInterruptedLogFollowsCommit(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("rollback", 1)
	out := e.submit(provisionReq(ids...))
	type crash struct{}
	gone := func(tx *gorm.DB) { _ = tx.AddError(errors.New("gone")) }
	e.host = func(_ context.Context, _ uint, q hostRequest) hostRunResult {
		q.ready()
		require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("crash", gone))
		panic(crash{})
	}
	func() {
		defer func() { _ = recover() }()
		c, err := e.jobs.claim(false)
		require.NoError(t, err)
		_ = e.items.Run(t.Context(), c.itemID)
	}()
	require.NoError(t, e.db.Callback().Update().Remove("crash"))
	require.Equal(t, model.ExecutorHostItemRunning, e.itemsOf(out.ID)[ids[0]].Status)

	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(prev)
	const written = "interrupted, end audit written"
	// 稽核列寫不進去：整筆回滾
	require.NoError(t, e.db.Callback().Create().After("gorm:create").Register("crash", gone))
	_, err := e.jobs.RecoverInterrupted()
	require.Error(t, err)
	require.Equal(t, model.ExecutorHostItemRunning, e.itemsOf(out.ID)[ids[0]].Status)
	assert.NotContains(t, logged.String(), written)

	require.NoError(t, e.db.Callback().Create().Remove("crash"))
	_, err = e.jobs.RecoverInterrupted()
	require.NoError(t, err)
	assert.Equal(t, model.ExecutorHostItemInterrupted, e.itemsOf(out.ID)[ids[0]].Status)
	assert.Equal(t, 1, strings.Count(logged.String(), written))
}

// 收束寫不進資料庫時不認領，也不擋住服務；寫得進去之後才開始。
func TestExecutorHostStartWaitsForRecovery(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("await", 2)
	out := e.submit(provisionReq(ids...))
	c, err := e.jobs.claim(false)
	require.NoError(t, err)
	var blocked atomic.Bool
	blocked.Store(true)
	require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("down", func(tx *gorm.DB) {
		if blocked.Load() {
			_ = tx.AddError(errors.New("down"))
		}
	}))
	e.service()
	e.start()
	time.Sleep(150 * time.Millisecond)
	assert.Empty(t, e.dials())
	blocked.Store(false)
	e.wait(out.ID)
	var item model.ExecutorHostJobItem
	require.NoError(t, e.db.First(&item, c.itemID).Error)
	assert.Equal(t, model.ExecutorHostItemInterrupted, item.Status)
	assert.Equal(t, []uint{ids[1]}, e.dials())
}

// 兩個送出同時包含同一台：只有一個有未結束的項目。PostgreSQL 上另外證明認領不會有兩個工作者拿到同一項。
func TestExecutorHostConcurrentSubmitAndClaimPG(t *testing.T) {
	db := openPGTopologyDB(t)
	old := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = old })
	e := newJobEnv(t, db)
	ids := e.hosts("race", 8)
	var wg sync.WaitGroup
	results := make([]*ExecutorHostSubmission, 6)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			results[i], err = e.jobs.SubmitJob(adminCtx(), provisionReq(ids...))
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	var queued, skipped int
	for _, r := range results {
		require.NotNil(t, r)
		queued, skipped = queued+r.Counts.Queued, skipped+r.Counts.Skipped
	}
	assert.Equal(t, 8, queued)
	assert.Equal(t, 40, skipped)

	// 繞過判定直接插入第二個未結束的項目，由資料庫擋下
	row := model.ExecutorHostJobItem{JobID: results[0].ID, AssetID: ids[0], SourceAccountOrigin: "default", Status: model.ExecutorHostItemQueued, StepResults: "[]"}
	err := db.Create(&row).Error
	require.Error(t, err)
	assert.True(t, isActiveItemConflict(err), err)

	// 這裡的拓撲鎖是空的，幾個工作者會選到同一項：搶輸的空手而回再試一次，同一項仍只會被領走一次
	var mu sync.Mutex
	seen := map[uint]int{}
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				id, err := e.jobs.nextQueued(db, false)
				if !assert.NoError(t, err) || id == 0 {
					return
				}
				c, err := e.jobs.claim(false)
				if !assert.NoError(t, err) {
					return
				}
				if c.itemID != 0 {
					mu.Lock()
					seen[c.itemID]++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	assert.Len(t, seen, 8)
	for id, n := range seen {
		assert.Equal(t, 1, n, id)
	}
}

// 認領的判定與改狀態在同一個交易，期間一直握著拓撲鎖：撤權與搬移節點要排在它前面或後面，不會插在中間。
func TestExecutorHostClaimHoldsTopologyLockPG(t *testing.T) {
	db := openPGTopologyDB(t)
	old := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = old })
	e := newJobEnv(t, db)
	e.assets.SetTopologyPermissionPort(&pgTopologyPort{})
	e.submit(provisionReq(e.hosts("lock", 1)...))
	held := int64(-1)
	e.jobs.workers.beforeClaim = func(tx *gorm.DB, _ uint) {
		assert.NoError(t, tx.Raw(pgHeldTopologyLockSQL, pgTopologyClassForTest).Scan(&held).Error)
	}
	c, err := e.jobs.claim(false)
	require.NoError(t, err)
	assert.True(t, c.run)
	assert.EqualValues(t, 1, held, "改狀態之前仍握著拓撲鎖")
}

// 腳本送出後沒有收到確定結果的，結束稽核一律是「結果不確定」；主機明確回報失敗的仍是失敗。
// 執行到一半服務重啟的補記見 TestExecutorHostRecoverInterrupted。
func TestExecutorHostEndAuditStatus(t *testing.T) {
	const prefix = "cx"
	parsed := func(lines ...string) hostRunResult {
		out := ""
		for _, l := range lines {
			out += prefix + " " + l + "\n"
		}
		r := parseHostResult([]byte(out), prefix, nil, true)
		r.ScriptSent = true
		return r
	}
	for name, tc := range map[string]struct {
		result hostRunResult
		reason string
		status model.AuditStatus
		counts ExecutorHostItemCounts
	}{
		"逾時":     {hostLost("write", model.ExecutorHostTimeout), model.ExecutorHostTimeout, model.StatusUnknown, ExecutorHostItemCounts{Interrupted: 1}},
		"斷線":     {parsed("start", "phase write"), model.ExecutorHostInterrupted, model.StatusUnknown, ExecutorHostItemCounts{Interrupted: 1}},
		"輸出無法判讀": {parsed("start", "phase write", "end ok", "end ok"), model.ExecutorHostOutputMalformed, model.StatusUnknown, ExecutorHostItemCounts{Interrupted: 1}},
		"明確失敗":   {parsed("start", "phase write", "end fail write rule "+model.ExecutorHostRuleWriteFailed), model.ExecutorHostRuleWriteFailed, model.StatusFailure, ExecutorHostItemCounts{Failed: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			id := e.hosts("end", 1)[0]
			e.host = func(context.Context, uint, hostRequest) hostRunResult { return tc.result }
			out := e.submit(provisionReq(id))
			e.drain()
			item := e.itemsOf(out.ID)[id]
			assert.Equal(t, tc.reason, item.ReasonCode)
			done := e.auditsByCorrelation(model.AccountOpExecutorHostDone)[item.CorrelationID]
			require.Len(t, done, 1)
			assert.Equal(t, tc.status, done[0].row.Status)
			assert.Equal(t, tc.counts, e.summary(out.ID).Counts, "沒有確定結果的不算成功也不算失敗")
		})
	}
}
