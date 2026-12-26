package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 取消與重試：分組、預設納入哪幾組、從停下的步驟接續，以及重試時的重新判定。

// drain 逐一做完排隊中的項目。
func (e *jobEnv) drain() {
	e.t.Helper()
	for {
		found, err := e.jobs.step(false)
		require.NoError(e.t, err)
		if !found {
			return
		}
	}
}

func (e *jobEnv) summary(jobID uint) *ExecutorHostJobSummary {
	e.t.Helper()
	out, err := e.jobs.Get(adminCtx(), jobID)
	require.NoError(e.t, err)
	return out
}

func pickGroups(keys ...ExecutorHostRetryKey) *ExecutorHostRetryRequest {
	return &ExecutorHostRetryRequest{Groups: &keys}
}

// retryAll 走重試端點的服務，納入全部可以重試的組；並核對「會重寫主機」的台數等於新工作實際撥號的台數。
func (e *jobEnv) retryAll(jobID uint) map[uint]model.ExecutorHostJobItem {
	e.t.Helper()
	var keys []ExecutorHostRetryKey
	writes, removal := 0, (*ExecutorHostRemoveInput)(nil)
	for _, g := range e.summary(jobID).RetryGroups {
		if g.Remove != nil {
			if removal == nil {
				removal = confirmRemove(0, 0)
			}
			*removal.Created, *removal.Adopted = *removal.Created+g.Remove.Created, *removal.Adopted+g.Remove.Adopted
			removal.Confirmations = append(removal.Confirmations, g.Remove.Confirmation)
			assert.Equal(e.t, g.HostWriteCount, g.Remove.Created+g.Remove.Adopted, "%+v", g)
		}
		assert.Equal(e.t, g.Count, g.HostWriteCount+g.CheckOnlyCount+g.ClearOnlyCount, "%+v", g)
		keys, writes = append(keys, ExecutorHostRetryKey{g.Category, g.ReasonCode}), writes+g.HostWriteCount
	}
	req := pickGroups(keys...)
	req.ConfirmedRemove = removal
	out, err := e.jobs.Retry(adminCtx(), jobID, req)
	require.NoError(e.t, err)
	assert.Equal(e.t, jobID, out.RetryOfJobID)
	before := len(e.dials())
	e.drain()
	assert.Len(e.t, e.dials(), before+writes, "會重寫主機的台數")
	items := e.itemsOf(out.ID)
	for _, i := range items {
		assert.NotEqual(e.t, model.ExecutorHostItemSkipped, i.Status, i.ReasonCode)
	}
	return items
}

// 每個失敗、取消與中斷的原因碼恰好屬於一類。新增原因碼而沒有在這裡決定類別時會失敗。
func TestExecutorHostRetryCategories(t *testing.T) {
	const ready, credential, notStarted = ExecutorHostRetryReady, ExecutorHostRetryCredentialCheck, ExecutorHostRetryNotStarted
	want := map[string]string{
		model.ExecutorHostConnectionFailed: ready, model.ExecutorHostLoginFailed: credential, model.ExecutorHostHostKeyMismatch: ready,
		model.ExecutorHostHostKeyCheckFailed: ready, model.ExecutorHostLoginSecretInvalid: ready, model.ExecutorHostTimeout: ready,
		model.ExecutorHostLoginSecretUnavailable: ready, model.ExecutorHostScriptTimeout: ready, model.ExecutorHostScriptStopped: ready,
		model.ExecutorHostEscalationDenied: ready, model.ExecutorHostEscalationNeedsPassword: ready,
		model.ExecutorHostEscalationPasswordRejected: credential, model.ExecutorHostSudoMissing: ready, model.ExecutorHostSudoRequiresTTY: ready,
		model.ExecutorHostEscalationUnavailable: ready, model.ExecutorHostRootNotReady: ready, model.ExecutorHostNotRoot: ready,
		model.ExecutorHostToolMissing: ready, model.ExecutorHostSudoersDirNotUsed: ready, model.ExecutorHostSudoersInvalid: ready,
		model.ExecutorHostToolPathUnsafe: ready, model.ExecutorHostAccountExists: ready, model.ExecutorHostAdoptedUIDMismatch: ready,
		model.ExecutorHostHomePathOccupied: ready, model.ExecutorHostAccountFilesUnsafe: ready, model.ExecutorHostRuleFileConflict: ready,
		model.ExecutorHostBusy: ready, model.ExecutorHostSourceNotInList: ready, model.ExecutorHostSourceUnknown: ready,
		model.ExecutorHostHomeParentNotWritable: ready, model.ExecutorHostGroupExists: ready, model.ExecutorHostAccountToolLeftover: ready,
		model.ExecutorHostCreateAccountFailed: ready, model.ExecutorHostRuleSyntaxFailed: ready, model.ExecutorHostRuleWriteFailed: ready,
		model.ExecutorHostKeyWriteFailed: ready, model.ExecutorHostRemoveMarkerMismatch: ready, model.ExecutorHostRemoveUIDMismatch: ready,
		model.ExecutorHostRemoveHomeMismatch: ready, model.ExecutorHostRemoveHomeUnsafe: ready, model.ExecutorHostRemoveShared: ready,
		model.ExecutorHostRemoveMountPoint: ready, model.ExecutorHostRemoveProcesses: ready, model.ExecutorHostRemoveAccountFailed: ready,
		model.ExecutorHostRemoveResidue: ready, model.ExecutorHostRemoveEntriesShared: ready, model.ExecutorHostParamInvalid: ready,
		model.ExecutorHostOutputMalformed: ready, model.ExecutorHostOutputLimit: ready, model.ExecutorHostHostValueInvalid: ready,
		model.ExecutorHostRegisterFailed: ready, model.ExecutorHostLoginCheckFailed: ready, model.ExecutorHostInventoryNotAccepted: ready,
		model.ExecutorHostClearFailed: ready, model.ExecutorHostAuthorizationRevoked: notStarted, model.ExecutorHostDefaultAccountChanged: ready,
		model.ExecutorHostLoginAccountRotating: ready, model.ExecutorHostAccountBusy: ready, model.ExecutorHostProvisionOriginChanged: ready, model.ExecutorHostConsecutiveAuthFailures: notStarted,
		model.ExecutorHostTokenRevoked: notStarted, model.ExecutorHostTokenExpired: notStarted, model.ExecutorHostTokenOwnerDisabled: notStarted,
		model.ExecutorHostTokenRestored: notStarted, model.ExecutorHostTokenScopeLost: notStarted,
		model.ExecutorHostCancelledByUser: notStarted, model.ExecutorHostInterrupted: ready, model.ExecutorHostUnexpected: ready,
	}
	category := func(status, reason string, steps ...model.ExecutorHostStepResult) string {
		raw, err := json.Marshal(steps)
		require.NoError(t, err)
		return retryCategory(&hostJobItem{ExecutorHostJobItem: model.ExecutorHostJobItem{Status: status, ReasonCode: reason, StepResults: string(raw)}, steps: steps})
	}
	restore := model.ExecutorHostStepResult{Step: model.ExecutorHostStepHost, Result: model.ExecutorHostStepResultFailed, Flags: []string{model.ExecutorHostFlagRuleRestoreFailed}}
	assert.Len(t, want, len(model.ExecutorHostFailureReasons()))
	for _, code := range model.ExecutorHostFailureReasons() {
		if !assert.Contains(t, want, code, "新增的原因碼要決定重試時屬於哪一類") {
			continue
		}
		status := model.ExecutorHostItemFailed
		switch {
		case want[code] == notStarted:
			status = model.ExecutorHostItemCancelled
		case code == model.ExecutorHostInterrupted:
			status = model.ExecutorHostItemInterrupted
		}
		assert.Equal(t, want[code], category(status, code), code)
		if want[code] != notStarted {
			assert.Equal(t, ExecutorHostRetryHostCheck, category(status, code, restore), "%s：規則檔沒有還原的先到主機上看", code)
		}
	}
	rejected := func(secret string) model.ExecutorHostStepResult {
		return model.ExecutorHostStepResult{Step: model.ExecutorHostStepLoginCheck, Secret: secret, LoginCheck: &model.ExecutorHostLoginCheck{Code: model.ExecCheckLoginFailed}}
	}
	assert.Equal(t, credential, category(model.ExecutorHostItemFailed, model.ExecutorHostLoginCheckFailed, rejected(model.ExecutorHostSecretPassword)))
	assert.Equal(t, ready, category(model.ExecutorHostItemFailed, model.ExecutorHostLoginCheckFailed, rejected(model.ExecutorHostSecretKey)))
	assert.Empty(t, category(model.ExecutorHostItemSucceeded, ""))
	assert.Empty(t, category(model.ExecutorHostItemSkipped, model.ExecutorHostSkipItemActive))
}

// 不指定時只納入建議直接重試的；要納入其他的得明說。成功的從不納入。
func TestExecutorHostRetryGroupSelection(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("group", 6)
	results := map[uint]hostRunResult{ids[1]: hostEnded("check", model.ExecutorHostEscalationDenied),
		ids[2]: hostEnded("check", model.ExecutorHostEscalationPasswordRejected), ids[3]: hostEnded("write", model.ExecutorHostRuleWriteFailed),
		ids[4]: hostEnded("check", model.ExecutorHostEscalationDenied)}
	broken := results[ids[3]]
	broken.Flags = []string{model.ExecutorHostFlagRuleRestoreFailed}
	results[ids[3]] = broken
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		if r, ok := results[id]; ok {
			return r
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	out := e.submit(provisionReq(ids...))
	_, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
	assert.ErrorIs(t, err, ErrExecutorHostJobNotEnded)
	assert.Empty(t, e.summary(out.ID).RetryGroups, "還沒結束沒有分組")
	assert.False(t, e.summary(out.ID).CanRetry)
	for range 5 {
		_, err := e.jobs.step(false)
		require.NoError(t, err)
	}
	_, err = e.jobs.Cancel(adminCtx(), out.ID)
	require.NoError(t, err)

	sum := e.summary(out.ID)
	assert.True(t, sum.CanRetry)
	group := func(category, reason string, n int, selected bool) ExecutorHostRetryGroup {
		return ExecutorHostRetryGroup{Category: category, ReasonCode: reason, Count: n, DefaultSelected: selected, HostWriteCount: n}
	}
	restore := group(ExecutorHostRetryHostCheck, model.ExecutorHostRuleWriteFailed, 1, false)
	restore.NotReadyCount = 1
	assert.Equal(t, []ExecutorHostRetryGroup{group(ExecutorHostRetryReady, model.ExecutorHostEscalationDenied, 2, true),
		group(ExecutorHostRetryCredentialCheck, model.ExecutorHostEscalationPasswordRejected, 1, false), restore,
		group(ExecutorHostRetryNotStarted, model.ExecutorHostCancelledByUser, 1, false)}, sum.RetryGroups)

	before := e.tableCounts()
	for name, tc := range map[string]struct {
		req   *ExecutorHostRetryRequest
		field string
	}{
		"空清單":   {pickGroups(), "groups"},
		"不認得類別": {pickGroups(ExecutorHostRetryKey{"later", model.ExecutorHostEscalationDenied}), "groups"},
		"沒有這一組": {pickGroups(ExecutorHostRetryKey{ExecutorHostRetryReady, model.ExecutorHostTimeout}), "groups"},
		"沒有用共用": {&ExecutorHostRetryRequest{ConfirmedTotal: iptr(2)}, "confirmed_total"},
	} {
		var field *ExecutorHostJobFieldError
		_, err := e.jobs.Retry(adminCtx(), out.ID, tc.req)
		require.ErrorAs(t, err, &field, name)
		assert.Equal(t, tc.field, field.Field, name)
	}
	assert.Equal(t, before, e.tableCounts())

	results = nil
	dialed := len(e.dials())
	again, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
	require.NoError(t, err)
	assert.Equal(t, 2, again.ItemCount)
	e.drain()
	assert.ElementsMatch(t, []uint{ids[1], ids[4]}, e.dials()[dialed:], "不建議直接重試的沒有新的連線")
	assert.Equal(t, map[string]int{model.ExecutorHostItemSucceeded: 2}, countReasons(e.itemsOf(again.ID)))
	job := e.job(again.ID)
	assert.Equal(t, []any{out.ID, "cx-exec", model.ExecutorHostKeySourceGenerate}, []any{*job.RetryOfJobID, job.AccountName, job.KeySource})
	assert.Equal(t, out.ID, *e.summary(again.ID).RetryOfJobID)

	password, err := e.jobs.Retry(adminCtx(), out.ID, pickGroups(ExecutorHostRetryKey{ExecutorHostRetryCredentialCheck, model.ExecutorHostEscalationPasswordRejected}))
	require.NoError(t, err)
	e.drain()
	assert.Equal(t, ids[2], e.dials()[len(e.dials())-1])
	assert.Equal(t, 1, password.ItemCount)
}

// 取消只動排隊中的，執行中的照常做完；三種來源的已取消都能重試，但不預設納入。
func TestExecutorHostCancelAndRetryCancelled(t *testing.T) {
	for name, tc := range map[string]struct {
		reason string
		stop   func(e *jobEnv, jobID uint)
		n      int
	}{
		"手動": {model.ExecutorHostCancelledByUser, func(e *jobEnv, jobID uint) {
			c, err := e.jobs.claim(false)
			require.NoError(e.t, err)
			got, err := e.jobs.Cancel(adminCtx(), jobID)
			require.NoError(e.t, err)
			assert.Equal(e.t, ExecutorHostCancellation{ID: jobID, Status: model.ExecutorHostJobRunning, CancelledCount: 7, RunningCount: 1}, *got)
			e.jobs.execute(c)
			require.NoError(e.t, e.jobs.settle(c.jobID))
			assert.Equal(e.t, model.ExecutorHostJobCancelled, e.job(jobID).Status)
			assert.Equal(e.t, 1, countReasons(e.itemsOf(jobID))[model.ExecutorHostItemSucceeded], "執行中的那一台做完並有結果")
			sum := e.summary(jobID)
			assert.Equal(e.t, "user-1", sum.CancelledByName)
			assert.NotNil(e.t, sum.CancelledAt)
			assert.False(e.t, sum.CanCancel)

			before := e.tableCounts()
			_, err = e.jobs.Cancel(adminCtx(), jobID)
			assert.ErrorIs(e.t, err, ErrExecutorHostNothingQueued)
			assert.Equal(e.t, before, e.tableCounts(), "沒有取消到任何一台就不留稽核")
			var rows []model.AuditLog
			require.NoError(e.t, e.db.Where("details LIKE ?", `%"executor_host_job_cancel"%`).Find(&rows).Error)
			require.Len(e.t, rows, 1)
			assert.Equal(e.t, []any{model.ActionUpdate, model.ResourceExecutorHostJob, jobID, uint(1)}, []any{rows[0].Action, rows[0].Resource, *rows[0].ResourceID, rows[0].UserID})
			assert.JSONEq(e.t, fmt.Sprintf(`{"resource":"executor_host_job","operation":"executor_host_job_cancel","job_id":%d,"action":"provision","cancelled_count":7}`, jobID), rows[0].Details)
		}, 7},
		"連續驗證失敗": {model.ExecutorHostConsecutiveAuthFailures, func(e *jobEnv, jobID uint) {
			e.host = func(context.Context, uint, hostRequest) hostRunResult {
				return hostRunResult{Reason: model.ExecutorHostLoginFailed, Secret: model.ExecutorHostSecretPassword}
			}
			e.drain()
			sum := e.summary(jobID)
			assert.Equal(e.t, model.ExecutorHostConsecutiveAuthFailures, sum.StopReason)
			require.NotNil(e.t, sum.AutoStop)
			assert.Equal(e.t, []int{5, 3, 0, 0}, []int{sum.AutoStop.Threshold, sum.AutoStop.CancelledCount, sum.AutoStop.InFlightCount, sum.AutoStop.InFlightFailed})
		}, 3},
		"授權失效": {model.ExecutorHostAuthorizationRevoked, func(e *jobEnv, _ uint) {
			e.auth.denyFor(1, CapExecutorManage)
			e.drain()
			e.auth.actorDenied = nil
		}, 8},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			out := e.submit(provisionReq(e.hosts("stop", 8)...))
			tc.stop(e, out.ID)
			assert.Equal(t, tc.n, countReasons(e.itemsOf(out.ID))["cancelled:"+tc.reason])
			_, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
			assert.ErrorIs(t, err, ErrExecutorHostRetryEmpty)

			e.host = func(context.Context, uint, hostRequest) hostRunResult {
				return hostOK(model.ExecutorHostOriginCreated, 1005)
			}
			dialed := len(e.dials())
			again, err := e.jobs.Retry(adminCtx(), out.ID, pickGroups(ExecutorHostRetryKey{ExecutorHostRetryNotStarted, tc.reason}))
			require.NoError(t, err)
			e.drain()
			assert.Equal(t, map[string]int{model.ExecutorHostItemSucceeded: tc.n}, countReasons(e.itemsOf(again.ID)))
			assert.Len(t, e.dials(), dialed+tc.n)
		})
	}
}

// 停在哪一步就從哪一步接續。兩個服務的呼叫次數證明做完的沒有再做一次。
func TestExecutorHostRetryResumesWhereItStopped(t *testing.T) {
	type calls struct{ dials, checks, scans int }
	for name, tc := range map[string]struct {
		action string
		break_ func(e *jobEnv, on bool)
		want   calls
	}{
		"停在登錄後": {model.ExecutorHostActionProvision, func(e *jobEnv, on bool) {
			e.host = func(context.Context, uint, hostRequest) hostRunResult {
				if on {
					return hostLost("write", model.ExecutorHostTimeout)
				}
				return hostOK(model.ExecutorHostOriginCreated, 1005)
			}
		}, calls{1, 1, 1}},
		"停在測試登入": {model.ExecutorHostActionProvision, func(e *jobEnv, on bool) {
			if on {
				e.check = func(uint) *ExecutorLoginCheckResult {
					return &ExecutorLoginCheckResult{Code: model.ExecCheckConnectionFailed}
				}
			}
		}, calls{0, 1, 1}},
		"停在盤點":        {model.ExecutorHostActionProvision, func(e *jobEnv, on bool) { e.noScan = on }, calls{0, 0, 1}},
		"只測試與盤點，停在盤點": {model.ExecutorHostActionVerify, func(e *jobEnv, on bool) { e.noScan = on }, calls{0, 0, 1}},
		"主機已移除，停在清除": {model.ExecutorHostActionRemove, func(e *jobEnv, on bool) {
			const hook = "clear-down"
			if on {
				require.NoError(e.t, e.db.Callback().Delete().Before("gorm:delete").Register(hook, func(tx *gorm.DB) { _ = tx.AddError(errors.New("down")) }))
			} else {
				require.NoError(e.t, e.db.Callback().Delete().Remove(hook))
			}
		}, calls{0, 0, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			id := e.hosts("resume", 1)[0]
			req := provisionReq(id)
			if tc.action != model.ExecutorHostActionProvision {
				e.executor(id, deployed(""))
				req = &ExecutorHostJobRequest{Action: tc.action, AssetIDs: []uint{id}}
			}
			tc.break_(e, true)
			out := e.submit(req)
			e.drain()
			first := e.itemsOf(out.ID)[id]
			require.NotEqual(t, model.ExecutorHostItemSucceeded, first.Status)

			checks := 0
			e.check = func(uint) *ExecutorLoginCheckResult { checks++; return checkPassed() }
			tc.break_(e, false)
			before := calls{len(e.dials()), 0, int(e.scans)}
			second := e.retryAll(out.ID)[id]
			assert.Equal(t, model.ExecutorHostItemSucceeded, second.Status, second.ReasonCode)
			assert.Equal(t, tc.want, calls{len(e.dials()) - before.dials, checks, int(e.scans) - before.scans})
			assert.Equal(t, first.ID, *second.RetryOfItemID)
			assert.Equal(t, *first.ExecutorAccountID, *second.ExecutorAccountID)
			_, err := e.jobs.Retry(adminCtx(), second.JobID, &ExecutorHostRetryRequest{})
			assert.ErrorIs(t, err, ErrExecutorHostRetryEmpty, "成功的不能重試")
		})
	}
}

// 主機已完成而平台連續兩次寫不進去，收成結果未知（原因碼是非預期錯誤）：重試端點收下它，沿用同一個專用帳號、鑰匙與標記。
func TestExecutorHostRetryAcceptsUnknownResult(t *testing.T) {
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
	e.drain()
	first := e.itemsOf(out.ID)[id]
	require.Equal(t, model.ExecutorHostUnexpected, first.ReasonCode)
	groups := e.summary(out.ID).RetryGroups
	require.Len(t, groups, 1)
	assert.Equal(t, []any{ExecutorHostRetryReady, model.ExecutorHostUnexpected, true, 1}, []any{groups[0].Category, groups[0].ReasonCode, groups[0].DefaultSelected, groups[0].HostWriteCount})
	again, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
	require.NoError(t, err)
	e.drain()
	second := e.itemsOf(again.ID)[id]
	assert.Equal(t, model.ExecutorHostItemSucceeded, second.Status, second.ReasonCode)
	assert.Equal(t, *first.ExecutorAccountID, *second.ExecutorAccountID)
	require.Len(t, sent, 2)
	assert.Equal(t, sent[0].deploy.Marker, sent[1].deploy.Marker)
	assert.Equal(t, sent[0].deploy.PublicKey, sent[1].deploy.PublicKey)
}

// 測試登入被拒而原工作套用清單：清單沒有列到平台的位址正是原因之一，所以以現在的清單重寫主機。因別的原因沒過的、
// 或原工作不套用清單的，只重做測試登入。
func TestExecutorHostRetryRewritesWithCurrentList(t *testing.T) {
	for _, action := range []string{model.ExecutorHostActionProvision, model.ExecutorHostActionRedeploy} {
		for _, tc := range []struct {
			mode, code string
			rewrite    bool
		}{
			{model.ExecutorHostSourceApply, model.ExecCheckLoginFailed, true},
			{model.ExecutorHostSourceApply, model.ExecCheckConnectionFailed, false},
			{model.ExecutorHostSourceNone, model.ExecCheckLoginFailed, false},
		} {
			t.Run(action+"/"+tc.mode+"/"+tc.code, func(t *testing.T) {
				e := newJobEnv(t, setupCredentialDB(t))
				id := e.hosts("rewrite", 1)[0]
				req := provisionReq(id)
				if action == model.ExecutorHostActionRedeploy {
					e.executor(id, deployed(""))
					req = redeployReq(id)
				}
				req.SourceMode = tc.mode
				e.check = func(uint) *ExecutorLoginCheckResult {
					return &ExecutorLoginCheckResult{Code: tc.code, Secret: model.ExecutorHostSecretKey}
				}
				out := e.submit(req)
				e.drain()
				require.Equal(t, model.ExecutorHostStepLoginCheck, e.itemsOf(out.ID)[id].FailedStep)
				g := e.summary(out.ID).RetryGroups
				require.Len(t, g, 1)
				rewrites := map[bool]int{true: 1}[tc.rewrite]
				assert.Equal(t, []int{rewrites, rewrites, 1 - rewrites}, []int{g[0].HostWriteCount, g[0].LoginRejectedRewriteCount, g[0].CheckOnlyCount})

				e.policy.list = "198.51.100.7"
				e.check = func(uint) *ExecutorLoginCheckResult { return checkPassed() }
				second := e.retryAll(out.ID)[id]
				assert.Equal(t, model.ExecutorHostItemSucceeded, second.Status, second.ReasonCode)
				exec, err := findExecutor(e.db, id)
				require.NoError(t, err)
				prov, err := findHostProvision(e.db, exec.ID)
				require.NoError(t, err)
				want := map[string]string{model.ExecutorHostSourceApply: itemTestSources, model.ExecutorHostSourceNone: ""}[tc.mode]
				if tc.rewrite {
					want = "198.51.100.7"
				}
				assert.Equal(t, want, prov.SourceRestriction)
			})
		}
	}
}

// 先前已佈署的資產，這一次的重新佈署沒有連上：不能因為紀錄寫著已佈署就當成做完，重試要連主機，做完才更新快照。
func TestExecutorHostRetryDoesNotTrustDeployedState(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("deployed", 1)[0]
	account := e.executor(id, deployed("192.0.2.99"))
	snapshot := func() string {
		p, err := findHostProvision(e.db, account)
		require.NoError(t, err)
		return p.SourceRestriction
	}
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
	}
	req := redeployReq(id)
	req.SourceMode = model.ExecutorHostSourceApply
	out := e.submit(req)
	e.drain()
	assert.Equal(t, "192.0.2.99", snapshot())
	assert.Zero(t, e.summary(out.ID).Notices.NotReady.Count, "原本就能用的，這次沒連上不能說它不能用")
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		assert.Equal(t, "192.0.2.99", snapshot(), "主機完成之前不更新")
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	assert.Equal(t, model.ExecutorHostItemSucceeded, e.retryAll(out.ID)[id].Status)
	assert.Equal(t, itemTestSources, snapshot())
}

// 主機上移除之後又重新佈署過：先前的移除結果不能沿用，分組也要如實算成會動主機。
func TestExecutorHostRetryRemoveAfterRedeploy(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("again", 1)[0]
	e.executor(id, deployed(""))
	require.NoError(t, e.db.Callback().Delete().Before("gorm:delete").Register("down", func(tx *gorm.DB) { _ = tx.AddError(errors.New("down")) }))
	out := e.submit(&ExecutorHostJobRequest{Action: model.ExecutorHostActionRemove, AssetIDs: []uint{id}})
	e.drain()
	require.NoError(t, e.db.Callback().Delete().Remove("down"))
	require.Equal(t, model.ExecutorHostClearFailed, e.itemsOf(out.ID)[id].ReasonCode)
	assert.Equal(t, 1, e.summary(out.ID).RetryGroups[0].ClearOnlyCount)
	e.submit(redeployReq(id))
	e.drain()
	assert.Equal(t, 1, e.summary(out.ID).RetryGroups[0].HostWriteCount)
	assert.Equal(t, model.ExecutorHostItemSucceeded, e.retryAll(out.ID)[id].Status)
}

// 共用鑰匙：重算的總台數沒有超過原本確認的就沿用；超過要以新的數字再確認一次，沒有確認就沒有新工作。
func TestExecutorHostRetrySharedTotal(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("fleet", 4)
	req := provisionReq(ids[:3]...)
	req.KeySource, req.SharedCredentialName, req.ConfirmedTotal = model.ExecutorHostKeySourceGenerateShared, "fleet", iptr(3)
	down := map[uint]bool{ids[1]: true, ids[2]: true}
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		if down[id] {
			return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	out := e.submit(req)
	e.drain()
	cred := *e.job(out.ID).SharedCredentialID
	down[ids[1]] = false
	creds := e.credentials()
	again, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
	require.NoError(t, err, "沒有其他資產用這一把，不必再確認")
	assert.Equal(t, 3, *e.job(again.ID).ConfirmedTotal)
	assert.Equal(t, cred, *e.job(again.ID).SharedCredentialID)
	assert.Equal(t, creds, e.credentials(), "沿用原本產生的那一把")
	e.drain()

	e.pendingShared(ids[3], cred, 3)
	before := e.tableCounts()
	var count *ExecutorSharedHostCountError
	for _, confirmed := range []*int{nil, iptr(3)} {
		_, err = e.jobs.Retry(adminCtx(), again.ID, &ExecutorHostRetryRequest{ConfirmedTotal: confirmed})
		require.ErrorAs(t, err, &count)
		assert.Equal(t, 4, count.Count)
		assert.Equal(t, before, e.tableCounts())
	}
	down[ids[2]] = false
	last, err := e.jobs.Retry(adminCtx(), again.ID, &ExecutorHostRetryRequest{ConfirmedTotal: iptr(4)})
	require.NoError(t, err)
	e.drain()
	assert.Equal(t, model.ExecutorHostItemSucceeded, e.itemsOf(last.ID)[ids[2]].Status)
	assert.Equal(t, 4, *e.job(last.ID).ConfirmedTotal)
}

// 產生一把共用而主機步驟失敗：不論平台登錄已退回還是還在，重試都掛回同一把，不再產生。
func TestExecutorHostRetryReusesGeneratedSharedKey(t *testing.T) {
	for name, stage := range map[string]string{"動手前被拒，登錄已退回": "check", "寫入時失敗，登錄還在": "write"} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			ids := e.hosts("same-key", 2)
			req := provisionReq(ids...)
			req.KeySource, req.SharedCredentialName, req.ConfirmedTotal = model.ExecutorHostKeySourceGenerateShared, "same-key", iptr(2)
			e.host = func(context.Context, uint, hostRequest) hostRunResult {
				if stage == "check" {
					return hostEnded(stage, model.ExecutorHostEscalationDenied)
				}
				return hostEnded(stage, model.ExecutorHostRuleWriteFailed)
			}
			out := e.submit(req)
			e.drain()
			cred, creds := *e.job(out.ID).SharedCredentialID, e.credentials()
			for _, id := range ids {
				exec, err := findExecutor(e.db, id)
				require.NoError(t, err)
				assert.Equal(t, stage == "check", exec == nil)
			}
			e.host = func(context.Context, uint, hostRequest) hostRunResult {
				return hostOK(model.ExecutorHostOriginCreated, 1005)
			}
			for id, item := range e.retryAll(out.ID) {
				assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
				exec, err := findExecutor(e.db, id)
				require.NoError(t, err)
				assert.Equal(t, cred, exec.CredentialID)
			}
			assert.Equal(t, creds, e.credentials(), "沒有多一把")
		})
	}
}

func (e *jobEnv) pendingShared(assetID, cred uint, total int) {
	e.t.Helper()
	_, err := e.exec.Set(adminCtx(), assetID, &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: cred, AcknowledgedHostCount: iptr(total), ExpectedAccountID: uptr(0)})
	require.NoError(e.t, err)
}

// 主機都已完成、只重做測試登入的重試不產生也不新掛憑證，所以不要求憑證能力；夾雜要重新登錄的就要。
func TestExecutorHostRetryCredentialCapabilities(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("caps", 2)
	req := provisionReq(ids...)
	req.KeySource, req.SharedCredentialName, req.ConfirmedTotal = model.ExecutorHostKeySourceGenerateShared, "caps", iptr(2)
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		if id == ids[1] {
			return hostRunResult{Reason: model.ExecutorHostHostKeyMismatch}
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.check = func(uint) *ExecutorLoginCheckResult {
		return &ExecutorLoginCheckResult{Code: model.ExecCheckConnectionFailed}
	}
	out := e.submit(req)
	e.drain()
	e.check = func(uint) *ExecutorLoginCheckResult { return checkPassed() }
	e.auth.denyFor(1, CredCapCreate, CredCapBind)
	var missing *CapabilityDeniedError
	_, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
	require.ErrorAs(t, err, &missing, "有一台要重新登錄")
	again, err := e.jobs.Retry(adminCtx(), out.ID, pickGroups(ExecutorHostRetryKey{ExecutorHostRetryReady, model.ExecutorHostLoginCheckFailed}))
	require.NoError(t, err)
	e.drain()
	assert.Equal(t, model.ExecutorHostItemSucceeded, e.itemsOf(again.ID)[ids[0]].Status)
	assert.Equal(t, 2, *e.job(again.ID).ConfirmedTotal, "沿用原本確認的數字")
	e.auth.actorDenied = nil
	e.auth.denyFor(1, CapExecutorManage)
	_, err = e.jobs.Retry(adminCtx(), again.ID, &ExecutorHostRetryRequest{})
	assert.Error(t, err)
}

// 重試重新經過送出時的判定：資格、範圍，以及取自預設的登入帳號重取當下的預設。
func TestExecutorHostRetryJudgesAgain(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("judge", 2)
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
	}
	specified := provisionReq(ids[0])
	specified.LoginAccountID = uptr(e.loginOf(ids[0]).ID)
	fromDefault, chosen := e.submit(provisionReq(ids[1])), e.submit(specified)
	e.drain()

	e.scope.limited[2], e.scope.limited[3] = true, true
	for _, action := range []func(context.Context) error{
		func(ctx context.Context) error {
			_, err := e.jobs.Retry(ctx, chosen.ID, &ExecutorHostRetryRequest{})
			return err
		},
		func(ctx context.Context) error { _, err := e.jobs.Cancel(ctx, chosen.ID); return err },
	} {
		var missing *CapabilityDeniedError
		assert.ErrorAs(t, action(userCtx(2, "u-2")), &missing, "看得到，但不是發起者也不是全域持有者")
		e.scope.set(ids[0], true)
		assert.ErrorIs(t, action(userCtx(3, "u-3")), ErrExecutorHostJobNotFound, "看不到的與不存在相同")
		e.scope.set(ids[0], false)
	}
	assert.ErrorIs(t, func() error { _, err := e.jobs.Retry(adminCtx(), 9999, &ExecutorHostRetryRequest{}); return err }(), ErrExecutorHostJobNotFound)

	before := e.tableCounts()
	e.scope.set(ids[0], true)
	var unavailable *BatchItemsUnavailableError
	_, err := e.jobs.Retry(adminCtx(), chosen.ID, &ExecutorHostRetryRequest{})
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, 1, unavailable.Count)
	assert.Equal(t, before, e.tableCounts())
	e.scope.set(ids[0], false)

	next := map[uint]uint{}
	for _, id := range ids {
		acc, err := e.accounts.Create(WithSystemCaller(adminCtx()), id, &CreateAssetAccountRequest{Username: "ops2", Password: string(hostTestSecret())})
		require.NoError(t, err)
		require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id = ?", id).Update("is_default", false).Error)
		require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("id = ?", acc.ID).Update("is_default", true).Error)
		next[id] = acc.ID
	}
	old := *e.itemsOf(chosen.ID)[ids[0]].SourceAccountID
	a, err := e.jobs.Retry(adminCtx(), fromDefault.ID, &ExecutorHostRetryRequest{})
	require.NoError(t, err)
	b, err := e.jobs.Retry(userCtx(4, "u-4"), chosen.ID, &ExecutorHostRetryRequest{})
	require.NoError(t, err, "全域持有者可以重試別人的工作")
	got := []model.ExecutorHostJobItem{e.itemsOf(a.ID)[ids[1]], e.itemsOf(b.ID)[ids[0]]}
	assert.Equal(t, []any{next[ids[1]], model.ExecutorHostAccountOriginDefault}, []any{*got[0].SourceAccountID, got[0].SourceAccountOrigin})
	assert.Equal(t, []any{old, model.ExecutorHostAccountOriginSpecified}, []any{*got[1].SourceAccountID, got[1].SourceAccountOrigin})
	assert.EqualValues(t, 4, e.job(b.ID).InitiatedBy)

	e.scope.limited[4] = true
	own, err := e.jobs.Get(userCtx(4, "u-4"), b.ID)
	require.NoError(t, err)
	assert.Equal(t, chosen.ID, *own.RetryOfJobID)
	e.scope.set(ids[0], true)
	own, err = e.jobs.Get(userCtx(4, "u-4"), b.ID)
	require.NoError(t, err, "自己發起的看得到")
	assert.Nil(t, own.RetryOfJobID, "先前的工作看不到時不給編號")
}

// 組裡有一台移出範圍時整個拒絕，不能只重試看得到的那幾台。
func TestExecutorHostRetryGroupIncludesOutOfScope(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("partial", 2)
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
	}
	ctx := userCtx(2, "u-2")
	e.scope.limited[2] = true
	out, err := e.jobs.SubmitJob(ctx, provisionReq(ids...))
	require.NoError(t, err)
	e.drain()
	e.scope.set(ids[1], true)
	before := e.tableCounts()
	var unavailable *BatchItemsUnavailableError
	_, err = e.jobs.Retry(ctx, out.ID, &ExecutorHostRetryRequest{})
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, 1, unavailable.Count)
	assert.Equal(t, before, e.tableCounts())
}

// 專用帳號在兩次之間換過時，重試停在連線之前，不改對新的那一個測試登入與盤點；要做新的就重新送出。
func TestExecutorHostRetryAfterExecutorReplaced(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("replaced", 1)[0]
	old := e.executor(id, deployed(""))
	e.noScan = true
	out := e.submit(&ExecutorHostJobRequest{Action: model.ExecutorHostActionVerify, AssetIDs: []uint{id}})
	e.drain()
	require.Equal(t, model.ExecutorHostStepInventory, e.itemsOf(out.ID)[id].FailedStep)

	require.NoError(t, e.exec.Clear(adminCtx(), id, uptr(old)))
	next := e.executor(id, deployed(""))
	require.NotEqual(t, old, next)
	e.noScan = false
	checks := 0
	e.check = func(uint) *ExecutorLoginCheckResult { checks++; return checkPassed() }
	second := e.retryAll(out.ID)[id]
	assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostProvisionOriginChanged}, []string{second.Status, second.ReasonCode})
	assert.Equal(t, old, *second.ExecutorAccountID, "仍是原來那一個")
	assert.Equal(t, []int{0, 0}, []int{checks, int(e.scans)})

	out = e.submit(&ExecutorHostJobRequest{Action: model.ExecutorHostActionVerify, AssetIDs: []uint{id}})
	e.drain()
	third := e.itemsOf(out.ID)[id]
	assert.Equal(t, model.ExecutorHostItemSucceeded, third.Status, third.ReasonCode)
	assert.Equal(t, []any{next, 1, uint(1)}, []any{*third.ExecutorAccountID, checks, e.scans}, "重新送出的對新的那一個做")
}
