package asset

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 偵錯資訊的匯出：工作摘要的台數與原因、檔案內容，以及交出檔案之前的稽核。

func (e *jobEnv) debugSummary(ctx context.Context, jobID uint) ExecutorHostDebugSummary {
	e.t.Helper()
	out, err := e.jobs.Get(ctx, jobID)
	require.NoError(e.t, err)
	require.NotNil(e.t, out.ExecutorHostDebugField)
	require.NotNil(e.t, out.DebugExport)
	return *out.DebugExport
}

func (e *jobEnv) exportAudits() (rows []model.AuditLog) {
	e.t.Helper()
	require.NoError(e.t, e.db.Where("details LIKE ?", `%"operation":"executor_host_job_debug_export"%`).Order("id").Find(&rows).Error)
	return rows
}

// export 匯出並收下檔案。
func (e *jobEnv) export(ctx context.Context, jobID uint) (file *ExecutorHostDebugExport, err error) {
	err = e.jobs.ExportDebug(ctx, jobID, func(f *ExecutorHostDebugExport, _ []byte) { file = f })
	return file, err
}

// setItem 直接改這台的項目，等同時間經過或舊版寫下的資料。
func (e *jobEnv) setItem(assetID uint, fields map[string]any) {
	e.t.Helper()
	require.NoError(e.t, e.db.Model(&model.ExecutorHostJobItem{}).Where("asset_id = ?", assetID).UpdateColumns(fields).Error)
}

// refuse 匯出被拒：沒有檔案，也沒有匯出的稽核。
func (e *jobEnv) refuse(ctx context.Context, jobID uint) error {
	e.t.Helper()
	before := len(e.exportAudits())
	out, err := e.export(ctx, jobID)
	require.Error(e.t, err)
	assert.Nil(e.t, out)
	assert.Len(e.t, e.exportAudits(), before)
	return err
}

func deniedWith(excerpt, cause string) hostRunResult {
	r := denied(cause)
	if excerpt != "" {
		r.Debug.SudoMessage, r.Debug.SudoMessageExcerpt = model.ExecutorHostMessageOther, excerpt
	}
	return r
}

const markless = `[{"step":"connect","result":"failed","reason":"EXECUTOR_HOST_ESCALATION_DENIED","at":"2026-12-01T00:00:00Z"}]`

// 六個原因各一例，依順序取第一個符合的；匯出被拒時帶同一個值。
func TestExecutorHostDebugUnavailableReasons(t *testing.T) {
	old := map[string]any{"ended_at": time.Now().Add(-31 * 24 * time.Hour)}
	expire := func(e *jobEnv, id uint) { e.setItem(id, old) }
	upgrade := func(e *jobEnv, id uint) { e.setItem(id, map[string]any{"debug_info": "", "step_results": markless}) }
	for name, tc := range map[string]struct {
		// first 第一台的結果；其餘的台都成功
		first  hostRunResult
		after  func(e *jobEnv, id uint)
		want   string
		remove bool
	}{
		"全部成功":        {hostOK(model.ExecutorHostOriginCreated, 1005), nil, ExecutorHostDebugAllSucceeded, false},
		"連不上":         {hostFailure(model.ExecutorHostConnectionFailed), nil, ExecutorHostDebugNone, false},
		"腳本送出後輸出超量":   {hostLost("write", model.ExecutorHostOutputLimit), nil, ExecutorHostDebugNone, false},
		"滿期未清":        {denied(""), expire, ExecutorHostDebugExpired, false},
		"滿期已清":        {denied(""), func(e *jobEnv, id uint) { expire(e, id); require.NoError(e.t, e.jobs.clearDiagnostics()) }, ExecutorHostDebugExpired, false},
		"升級前":         {denied(""), upgrade, ExecutorHostDebugBeforeUpgrade, false},
		"移除時第二次連線失敗":  {denied(""), upgrade, ExecutorHostDebugNone, true},
		"移除時滿期仍寫明已清除": {denied(""), expire, ExecutorHostDebugExpired, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			ids := e.hosts("why", 2)
			e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
				if id == ids[0] {
					return tc.first
				}
				return hostOK(model.ExecutorHostOriginCreated, 1005)
			}
			out := e.submit(provisionReq(ids...))
			assert.Equal(t, ExecutorHostDebugSummary{ByReason: []ExecutorHostDebugReason{}, UnavailableReason: ExecutorHostDebugNotEnded}, e.debugSummary(adminCtx(), out.ID))
			assert.ErrorIs(t, e.refuse(adminCtx(), out.ID), ErrExecutorHostJobNotEnded)
			e.drain()
			if tc.after != nil {
				tc.after(e, ids[0])
			}
			if tc.remove {
				require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id = ?", out.ID).Update("action", model.ExecutorHostActionRemove).Error)
			}
			got := e.debugSummary(adminCtx(), out.ID)
			failed := 1
			if tc.want == ExecutorHostDebugAllSucceeded {
				failed = 0
			}
			assert.Equal(t, ExecutorHostDebugSummary{ByReason: []ExecutorHostDebugReason{}, WithoutCount: failed, UnavailableReason: tc.want}, got)
			var empty *ExecutorHostDebugEmptyError
			require.ErrorAs(t, e.refuse(adminCtx(), out.ID), &empty)
			assert.Equal(t, tc.want, empty.Reason)
		})
	}
}

// 取得 root 失敗的七個碼沒有記號時都是升級前；其他碼不是。
func TestExecutorHostDebugBeforeUpgradeCodes(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("codes", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	e.setItem(id, map[string]any{"debug_info": "", "step_results": markless})
	before := []string{model.ExecutorHostEscalationDenied, model.ExecutorHostEscalationNeedsPassword, model.ExecutorHostEscalationPasswordRejected,
		model.ExecutorHostEscalationUnavailable, model.ExecutorHostRootNotReady, model.ExecutorHostSudoMissing, model.ExecutorHostSudoRequiresTTY}
	for _, code := range before {
		e.setItem(id, map[string]any{"reason_code": code})
		assert.Equal(t, ExecutorHostDebugBeforeUpgrade, e.debugSummary(adminCtx(), out.ID).UnavailableReason, code)
	}
	for _, code := range []string{model.ExecutorHostOutputLimit, model.ExecutorHostLoginFailed, model.ExecutorHostTimeout, model.ExecutorHostInterrupted, model.ExecutorHostUnexpected} {
		e.setItem(id, map[string]any{"reason_code": code})
		assert.Equal(t, ExecutorHostDebugNone, e.debugSummary(adminCtx(), out.ID).UnavailableReason, code)
	}
}

// 範圍外的主機有沒有偵錯資訊，摘要的這一欄逐字相同，匯出的錯誤也相同，都不帶台數；看得到的已清除時也是同一個原因。
func TestExecutorHostDebugOutsideScope(t *testing.T) {
	type seen struct{ summary, refusal string }
	look := func(inside, outside hostRunResult, expired bool) seen {
		e := newJobEnv(t, setupCredentialDB(t))
		ids := e.hosts("scope", 3)
		e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
			if id == ids[0] {
				return inside
			}
			return outside
		}
		out := e.submit(provisionReq(ids...))
		e.drain()
		if expired {
			e.setItem(ids[0], map[string]any{"ended_at": time.Now().Add(-31 * 24 * time.Hour)})
		}
		e.scope.limited[2] = true
		e.scope.set(ids[1], true)
		e.scope.set(ids[2], true)
		raw, err := json.Marshal(e.debugSummary(userCtx(2, "u-2"), out.ID))
		require.NoError(t, err)
		return seen{string(raw), e.refuse(userCtx(2, "u-2"), out.ID).Error()}
	}
	lost, ok := hostFailure(model.ExecutorHostConnectionFailed), hostOK(model.ExecutorHostOriginCreated, 1005)
	with := look(lost, deniedWith("sudo: odd", "su_only"), false)
	assert.Equal(t, with, look(lost, ok, false), "範圍外有沒有偵錯資訊看不出來")
	assert.Equal(t, `{"exportable_count":0,"by_reason":[],"excerpt_count":0,"without_count":1,"unavailable_reason":"none_in_scope"}`, with.summary)
	assert.Contains(t, look(ok, denied(""), false).summary, `"unavailable_reason":"none_in_scope"`)
	assert.Contains(t, look(denied(""), ok, true).summary, `"unavailable_reason":"none_in_scope"`)
}

// 發起者之後一台都管不到：摘要讀得到，沒有可匯出的。沒有交集的別人與工作不存在相同。
func TestExecutorHostDebugNothingVisible(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("gone", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	e.scope.set(id, true)
	e.scope.limited[1], e.scope.limited[2] = true, true
	assert.Equal(t, ExecutorHostDebugSummary{ByReason: []ExecutorHostDebugReason{}, UnavailableReason: ExecutorHostDebugNoneInScope}, e.debugSummary(adminCtx(), out.ID))
	var empty *ExecutorHostDebugEmptyError
	require.ErrorAs(t, e.refuse(adminCtx(), out.ID), &empty)
	assert.Equal(t, ExecutorHostDebugNoneInScope, empty.Reason)
	assert.ErrorIs(t, e.refuse(userCtx(2, "u-2"), out.ID), ErrExecutorHostJobNotFound)
	assert.ErrorIs(t, e.refuse(adminCtx(), out.ID+100), ErrExecutorHostJobNotFound)
}

// 測試登入與盤點、掛上共用憑證的工作沒有這一欄的內容；以 API token 讀取時連欄位都沒有。
func TestExecutorHostDebugFieldPresence(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("field", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	fields := func(ctx context.Context) map[string]any {
		t.Helper()
		sum, err := e.jobs.Get(ctx, out.ID)
		require.NoError(t, err)
		raw, err := json.Marshal(sum)
		require.NoError(t, err)
		var m map[string]any
		require.NoError(t, json.Unmarshal(raw, &m))
		return m
	}
	byToken := model.WithAPITokenRef(model.WithRequestCredential(adminCtx(), model.RequestCredentialAPIToken), model.APITokenRef{ID: 7, Name: "ci"})
	assert.Equal(t, 1.0, fields(adminCtx())["debug_export"].(map[string]any)["exportable_count"])
	assert.NotContains(t, fields(byToken), "debug_export")
	assert.NotContains(t, fields(byToken), "unavailable_reason")
	for _, action := range []string{model.ExecutorHostActionVerify, model.ExecutorHostActionAttach} {
		require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id = ?", out.ID).Update("action", action).Error)
		got := fields(adminCtx())
		assert.Contains(t, got, "debug_export")
		assert.Nil(t, got["debug_export"], action)
		assert.NotContains(t, fields(byToken), "debug_export")
		var empty *ExecutorHostDebugEmptyError
		require.ErrorAs(t, e.refuse(adminCtx(), out.ID), &empty)
		assert.Equal(t, ExecutorHostDebugNone, empty.Reason)
	}
}

// 120 台裡 23 台失敗、20 台有偵錯資訊：摘要與檔案同樣是 20 台；其中 3 台不在範圍內的人兩邊都是 17 台。
// 檔案的編號、順序與內容都對得回逐台結果，不含資產名稱、位址與帳號名；每次匯出恰一筆稽核。
func TestExecutorHostDebugExportFile(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("secretname", 120)
	at := map[uint]int{}
	for n, id := range ids {
		at[id] = n
	}
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		switch n := at[id]; {
		case n < 14:
			return deniedWith(map[bool]string{true: "sudo: odd host"}[n < 2], "su_only")
		case n < 18:
			r := denied("")
			r.Reason, r.Debug.Reason = model.ExecutorHostEscalationUnavailable, model.ExecutorHostEscalationUnavailable
			return r
		case n < 20:
			r := denied("")
			r.Reason, r.Debug.Reason = model.ExecutorHostRootNotReady, model.ExecutorHostRootNotReady
			return r
		case n < 23:
			return hostFailure(model.ExecutorHostConnectionFailed)
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	out := e.submit(provisionReq(ids...))
	e.drain()
	// 略過與取消不計入
	e.setItem(ids[118], map[string]any{"status": model.ExecutorHostItemSkipped, "reason_code": model.ExecutorHostSkipItemActive})
	e.setItem(ids[119], map[string]any{"status": model.ExecutorHostItemCancelled, "reason_code": model.ExecutorHostCancelledByUser})
	// 結束時間打散：順序不能剛好等於編號
	for n := range 20 {
		e.setItem(ids[n], map[string]any{"ended_at": time.Now().Add(-time.Duration((n*7)%20) * time.Minute)})
	}
	check := func(ctx context.Context, user string, reasons []ExecutorHostDebugReason, excerpts, without int) {
		t.Helper()
		total := 0
		for _, r := range reasons {
			total += r.Count
		}
		audited := len(e.exportAudits())
		assert.Equal(t, ExecutorHostDebugSummary{ExportableCount: total, ByReason: reasons, ExcerptCount: excerpts, WithoutCount: without}, e.debugSummary(ctx, out.ID))
		file, err := e.export(ContextWithClientIP(ctx, "192.0.2.77"), out.ID)
		require.NoError(t, err)
		assert.Equal(t, []any{1, out.ID, model.ExecutorHostActionProvision, total, excerpts, reasons}, []any{file.Format, file.JobID, file.Action, file.ExportedCount, file.ExcerptCount, file.ByReason})
		assert.WithinDuration(t, time.Now(), file.ExportedAt, time.Minute)

		var want []ExecutorHostDebugExportItem
		for page := 1; page <= 2; page++ {
			rows, _ := e.read(ctx, out.ID, ExecutorHostItemQuery{Page: page, PageSize: 100})
			for _, r := range rows {
				if r.DebugInfo != nil {
					want = append(want, ExecutorHostDebugExportItem{ItemID: r.ID, Status: r.Status, ReasonCode: r.ReasonCode, Cause: r.Cause,
						StartedAt: r.StartedAt, EndedAt: r.EndedAt, DebugInfo: r.DebugInfo})
				}
			}
		}
		require.Len(t, want, total)
		assert.Equal(t, want, file.Items, "與逐台結果同樣的內容與順序")

		raw, err := json.Marshal(file)
		require.NoError(t, err)
		var assets []model.Asset
		require.NoError(t, e.db.Find(&assets).Error)
		var accounts []model.AssetAccount
		require.NoError(t, e.db.Find(&accounts).Error)
		require.NotEmpty(t, assets)
		words := []string{"secretname", "out_of_scope", user}
		for _, a := range assets {
			words = append(words, a.Name, a.Host)
		}
		for _, a := range accounts {
			// root 同時是固定欄位名的一部分（root_via、root_ready）
			if a.Username != "root" {
				words = append(words, a.Username)
			}
		}
		for _, w := range words {
			assert.NotContains(t, string(raw), w)
		}

		rows := e.exportAudits()
		require.Len(t, rows, audited+1)
		row := rows[audited]
		assert.JSONEq(t, fmt.Sprintf(`{"resource":"executor_host_job","operation":"executor_host_job_debug_export","job_id":%d,"action":"provision","exported_count":%d}`, out.ID, total), row.Details)
		assert.Equal(t, []any{model.ActionRead, model.ResourceExecutorHostJob, model.StatusSuccess, user, "192.0.2.77", out.ID},
			[]any{row.Action, row.Resource, row.Status, row.Username, row.ClientIP, *row.ResourceID})
	}
	reason := func(a, b, c int) []ExecutorHostDebugReason {
		return []ExecutorHostDebugReason{{model.ExecutorHostEscalationDenied, a}, {model.ExecutorHostEscalationUnavailable, b}, {model.ExecutorHostRootNotReady, c}}
	}
	check(adminCtx(), "admin", reason(14, 4, 2), 2, 3)
	e.scope.limited[2] = true
	for _, n := range []int{0, 14, 18} {
		e.scope.set(ids[n], true)
	}
	check(userCtx(2, "other-user"), "other-user", reason(13, 3, 1), 1, 3)
}

// 稽核寫不進去就不交出檔案。
func TestExecutorHostDebugExportAuditFailure(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("audit", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	sink := e.jobs.executors.accounts.auditTx
	e.jobs.executors.accounts.auditTx = &failFirstSink{TxSink: sink}
	assert.ErrorContains(t, e.refuse(adminCtx(), out.ID), "audit down")
	file, err := e.export(adminCtx(), out.ID)
	require.NoError(t, err)
	assert.Equal(t, 1, file.ExportedCount)
	assert.Len(t, e.exportAudits(), 1)
	e.jobs.executors.accounts.auditTx = nil
	e.refuse(adminCtx(), out.ID)
}

// 同時處理的匯出有上限，等候也有時限；放掉之後照常。呼叫端已離開的不處理，也不留成功的紀錄。
func TestExecutorHostDebugExportBounded(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("slots", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	e.jobs.exportWait = 50 * time.Millisecond
	for range hostDebugExportSlots {
		e.jobs.exports <- struct{}{}
	}
	assert.ErrorIs(t, e.refuse(adminCtx(), out.ID), ErrExecutorHostExportBusy, "等不到名額")
	for range hostDebugExportSlots {
		<-e.jobs.exports
	}
	e.jobs.exportWait = hostDebugExportWait
	gone, cancel := context.WithCancel(adminCtx())
	cancel()
	assert.ErrorIs(t, e.refuse(gone, out.ID), context.Canceled)
	for range hostDebugExportSlots + 1 {
		_, err := e.export(adminCtx(), out.ID)
		require.NoError(t, err)
	}
	assert.Empty(t, e.jobs.exports, "用完都放掉")
	assert.Less(t, hostDebugExportWait, hostDebugExportTimeout, "先到的處理到時限時，跟著排隊的已經先被拒")
	assert.Less(t, hostDebugExportWait+hostDebugExportTimeout, 60*time.Second, "短於介面與代理等待的時間")
}

// blockQueries 讓匯出的查詢停住，直到呼叫端的時限到了或取消，等同資料庫沒有回應。
func (e *jobEnv) blockQueries() {
	e.t.Helper()
	const name = "test:block"
	require.NoError(e.t, e.db.Callback().Query().Before("gorm:query").Register(name, func(tx *gorm.DB) {
		<-tx.Statement.Context.Done()
		_ = tx.AddError(tx.Statement.Context.Err())
	}))
	e.t.Cleanup(func() { _ = e.db.Callback().Query().Remove(name) })
}

func (e *jobEnv) exportsHeld(n int) {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return len(e.jobs.exports) == n }, 5*time.Second, time.Millisecond)
}

// 前兩人處理到時限，其他人錯開排隊：排隊的到等候的時限就被拒，不會在名額讓出來之後才逾時。
func TestExecutorHostDebugExportQueueBehindStuck(t *testing.T) {
	e := newJobEnv(t, openCredentialDB(t, filepath.Join(t.TempDir(), "export.db")))
	id := e.hosts("stuck", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	e.jobs.exportWait, e.jobs.exportTimeout = 300*time.Millisecond, 1500*time.Millisecond
	e.blockQueries()
	run := func(user uint) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := e.export(userCtx(user, fmt.Sprintf("u-%d", user)), out.ID)
			done <- err
		}()
		return done
	}
	var stuck, queued []<-chan error
	for n := range hostDebugExportSlots {
		stuck = append(stuck, run(uint(n+2)))
	}
	e.exportsHeld(hostDebugExportSlots)
	for n := range 4 {
		time.Sleep(50 * time.Millisecond)
		queued = append(queued, run(uint(n+10)))
	}
	for n, done := range queued {
		assert.ErrorIs(t, <-done, ErrExecutorHostExportBusy, "排隊的第 %d 人", n+1)
	}
	for _, done := range stuck {
		err := <-done
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.NotErrorIs(t, err, ErrExecutorHostExportBusy, "處理途中逾時不是忙碌")
	}
	assert.Empty(t, e.jobs.exports)
	require.NoError(t, e.db.Callback().Query().Remove("test:block"))
	assert.Empty(t, e.exportAudits())
	for _, user := range []uint{2, 10} {
		_, err := e.export(userCtx(user, "again"), out.ID)
		assert.NoError(t, err, "之後可以再匯出")
	}
}

// 排隊之後才拿到名額的人，處理的時限從拿到名額起算，不是等候剩下的時間。
func TestExecutorHostDebugExportFullTimeAfterWaiting(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("full", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	var deadline time.Time
	require.NoError(t, e.db.Callback().Query().Before("gorm:query").Register("test:deadline", func(tx *gorm.DB) {
		if at, ok := tx.Statement.Context.Deadline(); ok && deadline.IsZero() {
			deadline = at
		}
	}))
	for range hostDebugExportSlots {
		e.jobs.exports <- struct{}{}
	}
	done := make(chan error, 1)
	go func() {
		_, err := e.export(adminCtx(), out.ID)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	released := time.Now()
	<-e.jobs.exports
	require.NoError(t, <-done)
	<-e.jobs.exports
	assert.False(t, deadline.Before(released.Add(hostDebugExportTimeout)), "還剩 %v", deadline.Sub(released))
}

// 排隊中或處理中取消都立即結束，名額與每人的標記歸還，沒有匯出的稽核。
func TestExecutorHostDebugExportCancel(t *testing.T) {
	e := newJobEnv(t, openCredentialDB(t, filepath.Join(t.TempDir(), "export.db")))
	id := e.hosts("cancel", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	cancelAfter := func(ready func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(adminCtx())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := e.export(ctx, out.ID)
			done <- err
		}()
		ready()
		start := time.Now()
		cancel()
		assert.ErrorIs(t, <-done, context.Canceled)
		assert.Less(t, time.Since(start), hostDebugExportWait/4)
	}
	for range hostDebugExportSlots {
		e.jobs.exports <- struct{}{}
	}
	cancelAfter(func() { time.Sleep(50 * time.Millisecond) })
	assert.Len(t, e.jobs.exports, hostDebugExportSlots, "排隊中取消不會動到別人的名額")
	for range hostDebugExportSlots {
		<-e.jobs.exports
	}
	e.blockQueries()
	cancelAfter(func() { e.exportsHeld(1) })
	assert.Empty(t, e.jobs.exports)
	require.NoError(t, e.db.Callback().Query().Remove("test:block"))
	assert.Empty(t, e.exportAudits())
	_, err := e.export(adminCtx(), out.ID)
	assert.NoError(t, err)
}

// 內容編碼不了就回錯誤，不交出檔案，也沒有匯出的稽核。
func TestExecutorHostDebugExportEncodeFailure(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("encode", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	// JSON 的時間只到西元 9999 年
	beyond := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, e.db.Callback().Query().After("gorm:query").Register("test:beyond", func(tx *gorm.DB) {
		if rows, ok := tx.Statement.Dest.(*[]model.ExecutorHostJobItem); ok {
			for i := range *rows {
				(*rows)[i].StartedAt = &beyond
			}
		}
	}))
	assert.ErrorContains(t, e.refuse(adminCtx(), out.ID), "編碼偵錯資訊的匯出檔失敗")
	assert.Empty(t, e.jobs.exports)
	require.NoError(t, e.db.Callback().Query().Remove("test:beyond"))
	_, err := e.export(adminCtx(), out.ID)
	require.NoError(t, err)
	assert.Len(t, e.exportAudits(), 1)
}

// 同一個人同時只能有一個，送完之前再送就被拒，不等候也不占共用的名額；別人照常。內容編碼好之後才送出，
// 送出期間不占名額與資料庫連線。被拒的不影響之後的匯出。
func TestExecutorHostDebugExportOnePerUser(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("mine", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	sent := 0
	require.NoError(t, e.jobs.ExportDebug(adminCtx(), out.ID, func(file *ExecutorHostDebugExport, body []byte) {
		sent++
		var decoded ExecutorHostDebugExport
		require.NoError(t, json.Unmarshal(body, &decoded))
		assert.Equal(t, file.Items[0].ItemID, decoded.Items[0].ItemID)
		assert.Empty(t, e.jobs.exports, "送出時已放掉共用的名額")
		start := time.Now()
		assert.ErrorIs(t, e.refuse(adminCtx(), out.ID), ErrExecutorHostExportBusy)
		assert.Less(t, time.Since(start), hostDebugExportTimeout/4, "不等候")
		_, err := e.export(userCtx(2, "u-2"), out.ID)
		assert.NoError(t, err, "別人不受影響")
	}))
	assert.Equal(t, 1, sent)
	_, err := e.export(adminCtx(), out.ID)
	require.NoError(t, err)
	assert.Error(t, e.refuse(adminCtx(), out.ID+100))
	_, err = e.export(adminCtx(), out.ID)
	assert.NoError(t, err, "失敗的也要放掉")
}

// 同一個工作同時有已清除與升級前的項目時是已清除；有略過或取消的項目時不是全部成功。
func TestExecutorHostDebugReasonOrder(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("mixed", 2)
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(ids...))
	e.drain()
	e.setItem(ids[0], map[string]any{"ended_at": time.Now().Add(-31 * 24 * time.Hour)})
	e.setItem(ids[1], map[string]any{"debug_info": "", "step_results": markless})
	assert.Equal(t, ExecutorHostDebugExpired, e.debugSummary(adminCtx(), out.ID).UnavailableReason)

	e.setItem(ids[0], map[string]any{"status": model.ExecutorHostItemSucceeded, "reason_code": "", "debug_info": "", "step_results": "[]"})
	for status, code := range map[string]string{model.ExecutorHostItemSkipped: model.ExecutorHostSkipItemActive, model.ExecutorHostItemCancelled: model.ExecutorHostCancelledByUser} {
		e.setItem(ids[1], map[string]any{"status": status, "reason_code": code, "debug_info": "", "step_results": "[]"})
		assert.Equal(t, ExecutorHostDebugSummary{ByReason: []ExecutorHostDebugReason{}, UnavailableReason: ExecutorHostDebugNone}, e.debugSummary(adminCtx(), out.ID), status)
	}
}

// 內容讀不出來的仍計入台數，內容為空。
func TestExecutorHostDebugExportUnreadable(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("bad", 2)
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(ids...))
	e.drain()
	e.setItem(ids[0], map[string]any{"debug_info": strings.Repeat("{", 3)})
	file, err := e.export(adminCtx(), out.ID)
	require.NoError(t, err)
	assert.Equal(t, e.debugSummary(adminCtx(), out.ID).ExportableCount, file.ExportedCount)
	require.Len(t, file.Items, 2)
	missing := 0
	for _, i := range file.Items {
		if i.DebugInfo == nil {
			missing++
		}
	}
	assert.Equal(t, 1, missing)
}
