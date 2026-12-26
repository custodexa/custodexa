package asset

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

// 沒有連到主機就結束的項目，每台恰有一筆標明沒有連線的稽核；連過的由那次連線自己的稽核記載，不多寫。

// notConnected 標明沒有連線的稽核，以資產識別為鍵。
func (e *jobEnv) notConnected() map[uint][]hostAuditRow {
	e.t.Helper()
	out := map[uint][]hostAuditRow{}
	for _, rows := range e.auditsByCorrelation(model.AccountOpExecutorHostDone) {
		for _, r := range rows {
			if r.details.HostAction.NotConnected {
				out[*r.row.AssetID] = append(out[*r.row.AssetID], r)
			}
		}
	}
	return out
}

// lone 這一台恰有一筆沒有連線的稽核，內容與項目一致。
func (e *jobEnv) lone(item model.ExecutorHostJobItem) hostAuditRow {
	e.t.Helper()
	rows := e.notConnected()[item.AssetID]
	require.Len(e.t, rows, 1, item.Status+":"+item.ReasonCode)
	r := rows[0]
	assert.Equal(e.t, model.StatusFailure, r.row.Status)
	assert.Equal(e.t, item.ReasonCode, r.details.HostAction.ReasonCode)
	assert.Equal(e.t, item.FailedStep, r.details.HostAction.Step)
	assert.Equal(e.t, item.Status, r.details.HostAction.ItemStatus)
	assert.Equal(e.t, item.JobID, r.details.HostJobID)
	assert.NotEmpty(e.t, r.details.AssetName)
	assert.Empty(e.t, r.details.CorrelationID)
	assert.Nil(e.t, r.details.HostAction.SourceRestricted, "沒有寫入主機")
	assert.Nil(e.t, item.DialStartedAt)
	return r
}

func verifyReq(ids ...uint) *ExecutorHostJobRequest {
	return &ExecutorHostJobRequest{Action: model.ExecutorHostActionVerify, AssetIDs: ids}
}

func TestExecutorHostNotConnectedAudit(t *testing.T) {
	t.Run("登錄失敗", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("reg", 1)[0]
		out := e.submit(provisionReq(id))
		e.accounts.auditTx = &opSink{audit.NewTxSink(), []string{model.AccountOpExecutorHostStart}}
		e.drain()
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostRegisterFailed}, []string{item.Status, item.ReasonCode})
		r := e.lone(item)
		assert.Equal(t, "cx-exec", r.details.Username, "還沒登錄，記工作要用的帳號名")
		assert.Equal(t, model.ExecutorHostKeySourceGenerate, r.details.Source)
	})
	t.Run("執行時才略過", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		ids := e.hosts("skip", 2)
		e.executor(ids[1], deployed(""))
		out := e.submit(provisionReq(ids...))
		require.Equal(t, 1, out.Counts.Skipped, "送出前就略過的那一台")
		e.executor(ids[0], deployed(""))
		e.drain()
		items := e.itemsOf(out.ID)
		for _, id := range ids {
			assert.Equal(t, model.ExecutorHostSkipExecutorExists, items[id].ReasonCode)
		}
		e.lone(items[ids[0]])
		assert.Empty(t, e.notConnected()[ids[1]], "送出前就略過的由送出稽核的台數涵蓋")
	})
	t.Run("認領時登入帳號已換", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("claim", 1)[0]
		out := e.submit(provisionReq(id))
		require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id = ?", id).Update("is_default", false).Error)
		e.drain()
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, model.ExecutorHostDefaultAccountChanged, item.ReasonCode)
		e.lone(item)
	})
	t.Run("一直無法判定而以失敗結束", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("undecided", 1)[0]
		out := e.submit(provisionReq(id))
		e.auth.failFor(1, errors.New("db down"))
		e.jobs.workers.giveUp = time.Hour
		_, err := e.jobs.step(false)
		require.Error(t, err)
		assert.Empty(t, e.notConnected(), "還在排隊")
		e.jobs.workers.giveUp = 0
		_, err = e.jobs.step(false)
		require.Error(t, err)
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostUnexpected}, []string{item.Status, item.ReasonCode})
		e.lone(item)
	})
	t.Run("登錄前服務重啟", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("early", 1)[0]
		out := e.submit(provisionReq(id))
		_, err := e.jobs.claim(false)
		require.NoError(t, err)
		for range 2 {
			e.service()
			_, err = e.jobs.RecoverInterrupted()
			require.NoError(t, err)
		}
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, model.ExecutorHostItemInterrupted, item.Status)
		e.lone(item)
	})
	t.Run("只驗證的工作因專用帳號忙碌而沒有撥號", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("busy", 1)[0]
		exec := e.executor(id, deployed(""))
		e.checkErr = func(uint) (*ExecutorLoginCheckResult, error) { return nil, ErrExecutorCheckBusy }
		out := e.submit(verifyReq(id))
		e.drain()
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, model.ExecutorHostAccountBusy, item.ReasonCode)
		r := e.lone(item)
		assert.Equal(t, exec, r.details.AccountID)
		assert.NotZero(t, r.details.CredentialID, "引用的憑證")
	})
	t.Run("引用共用憑證而登錄失敗", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		ids := e.hosts("shared", 2)
		req := provisionReq(ids...)
		req.KeySource = model.ExecutorHostKeySourceGenerateShared
		req.SharedCredentialName = "batch-key"
		req.ConfirmedTotal = iptr(2)
		out := e.submit(req)
		e.accounts.auditTx = &opSink{audit.NewTxSink(), []string{model.AccountOpExecutorHostStart}}
		e.drain()
		cred := e.job(out.ID).SharedCredentialID
		require.NotNil(t, cred)
		for _, item := range e.itemsOf(out.ID) {
			assert.Equal(t, *cred, e.lone(item).details.CredentialID)
		}
	})
}

func TestExecutorHostConnectedItemsHaveNoExtraAudit(t *testing.T) {
	t.Run("寫過開始稽核", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		ids := e.hosts("started", 2)
		e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
			if id == ids[0] {
				return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
			}
			return hostOK(model.ExecutorHostOriginCreated, 1005)
		}
		e.check = func(uint) *ExecutorLoginCheckResult { return checkRejected(model.ExecutorHostSecretKey) }
		out := e.submit(provisionReq(ids...))
		e.drain()
		assert.Equal(t, map[string]int{"failed:" + model.ExecutorHostConnectionFailed: 1, "failed:" + model.ExecutorHostLoginCheckFailed: 1},
			countReasons(e.itemsOf(out.ID)))
		assert.Empty(t, e.notConnected())
		assert.Len(t, e.auditsByCorrelation(model.AccountOpExecutorHostDone), 2, "各自原本的那一筆結束")
	})
	t.Run("寫過開始稽核、撥號前停下", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("nodial", 1)[0]
		out := e.submit(provisionReq(id))
		e.items.runHost = func(context.Context, hostRequest, HostKeyDialContext) hostRunResult {
			return hostFailure(model.ExecutorHostLoginSecretInvalid)
		}
		e.drain()
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, "failed:"+model.ExecutorHostLoginSecretInvalid, item.Status+":"+item.ReasonCode)
		assert.NotEmpty(t, item.CorrelationID)
		assert.Nil(t, item.DialStartedAt)
		// 開始那一筆已有配對的結束；不論由哪一條路徑收尾都不再多寫
		require.NoError(t, auditHostNotConnected(e.exec.accounts.auditTx, e.db, item.ID))
		assert.Empty(t, e.notConnected())
		assert.Len(t, e.auditsByCorrelation(model.AccountOpExecutorHostDone), 1)
	})
	t.Run("只驗證的工作測試登入失敗", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("verify", 1)[0]
		e.executor(id, deployed(""))
		e.check = func(uint) *ExecutorLoginCheckResult { return checkRejected(model.ExecutorHostSecretKey) }
		out := e.submit(verifyReq(id))
		e.drain()
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, model.ExecutorHostLoginCheckFailed, item.ReasonCode)
		assert.NotNil(t, item.DialStartedAt)
		assert.Empty(t, item.CorrelationID, "沒有主機步驟，也就沒有開始稽核")
		assert.Empty(t, e.notConnected())
	})
	t.Run("重試只重做測試登入", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("again", 1)[0]
		e.check = func(uint) *ExecutorLoginCheckResult { return checkRejected(model.ExecutorHostSecretKey) }
		out := e.submit(provisionReq(id))
		e.drain()
		again := e.retry(out.ID, []model.ExecutorHostJobItem{e.itemsOf(out.ID)[id]})
		e.drain()
		item := e.itemsOf(again.ID)[id]
		assert.Equal(t, model.ExecutorHostLoginCheckFailed, item.ReasonCode)
		assert.Len(t, e.dials(), 1, "主機那一步沒有重做")
		assert.Empty(t, item.CorrelationID)
		assert.Empty(t, e.notConnected())
	})
	t.Run("只驗證的工作在連線途中服務重啟", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("midway", 1)[0]
		e.executor(id, deployed(""))
		out := e.submit(verifyReq(id))
		c, err := e.jobs.claim(false)
		require.NoError(t, err)
		require.NoError(t, markHostItemDialing(e.db, c.itemID))
		e.service()
		_, err = e.jobs.RecoverInterrupted()
		require.NoError(t, err)
		assert.Equal(t, model.ExecutorHostItemInterrupted, e.itemsOf(out.ID)[id].Status)
		assert.Empty(t, e.notConnected())
	})
	t.Run("成功與取消", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		ids := e.hosts("fine", 2)
		out := e.submit(provisionReq(ids...))
		_, err := e.jobs.step(false)
		require.NoError(t, err)
		_, err = e.jobs.Cancel(adminCtx(), out.ID)
		require.NoError(t, err)
		assert.Equal(t, map[string]int{model.ExecutorHostItemSucceeded: 1, "cancelled:" + model.ExecutorHostCancelledByUser: 1}, countReasons(e.itemsOf(out.ID)))
		assert.Empty(t, e.notConnected())
	})
}

// notConnectedSink 標明沒有連線的稽核寫不進去；stop 為真時工作停下的那一筆也寫不進去。
type notConnectedSink struct {
	port.TxSink
	needle string
	mu     sync.Mutex
	hits   int
	off    bool
}

func (s *notConnectedSink) WriteInTx(tx *gorm.DB, ev port.AuditEvent) error {
	var d map[string]any
	_ = json.Unmarshal([]byte(ev.Details), &d)
	host, _ := d["host_action"].(map[string]any)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.off && (host[s.needle] == true || d["operation"] == s.needle) {
		s.hits++
		return errors.New("injected audit failure")
	}
	return s.TxSink.WriteInTx(tx, ev)
}

func (s *notConnectedSink) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.off = true
}

func (s *notConnectedSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits
}

// 稽核寫不進去時項目不改狀態；寫得進去之後才結束，仍恰有一筆。
func TestExecutorHostNotConnectedAuditRequired(t *testing.T) {
	setup := func(t *testing.T) (*jobEnv, *notConnectedSink, uint, uint) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("fail", 1)[0]
		out := e.submit(provisionReq(id))
		sink := &notConnectedSink{TxSink: audit.NewTxSink(), needle: "not_connected"}
		e.accounts.auditTx = sink
		return e, sink, id, out.ID
	}
	t.Run("單台流程的收尾", func(t *testing.T) {
		e, sink, id, job := setup(t)
		e.executor(id, deployed(""))
		c, err := e.jobs.claim(false)
		require.NoError(t, err)
		require.Error(t, e.items.Run(t.Context(), c.itemID))
		assert.Positive(t, sink.count())
		assert.Equal(t, model.ExecutorHostItemRunning, e.itemsOf(job)[id].Status)
		sink.release()
		require.NoError(t, e.jobs.interruptItem(c.itemID))
		e.lone(e.itemsOf(job)[id])
	})
	t.Run("認領即結束", func(t *testing.T) {
		e, sink, id, job := setup(t)
		require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id = ?", id).Update("is_default", false).Error)
		_, err := e.jobs.step(false)
		require.Error(t, err)
		assert.Positive(t, sink.count())
		assert.Equal(t, model.ExecutorHostItemQueued, e.itemsOf(job)[id].Status)
		sink.release()
		e.drain()
		item := e.itemsOf(job)[id]
		assert.Equal(t, model.ExecutorHostDefaultAccountChanged, item.ReasonCode)
		e.lone(item)
	})
	t.Run("無法判定太久", func(t *testing.T) {
		e, sink, id, job := setup(t)
		e.auth.failFor(1, errors.New("db down"))
		e.jobs.workers.giveUp = 0
		_, err := e.jobs.step(false)
		require.Error(t, err)
		assert.Positive(t, sink.count())
		assert.Equal(t, model.ExecutorHostItemQueued, e.itemsOf(job)[id].Status)
	})
	t.Run("服務重啟的收束", func(t *testing.T) {
		e, sink, id, job := setup(t)
		c, err := e.jobs.claim(false)
		require.NoError(t, err)
		require.Error(t, e.jobs.interruptItem(c.itemID))
		assert.Positive(t, sink.count())
		assert.Equal(t, model.ExecutorHostItemRunning, e.itemsOf(job)[id].Status)
	})
}

// stops 工作停下其餘項目的稽核。
func (e *jobEnv) stops() []hostJobStopAudit {
	e.t.Helper()
	var rows []model.AuditLog
	require.NoError(e.t, e.db.Where("details LIKE ?", `%"operation":"executor_host_job_stop"%`).Order("id").Find(&rows).Error)
	out := make([]hostJobStopAudit, len(rows))
	for i, r := range rows {
		require.NoError(e.t, json.Unmarshal([]byte(r.Details), &out[i]))
		assert.Equal(e.t, model.ActionUpdate, r.Action)
		assert.Equal(e.t, string(model.ResourceExecutorHostJob), string(r.Resource))
		assert.EqualValues(e.t, 1, r.UserID)
	}
	return out
}

func TestExecutorHostStopAudit(t *testing.T) {
	refuse := func(e *jobEnv) {
		e.host = func(context.Context, uint, hostRequest) hostRunResult {
			return hostRunResult{Reason: model.ExecutorHostLoginFailed, Secret: model.ExecutorHostSecretPassword}
		}
	}
	t.Run("整個工作一筆", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		refuse(e)
		ids := e.hosts("stop", 12)
		out := e.submit(provisionReq(ids...))
		// 另有一台仍在執行：停下之後它照樣做完，台數記在稽核上
		held, err := e.jobs.claim(false)
		require.NoError(t, err)
		for range hostAuthFailureLimit {
			_, err := e.jobs.step(false)
			require.NoError(t, err)
		}
		want := hostJobStopAudit{Resource: "executor_host_job", Operation: "executor_host_job_stop", JobID: out.ID, Action: "provision",
			ReasonCode: model.ExecutorHostConsecutiveAuthFailures, CancelledCount: 6, RunningCount: 1}
		assert.Equal(t, []hostJobStopAudit{want}, e.stops())
		e.jobs.execute(held)
		require.NoError(t, e.jobs.settle(out.ID))
		e.drain()
		assert.Len(t, e.stops(), 1, "之後再偵測到也不多寫")
		assert.Empty(t, e.notConnected(), "被停下的不逐台寫")
	})
	t.Run("稽核寫不進去就不停下", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		refuse(e)
		out := e.submit(provisionReq(e.hosts("stopfail", 8)...))
		sink := &notConnectedSink{TxSink: audit.NewTxSink(), needle: "executor_host_job_stop"}
		e.accounts.auditTx = sink
		for range hostAuthFailureLimit {
			_, _ = e.jobs.step(false)
		}
		assert.Positive(t, sink.count())
		assert.Equal(t, 3, countReasons(e.itemsOf(out.ID))[model.ExecutorHostItemQueued])
		sink.release()
		require.NoError(t, e.jobs.settle(out.ID))
		assert.Len(t, e.stops(), 1)
	})
}

// 兩個工作者同時偵測到連續失敗：後到的在項目列上等前一個提交，之後沒有可以取消的項目，不寫第二筆。
func TestExecutorHostStopAuditOncePG(t *testing.T) {
	db := openPGTopologyDB(t)
	old := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = old })
	e := newJobEnv(t, db)
	ids := e.hosts("both", 9)
	out := e.submit(provisionReq(ids...))
	require.NoError(t, db.Model(&model.ExecutorHostJobItem{}).Where("job_id = ? AND asset_id IN ?", out.ID, ids[:hostAuthFailureLimit]).
		Updates(map[string]any{"status": model.ExecutorHostItemFailed, "reason_code": model.ExecutorHostLoginFailed, "ended_at": time.Now()}).Error)

	first := db.Begin()
	t.Cleanup(func() { first.Rollback() })
	stopped, err := e.jobs.stopOnAuthFailures(first, out.ID)
	require.NoError(t, err)
	require.True(t, stopped)
	pid := make(chan int64, 1)
	done := make(chan error, 1)
	go func() {
		done <- db.Transaction(func(tx *gorm.DB) error {
			var p int64
			if err := tx.Raw("SELECT pg_backend_pid()").Scan(&p).Error; err != nil {
				return err
			}
			pid <- p
			_, err := e.jobs.stopOnAuthFailures(tx, out.ID)
			return err
		})
	}()
	waiter := <-pid
	require.Eventually(t, func() bool {
		var n int64
		require.NoError(t, db.Raw("SELECT count(*) FROM pg_locks WHERE pid = ? AND NOT granted", waiter).Scan(&n).Error)
		return n > 0
	}, 10*time.Second, 10*time.Millisecond, "後到的確實在等鎖")
	require.NoError(t, first.Commit().Error)
	require.NoError(t, <-done)
	stops := e.stops()
	require.Len(t, stops, 1)
	assert.Equal(t, 4, stops[0].CancelledCount)
}
