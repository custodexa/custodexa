package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 專用憑證改名時掛載識別不變，只有帳號名不同。改名一律走憑證更新服務；工作、測試登入、盤點與清除都不得改用新的名稱。

// usedNames 記下測試登入與主機佈署各自收到的帳號名。
type usedNames struct {
	*jobEnv
	checked, hosted []string
}

func (u *usedNames) RunForJob(ctx context.Context, assetID uint, actor InventoryActor, jobID uint) (*ExecutorLoginCheckResult, error) {
	u.checked = append(u.checked, actor.HostExecutorUsername)
	return u.jobEnv.RunForJob(ctx, assetID, actor, jobID)
}

func watchNames(e *jobEnv) *usedNames {
	u := &usedNames{jobEnv: e}
	e.items.checks = u
	host := e.host
	e.host = func(ctx context.Context, id uint, q hostRequest) hostRunResult {
		u.hosted = append(u.hosted, q.deploy.Account)
		return host(ctx, id, q)
	}
	return u
}

// 首次建立在登錄時就記下帳號：主機做完、測試登入失敗之後改名或換掉，重試都停下，不論是只剩測試登入還是要重寫主機。
func TestExecutorHostRetryFirstProvisionKeepsName(t *testing.T) {
	const connect, login = model.ExecutorHostStepConnect, model.ExecutorHostStepLoginCheck
	stopped := func(step string) []string {
		return []string{model.ExecutorHostItemFailed, step, model.ExecutorHostProvisionOriginChanged}
	}
	done := []string{model.ExecutorHostItemSucceeded, "", ""}
	gone := []string{model.ExecutorHostItemSkipped, "", model.ExecutorHostSkipNoExecutor}
	rename := func(e *jobEnv, _, account uint) { e.rename(e.t, account, "cx-next") }
	for name, rewrite := range map[string]bool{"只剩測試登入": false, "要重寫主機": true} {
		queued := login
		if rewrite {
			queued = connect
		}
		for change, tc := range map[string]struct {
			apply  func(e *jobEnv, id, account uint)
			before []string // 重試送出之前變動
			after  []string // 重試排隊中變動
		}{
			"改名":    {rename, stopped(connect), stopped(queued)},
			"更換":    {func(e *jobEnv, id, account uint) { e.replace(e.t, id, account, "cx-exec") }, stopped(connect), stopped(queued)},
			"清除":    {func(e *jobEnv, id, account uint) { require.NoError(e.t, e.exec.Clear(adminCtx(), id, &account)) }, gone, gone},
			"只輪替金鑰": {func(e *jobEnv, _, account uint) { e.rotate(e.t, account) }, done, done},
		} {
			for _, first := range []bool{true, false} {
				when, want := "重試送出前", tc.before
				if !first {
					when, want = "重試排隊中", tc.after
				}
				t.Run(name+"/"+change+"/"+when, func(t *testing.T) {
					e := newJobEnv(t, setupCredentialDB(t))
					u := watchNames(e)
					id := e.hosts("first", 1)[0]
					e.check = func(uint) *ExecutorLoginCheckResult {
						if rewrite {
							return checkRejected(model.ExecutorHostSecretKey)
						}
						return &ExecutorLoginCheckResult{Code: model.ExecCheckConnectionFailed, CorrelationID: "check"}
					}
					req := provisionReq(id)
					if rewrite {
						req.SourceMode = model.ExecutorHostSourceApply
					}
					out := e.submit(req)
					require.Nil(t, e.itemsOf(out.ID)[id].ExecutorAccountID, "送出時還沒有專用帳號")
					e.drain()
					item := e.itemsOf(out.ID)[id]
					require.Equal(t, []string{model.ExecutorHostItemFailed, login}, []string{item.Status, item.FailedStep}, item.ReasonCode)
					require.Equal(t, []string{"cx-exec"}, u.checked)
					require.Equal(t, []string{"cx-exec"}, u.hosted)
					account := *item.ExecutorAccountID

					e.check = func(uint) *ExecutorLoginCheckResult { return checkPassed() }
					u.checked, u.hosted = nil, nil
					retry := func(jobID uint) uint {
						keys := []ExecutorHostRetryKey{}
						for _, g := range e.summary(jobID).RetryGroups {
							keys = append(keys, ExecutorHostRetryKey{g.Category, g.ReasonCode})
						}
						again, err := e.jobs.Retry(adminCtx(), jobID, pickGroups(keys...))
						require.NoError(t, err)
						return again.ID
					}
					if first {
						tc.apply(e, id, account)
					}
					state := e.executorState()
					jobID := retry(out.ID)
					if !first {
						tc.apply(e, id, account)
						state = e.executorState()
					}
					e.drain()
					item = e.itemsOf(jobID)[id]
					require.Equal(t, want, []string{item.Status, item.FailedStep, item.ReasonCode})
					if item.Status == model.ExecutorHostItemSucceeded {
						assert.Equal(t, []string{"cx-exec"}, u.checked)
						if rewrite {
							assert.Equal(t, []string{"cx-exec"}, u.hosted)
						} else {
							assert.Empty(t, u.hosted)
						}
						return
					}
					if item.Status == model.ExecutorHostItemFailed {
						jobID = retry(jobID)
						e.drain()
						item = e.itemsOf(jobID)[id]
						assert.Equal(t, stopped(connect), []string{item.Status, item.FailedStep, item.ReasonCode}, "再重試也一樣")
						if assert.NotNil(t, item.ExecutorAccountID) {
							assert.Equal(t, account, *item.ExecutorAccountID)
						}
					}
					assert.Empty(t, u.checked, "測試登入沒有收到任何名稱")
					assert.Empty(t, u.hosted, "主機佈署沒有收到任何名稱")
					assert.Equal(t, state, e.executorState(), "沒有新登錄，也沒有開始主機動作")
				})
			}
		}
	}
}

// 剛登錄就被改名、主機又確定沒有寫入：不撤回改過名的設定，之後的重試也停下。
func TestExecutorHostProvisionRenamedBeforeRevert(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("revert", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		exec, err := findExecutor(e.db, id)
		require.NoError(t, err)
		e.rename(t, exec.ID, "cx-next")
		return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
	}
	out := e.submit(provisionReq(id))
	e.drain()
	item := e.itemsOf(out.ID)[id]
	assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostConnectionFailed}, []string{item.Status, item.ReasonCode})
	exec, err := findExecutor(e.db, id)
	require.NoError(t, err)
	if assert.NotNil(t, exec, "改過名的設定還在") {
		assert.Equal(t, "cx-next", exec.Username)
	}
	assert.Equal(t, model.ExecutorHostStepResultOK, stepsOf(t, item)[model.ExecutorHostStepRegister].Result, "不說成已撤回")
	assert.Empty(t, e.auditsByCorrelation(model.AccountOpExecutorClear))
	sent, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
	require.NoError(t, err)
	e.drain()
	again := e.itemsOf(sent.ID)[id]
	assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostProvisionOriginChanged}, []string{again.Status, again.ReasonCode})
	assert.Len(t, e.dials(), 1)
}

// 盤點受理之後、取得帳號互斥之前改名：不撥號。由工作直接驗證、重試只剩盤點與人員直接發起的都一樣。
func TestInventoryExecutorRenamedWhileWaiting(t *testing.T) {
	for _, entry := range []string{"直接驗證", "重試只剩盤點", "人員直接發起"} {
		t.Run(entry, func(t *testing.T) {
			inv := newExecInvEnv(t, true)
			e := newJobEnv(t, inv.db)
			collected := 0
			inv.svc.collect = func(context.Context, uint, string, *AssetCredentials, ssh.HostKeyCallback, string) (*invScanResult, *inventoryError) {
				collected++
				return nil, &inventoryError{Reason: model.InventoryLoginFailed}
			}
			accepted, release := make(chan struct{}), make(chan struct{})
			inv.svc.beforeExecutorLock = func() { close(accepted); <-release }
			var itemID func() model.ExecutorHostJobItem
			switch entry {
			case "人員直接發起":
				_, err := inv.svc.Initiate(inv.assetID, invAdmin)
				require.NoError(t, err)
			default:
				e.noScan = entry == "重試只剩盤點"
				if !e.noScan {
					e.items.inventory = inv.svc
				}
				jobID := e.submit(pinReq(model.ExecutorHostActionVerify, inv.assetID)).ID
				e.drain()
				if e.noScan {
					require.Equal(t, model.ExecutorHostInventoryNotAccepted, e.itemsOf(jobID)[inv.assetID].ReasonCode)
					e.items.inventory = inv.svc
					again, err := e.jobs.Retry(adminCtx(), jobID, &ExecutorHostRetryRequest{})
					require.NoError(t, err)
					jobID = again.ID
					e.drain()
				}
				itemID = func() model.ExecutorHostJobItem { return e.itemsOf(jobID)[inv.assetID] }
			}
			<-accepted
			e.rename(t, inv.mount(t).ID, "cx-next")
			close(release)
			inv.svc.Wait()
			assert.Zero(t, collected, "沒有撥號")
			assert.Equal(t, model.InventoryExecutorChanged, lastScanReason(t, inv))
			assert.Zero(t, inv.resolve.calls.Load(), "沒有取密")
			assert.Zero(t, inv.fetch.calls.Load(), "沒有改用預設登入帳號")
			var started []model.AuditLog
			require.NoError(t, inv.db.Where("action = ? AND asset_id = ?", model.ActionInventoryScan, inv.assetID).Find(&started).Error)
			require.Len(t, started, 1)
			assert.Contains(t, started[0].Details, `"identity_username":"`+delegExecutorUser+`"`)
			if itemID != nil {
				item := itemID()
				assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, "盤點已受理，這一台就算完成")
				assert.NotNil(t, item.InventoryScanID)
			}
		})
	}
}

// 人員直接測試登入，等帳號互斥期間改名：開始稽核寫的是原來的名稱，所以不連線。
func TestExecutorLoginCheckRenamedWhileWaiting(t *testing.T) {
	e := newExecCheckEnv(t)
	e.withExecutor(t, "root", fakeSudoNone, false, false)
	f := newExecutorFixture(t, e.db)
	e.svc.afterPrecheck = func() { f.rename(t, e.mountRow(t).ID, "someone") }
	_, err := e.svc.Run(context.Background(), e.assetID, checkActor)
	assert.ErrorIs(t, err, ErrExecutorStateChanged)
	assert.Empty(t, e.srv.execSessions())
	e.assertPaired(t)
}

// retryGroup 唯一的一個重試分組。
func (e *jobEnv) retryGroup(jobID uint) ExecutorHostRetryGroup {
	e.t.Helper()
	groups := e.summary(jobID).RetryGroups
	require.Len(e.t, groups, 1)
	return groups[0]
}

type hookedExecutorScope struct{ hook func() }

func (s *hookedExecutorScope) AuthorizeExecutorManage(context.Context, *gorm.DB, uint) error {
	if fn := s.hook; fn != nil {
		s.hook = nil
		fn()
	}
	return nil
}

// 主機已移除、只剩清除平台設定的重試：改名或更換之後都停在清除那一步，現在的設定留著，也沒有清除稽核。
func TestExecutorHostRetryClearOnlyKeepsChangedExecutor(t *testing.T) {
	rename := func(e *jobEnv, _, account uint) uint { e.rename(e.t, account, "cx-next"); return account }
	replace := func(e *jobEnv, id, account uint) uint {
		next := e.replace(e.t, id, account, "cx-next")
		require.NoError(e.t, e.db.Create(&model.ExecutorHostProvision{AssetAccountID: next, Origin: model.ExecutorHostOriginCreated,
			Marker: "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", State: model.ExecutorHostStateDeployed}).Error)
		return next
	}
	setup := func(t *testing.T) (e *jobEnv, id, account, jobID uint) {
		e = newJobEnv(t, setupCredentialDB(t))
		id = e.hosts("clear", 1)[0]
		account = e.executor(id, deployed(""))
		stop := e.failClears()
		jobID = e.submit(removeReq(id)).ID
		e.drain()
		stop()
		require.Equal(t, model.ExecutorHostClearFailed, e.itemsOf(jobID)[id].ReasonCode)
		require.Equal(t, 1, e.retryGroup(jobID).ClearOnlyCount)
		require.Len(t, e.dials(), 1)
		return e, id, account, jobID
	}
	retry := func(e *jobEnv, jobID uint) uint {
		g := e.retryGroup(jobID).Remove
		again, err := e.jobs.Retry(adminCtx(), jobID, &ExecutorHostRetryRequest{ConfirmedRemove: confirmRemove(g.Created, g.Adopted, g.Confirmation)})
		require.NoError(e.t, err)
		return again.ID
	}
	clears := func(e *jobEnv) (n int) {
		for _, rows := range e.auditsByCorrelation(model.AccountOpExecutorClear) {
			n += len(rows)
		}
		return n
	}
	assertKept := func(e *jobEnv, id, now, jobID uint, audits int) {
		e.t.Helper()
		item := e.itemsOf(jobID)[id]
		assert.Equal(e.t, []string{model.ExecutorHostItemFailed, model.ExecutorHostStepClear, model.ExecutorHostProvisionOriginChanged},
			[]string{item.Status, item.FailedStep, item.ReasonCode})
		assert.Equal(e.t, model.ExecutorHostStepResultOK, stepsOf(e.t, item)[model.ExecutorHostStepHost].Result)
		exec, err := findExecutor(e.db, id)
		require.NoError(e.t, err)
		if assert.NotNil(e.t, exec, "現在的設定留著") {
			assert.Equal(e.t, now, exec.ID)
			assert.Equal(e.t, "cx-next", exec.Username)
			prov, err := findHostProvision(e.db, exec.ID)
			require.NoError(e.t, err)
			assert.NotNil(e.t, prov)
		}
		assert.Equal(e.t, audits, clears(e), "沒有清除稽核")
		assert.Len(e.t, e.dials(), 1, "沒有連線")
	}
	for name, change := range map[string]func(e *jobEnv, id, account uint) uint{"改名": rename, "更換": replace} {
		t.Run(name+"/重試排隊中", func(t *testing.T) {
			e, id, account, jobID := setup(t)
			again := retry(e, jobID)
			assert.NotEmpty(t, e.itemsOf(again)[id].ProvisionRef, "送出時就記下摘要")
			now := change(e, id, account)
			audits := clears(e)
			e.drain()
			assertKept(e, id, now, again, audits)
			// 對象不同了：再重試就是一般的移除，要重新確認
			g := e.retryGroup(again)
			assert.Equal(t, []int{1, 0, 1}, []int{g.HostWriteCount, g.ClearOnlyCount, g.Remove.Created})
		})
		t.Run(name+"/重試送出前", func(t *testing.T) {
			e, id, account, jobID := setup(t)
			seen := e.retryGroup(jobID).Remove
			change(e, id, account)
			_, err := e.jobs.Retry(adminCtx(), jobID, &ExecutorHostRetryRequest{ConfirmedRemove: confirmRemove(seen.Created, seen.Adopted, seen.Confirmation)})
			assertRemoveCount(t, err, 1, 0)
			g := e.retryGroup(jobID)
			assert.Equal(t, []int{1, 0}, []int{g.HostWriteCount, g.ClearOnlyCount})
			var account2 string
			e.host = func(_ context.Context, _ uint, q hostRequest) hostRunResult {
				account2 = q.remove.Account
				return hostOK(model.ExecutorHostOriginCreated, 1005)
			}
			item := e.retryAll(jobID)[id]
			assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
			assert.Equal(t, "cx-next", account2, "重新確認過的才做")
		})
	}
	t.Run("核對之後、清除的交易之前改名", func(t *testing.T) {
		e, id, account, jobID := setup(t)
		again := retry(e, jobID)
		e.exec.scope = &hookedExecutorScope{hook: func() { rename(e, id, account) }}
		e.drain()
		assertKept(e, id, account, again, 0)
	})
	t.Run("只輪替金鑰", func(t *testing.T) {
		e, id, account, jobID := setup(t)
		again := retry(e, jobID)
		e.rotate(t, account)
		e.drain()
		item := e.itemsOf(again)[id]
		assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
		assert.Len(t, e.dials(), 1)
		assert.Equal(t, 1, clears(e))
		for _, rows := range e.auditsByCorrelation(model.AccountOpExecutorClear) {
			assert.Equal(t, account, rows[0].details.AccountID)
			assert.Equal(t, "cx-exec", rows[0].details.Username)
		}
	})
}

// 主機移除途中改名：主機上原來的帳號已移除，改過名的設定留著，結束稽核仍寫原來的名稱。
func TestExecutorHostRemoveRenamedWhileRunning(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("removing", 1)[0]
	account := e.executor(id, deployed(""))
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		e.rename(t, account, "cx-next")
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	out := e.submit(removeReq(id))
	e.drain()
	item := e.itemsOf(out.ID)[id]
	assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostStepClear, model.ExecutorHostClearFailed},
		[]string{item.Status, item.FailedStep, item.ReasonCode})
	exec, err := findExecutor(e.db, id)
	require.NoError(t, err)
	if assert.NotNil(t, exec) {
		assert.Equal(t, "cx-next", exec.Username)
	}
	assert.Empty(t, e.auditsByCorrelation(model.AccountOpExecutorClear))
	done := e.auditsByCorrelation(model.AccountOpExecutorHostDone)[item.CorrelationID]
	if assert.Len(t, done, 1) {
		assert.Equal(t, model.StatusFailure, done[0].row.Status)
		assert.Equal(t, "cx-exec", done[0].details.Username)
	}
	g := e.retryGroup(out.ID)
	assert.Equal(t, []int{1, 0}, []int{g.HostWriteCount, g.ClearOnlyCount}, "對象已不同，不當成只剩清除")
}

// 第一次建立停在主機寫入：登錄還在、還沒佈署完成。改名之後重試不以新名稱寫主機。
func TestExecutorHostRetryUnfinishedProvisionKeepsName(t *testing.T) {
	for name, renamed := range map[string]bool{"改名": true, "沒有變動": false} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			ok := e.host
			e.host = func(context.Context, uint, hostRequest) hostRunResult {
				return hostEnded("write", model.ExecutorHostRuleWriteFailed)
			}
			id := e.hosts("unfinished", 1)[0]
			out := e.submit(provisionReq(id))
			e.drain()
			first := e.itemsOf(out.ID)[id]
			require.Equal(t, model.ExecutorHostRuleWriteFailed, first.ReasonCode)
			e.host = ok
			u := watchNames(e)
			if renamed {
				e.rename(t, *first.ExecutorAccountID, "cx-next")
			}
			again, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
			require.NoError(t, err)
			e.drain()
			item := e.itemsOf(again.ID)[id]
			if !renamed {
				assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
				assert.Equal(t, []string{"cx-exec"}, u.hosted)
				return
			}
			assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostProvisionOriginChanged},
				[]string{item.Status, item.FailedStep, item.ReasonCode})
			assert.Empty(t, u.hosted)
			assert.Empty(t, u.checked)
		})
	}
}
