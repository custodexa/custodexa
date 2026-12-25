package asset

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

// 主機回報的保存、移除重試的依據，以及途中出錯時的收尾。

// inject 讓某張表的讀取或更新在符合條件時出事；times 為次數，負數表示每一次。
func (e *itemEnv) inject(op, table string, times int, match func(*gorm.DB) bool, do func(*gorm.DB)) *int {
	e.t.Helper()
	hits := new(int)
	name := "test:inject:" + op + table
	hook := func(tx *gorm.DB) {
		if tx.Statement.Table != table || match != nil && !match(tx) || times >= 0 && *hits >= times {
			return
		}
		*hits++
		do(tx)
	}
	switch op {
	case "query":
		require.NoError(e.t, e.db.Callback().Query().Before("gorm:query").Register(name, hook))
		e.t.Cleanup(func() { _ = e.db.Callback().Query().Remove(name) })
	case "update":
		require.NoError(e.t, e.db.Callback().Update().Before("gorm:update").Register(name, hook))
		e.t.Cleanup(func() { _ = e.db.Callback().Update().Remove(name) })
	}
	return hits
}

func injectError(tx *gorm.DB) { _ = tx.AddError(errors.New("injected")) }

func updates(key string, value any) func(*gorm.DB) bool {
	return func(tx *gorm.DB) bool {
		v, ok := tx.Statement.Dest.(map[string]any)
		got, has := v[key]
		return ok && has && (value == nil || got == value)
	}
}

func withStepsOf(first model.ExecutorHostJobItem) func(*model.ExecutorHostJob, *model.ExecutorHostJobItem) {
	return func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) { i.StepResults = first.StepResults }
}

func adoptIt(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) { j.Adopt = true }

var hostRemoved = hostRunResult{Phase: "write", ScriptSent: true, EndReceived: true, Connected: true}

// 主機回報的來源不論那次動作的結果都保存，之後的移除照它送；標記一律帶著。
func TestExecutorHostItemKeepsReportedOrigin(t *testing.T) {
	const newUID = int64(1300)
	oldUID, oldHome := int64(1200), "/srv/cx-exec"
	adopted := func() *model.ExecutorHostProvision {
		return &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginAdopted, State: model.ExecutorHostStateDeployed, HostUID: &oldUID, HostHome: &oldHome}
	}
	reported := func(r hostRunResult, full bool) hostRunResult {
		uid := newUID
		if r.Origin = model.ExecutorHostOriginCreated; full {
			r.UID, r.Home = &uid, "/home/cx-exec"
		}
		return r
	}
	lost, failed := hostLost("write", model.ExecutorHostInterrupted), hostEnded("write", model.ExecutorHostKeyWriteFailed)
	for _, tc := range []struct {
		name    string
		action  string
		record  *model.ExecutorHostProvision
		host    hostRunResult
		arrange func(*itemEnv)
		status  string
		wantUID *int64 // nil 表示之後的移除只憑標記
	}{
		{"建立：指定接管而由平台建立，結果未知", model.ExecutorHostActionProvision, nil, reported(lost, false), nil, model.ExecutorHostItemInterrupted, nil},
		{"建立：指定接管而由平台建立，寫入段失敗", model.ExecutorHostActionProvision, nil, reported(failed, true), nil, model.ExecutorHostItemFailed, iptr64(newUID)},
		{"建立：主機完成而佈署紀錄沒有更新", model.ExecutorHostActionProvision, nil, hostOK(model.ExecutorHostOriginCreated, newUID), func(e *itemEnv) {
			e.inject("update", "executor_host_provisions", -1, updates("state", model.ExecutorHostStateDeployed), injectError)
		}, model.ExecutorHostItemFailed, iptr64(newUID)},
		{"建立：主機完成而更新佈署紀錄時非預期錯誤", model.ExecutorHostActionProvision, nil, hostOK(model.ExecutorHostOriginCreated, newUID), func(e *itemEnv) {
			e.inject("update", "executor_host_provisions", 1, updates("state", model.ExecutorHostStateDeployed), func(*gorm.DB) { panic("x") })
		}, model.ExecutorHostItemInterrupted, iptr64(newUID)},
		{"重新佈署：接管的帳號已不在而重建，還沒回報 uid", model.ExecutorHostActionRedeploy, adopted(), reported(lost, false), nil, model.ExecutorHostItemInterrupted, nil},
		{"重新佈署：接管的帳號已不在而重建，已回報 uid", model.ExecutorHostActionRedeploy, adopted(), reported(lost, true), nil, model.ExecutorHostItemInterrupted, iptr64(newUID)},
		{"移除：刪到一半失敗", model.ExecutorHostActionRemove, adopted(), reported(hostEnded("write", model.ExecutorHostRemoveAccountFailed), true), nil, model.ExecutorHostItemFailed, iptr64(newUID)},
		{"移除：結果未知", model.ExecutorHostActionRemove, adopted(), reported(lost, true), nil, model.ExecutorHostItemInterrupted, iptr64(newUID)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newItemEnv(t)
			var mutate func(*model.ExecutorHostJob, *model.ExecutorHostJobItem)
			if tc.record != nil {
				e.preset(tc.record)
			} else {
				mutate = adoptIt
			}
			if tc.arrange != nil {
				tc.arrange(e)
			}
			var marker string
			e.host = func(hostRequest) hostRunResult {
				p := e.provision()
				marker = p.Marker
				assert.Equal(t, model.ExecutorHostOriginAdopted, p.Origin, "主機回報之前照操作者的指定或原紀錄")
				return tc.host
			}
			item := e.run(e.item(tc.action, mutate))
			assert.Equal(t, tc.status, item.Status)
			assert.NotEqual(t, model.ExecutorHostStepResultOK, stepsOf(t, item)[model.ExecutorHostStepRecord].Result)
			e.pair(item)
			p := e.provision()
			require.NotNil(t, p)
			assert.Equal(t, model.ExecutorHostOriginCreated, p.Origin)

			var sent hostRequest
			e.host = func(q hostRequest) hostRunResult { sent = q; return hostRemoved }
			assert.Equal(t, model.ExecutorHostItemSucceeded, e.run(e.item(model.ExecutorHostActionRemove, nil)).Status)
			require.NotNil(t, sent.remove)
			assert.Equal(t, model.ExecutorHostOriginCreated, sent.remove.Origin)
			assert.Equal(t, marker, sent.remove.Marker)
			if tc.wantUID == nil {
				assert.Nil(t, sent.remove.HostUID, "紀錄上的值屬於先前那個帳號，不拿來比對")
				assert.Empty(t, sent.remove.HostHome)
			} else if assert.NotNil(t, sent.remove.HostUID) {
				assert.Equal(t, *tc.wantUID, *sent.remove.HostUID)
				assert.Equal(t, "/home/cx-exec", sent.remove.HostHome)
			}
		})
	}
	t.Run("主機沒來得及回報：照原紀錄並帶標記，由主機辨認", func(t *testing.T) {
		e := newItemEnv(t)
		e.host = func(hostRequest) hostRunResult { return lost }
		e.run(e.item(model.ExecutorHostActionProvision, adoptIt))
		marker, key := e.provision().Marker, e.publicKey()
		e.host = func(q hostRequest) hostRunResult {
			assert.Equal(t, model.ExecutorHostOriginAdopted, q.remove.Origin)
			assert.Equal(t, marker, q.remove.Marker)
			assert.Equal(t, key, q.remove.DeployedPublicKey)
			return hostRemoved
		}
		e.run(e.item(model.ExecutorHostActionRemove, nil))
		assert.Nil(t, e.mount())
	})
	t.Run("移除沒有回報 uid 時保留紀錄的值，殘留要靠它核對", func(t *testing.T) {
		e := newItemEnv(t)
		p := adopted()
		p.Origin = model.ExecutorHostOriginCreated
		e.preset(p)
		e.host = func(hostRequest) hostRunResult {
			return reported(hostEnded("write", model.ExecutorHostRemoveResidue), false)
		}
		e.run(e.item(model.ExecutorHostActionRemove, nil))
		require.NotNil(t, e.provision().HostUID)
		assert.Equal(t, oldUID, *e.provision().HostUID)
		assert.Equal(t, oldHome, *e.provision().HostHome)
	})
}

func iptr64(v int64) *int64 { return &v }

// 移除的主機步驟已完成、平台清除失敗之後重試：只有這台之後沒有再動過主機，才沿用先前的結果。
func TestExecutorHostItemRemoveRetryAfterHostChanged(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*itemEnv)
		dials  bool
	}{
		{"之後沒有動過", func(*itemEnv) {}, false},
		{"之後只做了測試登入", func(e *itemEnv) { e.run(e.item(model.ExecutorHostActionVerify, nil)) }, false},
		{"之後重新佈署成功", func(e *itemEnv) {
			e.host = func(hostRequest) hostRunResult { return hostOK(model.ExecutorHostOriginCreated, 1006) }
			require.Equal(e.t, model.ExecutorHostItemSucceeded, e.run(e.item(model.ExecutorHostActionRedeploy, nil)).Status)
		}, true},
		{"之後重新佈署，結果未知", func(e *itemEnv) {
			e.host = func(hostRequest) hostRunResult { return hostLost("write", model.ExecutorHostInterrupted) }
			e.run(e.item(model.ExecutorHostActionRedeploy, nil))
		}, true},
		{"之後另一次移除沒有做完", func(e *itemEnv) {
			e.host = func(hostRequest) hostRunResult { return hostLost("write", model.ExecutorHostInterrupted) }
			e.run(e.item(model.ExecutorHostActionRemove, nil))
		}, true},
		{"之後換成另一個專用帳號", func(e *itemEnv) {
			require.NoError(e.t, e.exec.Clear(adminCtx(), e.asset.ID, nil))
			e.host = func(hostRequest) hostRunResult { return hostOK(model.ExecutorHostOriginCreated, 1006) }
			require.Equal(e.t, model.ExecutorHostItemSucceeded, e.run(e.item(model.ExecutorHostActionProvision, nil)).Status)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newItemEnv(t)
			scope := &revocableScope{}
			e.exec.scope = scope
			e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStateDeployed})
			e.host = func(hostRequest) hostRunResult { scope.denied = true; return hostRemoved }
			first := e.run(e.item(model.ExecutorHostActionRemove, nil))
			require.Equal(t, model.ExecutorHostClearFailed, first.ReasonCode)
			scope.denied = false
			tc.change(e)

			dials := len(e.requests)
			if tc.dials {
				// 主機不通：重試停在連線，平台資料保留；再重試一次也不能拿第一次的結果
				e.host = func(hostRequest) hostRunResult { return hostRunResult{Reason: model.ExecutorHostConnectionFailed} }
				failed := e.run(e.item(model.ExecutorHostActionRemove, withStepsOf(first)))
				assert.Equal(t, model.ExecutorHostConnectionFailed, failed.ReasonCode)
				assert.NotContains(t, stepsOf(t, failed), model.ExecutorHostStepHost, "作廢的結果不留在這次的步驟裡")
				require.NotNil(t, e.provision(), "主機上仍有效的專用帳號不能只剩主機那一側")
				first = failed
			}
			e.host = func(q hostRequest) hostRunResult {
				require.NotNil(t, q.remove)
				assert.Equal(t, e.provision().Marker, q.remove.Marker)
				return hostRemoved
			}
			last := e.run(e.item(model.ExecutorHostActionRemove, withStepsOf(first)))
			assert.Equal(t, model.ExecutorHostItemSucceeded, last.Status)
			assert.Nil(t, e.mount())
			if tc.dials {
				assert.Len(t, e.requests, dials+2, "重新執行主機步驟")
			} else {
				assert.Len(t, e.requests, dials, "只剩清除平台資料")
			}
		})
	}
}

// 結束稽核與項目的結束同一交易：項目寫不進去時稽核也不能留下，否則會多一筆或兩邊說法不同。
func TestExecutorHostItemEndIsAtomic(t *testing.T) {
	failure := func(hostRequest) hostRunResult { return hostEnded("write", model.ExecutorHostKeyWriteFailed) }
	for _, tc := range []struct {
		name  string
		host  func(hostRequest) hostRunResult
		match func(*gorm.DB) bool
		want  string
	}{
		{"失敗的收尾", failure, updates("status", model.ExecutorHostItemFailed), model.ExecutorHostKeyWriteFailed},
		{"主機完成的紀錄", nil, updates("current_step", model.ExecutorHostStepLoginCheck), model.ExecutorHostUnexpected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newItemEnv(t)
			if tc.host != nil {
				e.host = tc.host
			}
			hits := e.inject("update", "executor_host_job_items", 1, tc.match, injectError)
			item := e.run(e.item(model.ExecutorHostActionProvision, nil))
			assert.Equal(t, 1, *hits)
			assert.Equal(t, model.ExecutorHostItemFailed, item.Status, "再收尾一次就結束，不停在執行中")
			assert.Equal(t, tc.want, item.ReasonCode)
			assert.Equal(t, model.StatusFailure, e.pair(item).row.Status)
		})
	}
	t.Run("一直寫不進去：回錯、停在執行中，沒有結束稽核", func(t *testing.T) {
		e := newItemEnv(t)
		e.host = failure
		e.inject("update", "executor_host_job_items", -1, updates("status", nil), injectError)
		id := e.item(model.ExecutorHostActionProvision, nil)
		require.Error(t, e.svc.Run(t.Context(), id))
		assert.Equal(t, model.ExecutorHostItemRunning, e.reload(id).Status)
		assert.Len(t, e.hostAudits(model.AccountOpExecutorHostStart), 1)
		assert.Empty(t, e.hostAudits(model.AccountOpExecutorHostDone), "由重啟處理補上")
	})
	t.Run("已被別處收尾的不改寫", func(t *testing.T) {
		e := newItemEnv(t)
		var id uint
		e.host = func(hostRequest) hostRunResult {
			require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("id = ?", id).
				Updates(map[string]any{"status": model.ExecutorHostItemInterrupted, "reason_code": "X"}).Error)
			return hostOK(model.ExecutorHostOriginCreated, 1005)
		}
		id = e.item(model.ExecutorHostActionProvision, nil)
		assert.ErrorIs(t, e.svc.Run(t.Context(), id), ErrExecutorHostItemNotRunning)
		item := e.reload(id)
		assert.Equal(t, model.ExecutorHostItemInterrupted, item.Status)
		assert.Equal(t, "X", item.ReasonCode)
		assert.NotNil(t, e.mount())
	})
}

// panicSink 指定的操作寫稽核時 panic 一次。
type panicSink struct {
	port.TxSink
	op   string
	done bool
}

func (s *panicSink) WriteInTx(tx *gorm.DB, ev port.AuditEvent) error {
	if !s.done && (&opSink{s.TxSink, []string{s.op}}).matches(ev) {
		s.done = true
		panic("known-panic-value")
	}
	return s.TxSink.WriteInTx(tx, ev)
}

func TestExecutorHostItemUnexpectedErrors(t *testing.T) {
	saved := func(steps ...string) string {
		var list []model.ExecutorHostStepResult
		for _, s := range steps {
			list = append(list, hostStepOK(s))
		}
		raw, _ := json.Marshal(list)
		return string(raw)
	}
	t.Run("撤回途中非預期錯誤，步驟不說已撤回", func(t *testing.T) {
		e := newItemEnv(t)
		sink := &panicSink{TxSink: audit.NewTxSink(), op: model.AccountOpExecutorClear}
		e.accounts.auditTx = sink
		e.host = func(hostRequest) hostRunResult { return hostRunResult{Reason: model.ExecutorHostConnectionFailed} }
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		require.True(t, sink.done)
		require.NotNil(t, e.mount())
		assert.Equal(t, model.ExecutorHostStepResultOK, stepsOf(t, item)[model.ExecutorHostStepRegister].Result)
		e.pair(item)
	})
	t.Run("登錄途中非預期錯誤，步驟不說已登錄", func(t *testing.T) {
		e := newItemEnv(t)
		hits := e.inject("update", "executor_host_job_items", 1, updates("correlation_id", nil), func(*gorm.DB) { panic("known-panic-value") })
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		require.Equal(t, 1, *hits)
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
		assert.Nil(t, e.mount())
		assert.Empty(t, stepsOf(t, item))
		assert.Empty(t, e.requests)
	})
	for name, op := range map[string]func(*itemEnv) *int{
		"讀取失敗": func(e *itemEnv) *int {
			return e.inject("query", "executor_host_job_items", 1, nil, injectError)
		},
		"非預期錯誤": func(e *itemEnv) *int {
			return e.inject("query", "executor_host_job_items", 1, nil, func(*gorm.DB) { panic("known-panic-value") })
		},
	} {
		t.Run("第一個查詢"+name+"，項目收尾而先前的步驟結果保留", func(t *testing.T) {
			e := newItemEnv(t)
			steps := saved(model.ExecutorHostStepRegister, model.ExecutorHostStepConnect)
			id := e.item(model.ExecutorHostActionProvision, func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) { i.StepResults = steps })
			hits := op(e)
			var err error
			require.NotPanics(t, func() { err = e.svc.Run(t.Context(), id) })
			require.NoError(t, err)
			assert.Equal(t, 1, *hits)
			item := e.reload(id)
			assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
			assert.Equal(t, model.ExecutorHostUnexpected, item.ReasonCode)
			assert.JSONEq(t, steps, item.StepResults)
			assert.Empty(t, e.requests)
		})
	}
	t.Run("途中讀取失敗也收尾", func(t *testing.T) {
		e := newItemEnv(t)
		e.inject("query", "assets", 1, nil, injectError)
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
		assert.Equal(t, model.ExecutorHostUnexpected, item.ReasonCode)
	})
	t.Run("全部完成而結束寫不進去，照原來的結果再寫", func(t *testing.T) {
		e := newItemEnv(t)
		e.inject("update", "executor_host_job_items", 1, updates("status", model.ExecutorHostItemSucceeded), injectError)
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status)
	})
	t.Run("讀不到發起授權不是被撤權", func(t *testing.T) {
		e := newItemEnv(t)
		e.inject("query", "credential_job_authorizations", 1, nil, injectError)
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
		assert.Equal(t, model.ExecutorHostUnexpected, item.ReasonCode)
		assert.Empty(t, e.requests)

		gone := e.run(e.item(model.ExecutorHostActionProvision, func(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) { j.AuthorizationID = uptr(9999) }))
		assert.Equal(t, model.ExecutorHostItemCancelled, gone.Status)
		assert.Equal(t, model.ExecutorHostAuthorizationRevoked, gone.ReasonCode)
	})
}

// 動手之前的把關與送出的內容。
func TestExecutorHostItemBeforeDial(t *testing.T) {
	deployed := func() *model.ExecutorHostProvision {
		return &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStateDeployed}
	}
	steps := func(v model.ExecutorHostStepResult) func(*model.ExecutorHostJob, *model.ExecutorHostJobItem) {
		raw, _ := json.Marshal([]model.ExecutorHostStepResult{v})
		return func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) { i.StepResults = string(raw) }
	}
	t.Run("第二把互斥取不到時放開第一把", func(t *testing.T) {
		e := newItemEnv(t)
		// 互斥以帳號識別為鍵、整個行程共用：用其他測試不會用到的識別，沒有放開時才不會卡住它們
		for i := range 20 {
			e.asset = e.executorFixture.host(t, fmt.Sprintf("other-%d", i), model.ProtocolSSH)
		}
		e.login = model.AssetAccount{}
		require.NoError(t, e.db.Where("asset_id = ? AND purpose = ?", e.asset.ID, model.AccountPurposeLogin).First(&e.login).Error)
		require.Greater(t, e.login.ID, uint(20))
		id := e.preset(deployed())
		require.Greater(t, id, e.login.ID)
		unlock := lockRotationAccount(id)
		item := e.run(e.item(model.ExecutorHostActionRedeploy, nil))
		unlock()
		assert.Equal(t, model.ExecutorHostAccountBusy, item.ReasonCode)
		assert.Empty(t, e.requests)
		free, ok := tryLockRotationAccount(e.login.ID)
		require.True(t, ok, "登入帳號的互斥沒有放開")
		free()
	})
	t.Run("先前失敗的步驟要重做", func(t *testing.T) {
		e := newItemEnv(t)
		e.preset(deployed())
		e.run(e.item(model.ExecutorHostActionRedeploy, steps(model.ExecutorHostStepResult{Step: model.ExecutorHostStepRecord, Result: model.ExecutorHostStepResultFailed})))
		assert.Len(t, e.requests, 1)
	})
	t.Run("主機完成而紀錄沒有更新的要重寫紀錄", func(t *testing.T) {
		e := newItemEnv(t)
		e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStatePending})
		e.run(e.item(model.ExecutorHostActionProvision, steps(hostStepOK(model.ExecutorHostStepHost))))
		assert.Len(t, e.requests, 1)
		assert.Equal(t, model.ExecutorHostStateDeployed, e.provision().State)
	})
	t.Run("專用帳號正在改密時不撥號", func(t *testing.T) {
		for _, action := range []string{model.ExecutorHostActionRedeploy, model.ExecutorHostActionRemove} {
			e := newItemEnv(t)
			id := e.preset(deployed())
			require.NoError(t, e.db.Create(&model.ChangeSecretCandidate{AccountID: id, AssetID: e.asset.ID, SecretType: model.ChangeSecretTypeSSHKey}).Error)
			item := e.run(e.item(action, nil))
			assert.Equal(t, model.ExecutorHostAccountBusy, item.ReasonCode)
			assert.Empty(t, e.requests)
			e.pair(item)
		}
	})
	t.Run("換過鑰匙時帶先前的公鑰，沒換過的不帶", func(t *testing.T) {
		e := newItemEnv(t)
		p := deployed()
		p.DeployedPublicKey = "ssh-ed25519 AAAAold"
		e.preset(p)
		e.run(e.item(model.ExecutorHostActionRedeploy, nil))
		e.run(e.item(model.ExecutorHostActionRedeploy, nil))
		require.Len(t, e.requests, 2)
		assert.Equal(t, "ssh-ed25519 AAAAold", e.requests[0].deploy.PreviousPublicKey)
		assert.Empty(t, e.requests[1].deploy.PreviousPublicKey)
	})
	t.Run("等互斥期間佈署紀錄改變，用取得之後的", func(t *testing.T) {
		e := newItemEnv(t)
		e.svc.lockWait = 5 * time.Second
		id := e.preset(deployed())
		unlock := lockRotationAccount(e.login.ID)
		go func() {
			defer unlock()
			// 開始稽核寫入之後才去等互斥
			for range 200 {
				var n int64
				if e.db.Model(&model.ExecutorHostJobItem{}).Where("correlation_id <> ''").Count(&n); n > 0 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			e.db.Model(&model.ExecutorHostProvision{}).Where("asset_account_id = ?", id).Update("deployed_public_key", "ssh-ed25519 AAAAmid")
		}()
		item := e.run(e.item(model.ExecutorHostActionRedeploy, nil))
		require.Len(t, e.requests, 1, item.ReasonCode)
		assert.Equal(t, "ssh-ed25519 AAAAmid", e.requests[0].deploy.PreviousPublicKey)
	})
	t.Run("接續先前的登錄，稽核記實際的鑰匙來源", func(t *testing.T) {
		e := newItemEnv(t)
		e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStatePending})
		e.run(e.item(model.ExecutorHostActionProvision, func(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) {
			j.KeySource, j.SharedCredentialID, j.ConfirmedTotal = model.ExecutorHostKeySourceShared, uptr(999), iptr(1)
		}))
		for _, op := range []string{model.AccountOpExecutorHostStart, model.AccountOpExecutorHostDone} {
			assert.Equal(t, e.mount().ExecutorSource, e.hostAudits(op)[0].details.Source)
		}
		assert.Equal(t, ExecutorSourceGenerate, e.mount().ExecutorSource)
	})
}
