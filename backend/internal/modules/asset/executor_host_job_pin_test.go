package asset

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 送出時就定下每一台要處理的是哪一個專用帳號：排隊期間、等帳號互斥期間換掉的，都停在連線之前。

func pinReq(action string, id uint) *ExecutorHostJobRequest {
	switch action {
	case model.ExecutorHostActionProvision:
		return provisionReq(id)
	case model.ExecutorHostActionRedeploy:
		return redeployReq(id)
	}
	return &ExecutorHostJobRequest{Action: action, AssetIDs: []uint{id}}
}

// replace 以既有的設定功能換掉專用帳號：一次更換，不先清除。
func (f *executorFixture) replace(t *testing.T, assetID, account uint, username string) uint {
	t.Helper()
	got, err := f.exec.Set(adminCtx(), assetID, &SetExecutorRequest{Source: ExecutorSourceGenerate, Username: username, ExpectedAccountID: &account})
	if !assert.NoError(t, err) {
		return 0
	}
	assert.NotEqual(t, account, got.AccountID)
	return got.AccountID
}

// rename 以憑證更新服務改專用憑證的帳號名：掛載識別不變，掛載列上的名稱跟著改。
func (f *executorFixture) rename(t *testing.T, account uint, username string) {
	t.Helper()
	var m model.AssetAccount
	if !assert.NoError(t, f.db.First(&m, account).Error) {
		return
	}
	_, err := f.creds.Update(adminCtx(), m.CredentialID, &UpdateCredentialRequest{Username: &username})
	assert.NoError(t, err)
	assert.NoError(t, f.db.First(&m, account).Error)
	assert.Equal(t, username, m.Username)
}

// rotate 輪替完成的樣子：同一筆掛載換到新的版本與公鑰。
func (f *executorFixture) rotate(t *testing.T, account uint) {
	t.Helper()
	var m model.AssetAccount
	require.NoError(t, f.db.First(&m, account).Error)
	var v model.CredentialSecretVersion
	require.NoError(t, f.db.First(&v, *m.EffectiveVersionID).Error)
	_, line := testKeyPair(t, "rotated")
	v.ID, v.VersionNo, v.PublicKey = 0, v.VersionNo+1, strings.Join(strings.Fields(line)[:2], " ")
	require.NoError(t, f.db.Create(&v).Error)
	require.NoError(t, f.db.Model(&model.AssetAccount{}).Where("id = ?", account).Update("effective_version_id", v.ID).Error)
	require.NoError(t, f.db.Model(&model.Credential{}).Where("id = ?", m.CredentialID).Update("current_version_id", v.ID).Error)
}

type pinCounts struct {
	dials, checks int
	scans         uint
	provisions    int64
}

func (e *jobEnv) counts(checks int) pinCounts {
	e.t.Helper()
	n := pinCounts{dials: len(e.dials()), checks: checks, scans: e.scans}
	require.NoError(e.t, e.db.Model(&model.ExecutorHostProvision{}).Count(&n.provisions).Error)
	return n
}

func TestExecutorHostJobExecutorReplacedWhileQueued(t *testing.T) {
	type change struct {
		name  string
		apply func(e *jobEnv, assetID, account uint)
		want  []string // 狀態與原因碼
	}
	stopped := []string{model.ExecutorHostItemFailed, model.ExecutorHostProvisionOriginChanged}
	done := []string{model.ExecutorHostItemSucceeded, ""}
	changes := []change{
		{"更換成另一個名稱", func(e *jobEnv, id, account uint) { e.replace(e.t, id, account, "cx-next") }, stopped},
		{"更換而名稱相同", func(e *jobEnv, id, account uint) { e.replace(e.t, id, account, "cx-exec") }, stopped},
		{"清除後又設定", func(e *jobEnv, id, account uint) {
			require.NoError(e.t, e.exec.Clear(adminCtx(), id, &account))
			e.executor(id, nil)
		}, stopped},
		{"同一筆改名", func(e *jobEnv, _, account uint) { e.rename(e.t, account, "cx-next") }, stopped},
		{"金鑰輪替", func(e *jobEnv, _, account uint) { e.rotate(e.t, account) }, done},
		{"沒有變動", func(*jobEnv, uint, uint) {}, done},
		{"清除", func(e *jobEnv, id, account uint) { require.NoError(e.t, e.exec.Clear(adminCtx(), id, &account)) },
			[]string{model.ExecutorHostItemSkipped, model.ExecutorHostSkipNoExecutor}},
	}
	for _, target := range []struct {
		name, action string
		record       bool
	}{
		{"重新佈署", model.ExecutorHostActionRedeploy, true},
		{"重新佈署，沒有佈署紀錄", model.ExecutorHostActionRedeploy, false},
		{"只做測試登入與盤點", model.ExecutorHostActionVerify, true},
		{"只做測試登入與盤點，沒有佈署紀錄", model.ExecutorHostActionVerify, false},
		{"移除", model.ExecutorHostActionRemove, true},
	} {
		for _, c := range changes {
			t.Run(target.name+"/"+c.name, func(t *testing.T) {
				e := newJobEnv(t, setupCredentialDB(t))
				id := e.hosts("pin", 1)[0]
				var record *model.ExecutorHostProvision
				if target.record {
					record = deployed("")
				}
				account, checks := e.executor(id, record), 0
				e.check = func(uint) *ExecutorLoginCheckResult { checks++; return checkPassed() }
				out := e.submit(pinReq(target.action, id))
				queued := e.itemsOf(out.ID)[id]
				if assert.NotNil(t, queued.ExecutorAccountID, "送出時就記下") {
					assert.Equal(t, account, *queued.ExecutorAccountID)
				}
				c.apply(e, id, account)
				before := e.counts(checks)
				e.drain()
				item := e.itemsOf(out.ID)[id]
				require.Equal(t, c.want, []string{item.Status, item.ReasonCode})
				assert.Equal(t, account, *item.ExecutorAccountID, "項目上仍是原來那一個")
				if item.Status == model.ExecutorHostItemSucceeded {
					return
				}
				assert.Equal(t, before, e.counts(checks), "沒有連線、測試登入與盤點，也沒有替現在的專用帳號建佈署紀錄")
				if item.Status == model.ExecutorHostItemFailed {
					exec, err := findExecutor(e.db, id)
					require.NoError(t, err)
					assert.NotNil(t, exec, "平台上現在的設定不動")
					want := model.ExecutorHostStepConnect
					if target.action == model.ExecutorHostActionVerify {
						want = model.ExecutorHostStepLoginCheck
					}
					assert.Equal(t, want, item.FailedStep)
				}
			})
		}
	}
}

// 已寫開始稽核、正在等帳號互斥時換掉：取得互斥之後再核對一次，同樣不連線。
func TestExecutorHostJobExecutorReplacedWhileLocked(t *testing.T) {
	record := func() *model.ExecutorHostProvision {
		return &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStateDeployed}
	}
	for name, action := range map[string]string{"重新佈署": model.ExecutorHostActionRedeploy, "重新佈署，沒有佈署紀錄": model.ExecutorHostActionRedeploy,
		"移除": model.ExecutorHostActionRemove, "建立": model.ExecutorHostActionProvision, "接續建立": model.ExecutorHostActionProvision} {
		for change, apply := range map[string]func(e *itemEnv, account uint){
			"更換": func(e *itemEnv, account uint) { e.replace(e.t, e.asset.ID, account, "cx-exec") },
			"清除": func(e *itemEnv, account uint) { assert.NoError(e.t, e.exec.Clear(adminCtx(), e.asset.ID, &account)) },
			"改名": func(e *itemEnv, account uint) { e.rename(e.t, account, "cx-next") },
		} {
			t.Run(name+"/"+change, func(t *testing.T) {
				e := newItemEnv(t)
				e.svc.lockWait = 10 * time.Second
				switch {
				case name == "接續建立":
					e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStatePending})
				case action == model.ExecutorHostActionProvision:
				case strings.Contains(name, "沒有"):
					e.preset(nil)
				default:
					e.preset(record())
				}
				id := e.item(action, nil)
				changed := make(chan bool, 1)
				unlock := lockRotationAccount(e.login.ID)
				go func() {
					defer unlock()
					var row model.ExecutorHostJobItem
					for range 1000 {
						if e.db.Where("id = ? AND correlation_id <> ''", id).Limit(1).Find(&row); row.ID != 0 {
							apply(e, *row.ExecutorAccountID)
							changed <- true
							return
						}
						time.Sleep(5 * time.Millisecond)
					}
					changed <- false
				}()
				item := e.run(id)
				require.True(t, <-changed)
				assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostProvisionOriginChanged},
					[]string{item.Status, item.FailedStep, item.ReasonCode})
				assert.Empty(t, e.requests, "沒有連線")
				done := e.pair(item)
				assert.Equal(t, model.StatusFailure, done.row.Status)
				assert.Equal(t, model.ExecutorHostProvisionOriginChanged, done.details.HostAction.ReasonCode)
				switch change {
				case "更換":
					require.NotNil(t, e.mount(), "現在的設定不動")
					assert.Nil(t, e.provision())
				case "清除":
					assert.Nil(t, e.mount(), "沒有新登錄的帳號")
				case "改名":
					if m := e.mount(); assert.NotNil(t, m, "改過名的設定不動") {
						assert.Equal(t, "cx-next", m.Username)
					}
					assert.Equal(t, "cx-exec", done.details.Username)
				}
			})
		}
	}
}

// 重試做的仍是原項目那一個。步驟做到哪裡、失敗的原因是什麼都一樣；先前的步驟不沿用，所以停在第一步。重新送出才對現在的做。
func TestExecutorHostRetryKeepsOriginalExecutor(t *testing.T) {
	for name, tc := range map[string]struct {
		action string
		fail   func(e *jobEnv, on bool)
		step   string // 重試時停在哪一步
	}{
		"主機步驟沒做": {model.ExecutorHostActionRedeploy, func(e *jobEnv, on bool) {
			e.host = func(context.Context, uint, hostRequest) hostRunResult {
				if on {
					return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
				}
				return hostOK(model.ExecutorHostOriginCreated, 1005)
			}
		}, model.ExecutorHostStepConnect},
		"重新佈署只剩測試登入": {model.ExecutorHostActionRedeploy, rejectChecks, model.ExecutorHostStepConnect},
		"建立只剩測試登入":   {model.ExecutorHostActionProvision, rejectChecks, model.ExecutorHostStepConnect},
		"測試登入沒過":     {model.ExecutorHostActionVerify, rejectChecks, model.ExecutorHostStepLoginCheck},
		"只剩盤點":       {model.ExecutorHostActionVerify, func(e *jobEnv, on bool) { e.noScan = on }, model.ExecutorHostStepLoginCheck},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			id := e.hosts("keep", 1)[0]
			if tc.action != model.ExecutorHostActionProvision {
				e.executor(id, deployed(""))
			}
			tc.fail(e, true)
			out := e.submit(pinReq(tc.action, id))
			e.drain()
			first := e.itemsOf(out.ID)[id]
			require.Equal(t, model.ExecutorHostItemFailed, first.Status)
			tc.fail(e, false)
			checks := 0
			e.check = func(uint) *ExecutorLoginCheckResult { checks++; return checkPassed() }
			next := e.replace(t, id, *first.ExecutorAccountID, "cx-exec")
			before := e.counts(checks)

			jobID := out.ID
			for range 2 {
				again, err := e.jobs.Retry(adminCtx(), jobID, &ExecutorHostRetryRequest{})
				require.NoError(t, err)
				e.drain()
				item := e.itemsOf(again.ID)[id]
				assert.Equal(t, []string{model.ExecutorHostItemFailed, tc.step, model.ExecutorHostProvisionOriginChanged},
					[]string{item.Status, item.FailedStep, item.ReasonCode})
				if assert.NotNil(t, item.ExecutorAccountID) {
					assert.Equal(t, *first.ExecutorAccountID, *item.ExecutorAccountID)
				}
				jobID = again.ID
			}
			assert.Equal(t, before, e.counts(checks))
			view, _ := e.read(adminCtx(), jobID, ExecutorHostItemQuery{})
			assert.Equal(t, ExecutorHostRetryReady, view[0].RetryCategory)

			fresh := e.submit(pinReq(tc.action, id))
			e.drain()
			item := e.itemsOf(fresh.ID)[id]
			if tc.action == model.ExecutorHostActionProvision {
				assert.Equal(t, []string{model.ExecutorHostItemSkipped, model.ExecutorHostSkipExecutorExists}, []string{item.Status, item.ReasonCode})
				return
			}
			assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
			assert.Equal(t, next, *item.ExecutorAccountID)
		})
	}
}

func rejectChecks(e *jobEnv, on bool) {
	e.check = func(uint) *ExecutorLoginCheckResult {
		if on {
			return checkRejected(model.ExecutorHostSecretKey)
		}
		return checkPassed()
	}
}

// 建立：送出時沒有專用帳號、之後另外設定了的照舊略過；接續與只剩測試登入的，同樣只做送出時的那一個。
func TestExecutorHostJobProvisionAfterExecutorSet(t *testing.T) {
	t.Run("送出後另外設定", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("set", 1)[0]
		out := e.submit(provisionReq(id))
		assert.Nil(t, e.itemsOf(out.ID)[id].ExecutorAccountID)
		account := e.executor(id, nil)
		e.drain()
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, []string{model.ExecutorHostItemSkipped, model.ExecutorHostSkipExecutorExists}, []string{item.Status, item.ReasonCode})
		assert.Empty(t, e.dials())
		exec, err := findExecutor(e.db, id)
		require.NoError(t, err)
		assert.Equal(t, account, exec.ID)
	})
	t.Run("接續時改了名", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("resume-name", 1)[0]
		account := e.pending(id, 0)
		out := e.submit(provisionReq(id))
		e.rename(t, account, "cx-next")
		e.drain()
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostProvisionOriginChanged}, []string{item.Status, item.ReasonCode})
		assert.Empty(t, e.dials())
	})
	for name, tc := range map[string]struct {
		change func(e *jobEnv, id, account uint)
		want   []string
	}{
		"只剩測試登入時更換": {func(e *jobEnv, id, account uint) { e.replace(e.t, id, account, "cx-exec") },
			[]string{model.ExecutorHostItemFailed, model.ExecutorHostStepLoginCheck, model.ExecutorHostProvisionOriginChanged}},
		"只剩測試登入時清除": {func(e *jobEnv, id, account uint) { require.NoError(e.t, e.exec.Clear(adminCtx(), id, &account)) },
			[]string{model.ExecutorHostItemSkipped, "", model.ExecutorHostSkipNoExecutor}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			id := e.hosts("check-only", 1)[0]
			rejectChecks(e, true)
			out := e.submit(provisionReq(id))
			e.drain()
			account := *e.itemsOf(out.ID)[id].ExecutorAccountID
			again, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
			require.NoError(t, err)
			tc.change(e, id, account)
			checks := 0
			e.check = func(uint) *ExecutorLoginCheckResult { checks++; return checkPassed() }
			before := e.counts(checks)
			e.drain()
			item := e.itemsOf(again.ID)[id]
			assert.Equal(t, tc.want, []string{item.Status, item.FailedStep, item.ReasonCode})
			assert.Equal(t, before, e.counts(checks))
		})
	}
}

// executorState 平台上登錄過的專用帳號數（含已清除的）與開始稽核數：沒有新登錄、沒有開始主機動作時都不變。
func (e *jobEnv) executorState() [2]int64 {
	e.t.Helper()
	var n [2]int64
	require.NoError(e.t, e.db.Unscoped().Model(&model.AssetAccount{}).Where("purpose = ?", model.AccountPurposeExecutor).Count(&n[0]).Error)
	n[1] = int64(len(e.auditsByCorrelation(model.AccountOpExecutorHostStart)))
	return n
}

// 建立接續一個還沒完成主機步驟的專用帳號：只做送出時記下的那一個。換掉的停下、清除的略過，都不重新登錄；不論是排隊中
// 換掉、重試送出前換掉，還是重試排隊中換掉。
func TestExecutorHostJobResumedProvisionKeepsExecutor(t *testing.T) {
	gone := []string{model.ExecutorHostItemSkipped, "", model.ExecutorHostSkipNoExecutor}
	changed := []string{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostProvisionOriginChanged}
	changes := map[string]struct {
		apply func(e *jobEnv, id, account uint)
		want  []string
	}{
		"清除":        {func(e *jobEnv, id, account uint) { require.NoError(e.t, e.exec.Clear(adminCtx(), id, &account)) }, gone},
		"換成沒有佈署紀錄的": {func(e *jobEnv, id, account uint) { e.replace(e.t, id, account, "cx-exec") }, changed},
		"換成另一個待佈署的": {func(e *jobEnv, id, account uint) {
			require.NoError(e.t, e.exec.Clear(adminCtx(), id, &account))
			e.pending(id, 0)
		}, changed},
		"改名": {func(e *jobEnv, _, account uint) { e.rename(e.t, account, "cx-next") }, changed},
	}
	for name, c := range changes {
		for _, when := range []string{"排隊中", "重試送出前", "重試排隊中"} {
			t.Run(when+"/"+name, func(t *testing.T) {
				e := newJobEnv(t, setupCredentialDB(t))
				id := e.hosts("resume", 1)[0]
				account := e.pending(id, 0)
				ok := e.host
				e.host = func(context.Context, uint, hostRequest) hostRunResult {
					return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
				}
				out := e.submit(provisionReq(id))
				require.Equal(t, account, *e.itemsOf(out.ID)[id].ExecutorAccountID)
				retry := func() uint {
					again, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
					require.NoError(t, err)
					return again.ID
				}
				jobID := out.ID
				if when != "排隊中" {
					e.drain()
					require.Equal(t, model.ExecutorHostConnectionFailed, e.itemsOf(out.ID)[id].ReasonCode)
				}
				if when == "重試排隊中" {
					jobID = retry()
				}
				c.apply(e, id, account)
				e.host = ok
				checks := 0
				e.check = func(uint) *ExecutorLoginCheckResult { checks++; return checkPassed() }
				before, state := e.counts(checks), e.executorState()
				if when == "重試送出前" {
					jobID = retry()
					if name == "清除" {
						// 送出時就略過，不當成要登錄一個新的（那會另外要求台數確認，或產生共用鑰匙）
						assert.Equal(t, model.ExecutorHostItemSkipped, e.itemsOf(jobID)[id].Status)
					}
				}
				e.drain()
				item := e.itemsOf(jobID)[id]
				assert.Equal(t, c.want, []string{item.Status, item.FailedStep, item.ReasonCode})
				if item.Status == model.ExecutorHostItemFailed {
					// 再重試還是同一個結果
					out.ID = jobID
					jobID = retry()
					e.drain()
					item = e.itemsOf(jobID)[id]
					assert.Equal(t, c.want, []string{item.Status, item.FailedStep, item.ReasonCode})
					if assert.NotNil(t, item.ExecutorAccountID) {
						assert.Equal(t, account, *item.ExecutorAccountID)
					}
				}
				assert.Equal(t, before, e.counts(checks), "沒有連線、沒有測試登入、沒有新的佈署紀錄")
				assert.Equal(t, state, e.executorState(), "沒有新登錄的帳號，沒有開始主機動作")
			})
		}
	}
	t.Run("沒有變動", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("same", 1)[0]
		account := e.pending(id, 0)
		out := e.submit(provisionReq(id))
		e.rotate(t, account)
		e.drain()
		item := e.itemsOf(out.ID)[id]
		assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
		assert.Equal(t, account, *item.ExecutorAccountID)
	})
	t.Run("送出時沒有帳號的，撤回登錄之後重試照樣登錄", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("fresh", 1)[0]
		ok := e.host
		e.host = func(context.Context, uint, hostRequest) hostRunResult {
			return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
		}
		out := e.submit(provisionReq(id))
		e.drain()
		exec, err := findExecutor(e.db, id)
		require.NoError(t, err)
		require.Nil(t, exec)
		assert.Empty(t, e.itemsOf(out.ID)[id].ProvisionRef, "已撤回，沒有要接續的對象")
		e.host = ok
		item := e.retryAll(out.ID)[id]
		assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
	})
}

// 重試已送出、只剩盤點，排隊期間才換掉：停在盤點那一步，不發起。
func TestExecutorHostRetryInventoryOnlyReplacedWhileQueued(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("scan-only", 1)[0]
	account := e.executor(id, nil)
	e.noScan = true
	out := e.submit(pinReq(model.ExecutorHostActionVerify, id))
	e.drain()
	e.noScan = false
	again, err := e.jobs.Retry(adminCtx(), out.ID, &ExecutorHostRetryRequest{})
	require.NoError(t, err)
	e.replace(t, id, account, "cx-exec")
	e.drain()
	item := e.itemsOf(again.ID)[id]
	assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostStepInventory, model.ExecutorHostProvisionOriginChanged},
		[]string{item.Status, item.FailedStep, item.ReasonCode})
	assert.Equal(t, model.ExecutorHostStepResultOK, stepsOf(t, item)[model.ExecutorHostStepLoginCheck].Result)
	assert.Zero(t, e.scans)
}

// 測試登入與盤點在自己的交易裡才發現換過：這一次還沒連過主機的說換過了，已經連過的維持那一步原本的原因碼。
func TestExecutorHostJobChangedDuringChecks(t *testing.T) {
	const verify, provision = model.ExecutorHostActionVerify, model.ExecutorHostActionProvision
	other := errors.New("x")
	for name, tc := range map[string]struct {
		action     string
		passed     bool // 帶入已通過的測試登入
		check      error
		scan       error
		step, want string
	}{
		"測試登入時換過":    {verify, false, ErrExecutorStateChanged, nil, model.ExecutorHostStepLoginCheck, model.ExecutorHostProvisionOriginChanged},
		"測試登入時清除":    {verify, false, ErrAssetExecutorNotFound, nil, model.ExecutorHostStepLoginCheck, model.ExecutorHostProvisionOriginChanged},
		"測試登入的其他錯誤":  {verify, false, other, nil, model.ExecutorHostStepLoginCheck, model.ExecutorHostLoginCheckFailed},
		"主機做完才換過":    {provision, false, ErrExecutorStateChanged, nil, model.ExecutorHostStepLoginCheck, model.ExecutorHostLoginCheckFailed},
		"測試登入之後才換過":  {verify, false, nil, ErrExecutorStateChanged, model.ExecutorHostStepInventory, model.ExecutorHostInventoryNotAccepted},
		"只剩盤點時換過":    {verify, true, nil, ErrExecutorStateChanged, model.ExecutorHostStepInventory, model.ExecutorHostProvisionOriginChanged},
		"只剩盤點時的其他錯誤": {verify, true, nil, other, model.ExecutorHostStepInventory, model.ExecutorHostInventoryNotAccepted},
	} {
		t.Run(name, func(t *testing.T) {
			e := newItemEnv(t)
			if tc.action == verify {
				e.preset(nil)
			}
			if tc.check != nil {
				e.check = func() (*ExecutorLoginCheckResult, error) { return nil, tc.check }
			}
			e.inventory = func() (*model.HostAccountScan, error) { return nil, tc.scan }
			item := e.run(e.item(tc.action, func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) {
				if tc.passed {
					i.StepResults = `[{"step":"login_check","result":"ok"}]`
				}
			}))
			assert.Equal(t, []string{model.ExecutorHostItemFailed, tc.step, tc.want}, []string{item.Status, item.FailedStep, item.ReasonCode})
		})
	}
}

// 測試登入服務自己核對：不是工作認定的那一個就不寫開始稽核、不連線；等互斥期間改名的也停下。
func TestExecutorHostJobPinnedLoginCheck(t *testing.T) {
	e := newExecCheckEnv(t)
	e.withExecutor(t, "root", fakeSudoNone, false, false)
	m := e.mountRow(t)
	run := func(id uint, username string) error {
		actor := checkActor
		actor.HostExecutorID, actor.HostExecutorUsername = id, username
		_, err := e.svc.RunForJob(context.Background(), e.assetID, actor, 9)
		return err
	}
	assert.ErrorIs(t, run(m.ID+1000, m.Username), ErrExecutorStateChanged)
	assert.ErrorIs(t, run(m.ID, "someone"), ErrExecutorStateChanged)
	assert.Empty(t, e.audits(t, model.ActionExecutorLoginCheck))
	assert.Empty(t, e.srv.execSessions())
	require.NoError(t, run(m.ID, m.Username))
	sessions := len(e.srv.execSessions())
	require.NotZero(t, sessions)

	f := newExecutorFixture(t, e.db)
	e.svc.afterPrecheck = func() { f.rename(t, m.ID, "someone") }
	assert.ErrorIs(t, run(m.ID, m.Username), ErrExecutorStateChanged)
	assert.Len(t, e.srv.execSessions(), sessions)
	e.assertPaired(t)
}

// 盤點同樣核對；專用帳號已清除時不得改用預設登入帳號盤點。人員直接發起的不受影響。
func TestExecutorHostJobPinnedInventory(t *testing.T) {
	e := newExecInvEnv(t, true)
	var m model.AssetAccount
	require.NoError(t, e.db.Where("asset_id = ? AND purpose = ?", e.assetID, model.AccountPurposeExecutor).First(&m).Error)
	start := func(id uint, username string) error {
		actor := invAdmin
		actor.HostExecutorID, actor.HostExecutorUsername = id, username
		_, err := e.svc.Initiate(e.assetID, actor)
		e.svc.Wait()
		return err
	}
	scans := func() (n int64) {
		require.NoError(t, e.db.Model(&model.HostAccountScan{}).Count(&n).Error)
		return n
	}
	assert.ErrorIs(t, start(m.ID+1000, m.Username), ErrExecutorStateChanged)
	assert.ErrorIs(t, start(m.ID, "someone"), ErrExecutorStateChanged)
	assert.Zero(t, scans())
	require.NoError(t, start(m.ID, m.Username))
	assert.EqualValues(t, 1, scans())
	require.NoError(t, e.db.Delete(&model.AssetAccount{}, m.ID).Error)
	assert.ErrorIs(t, start(m.ID, m.Username), ErrExecutorStateChanged)
	assert.EqualValues(t, 1, scans())
	require.NoError(t, start(0, ""))
	assert.EqualValues(t, 2, scans())
}

// 盤點已受理、整台還沒收尾時服務停止：項目收為中斷，盤點那一步仍是完成，重試沿用同一次盤點。還沒受理的照舊記為中斷。
func TestExecutorHostRecoverKeepsAcceptedInventory(t *testing.T) {
	for _, action := range []string{model.ExecutorHostActionProvision, model.ExecutorHostActionVerify} {
		for name, accepted := range map[string]bool{"已受理": true, "還沒受理": false} {
			t.Run(action+"/"+name, func(t *testing.T) {
				e := newJobEnv(t, setupCredentialDB(t))
				id := e.hosts("accepted", 1)[0]
				if action == model.ExecutorHostActionVerify {
					e.executor(id, deployed(""))
				}
				out := e.submit(pinReq(action, id))
				c, err := e.jobs.claim(false)
				require.NoError(t, err)
				// 受理之後的下一次提交寫不進去（或連受理都沒寫進去），等同行程已不在
				lost := func(tx *gorm.DB) bool {
					v, _ := tx.Statement.Dest.(map[string]any)
					_, ending := v["status"]
					_, scan := v["inventory_scan_id"]
					return ending || !accepted && scan
				}
				require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("gone", func(tx *gorm.DB) {
					if lost(tx) {
						_ = tx.AddError(errors.New("gone"))
					}
				}))
				require.Error(t, e.items.Run(t.Context(), c.itemID))
				require.NoError(t, e.db.Callback().Update().Remove("gone"))
				require.EqualValues(t, 1, e.scans)

				e.service()
				n, err := e.jobs.RecoverInterrupted()
				require.NoError(t, err)
				require.Equal(t, 1, n)
				first := e.itemsOf(out.ID)[id]
				assert.Equal(t, []string{model.ExecutorHostItemInterrupted, model.ExecutorHostInterrupted, model.ExecutorHostStepInventory, ""},
					[]string{first.Status, first.ReasonCode, first.FailedStep, first.CurrentStep})
				step := stepsOf(t, first)[model.ExecutorHostStepInventory]
				checks := 0
				e.check = func(uint) *ExecutorLoginCheckResult { checks++; return checkPassed() }
				second := e.retryAll(out.ID)[id]
				assert.Equal(t, model.ExecutorHostItemSucceeded, second.Status, second.ReasonCode)
				assert.Zero(t, checks)
				require.NotNil(t, second.InventoryScanID)
				if !accepted {
					assert.Equal(t, model.ExecutorHostStepResultFailed, step.Result)
					assert.EqualValues(t, 2, e.scans)
					return
				}
				assert.Equal(t, model.ExecutorHostStepResultOK, step.Result)
				assert.Empty(t, step.Reason)
				require.NotNil(t, first.InventoryScanID)
				assert.EqualValues(t, 1, e.scans, "不再發起第二次")
				assert.Equal(t, *first.InventoryScanID, *second.InventoryScanID)
			})
		}
	}
}

// 主機回報的訊息合計至多 4,000 字元，截斷時在結尾標示；剛好到上限的不動。
func TestExecutorHostItemDiagnosticLimit(t *testing.T) {
	const mark = "\n[truncated]"
	for n, cut := range map[int]bool{3999: false, 4000: false, 4001: true, 60000: true} {
		e := newItemEnv(t)
		text := strings.Repeat(strings.Repeat("a", 399)+"\n", n/400+1)[:n]
		e.host = func(hostRequest) hostRunResult {
			r := hostEnded("write", model.ExecutorHostKeyWriteFailed)
			r.Diagnostic = text
			return r
		}
		got := e.run(e.item(model.ExecutorHostActionProvision, nil)).Diagnostic
		if !cut {
			assert.Equal(t, text, got, n)
			continue
		}
		assert.Len(t, got, 4000, n)
		assert.True(t, strings.HasSuffix(got, mark), n)
		assert.True(t, strings.HasPrefix(text, strings.TrimSuffix(got, mark)), n)
	}
}
