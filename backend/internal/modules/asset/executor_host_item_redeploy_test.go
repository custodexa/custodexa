package asset

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 重新佈署：這一台要寫的清單只取自項目；接管判定只看佈署紀錄與操作者這次的指定。

func TestExecutorHostItemRedeploySourceList(t *testing.T) {
	const older = "198.51.100.7"
	for _, tc := range []struct {
		name           string
		recorded, item string
		uncertain      bool
		host           hostRunResult
		duringDial     bool
		wantUncertain  bool
		wantRecorded   string
	}{
		{"維持限定", older, older, false, hostOK("created", 1005), false, false, older},
		{"維持不限定", "", "", false, hostOK("created", 1005), false, false, ""},
		{"套用新清單", older, itemTestSources, false, hostOK("created", 1005), true, false, itemTestSources},
		{"套用後結果未知", "", itemTestSources, false, hostLost("write", model.ExecutorHostInterrupted), true, true, ""},
		{"套用後沒有任何結果列", "", itemTestSources, false, hostLost("", model.ExecutorHostInterrupted), true, true, ""},
		{"套用而寫入段失敗", "", itemTestSources, false, hostEnded("write", model.ExecutorHostRuleWriteFailed), true, true, ""},
		{"套用而停在檢查段", "", itemTestSources, false, hostEnded("check", model.ExecutorHostBusy), true, false, ""},
		{"套用而沒有送出", "", itemTestSources, false, hostRunResult{Reason: model.ExecutorHostLoginFailed}, true, false, ""},
		{"維持而結果未知", older, older, false, hostLost("write", model.ExecutorHostTimeout), false, false, older},
		{"原本就不確定，停在檢查段仍不確定", "", itemTestSources, true, hostEnded("check", model.ExecutorHostBusy), true, true, ""},
		{"原本就不確定，完成後確定", "", itemTestSources, true, hostOK("created", 1005), true, false, itemTestSources},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newItemEnv(t)
			uid, home := int64(1005), "/home/cx-exec"
			id := e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStateDeployed,
				HostUID: &uid, HostHome: &home, SourceRestriction: tc.recorded, SourceUncertain: tc.uncertain})
			require.NoError(t, e.db.Model(&model.ExecutorHostProvision{}).Where("asset_account_id = ?", id).Update("deployed_public_key", e.publicKey()).Error)
			key := e.publicKey()
			e.host = func(q hostRequest) hostRunResult {
				assert.Equal(t, tc.item, q.deploy.SourceRestriction)
				assert.Equal(t, key, q.deploy.PublicKey)
				assert.Empty(t, q.deploy.PreviousPublicKey, "鑰匙沒有換")
				assert.Equal(t, tc.duringDial, e.provision().SourceUncertain, "送出當下")
				return tc.host
			}
			item := e.run(e.item(model.ExecutorHostActionRedeploy, func(j *model.ExecutorHostJob, i *model.ExecutorHostJobItem) {
				// 工作上的選項與快照刻意與項目不同：主機步驟只讀項目
				j.SourceMode, j.SourceRestriction = model.ExecutorHostSourceApply, "203.0.113.99"
				i.SourceRestriction = tc.item
			}))
			require.Len(t, e.requests, 1)
			p := e.provision()
			require.NotNil(t, p, "重新佈署不撤回專用帳號")
			assert.Equal(t, model.ExecutorHostStateDeployed, p.State)
			assert.Equal(t, tc.wantUncertain, p.SourceUncertain)
			assert.Equal(t, tc.wantRecorded, p.SourceRestriction)
			assert.Equal(t, key, e.publicKey(), "不換鑰")
			assert.Zero(t, e.scans, "重新佈署不盤點")
			start := e.hostAudits(model.AccountOpExecutorHostStart)[0].details.HostAction
			assert.Equal(t, tc.item != "", *start.SourceRestricted)
			e.pair(item)
		})
	}
}

func TestExecutorHostItemAdoptDecision(t *testing.T) {
	uid, home := int64(1200), "/home/cx-exec"
	for _, tc := range []struct {
		name       string
		record     *model.ExecutorHostProvision
		adopt      bool
		wantAdopt  bool
		wantUID    *int64
		wantRecord string // 撥號當下紀錄的來源
	}{
		{"沒有紀錄、未指定", nil, false, false, nil, model.ExecutorHostOriginCreated},
		{"沒有紀錄、指定接管", nil, true, true, nil, model.ExecutorHostOriginAdopted},
		{"紀錄為接管、未指定", &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginAdopted, State: model.ExecutorHostStateDeployed, HostUID: &uid, HostHome: &home}, false, false, &uid, model.ExecutorHostOriginAdopted},
		{"紀錄為接管、這次明確指定", &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginAdopted, State: model.ExecutorHostStateDeployed, HostUID: &uid, HostHome: &home}, true, true, nil, model.ExecutorHostOriginAdopted},
		{"接管而尚未確認", &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginAdopted, State: model.ExecutorHostStatePending, HostUID: &uid, HostHome: &home}, false, false, nil, model.ExecutorHostOriginAdopted},
		{"紀錄為平台建立", &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStateDeployed, HostUID: &uid, HostHome: &home}, false, false, nil, model.ExecutorHostOriginCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newItemEnv(t)
			var rec *model.ExecutorHostProvision
			if tc.record != nil {
				c := *tc.record
				rec = &c
			}
			e.preset(rec)
			e.host = func(q hostRequest) hostRunResult {
				assert.Equal(t, tc.wantAdopt, q.deploy.Adopt)
				if tc.wantUID == nil {
					assert.Nil(t, q.deploy.ExpectedHostUID)
				} else if assert.NotNil(t, q.deploy.ExpectedHostUID) {
					assert.Equal(t, *tc.wantUID, *q.deploy.ExpectedHostUID)
				}
				p := e.provision()
				require.NotNil(t, p)
				assert.Equal(t, tc.wantRecord, p.Origin)
				assert.Equal(t, p.Marker, q.deploy.Marker)
				return hostOK(model.ExecutorHostOriginAdopted, 1300)
			}
			item := e.run(e.item(model.ExecutorHostActionRedeploy, func(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) { j.Adopt = tc.adopt }))
			require.Equal(t, model.ExecutorHostItemSucceeded, item.Status)
			p := e.provision()
			assert.Equal(t, model.ExecutorHostOriginAdopted, p.Origin, "以主機回報的為準")
			assert.EqualValues(t, 1300, *p.HostUID)
			assert.Equal(t, tc.wantRecord == model.ExecutorHostOriginAdopted, e.hostAudits(model.AccountOpExecutorHostStart)[0].details.HostAction.Adopt)
		})
	}
}

// 這一次才建的佈署紀錄，在確定沒有寫入時一併撤回；結果未知時留著，標記要能接續。
func TestExecutorHostItemRedeployWithoutRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		host hostRunResult
		kept bool
	}{
		{"帳號已存在", hostEnded("check", model.ExecutorHostAccountExists), false},
		{"沒連上", hostRunResult{Reason: model.ExecutorHostConnectionFailed}, false},
		{"結果未知", hostLost("write", model.ExecutorHostInterrupted), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newItemEnv(t)
			id := e.preset(nil)
			e.host = func(hostRequest) hostRunResult { return tc.host }
			e.run(e.item(model.ExecutorHostActionRedeploy, nil))
			require.NotNil(t, e.mount())
			assert.Equal(t, id, e.mount().ID, "專用帳號原本就在，不撤回")
			assert.Equal(t, tc.kept, e.provision() != nil)
		})
	}
}

func TestExecutorHostItemRemove(t *testing.T) {
	uid, home := int64(1005), "/home/cx-exec"
	oldKey := "ssh-ed25519 " + strings.Repeat("A", 68)
	created := func(state string, known bool) *model.ExecutorHostProvision {
		p := &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: state}
		if known {
			p.HostUID, p.HostHome = &uid, &home
		}
		return p
	}
	t.Run("參數取自佈署紀錄", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			record  *model.ExecutorHostProvision
			wantUID bool
			wantKey string // current 表示現在的公鑰
		}{
			{"平台建立", created(model.ExecutorHostStateDeployed, true), true, ""},
			{"尚未確認，只憑標記", created(model.ExecutorHostStatePending, false), false, ""},
			{"尚未確認而已記下 uid", created(model.ExecutorHostStatePending, true), true, ""},
			{"接管", &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginAdopted, State: model.ExecutorHostStateDeployed, HostUID: &uid, HostHome: &home, DeployedPublicKey: oldKey}, false, oldKey},
			{"接管而尚未確認", &model.ExecutorHostProvision{Origin: model.ExecutorHostOriginAdopted, State: model.ExecutorHostStatePending}, false, "current"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newItemEnv(t)
				rec := *tc.record
				e.preset(&rec)
				if tc.wantKey == "current" {
					tc.wantKey = e.publicKey()
				}
				e.host = func(q hostRequest) hostRunResult {
					require.NotNil(t, q.remove)
					assert.Nil(t, q.deploy)
					assert.Equal(t, "cx-exec", q.remove.Account)
					assert.Equal(t, rec.Origin, q.remove.Origin)
					assert.Equal(t, rec.Marker, q.remove.Marker)
					assert.Equal(t, tc.wantUID, q.remove.HostUID != nil && q.remove.HostHome == home)
					assert.Equal(t, tc.wantKey, q.remove.DeployedPublicKey)
					assert.NotNil(t, e.mount(), "主機成功之前平台資料不動")
					return hostRunResult{Phase: "write", ScriptSent: true, EndReceived: true, Connected: true}
				}
				before := e.state(t)
				item := e.run(e.item(model.ExecutorHostActionRemove, nil))
				require.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
				assert.Nil(t, e.mount())
				assert.Equal(t, [2]int64{before[0] - 1, before[1] - 1}, e.state(t), "掛載與專用憑證都已回收")
				assert.Equal(t, model.ExecutorHostStepResultOK, stepsOf(t, item)[model.ExecutorHostStepClear].Result)
				assert.Zero(t, e.checks+e.scans)
				done := e.pair(item)
				assert.Equal(t, model.StatusSuccess, done.row.Status)
				assert.Nil(t, done.details.HostAction.SourceRestricted)
				clears := e.hostAudits(model.AccountOpExecutorClear)
				require.Len(t, clears, 1)
				assert.Equal(t, item.JobID, clears[0].details.HostJobID)
			})
		}
	})
	t.Run("主機沒有成功時平台資料保留", func(t *testing.T) {
		residue := hostEnded("write", model.ExecutorHostRemoveAccountFailed)
		residue.UID, residue.Home = &uid, home
		for name, r := range map[string]hostRunResult{
			"沒連上":     {Reason: model.ExecutorHostConnectionFailed},
			"停在檢查段":   hostEnded("check", model.ExecutorHostRemoveMarkerMismatch),
			"刪帳號之後失敗": residue,
			"結果未知":    hostLost("write", model.ExecutorHostInterrupted),
		} {
			t.Run(name, func(t *testing.T) {
				e := newItemEnv(t)
				id := e.preset(created(model.ExecutorHostStatePending, false))
				marker := e.provision().Marker
				before := e.state(t)
				e.host = func(hostRequest) hostRunResult { return r }
				item := e.run(e.item(model.ExecutorHostActionRemove, nil))
				assert.Equal(t, r.Reason, item.ReasonCode)
				require.NotNil(t, e.mount())
				assert.Equal(t, id, e.mount().ID)
				assert.Equal(t, before, e.state(t))
				p := e.provision()
				require.NotNil(t, p)
				assert.Equal(t, marker, p.Marker)
				if r.UID != nil {
					require.NotNil(t, p.HostUID)
					assert.Equal(t, uid, *p.HostUID)
					assert.Equal(t, home, *p.HostHome)
				}
				want := model.StatusFailure
				if r.Unknown {
					want = model.StatusUnknown
				}
				assert.Equal(t, want, e.pair(item).row.Status)
			})
		}
	})
	t.Run("平台清除失敗", func(t *testing.T) {
		e := newItemEnv(t)
		scope := &revocableScope{}
		e.exec.scope = scope
		e.preset(created(model.ExecutorHostStatePending, false))
		e.host = func(hostRequest) hostRunResult {
			scope.denied = true
			return hostRunResult{Phase: "write", ScriptSent: true, EndReceived: true, Connected: true, UID: &uid, Home: home}
		}
		item := e.run(e.item(model.ExecutorHostActionRemove, nil))
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
		assert.Equal(t, model.ExecutorHostStepClear, item.FailedStep)
		assert.Equal(t, model.ExecutorHostClearFailed, item.ReasonCode)
		steps := stepsOf(t, item)
		assert.Equal(t, model.ExecutorHostStepResultOK, steps[model.ExecutorHostStepHost].Result, "主機上已移除，重試只剩清除")
		assert.Equal(t, model.ExecutorHostStepResultFailed, steps[model.ExecutorHostStepClear].Result)
		require.NotNil(t, e.provision())
		assert.Equal(t, uid, *e.provision().HostUID)
		assert.Equal(t, model.StatusFailure, e.pair(item).row.Status)
	})
}
