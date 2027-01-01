package asset

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 輪替之後佈署紀錄沒有跟上：移除接管的帳號時，紀錄上的公鑰與現在這把都要移除。
func TestExecutorHostItemRemoveBothKeys(t *testing.T) {
	uid, home := int64(1005), "/home/cx-exec"
	recorded := "ssh-ed25519 " + strings.Repeat("A", 68)
	removed := func(origin string) hostRunResult {
		return hostRunResult{Phase: "write", Origin: origin, ScriptSent: true, EndReceived: true, Secret: model.ExecutorHostSecretPassword}
	}
	type env struct {
		*itemEnv
		id   uint
		key  string
		keys func() []string
	}
	setup := func(t *testing.T, key string) env {
		e := newItemEnv(t)
		id := e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginAdopted, State: model.ExecutorHostStateDeployed,
			HostUID: &uid, HostHome: &home, DeployedPublicKey: key})
		return env{e, id, e.publicKey(), func() (out []string) {
			for _, q := range e.requests {
				require.NotNil(t, q.remove)
				assert.Equal(t, model.ExecutorHostOriginAdopted, q.remove.Origin)
				assert.Equal(t, strings.Repeat("ab", 16), q.remove.Marker)
				out = append(out, q.remove.DeployedPublicKey)
			}
			return out
		}}
	}
	kept := func(t *testing.T, e env) {
		require.NotNil(t, e.mount())
		assert.Equal(t, e.id, e.mount().ID)
		require.NotNil(t, e.provision())
		assert.Equal(t, recorded, e.provision().DeployedPublicKey)
	}

	t.Run("兩把依序移除", func(t *testing.T) {
		e := setup(t, recorded)
		e.host = func(hostRequest) hostRunResult {
			assert.NotNil(t, e.mount(), "兩次都成功之前平台資料不動")
			return removed(model.ExecutorHostOriginAdopted)
		}
		item := e.run(e.item(model.ExecutorHostActionRemove, nil))
		require.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
		assert.Equal(t, []string{recorded, e.key}, e.keys())
		assert.Nil(t, e.mount())
		assert.Equal(t, model.StatusSuccess, e.pair(item).row.Status)
	})
	t.Run("只需要一次", func(t *testing.T) {
		for name, tc := range map[string]struct{ key, origin string }{
			"紀錄就是現在這把":   {"", model.ExecutorHostOriginAdopted},
			"主機回報由平台建立":  {recorded, model.ExecutorHostOriginCreated},
			"主機上已沒有這個帳號": {recorded, ""},
		} {
			t.Run(name, func(t *testing.T) {
				e := setup(t, tc.key)
				if tc.key == "" {
					require.NoError(t, e.db.Model(&model.ExecutorHostProvision{}).Where("asset_account_id = ?", e.id).Update("deployed_public_key", e.key).Error)
				}
				e.host = func(hostRequest) hostRunResult { return removed(tc.origin) }
				item := e.run(e.item(model.ExecutorHostActionRemove, nil))
				require.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
				assert.Len(t, e.requests, 1)
			})
		}
	})
	t.Run("第二次沒做完不報成功，重試兩把重做", func(t *testing.T) {
		for name, second := range map[string]hostRunResult{
			"沒連上":   hostFailure(model.ExecutorHostConnectionFailed),
			"提權被拒":  hostFailure(model.ExecutorHostEscalationDenied),
			"停在檢查段": hostEnded("check", model.ExecutorHostAccountFilesUnsafe),
			"寫入失敗":  hostEnded("write", model.ExecutorHostKeyWriteFailed),
			"結果未知":  hostLost("write", model.ExecutorHostInterrupted),
		} {
			t.Run(name, func(t *testing.T) {
				e := setup(t, recorded)
				e.host = func(hostRequest) hostRunResult {
					if len(e.requests) == 2 {
						return second
					}
					return removed(model.ExecutorHostOriginAdopted)
				}
				item := e.run(e.item(model.ExecutorHostActionRemove, nil))
				status, audit := model.ExecutorHostItemFailed, model.StatusFailure
				if second.Unknown {
					status, audit = model.ExecutorHostItemInterrupted, model.StatusUnknown
				}
				assert.Equal(t, status, item.Status)
				assert.Equal(t, second.Reason, item.ReasonCode)
				assert.Equal(t, model.ExecutorHostStepHost, item.FailedStep)
				assert.Equal(t, audit, e.pair(item).row.Status)
				require.Len(t, e.requests, 2)
				kept(t, e)

				e.requests = nil
				e.host = func(hostRequest) hostRunResult { return removed(model.ExecutorHostOriginAdopted) }
				again := e.run(e.item(model.ExecutorHostActionRemove, func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) { i.StepResults = item.StepResults }))
				require.Equal(t, model.ExecutorHostItemSucceeded, again.Status, again.ReasonCode)
				assert.Equal(t, []string{recorded, e.key}, e.keys())
				assert.Nil(t, e.mount())
			})
		}
	})
	t.Run("兩次之間撤權就停下", func(t *testing.T) {
		for name, tc := range map[string]struct {
			change func(e env)
			reason string
		}{
			"失去管理權限": {func(e env) { e.auth.actorDenied = map[uint]map[string]bool{42: {CapExecutorManage: true}} }, model.ExecutorHostAuthorizationRevoked},
			"系統還原":   {func(e env) { e.auth.setRestoreGeneration("later") }, model.ExecutorHostAuthorizationRevoked},
		} {
			t.Run(name, func(t *testing.T) {
				e := setup(t, recorded)
				e.host = func(hostRequest) hostRunResult { tc.change(e); return removed(model.ExecutorHostOriginAdopted) }
				item := e.run(e.item(model.ExecutorHostActionRemove, nil))
				assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
				assert.Equal(t, tc.reason, item.ReasonCode)
				assert.Equal(t, []string{recorded}, e.keys(), "不再撥號")
				kept(t, e)
			})
		}
	})
}
