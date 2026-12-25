package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 登錄撤回之後，這台原有的改密仍以帳號自己的憑證登入；沒有撤回時改由專用帳號代改。
func TestExecutorHostItemRotationPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		host hostRunResult
		self bool
	}{
		{"確定沒有寫入", hostRunResult{Reason: model.ExecutorHostHostKeyMismatch}, true},
		{"結果未知", hostLost("write", model.ExecutorHostInterrupted), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDelegEnv(t)
			require.NoError(t, d.db.AutoMigrate(&model.ExecutorHostJob{}, &model.ExecutorHostJobItem{}))
			e := &itemEnv{t: t, executorFixture: &executorFixture{db: d.db, exec: d.svc}, asset: &model.Asset{ID: d.assetID}}
			require.NoError(t, d.db.Where("asset_id = ?", d.assetID).First(&e.login).Error)
			svc := NewExecutorHostItemService(d.db, d.svc, nil, nil, e, e)
			svc.runHost = func(context.Context, hostRequest, HostKeyDialContext) hostRunResult { return tc.host }
			require.NoError(t, svc.Run(t.Context(), e.item(model.ExecutorHostActionProvision, nil)))

			rec := d.runOne(t)
			own := d.srv.attemptsAs(delegTargetUser, delegStoredOldPW)
			if tc.self {
				assert.Zero(t, rec.ExecutorAccountID)
				assert.NotZero(t, own, "以帳號自己的憑證登入")
				return
			}
			assert.NotZero(t, rec.ExecutorAccountID)
			assert.Zero(t, own)
		})
	}
}
