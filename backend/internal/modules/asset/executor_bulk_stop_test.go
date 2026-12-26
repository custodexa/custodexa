package asset

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

func TestAttachInFlightPassed(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("flight", 6)
	j := e.submit(provisionReq(ids...))
	at := time.Now().UTC().Truncate(time.Second)
	passed, err := json.Marshal([]model.ExecutorHostStepResult{{Step: model.ExecutorHostStepLoginCheck, Result: model.ExecutorHostStepResultOK, LoginCheck: &model.ExecutorHostLoginCheck{}}})
	require.NoError(t, err)
	for n, id := range ids {
		fields := map[string]any{"status": model.ExecutorHostItemFailed, "started_at": at.Add(-time.Second), "ended_at": at.Add(time.Second)}
		switch n {
		case 0:
			fields = map[string]any{"status": model.ExecutorHostItemCancelled, "ended_at": at, "reason_code": model.ExecutorHostConsecutiveAuthFailures}
		case 1, 2:
			fields["step_results"] = string(passed)
			fields["reason_code"] = model.ExecutorHostInventoryNotAccepted
		case 3:
			fields["status"] = model.ExecutorHostItemInterrupted
		case 4:
			fields["status"] = model.ExecutorHostItemSkipped
		case 5:
			fields["ended_at"] = at.Add(-time.Second)
			fields["step_results"] = string(passed)
		}
		require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("job_id=? AND asset_id=?", j.ID, id).Updates(fields).Error)
	}
	summary, err := e.jobs.Get(adminCtx(), j.ID)
	require.NoError(t, err)
	raw, err := json.Marshal(summary.AutoStop)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"in_flight_passed":null`)
	require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id=?", j.ID).Update("action", "attach").Error)
	e.scope.limited[2] = true
	e.scope.set(ids[2], true)
	for user, want := range map[uint]int{1: 2, 2: 1} {
		s, err := e.jobs.Get(userCtx(user, "op"), j.ID)
		require.NoError(t, err)
		require.NotNil(t, s.AutoStop)
		require.Equal(t, want+2, s.AutoStop.InFlightCount)
		raw, err := json.Marshal(s.AutoStop)
		require.NoError(t, err)
		var data map[string]any
		require.NoError(t, json.Unmarshal(raw, &data))
		require.Equal(t, float64(want), data["in_flight_passed"])
	}
}
