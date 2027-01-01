package database

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/testgate"
)

// TestExecutorHostItemDebugInfoUpgradePostgres 從上一版的結構升級：既有項目為空字串，其他欄位不變，寫入不得為 NULL。
func TestExecutorHostItemDebugInfoUpgradePostgres(t *testing.T) {
	db := freshSchema(t, testgate.Value(t, testgate.EnvPGDSN), fmt.Sprintf("ehdi_%d", time.Now().UnixNano()))
	idx := -1
	for i, m := range migrations {
		if m.Version == "20261231_executor_host_item_debug_info" {
			idx = i
		}
	}
	require.Positive(t, idx)
	require.Equal(t, "20261226_executor_bulk_operations", migrations[idx-1].Version)
	for _, m := range migrations[:idx] {
		require.NoError(t, m.Up(db), m.Version)
	}
	const steps = `[{"step":"host","result":"failed","reason":"EXECUTOR_HOST_ESCALATION_UNAVAILABLE"}]`
	require.NoError(t, db.Exec(`INSERT INTO executor_host_jobs(id, action, item_count, initiated_by, status) VALUES (1, 'provision', 1, 1, 'completed')`).Error)
	require.NoError(t, db.Exec(`INSERT INTO executor_host_job_items(id, job_id, asset_id, source_account_origin, status, failed_step, reason_code, diagnostic, step_results)
		VALUES (11, 1, 101, 'default', 'failed', 'host', 'EXECUTOR_HOST_ESCALATION_UNAVAILABLE', 'kept', ?)`, steps).Error)
	require.NoError(t, migrations[idx].Up(db))
	var row struct{ DebugInfo, Diagnostic, StepResults, FailedStep string }
	require.NoError(t, db.Raw(`SELECT debug_info, diagnostic, step_results, failed_step FROM executor_host_job_items WHERE id = 11`).Scan(&row).Error)
	require.Equal(t, "", row.DebugInfo)
	require.Equal(t, "kept", row.Diagnostic)
	require.Equal(t, steps, row.StepResults)
	require.Equal(t, "host", row.FailedStep)
	require.Error(t, db.Exec(`UPDATE executor_host_job_items SET debug_info = NULL WHERE id = 11`).Error)
	require.Error(t, migrations[idx].Down(db))
}
