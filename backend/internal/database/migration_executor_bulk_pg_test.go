package database

import (
	"fmt"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/testgate"
	"github.com/stretchr/testify/require"
)

func TestExecutorBulkUpgradePostgres(t *testing.T) {
	db := freshSchema(t, testgate.Value(t, testgate.EnvPGDSN), fmt.Sprintf("ebo_%d", time.Now().UnixNano()))
	idx := -1
	for i, m := range migrations {
		if m.Version == "20261225_executor_token_access" {
			idx = i
		}
	}
	require.Positive(t, idx)
	require.Greater(t, len(migrations), idx+1)
	require.Equal(t, "executor_bulk_operations", migrations[idx+1].Name)
	for _, m := range migrations[:idx] {
		require.NoError(t, m.Up(db), m.Version)
	}
	exec := func(q string) { require.NoError(t, db.Exec(q).Error) }
	exec(`INSERT INTO assets(id,name,protocol,host,port,created_by) VALUES(1,'fixture','ssh','example.invalid',22,1)`)
	exec(`INSERT INTO executor_host_jobs(id,action,item_count,initiated_by,status) VALUES (1,'verify',1,1,'running'),(2,'remove',1,1,'completed')`)
	exec(`INSERT INTO executor_host_job_items(id,job_id,asset_id,source_account_origin,status) VALUES (1,1,1,'specified','queued'),(2,2,1,'specified','succeeded')`)
	exec(`INSERT INTO host_account_scans(id,asset_id,platform,identity_mode,identity_account_id,initiated_by,status,privileged_groups) VALUES (1,1,'posix','executor',1,1,'queued',''),(2,1,'posix','executor',1,1,'succeeded','')`)
	for _, m := range migrations[idx : idx+2] {
		require.NoError(t, m.Up(db), m.Version)
	}
	for _, q := range []string{"executor_host_jobs WHERE api_token_id IS NULL AND run_login_check IS NULL", "executor_host_job_items WHERE first_connection IS NULL", "host_account_scans WHERE api_token_id IS NULL"} {
		var n int
		require.NoError(t, db.Raw("SELECT count(*) FROM "+q).Scan(&n).Error)
		require.Equal(t, 2, n)
	}
	exec(`INSERT INTO executor_host_jobs(id,action,item_count,initiated_by,status,run_login_check) VALUES (3,'attach',1,1,'running',false),(4,'verify',1,1,'running',null)`)
	require.Error(t, db.Exec("UPDATE executor_host_jobs SET action='unknown' WHERE id=4").Error)
}
