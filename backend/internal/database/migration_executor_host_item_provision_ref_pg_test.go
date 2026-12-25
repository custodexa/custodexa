package database

import (
	"fmt"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/testgate"
)

// TestExecutorHostItemProvisionRefUpgradePostgres 既有項目留空字串，執行前的比對因此不會放行。
// 升級後與全新建立的結構相同，由 TestExecutorHostSourceModeUpgradePostgres 走完全部增量後比對。
func TestExecutorHostItemProvisionRefUpgradePostgres(t *testing.T) {
	db := freshSchema(t, testgate.Value(t, testgate.EnvPGDSN), fmt.Sprintf("ehpr_%d", time.Now().UnixNano()))
	idx := -1
	for i, m := range migrations {
		if m.Version == "20261224_executor_host_item_provision_ref" {
			idx = i
		}
	}
	if idx < 1 || migrations[idx-1].Version != "20261224_executor_host_item_provision_origin" {
		t.Fatalf("本增量不在 20261224_executor_host_item_provision_origin 之後（idx=%d）", idx)
	}
	for _, m := range migrations[:idx] {
		if err := m.Up(db); err != nil {
			t.Fatal(m.Version, err)
		}
	}
	for _, q := range []string{
		`INSERT INTO executor_host_jobs(id, action, item_count, initiated_by, status) VALUES (1, 'remove', 1, 1, 'running')`,
		`INSERT INTO executor_host_job_items(id, job_id, asset_id, source_account_origin, provision_origin, status) VALUES (11, 1, 101, 'default', 'created', 'queued')`,
	} {
		if err := db.Exec(q).Error; err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := migrations[idx].Up(db); err != nil {
		t.Fatalf("增量失敗: %v", err)
	}
	var refs []string
	if err := db.Raw(`SELECT provision_ref FROM executor_host_job_items`).Scan(&refs).Error; err != nil || len(refs) != 1 || refs[0] != "" {
		t.Errorf("既有項目應留空字串：%q、%v", refs, err)
	}
}
