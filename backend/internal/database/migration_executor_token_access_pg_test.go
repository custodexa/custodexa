package database

import (
	"fmt"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/testgate"
)

// TestExecutorTokenAccessUpgradePostgres 由 1.29.0 的結構升級：盤點可寫入「已取消」、不認得的狀態仍被拒，
// 升級前的資產、盤點、工作與項目，新欄位都是空值而不是 0 或否。
// 升級後與全新建立的結構相同，由 TestExecutorHostSourceModeUpgradePostgres 走完全部增量後比對。
func TestExecutorTokenAccessUpgradePostgres(t *testing.T) {
	db := freshSchema(t, testgate.Value(t, testgate.EnvPGDSN), fmt.Sprintf("exta_%d", time.Now().UnixNano()))
	idx := -1
	for i, m := range migrations {
		if m.Version == "20261225_executor_token_access" {
			idx = i
		}
	}
	if idx < 1 || migrations[idx-1].Version != "20261224_executor_host_item_provision_ref" {
		t.Fatalf("本增量不在 20261224_executor_host_item_provision_ref 之後（idx=%d）", idx)
	}
	for _, m := range migrations[:idx] {
		if err := m.Up(db); err != nil {
			t.Fatal(m.Version, err)
		}
	}
	const scan = `INSERT INTO host_account_scans(id, asset_id, platform, identity_mode, identity_account_id, initiated_by, status, privileged_groups) VALUES `
	for _, q := range []string{
		`INSERT INTO assets(id, name, protocol, host, port, created_by) VALUES (101, 'old', 'ssh', 'old.example', 22, 1)`,
		`INSERT INTO executor_host_jobs(id, action, item_count, initiated_by, status) VALUES (1, 'verify', 1, 1, 'running')`,
		`INSERT INTO executor_host_job_items(id, job_id, asset_id, source_account_origin, status) VALUES (11, 1, 101, 'specified', 'queued')`,
		scan + `(21, 101, 'posix', 'executor', 1, 1, 'running', '')`,
	} {
		if err := db.Exec(q).Error; err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if db.Exec(`UPDATE host_account_scans SET status = 'cancelled' WHERE id = 21`).Error == nil {
		t.Fatal("升級前不應能寫入 cancelled，前置條件不成立")
	}
	if err := migrations[idx].Up(db); err != nil {
		t.Fatalf("增量失敗: %v", err)
	}

	for table, cols := range map[string][]string{
		"assets":             {"address_token_id", "address_token_name", "address_token_at"},
		"host_account_scans": {"api_token_id", "api_token_name"},
		"executor_host_jobs": {"api_token_id", "api_token_name", "first_connection_total", "first_trust_alerted", "late_first_trust_alerted"},
		"executor_host_job_items": {"first_connection", "dial_started_at", "host_key_decision", "first_trust_host", "first_trust_port",
			"first_trust_algorithm", "first_trust_fingerprint", "first_trust_at", "first_trust_address_token_id", "first_trust_address_token_name"},
	} {
		for _, c := range cols {
			var n int64
			if err := db.Raw(fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s IS NULL`, table, c)).Scan(&n).Error; err != nil || n != 1 {
				t.Errorf("%s.%s 的既有列應為空值：%d 列、%v", table, c, n, err)
			}
		}
	}

	if err := db.Exec(`UPDATE host_account_scans SET status = 'cancelled' WHERE id = 21`).Error; err != nil {
		t.Errorf("升級後應可寫入 cancelled: %v", err)
	}
	// 已取消算已結束：同一資產可以再有一筆未結束的盤點
	if err := db.Exec(scan + `(22, 101, 'posix', 'executor', 1, 1, 'queued', '')`).Error; err != nil {
		t.Errorf("前一筆已取消時應可再發起: %v", err)
	}
	for _, q := range []string{
		`UPDATE host_account_scans SET status = 'canceled' WHERE id = 21`,
		`UPDATE executor_host_job_items SET host_key_decision = 'recorded' WHERE id = 11`,
		`UPDATE executor_host_job_items SET host_key_decision = '' WHERE id = 11`,
	} {
		if db.Exec(q).Error == nil {
			t.Errorf("應被約束擋下：%s", q)
		}
	}
	for _, v := range []string{"matched", "adopted", "mismatch"} {
		if err := db.Exec(`UPDATE executor_host_job_items SET host_key_decision = ? WHERE id = 11`, v).Error; err != nil {
			t.Errorf("判定結果 %s 應可寫入: %v", v, err)
		}
	}
}
