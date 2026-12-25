package database

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/testgate"
)

// TestExecutorHostSourceModeUpgradePostgres 由前一條升級：既有工作與項目的轉換正確，
// 而且升級後的結構（欄位、索引、約束）與全新建立的相同。
func TestExecutorHostSourceModeUpgradePostgres(t *testing.T) {
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	suffix := time.Now().UnixNano()
	upgradedName, freshName := fmt.Sprintf("ehsm_up_%d", suffix), fmt.Sprintf("ehsm_new_%d", suffix)
	db, fresh := freshSchema(t, dsn, upgradedName), freshSchema(t, dsn, freshName)

	idx := -1
	for i, m := range migrations {
		if m.Version == "20261224_executor_host_source_mode" {
			idx = i
		}
	}
	if idx < 1 || migrations[idx-1].Version != "20261222_executor_host_jobs" {
		t.Fatalf("本增量不在 20261222_executor_host_jobs 之後（idx=%d）", idx)
	}
	for _, m := range migrations[:idx] {
		if err := m.Up(db); err != nil {
			t.Fatal(m.Version, err)
		}
	}
	exec := func(q string) {
		t.Helper()
		if err := db.Exec(q).Error; err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO executor_host_jobs(id, action, restrict_source, source_restriction, item_count, initiated_by, status) VALUES
		(1, 'provision', true,  '192.0.2.10,2001:db8::/64', 2, 1, 'completed'),
		(2, 'redeploy',  false, '', 1, 1, 'completed'),
		(3, 'remove',    false, '', 1, 1, 'completed'),
		(4, 'verify',    false, '', 1, 1, 'completed')`)
	exec(`INSERT INTO executor_host_job_items(id, job_id, asset_id, status) VALUES
		(11, 1, 101, 'succeeded'), (12, 1, 102, 'failed'), (13, 2, 103, 'succeeded'),
		(14, 3, 104, 'succeeded'), (15, 4, 105, 'succeeded')`)

	if err := migrations[idx].Up(db); err != nil {
		t.Fatalf("增量失敗: %v", err)
	}
	type row struct {
		ID    int
		Value string
	}
	read := func(q string) map[int]string {
		t.Helper()
		var rows []row
		if err := db.Raw(q).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		out := map[int]string{}
		for _, r := range rows {
			out[r.ID] = r.Value
		}
		return out
	}
	for name, c := range map[string]struct {
		query string
		want  map[int]string
	}{
		"工作的選擇": {`SELECT id, source_mode AS value FROM executor_host_jobs`,
			map[int]string{1: "apply", 2: "none", 3: "", 4: ""}},
		"不知道時的處理留空": {`SELECT id, source_unknown_mode AS value FROM executor_host_jobs`,
			map[int]string{1: "", 2: "", 3: "", 4: ""}},
		"項目的清單": {`SELECT id, source_restriction AS value FROM executor_host_job_items`,
			map[int]string{11: "192.0.2.10,2001:db8::/64", 12: "192.0.2.10,2001:db8::/64", 13: "", 14: "", 15: ""}},
	} {
		if got := read(c.query); !maps.Equal(got, c.want) {
			t.Errorf("%s = %v，應為 %v", name, got, c.want)
		}
	}
	for _, q := range []string{
		`UPDATE executor_host_jobs SET source_mode = 'other' WHERE id = 1`,
		`UPDATE executor_host_jobs SET source_unknown_mode = 'keep' WHERE id = 1`,
		`UPDATE executor_host_job_items SET source_restriction = NULL WHERE id = 11`,
	} {
		if db.Exec(q).Error == nil {
			t.Errorf("應被約束擋下：%s", q)
		}
	}

	for _, m := range migrations[idx+1:] {
		if err := m.Up(db); err != nil {
			t.Fatal(m.Version, err)
		}
	}
	for _, m := range migrations {
		if err := m.Up(fresh); err != nil {
			t.Fatal(m.Version, err)
		}
	}
	up, created := schemaObjects(t, db, upgradedName), schemaObjects(t, fresh, freshName)
	if len(created) < 500 {
		t.Fatalf("只比到 %d 個物件，比對失去意義", len(created))
	}
	if !maps.Equal(up, created) {
		for k, v := range created {
			if up[k] != v {
				t.Errorf("升級後與全新建立不同：%s\n升級：%s\n全新：%s", k, up[k], v)
			}
		}
		for k := range up {
			if _, ok := created[k]; !ok {
				t.Errorf("升級後多出 %s", k)
			}
		}
	}
	t.Logf("EVIDENCE compared objects=%d", len(created))
}

// schemaObjects 一個 schema 的欄位、索引與約束，定義文字去掉 schema 名。
func schemaObjects(t *testing.T, db *gorm.DB, pgSchema string) map[string]string {
	t.Helper()
	var rows []struct{ Name, Def string }
	if err := db.Raw(`
		SELECT 'column ' || table_name || '.' || column_name AS name,
			concat_ws('|', ordinal_position, data_type, character_maximum_length, is_nullable, column_default) AS def
		FROM information_schema.columns WHERE table_schema = @s
		UNION ALL
		SELECT 'index ' || indexname, indexdef FROM pg_indexes WHERE schemaname = @s
		UNION ALL
		SELECT 'constraint ' || c.conrelid::regclass::text || '.' || c.conname, pg_get_constraintdef(c.oid)
		FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = @s`,
		map[string]any{"s": pgSchema}).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[strings.ReplaceAll(r.Name, pgSchema+".", "")] = strings.ReplaceAll(r.Def, pgSchema+".", "")
	}
	return out
}
