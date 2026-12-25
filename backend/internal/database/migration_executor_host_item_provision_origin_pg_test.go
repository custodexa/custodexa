package database

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/testgate"
)

// TestExecutorHostItemProvisionOriginUpgradePostgres 既有項目留空字串，之後只收兩種來源與空字串。
// 升級後與全新建立的結構相同，由 TestExecutorHostSourceModeUpgradePostgres 走完全部增量後比對。
func TestExecutorHostItemProvisionOriginUpgradePostgres(t *testing.T) {
	db := freshSchema(t, testgate.Value(t, testgate.EnvPGDSN), fmt.Sprintf("ehpo_%d", time.Now().UnixNano()))
	idx := -1
	for i, m := range migrations {
		if m.Version == "20261224_executor_host_item_provision_origin" {
			idx = i
		}
	}
	if idx < 1 || migrations[idx-1].Version != "20261224_executor_host_item_account_origin" {
		t.Fatalf("本增量不在 20261224_executor_host_item_account_origin 之後（idx=%d）", idx)
	}
	for _, m := range migrations[:idx] {
		if err := m.Up(db); err != nil {
			t.Fatal(m.Version, err)
		}
	}
	for _, q := range []string{
		`INSERT INTO executor_host_jobs(id, action, item_count, initiated_by, status) VALUES (1, 'remove', 1, 1, 'running')`,
		`INSERT INTO executor_host_job_items(id, job_id, asset_id, source_account_origin, status) VALUES (11, 1, 101, 'default', 'queued')`,
	} {
		if err := db.Exec(q).Error; err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := migrations[idx].Up(db); err != nil {
		t.Fatalf("增量失敗: %v", err)
	}
	var row model.ExecutorHostJobItem
	if err := db.First(&row, 11).Error; err != nil || row.ProvisionOrigin != "" {
		t.Errorf("既有項目應留空字串：%q、%v", row.ProvisionOrigin, err)
	}
	const check = "executor_host_job_items_provision_origin_check"
	for origin, ok := range map[string]bool{
		"": true, "other": false, model.ExecutorHostOriginCreated: true, model.ExecutorHostOriginAdopted: true,
	} {
		item := model.ExecutorHostJobItem{JobID: 1, AssetID: 300, SourceAccountOrigin: model.ExecutorHostAccountOriginDefault,
			ProvisionOrigin: origin, Status: model.ExecutorHostItemSucceeded, StepResults: "[]"}
		// 只寫這條增量當時就有的欄位：之後的增量再加欄位時，這裡的資料表還沒有
		err := db.Select("JobID", "AssetID", "SourceAccountOrigin", "ProvisionOrigin", "Status", "StepResults").Create(&item).Error
		if ok && err != nil {
			t.Errorf("來源 %q 應可寫入：%v", origin, err)
		}
		if !ok && (err == nil || !strings.Contains(err.Error(), check)) {
			t.Errorf("來源 %q 應被約束擋下：%v", origin, err)
		}
	}
}
