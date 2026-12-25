package database

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/testgate"
)

// TestExecutorHostItemAccountOriginUpgradePostgres 既有項目補為操作者指定，之後漏填會被拒。
// 升級後與全新建立的結構相同，由 TestExecutorHostSourceModeUpgradePostgres 走完全部增量後比對。
func TestExecutorHostItemAccountOriginUpgradePostgres(t *testing.T) {
	db := freshSchema(t, testgate.Value(t, testgate.EnvPGDSN), fmt.Sprintf("ehao_%d", time.Now().UnixNano()))
	idx := -1
	for i, m := range migrations {
		if m.Version == "20261224_executor_host_item_account_origin" {
			idx = i
		}
	}
	if idx < 1 || migrations[idx-1].Version != "20261224_executor_host_source_mode" {
		t.Fatalf("本增量不在 20261224_executor_host_source_mode 之後（idx=%d）", idx)
	}
	for _, m := range migrations[:idx] {
		if err := m.Up(db); err != nil {
			t.Fatal(m.Version, err)
		}
	}
	for _, q := range []string{
		`INSERT INTO executor_host_jobs(id, action, item_count, initiated_by, status) VALUES (1, 'provision', 3, 1, 'completed')`,
		`INSERT INTO executor_host_job_items(id, job_id, asset_id, source_account_id, status) VALUES
			(11, 1, 101, 7, 'succeeded'), (12, 1, 102, NULL, 'failed')`,
	} {
		if err := db.Exec(q).Error; err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := migrations[idx].Up(db); err != nil {
		t.Fatalf("增量失敗: %v", err)
	}
	var origins []string
	if err := db.Raw(`SELECT source_account_origin FROM executor_host_job_items ORDER BY id`).Scan(&origins).Error; err != nil {
		t.Fatal(err)
	}
	if strings.Join(origins, ",") != "specified,specified" {
		t.Errorf("既有項目 = %v，應全部為 specified", origins)
	}

	// 語句沒帶這一欄（沒有預設值）
	err := db.Exec(`INSERT INTO executor_host_job_items(job_id, asset_id, status) VALUES (1, 201, 'queued')`).Error
	if err == nil || !strings.Contains(err.Error(), "source_account_origin") {
		t.Errorf("沒帶來源應被拒：%v", err)
	}
	// 以 model 寫入：漏填是空字串，由約束擋下
	const check = "executor_host_job_items_source_account_origin_check"
	for origin, ok := range map[string]bool{
		"": false, "other": false, model.ExecutorHostAccountOriginDefault: true, model.ExecutorHostAccountOriginSpecified: true,
	} {
		item := model.ExecutorHostJobItem{JobID: 1, AssetID: 300, SourceAccountOrigin: origin,
			Status: model.ExecutorHostItemSucceeded, StepResults: "[]"}
		// 只寫這條增量當時就有的欄位：之後的增量再加欄位時，這裡的資料表還沒有
		err := db.Select("JobID", "AssetID", "SourceAccountOrigin", "Status", "StepResults").Create(&item).Error
		if ok && err != nil {
			t.Errorf("來源 %q 應可寫入：%v", origin, err)
		}
		if !ok && (err == nil || !strings.Contains(err.Error(), check)) {
			t.Errorf("來源 %q 應被約束擋下：%v", origin, err)
		}
	}
}
