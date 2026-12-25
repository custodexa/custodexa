package audit

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/stretchr/testify/require"
)

func TestSeverityChangedConcurrentPG(t *testing.T) {
	for _, tc := range []struct{ name, before string }{{"initial", "high"}, {"existing", "medium"}} {
		t.Run(tc.name, func(t *testing.T) {
			db := newNDLEnvPG(t).db
			require.NoError(t, db.AutoMigrate(&model.AuditLog{}, &model.SystemAlertSeverityOverride{}))
			if tc.before == "medium" {
				setAlertLevel(t, db, port.SystemAlertAssetAddressChanged, tc.before)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			svc := NewSystemAlertCatalogService(db.WithContext(ctx), NewTxSink()).WithSystemAlertSink(NewSystemAlertSink(nil))
			const writers = 8
			var ready, done sync.WaitGroup
			ready.Add(writers)
			start := make(chan struct{})
			var errs [writers]error
			for i := range writers {
				done.Go(func() {
					ready.Done()
					<-start
					_, errs[i] = svc.SetSeverity("asset_address_changed", "low", SystemAlertSeverityActor{ID: 7, Name: "operator"})
				})
			}
			ready.Wait()
			close(start)
			done.Wait()
			for _, err := range errs {
				require.NoError(t, err)
			}
			require.Equal(t, int64(writers), systemAlertRowCount(t, db, "audit_logs"))
			require.Equal(t, int64(1), systemAlertRowCount(t, db, "command_alerts"))
			var detail model.SystemAlertDetail
			require.NoError(t, db.First(&detail).Error)
			view, err := svc.Detail(detail.AlertID)
			require.NoError(t, err)
			require.Equal(t, "system_alert_severity_changed", view.AlertType)
			require.Equal(t, map[string]string{"alert_type": "asset_address_changed", "severity_before": tc.before, "severity_after": "low"}, view.Params)
			require.NotNil(t, view.AuditLogID)
			var linked int64
			require.NoError(t, db.Model(&model.AuditLog{}).Where("details LIKE ?", `%"correlation_id":%`).Count(&linked).Error)
			require.Equal(t, int64(1), linked)
		})
	}
}

func TestSeverityChangedDifferentValuesPG(t *testing.T) {
	db := newNDLEnvPG(t).db
	require.NoError(t, db.AutoMigrate(&model.AuditLog{}, &model.SystemAlertSeverityOverride{}))
	setAlertLevel(t, db, port.SystemAlertAssetAddressChanged, "high")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	db = db.WithContext(ctx)
	svc := NewSystemAlertCatalogService(db, NewTxSink()).WithSystemAlertSink(NewSystemAlertSink(nil))

	// 先鎖住既有覆寫，等兩筆交易都在等鎖才釋放。若讀前值時漏鎖，兩筆都會讀到 high。
	hold := db.Begin()
	require.NoError(t, hold.Error)
	defer hold.Rollback()
	require.NoError(t, hold.Exec("SELECT alert_type FROM system_alert_severity_overrides FOR NO KEY UPDATE").Error)
	results := make(chan error, 2)
	for _, level := range []string{"low", "medium"} {
		go func() {
			_, err := svc.SetSeverity("asset_address_changed", level, SystemAlertSeverityActor{ID: 7, Name: "operator"})
			results <- err
		}()
	}
	require.Eventually(t, func() bool {
		var n int
		err := db.Raw(`SELECT count(DISTINCT pid) FROM pg_locks
 WHERE relation = 'system_alert_severity_overrides'::regclass
 AND cardinality(pg_blocking_pids(pid)) > 0`).Scan(&n).Error
		return err == nil && n == 2
	}, 10*time.Second, 20*time.Millisecond)
	require.NoError(t, hold.Commit().Error)
	for range 2 {
		require.NoError(t, <-results)
	}
	var details []model.SystemAlertDetail
	require.NoError(t, db.Order("alert_id").Find(&details).Error)
	require.Len(t, details, 2)
	current := "high"
	var levels []string
	for _, detail := range details {
		var params map[string]string
		require.NoError(t, json.Unmarshal([]byte(detail.Params), &params))
		require.Equal(t, "system_alert_severity_changed", detail.AlertType)
		require.Equal(t, "asset_address_changed", params["alert_type"])
		require.Equal(t, current, params["severity_before"])
		current = params["severity_after"]
		levels = append(levels, current)
	}
	require.ElementsMatch(t, []string{"low", "medium"}, levels)
	var final model.SystemAlertSeverityOverride
	require.NoError(t, db.First(&final, "alert_type = ?", "asset_address_changed").Error)
	require.Equal(t, current, final.Severity)
}
