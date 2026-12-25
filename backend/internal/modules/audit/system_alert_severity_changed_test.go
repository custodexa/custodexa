package audit

import (
	"testing"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type severityReceiptRecorder struct {
	sink     port.SystemAlertSink
	receipts []port.SystemAlertReceipt
}

func (r *severityReceiptRecorder) RaiseInTx(tx *gorm.DB, ev port.SystemAlertEvent) (port.SystemAlertReceipt, error) {
	receipt, err := port.RaiseInTx(r.sink, tx, ev)
	if err == nil {
		r.receipts = append(r.receipts, receipt)
	}
	return receipt, err
}

func TestSeverityChangedCatalog(t *testing.T) {
	var keys []string
	for _, def := range SystemAlertCatalog() {
		if def.BypassThreshold {
			keys = append(keys, string(def.Type))
		}
	}
	require.Equal(t, []string{"system_alert_severity_changed"}, keys)
}

func TestSeverityChangedDelivery(t *testing.T) {
	db := setupSystemAlertDB(t)
	recorder := &severityReceiptRecorder{sink: NewSystemAlertSink(nil)}
	svc := NewSystemAlertCatalogService(db, NewTxSink()).WithSystemAlertSink(recorder)
	actor := SystemAlertSeverityActor{ID: 7, Name: "operator"}
	const key = "system_alert_severity_changed"
	_, err := svc.SetSeverity(key, "low", actor)
	require.NoError(t, err)
	require.Len(t, recorder.receipts, 1)
	self, err := svc.Detail(recorder.receipts[0].AlertID)
	require.NoError(t, err)
	require.Equal(t, "low", self.Severity)
	require.Equal(t, map[string]string{"alert_type": key, "severity_before": "high", "severity_after": "low"}, self.Params)

	var urls []string
	for _, level := range []string{"low", "medium", "high"} {
		ch := seedRawChannel(t, db, level, "https://example.test/"+level, "")
		require.NoError(t, db.Model(&ch).Update("min_severity", level).Error)
		urls = append(urls, ch.URL)
	}
	disabled := seedRawChannel(t, db, "disabled", "https://example.test/disabled", "")
	require.NoError(t, db.Model(&disabled).Update("enabled", false).Error)
	const other = "asset_address_changed"
	_, err = svc.SetSeverity(other, "low", actor)
	require.NoError(t, err)
	require.Len(t, recorder.receipts, 2)
	r := recorder.receipts[1]
	checkThresholdResult(t, db, r, []SkippedChannel{}, urls...)
	view, err := svc.Detail(r.AlertID)
	require.NoError(t, err)
	require.Equal(t, key, view.AlertType)
	require.Equal(t, actor.ID, view.ActorUserID)
	require.NotNil(t, view.AuditLogID)
	require.NotEmpty(t, view.CorrelationID)
	require.Equal(t, "system_setting", view.TargetKind)
	require.Empty(t, view.TargetID)
	require.Equal(t, map[string]string{"alert_type": other, "severity_before": "high", "severity_after": "low"}, view.Params)
	require.Equal(t, "low", view.Severity)
	for _, row := range outboxRows(t, db) {
		require.Equal(t, "low", row.Severity)
	}
	_, err = svc.SetSeverity(other, "low", actor)
	require.NoError(t, err)
	require.Len(t, recorder.receipts, 2)
	require.Equal(t, int64(2), systemAlertRowCount(t, db, "command_alerts"))
	require.Equal(t, int64(2), systemAlertRowCount(t, db, "system_alert_details"))
	var last model.AuditLog
	require.NoError(t, db.Last(&last).Error)
	require.JSONEq(t, `{"event":"system_alert_severity_change","alert_type":"asset_address_changed","severity_before":"low","severity_after":"low"}`, last.Details)
}

func TestSeverityChangedRollback(t *testing.T) {
	db := setupSystemAlertDB(t)
	svc := NewSystemAlertCatalogService(db, NewTxSink()).WithSystemAlertSink(NewSystemAlertSink(nil))
	setAlertLevel(t, db, port.SystemAlertAssetAddressChanged, "medium")
	require.NoError(t, db.Exec("CREATE TRIGGER reject_detail BEFORE INSERT ON system_alert_details BEGIN SELECT RAISE(ABORT, 'reject_detail'); END").Error)
	_, err := svc.SetSeverity("asset_address_changed", "low", SystemAlertSeverityActor{ID: 7, Name: "operator"})
	var override model.SystemAlertSeverityOverride
	require.NoError(t, db.First(&override).Error)
	require.Equal(t, "medium", override.Severity)
	require.ErrorContains(t, err, "reject_detail")
	for _, table := range []string{"command_alerts", "system_alert_details", "audit_logs"} {
		require.Zero(t, systemAlertRowCount(t, db, table))
	}
}

func TestSeverityChangedList(t *testing.T) {
	db := setupSystemAlertDB(t)
	require.NoError(t, db.AutoMigrate(&model.User{}, &model.Asset{}, &model.Session{}, &model.UserRole{}))
	svc := NewSystemAlertCatalogService(db, NewTxSink()).WithSystemAlertSink(NewSystemAlertSink(nil))
	actor := SystemAlertSeverityActor{ID: 7, Name: "operator"}
	list := NewCommandAlertService(db)
	for _, level := range []string{"high", "medium", "medium"} {
		_, err := svc.SetSeverity("asset_address_changed", level, actor)
		require.NoError(t, err)
		page, err := list.List(&CommandAlertFilter{Kind: model.AlertKindSystemSecurity})
		require.NoError(t, err)
		if level == "high" {
			require.Empty(t, page.Data)
			continue
		}
		require.Len(t, page.Data, 1)
		require.Equal(t, "system_alert_severity_changed", page.Data[0].ReasonCode)
		require.Equal(t, "high", page.Data[0].Severity)
	}
}
