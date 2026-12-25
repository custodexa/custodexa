package main

import (
	"context"
	"encoding/json"
	"testing"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/shareddrive"
)

// 門檻：沒填用預設、0 關閉、填錯用預設（不因填錯而失去保護）
func TestSharedDriveMinFree(t *testing.T) {
	for in, want := range map[string]uint64{
		"": shareddrive.DefaultMinFree, "0": 0, "10G": 10 << 30, "abc": shareddrive.DefaultMinFree, "-5G": shareddrive.DefaultMinFree,
	} {
		if got := sharedDriveMinFree(in); got != want {
			t.Errorf("%q = %d, want %d", in, got, want)
		}
	}
}

// 守衛沒有持有鎖（這裡是尚未建立）時，不得清除不屬於自己的目錄
func TestSharedDriveExclusiveNeedsHeldGuard(t *testing.T) {
	if ok, reason := sharedDriveExclusive(context.Background()); ok || reason == "" {
		t.Errorf("= %v, %q", ok, reason)
	}
}

// 空間不足的系統告警：每次呼叫一則、參數由後端算好、分級照現在的設定，只推給收得到這個分級的通道；
// 寫不進去時回錯而且不留半套，由下一次檢查重送
func TestSharedDriveLowSpaceAlert(t *testing.T) {
	db := startupAlertDB(t)
	for name, min := range map[string]string{"只收高": "high", "全收": "low"} {
		ch := model.NotificationChannel{Name: name, Type: "webhook", Enabled: true, URL: "http://127.0.0.1:1/" + min, MinSeverity: min}
		if err := db.Create(&ch).Error; err != nil {
			t.Fatal(err)
		}
	}
	low := shareddrive.LowSpace{Free: 900, Min: 1000, Resume: 1200}
	count := func(table string) (n int64) {
		t.Helper()
		if err := db.Table(table).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}

	if err := sharedDriveLowSpaceNotifier(db, failingAlertSink{})(context.Background(), low); err == nil {
		t.Fatal("寫不進去時應回錯")
	}
	if n := count("command_alerts"); n != 0 {
		t.Fatalf("失敗後留下 %d 列", n)
	}

	notify := sharedDriveLowSpaceNotifier(db, audit.NewSystemAlertSink(nil))
	raise := func(wantSeverity string, wantAlerts, wantDeliveries int64) {
		t.Helper()
		if err := notify(context.Background(), low); err != nil {
			t.Fatal(err)
		}
		var a startupAlertHead
		if err := db.Table("command_alerts").Select("id, user_id, severity, kind").
			Where("reason_code = ?", string(port.SystemAlertSharedDriveLowSpace)).Order("id DESC").Limit(1).Scan(&a).Error; err != nil {
			t.Fatal(err)
		}
		if a.UserID != 0 || a.Severity != wantSeverity || a.Kind != model.AlertKindSystemSecurity {
			t.Errorf("告警列 = %+v，分級應為 %s", a, wantSeverity)
		}
		var d model.SystemAlertDetail
		if err := db.Where("alert_id = ?", a.ID).First(&d).Error; err != nil {
			t.Fatal(err)
		}
		params := map[string]string{}
		if err := json.Unmarshal([]byte(d.Params), &params); err != nil {
			t.Fatal(err)
		}
		if params["free_bytes"] != "900" || params["min_free_bytes"] != "1000" || params["resume_bytes"] != "1200" {
			t.Errorf("參數 = %v", params)
		}
		if d.TargetKind != string(port.SystemAlertTargetSystemSetting) || d.TargetID != sharedDriveAlertTarget {
			t.Errorf("目標 = %s %s", d.TargetKind, d.TargetID)
		}
		if n := count("command_alerts"); n != wantAlerts {
			t.Errorf("告警 %d 則，應為 %d", n, wantAlerts)
		}
		if n := count("system_alert_outbox"); n != wantDeliveries {
			t.Errorf("推送 %d 筆，應為 %d", n, wantDeliveries)
		}
	}
	raise("high", 1, 2)
	if err := db.Transaction(func(tx *gorm.DB) error {
		_, err := audit.SetSystemAlertSeverityInTx(tx, port.SystemAlertSharedDriveLowSpace, "medium", 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	raise("medium", 2, 3)
}
