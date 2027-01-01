package main

import (
	"testing"

	"github.com/custodexa/backend/internal/database"
)

// TestInstanceGuardHaltFixtureLeavesNoOverride 攔下的夾具結束後，行程共用的守衛回到尚未建立：
// 留著已覆寫的，之後的完整啟動會多寫一筆告警與稽核；留著已釋放的，狀態端點的回應也會不同。
func TestInstanceGuardHaltFixtureLeavesNoOverride(t *testing.T) {
	if !t.Run("確認覆寫", TestInstanceGuardHaltConfirmRejectsLockedAdmin) {
		t.FailNow()
	}
	if st := database.InstanceGuardSnapshot().State; st != "" {
		t.Fatalf("夾具結束後守衛應回到尚未建立，實得 %s", st)
	}
}
