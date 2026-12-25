package main

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// 經正式組裝的路由調整有效分級，確認目錄服務取得交易內告警落地面。
func TestSystemAlertSeverityWiring(t *testing.T) {
	env := newBaselineEnv(t)
	const count = "SELECT COUNT(*) FROM command_alerts WHERE kind = 'system_security' AND reason_code = 'system_alert_severity_changed'"
	before := env.sqlInt(count)
	code, body := env.api("S01", http.MethodPut, "/api/v1/system-alert-types/asset_address_changed", map[string]any{"severity": "low"})
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "high", body["severity_before"])
	require.Equal(t, "low", body["severity_after"])
	require.Equal(t, before+1, env.sqlInt(count))
}
