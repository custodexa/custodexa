package notifycat

import (
	"strings"
	"testing"
)

func TestSeverityChangedLocalizedType(t *testing.T) {
	for _, tc := range []struct{ lang, key, want string }{
		{"zh-TW", "recording_deleted", "錄影已被刪除"},
		{"en-US", "recording_deleted", "Recording deleted"},
		{"ja-JP", "recording_deleted", "録画が削除されました"},
		{"zh-TW", "system_alert_severity_changed", "告警分級調整"},
		{"zh-TW", "privileged_api_token_created", "建立高權限 API token"},
		{"en-US", "concurrent_instance_detected", "Possible concurrent instance detected"},
		{"zh-TW", "unknown_alert", "unknown_alert"},
	} {
		params := map[string]string{"actor": "operator", "severity": "high", "alert_type": tc.key, "severity_before": "high", "severity_after": "medium"}
		_, body := Render(tc.lang, EventSystemAlertSeverityChanged, params)
		if !strings.Contains(body, tc.want) || (tc.key != tc.want && strings.Contains(body, tc.key)) {
			t.Errorf("%s 的 %s 應顯示 %q，實為 %q", tc.lang, tc.key, tc.want, body)
		}
		if params["alert_type"] != tc.key {
			t.Fatal("渲染改寫了原始類型鍵")
		}
	}
}

func TestSeverityChangedAllTypeTitles(t *testing.T) {
	for ev := range systemAlertEventSpecs() {
		for _, lang := range SupportedLangs {
			key := string(ev)
			if name := systemAlertTypeTitle(lang, key); name == "" || name == key {
				t.Errorf("%s 的 %s 缺少類型名稱", lang, key)
			}
		}
	}
}
