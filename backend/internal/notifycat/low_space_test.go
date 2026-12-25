package notifycat

import (
	"strings"
	"testing"
)

// 大小寫成易讀的單位；不是大小的內容只淨化、不改寫
func TestRenderBytes(t *testing.T) {
	for in, want := range map[string]string{
		"0": "0 B", "1023": "1023 B", "1024": "1.0 KB", "5368709120": "5.0 GB", "6442450944": "6.0 GB",
		"3221225472": "3.0 GB", "2251799813685248": "2048.0 TB", "-1": "-1", "abc": "abc",
	} {
		if got := renderBytes(in); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
}

func TestLowSpaceMessage(t *testing.T) {
	params := map[string]string{"actor": "system", "severity": "high", "free_bytes": "3221225472",
		"min_free_bytes": "5368709120", "resume_bytes": "6442450944"}
	for _, lang := range SupportedLangs {
		title, body := Render(lang, EventSystemAlertSharedDriveLowSpace, params)
		if title == "" || !strings.Contains(body, "3.0 GB") || !strings.Contains(body, "5.0 GB") || strings.Contains(body, "{") {
			t.Errorf("%s：%q %q", lang, title, body)
		}
	}
}
