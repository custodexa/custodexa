package audit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/custodexa/backend/internal/model"
)

// 細節欄帶 4096 位元組的完整路徑時，匯出的每一種形式都要保留整個值，後面的紀錄也要在；
// syslog 只送路徑欄，不帶細節，訊息大小不受影響。
func TestLongDetailsAreExportedWhole(t *testing.T) {
	const tail = "/季報 \"最終\", 第 2 版\n=1+1.xlsx"
	full := "/" + strings.Repeat("長", 1300)
	full += strings.Repeat("a", 4096-len(full)-len(tail)) + tail
	if len(full) != 4096 {
		t.Fatalf("測試資料長度 = %d", len(full))
	}
	details, err := json.Marshal(map[string]any{"session_id": 1, "full_path": full})
	if err != nil {
		t.Fatal(err)
	}
	fullPathIn := func(where, raw string) {
		t.Helper()
		var d struct {
			FullPath string `json:"full_path"`
		}
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatalf("%s：細節解析不了: %v", where, err)
		}
		if d.FullPath != full {
			t.Errorf("%s：完整路徑不符，長度 %d", where, len(d.FullPath))
		}
	}

	svc, db := setupReportEnv(t)
	from, to, at := reportWindow()
	rows := []model.AuditLog{
		{Path: "/開頭…/結尾.xlsx", Details: string(details)},
		{Path: "/後一筆.txt", Details: `{"session_id":2}`},
	}
	for i := range rows {
		rows[i].CreatedAt, rows[i].UserID, rows[i].Username = at, 1, "u1"
		rows[i].Action, rows[i].Resource, rows[i].Status = model.ActionFileDownload, model.ResourceFile, model.StatusSuccess
		if err := db.Create(&rows[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	uid := uint(1)

	_, files := exportReport(t, svc, &ExportFilter{Subject: SubjectUser, UserID: &uid, StartTime: &from, EndTime: &to,
		Types: []TimelineEventType{TimelineTypeFileTransfer}})
	got := csvRows(t, files["file_transfers.csv"])
	if len(got) != 3 {
		t.Fatalf("報告應有標題與兩筆，得 %d 列", len(got))
	}
	path, det := indexOf(got[0], "path"), indexOf(got[0], "details")
	seen := map[string]string{got[1][path]: got[1][det], got[2][path]: got[2][det]}
	fullPathIn("事件報告", seen[rows[0].Path])
	if seen[rows[1].Path] != rows[1].Details {
		t.Errorf("事件報告：後一筆不符: %q", seen[rows[1].Path])
	}

	_, files = exportReport(t, svc, &ExportFilter{UserID: &uid})
	var logs []model.AuditLog
	if err := json.Unmarshal(files["audit_logs.json"], &logs); err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 {
		t.Fatalf("證據包應有兩筆，得 %d 筆", len(logs))
	}
	for _, l := range logs {
		if l.ID == rows[0].ID {
			fullPathIn("證據包", l.Details)
		}
	}

	f := NewSyslogForwarder(db)
	f.setting = model.SyslogSetting{Enabled: true, Host: "127.0.0.1"}
	f.EnqueueAuditLog(&rows[0])
	if len(f.ch) != 1 {
		t.Fatalf("應排入一筆，得 %d 筆", len(f.ch))
	}
	var sent map[string]any
	if err := json.Unmarshal((<-f.ch).payload, &sent); err != nil {
		t.Fatal(err)
	}
	if sent["path"] != rows[0].Path {
		t.Errorf("syslog 的路徑不符: %v", sent["path"])
	}
	if _, ok := sent["details"]; ok {
		t.Error("syslog 不應帶細節")
	}
}
