package audit

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/custodexa/backend/internal/model"
)

// 「結果不確定」離開系統的每一條路都帶同一個值：事件報告、完整匯出與外送。
func TestUnknownStatusLeavesUnchanged(t *testing.T) {
	const want = "unknown"
	assetID := uint(7)
	row := model.AuditLog{UserID: 1, Username: "u1", Action: model.ActionUpdate, Resource: model.ResourceAsset,
		Status: model.StatusUnknown, AssetID: &assetID}

	svc, db := setupReportEnv(t)
	from, to, at := reportWindow()
	seedSixSources(t, db, at)
	reported := row
	reported.CreatedAt = at
	if err := db.Create(&reported).Error; err != nil {
		t.Fatal(err)
	}
	uid := uint(1)
	_, files := exportReport(t, svc, &ExportFilter{Subject: SubjectUser, UserID: &uid, StartTime: &from, EndTime: &to})
	rows := csvRows(t, files["audit_logs.csv"])
	col, got := slices.Index(rows[0], "status"), []string{}
	for _, r := range rows[1:] {
		got = append(got, r[col])
	}
	if slices.Sort(got); !slices.Equal(got, []string{"success", want}) {
		t.Errorf("事件報告的狀態欄 = %v", got)
	}

	full, fullDB := setupExportEnv(t)
	exported := row
	if err := fullDB.Create(&exported).Error; err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := full.Export(&buf, &ExportFilter{UserID: &uid}, 1, "auditor"); err != nil {
		t.Fatal(err)
	}
	var logs []map[string]any
	if err := json.Unmarshal(unzip(t, buf.Bytes())["audit_logs.json"], &logs); err != nil || len(logs) != 1 || logs[0]["status"] != want {
		t.Errorf("完整匯出 = %v（%v）", logs, err)
	}

	f := NewSyslogForwarder(nil)
	f.setting = model.SyslogSetting{Enabled: true, Host: "test"}
	f.EnqueueAuditLog(&exported)
	select {
	case msg := <-f.ch:
		var sent map[string]any
		if err := json.Unmarshal(msg.payload, &sent); err != nil || sent["status"] != want {
			t.Errorf("外送 = %v（%v）", sent, err)
		}
	default:
		t.Error("沒有外送")
	}

	// 由操作日誌推導狀態時只取成功的，結果不確定的不當成已經生效
	id := uint(9)
	for status, count := range map[model.AuditStatus]int64{model.StatusSuccess: 1, model.StatusUnknown: 0} {
		snap, err := applyProjection(StateTablePrincipals, nil, []model.AuditLog{{Action: model.ActionCreate, Status: status, ResourceID: &id,
			Details: `{"user_id":9,"kind":"human","owner_user_id":null}`}})
		if err != nil || snap.Count != count {
			t.Errorf("%s 的狀態推導 = %d 筆（%v），應為 %d", status, snap.Count, err, count)
		}
	}
}
