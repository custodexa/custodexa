package api

import (
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
)

// TestAuditLogListFiltersUnknownStatus 以「結果不確定」篩選只列出這一種，值原樣回傳。
func TestAuditLogListFiltersUnknownStatus(t *testing.T) {
	db := installAuditHubDB(t)
	for i, status := range []model.AuditStatus{model.StatusSuccess, model.StatusFailure, model.StatusUnknown} {
		if err := db.Create(&model.AuditLog{Action: model.ActionUpdate, Resource: model.ResourceAsset, Status: status,
			UserID: uint(i + 1), Username: "u", ErrorMsg: string(status), CreatedAt: time.Date(2026, 12, 1, i, 0, 0, 0, time.UTC)}).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, status := range []model.AuditStatus{model.StatusSuccess, model.StatusFailure, model.StatusUnknown} {
		code, body := callAuditLogList(t, "?status="+string(status))
		if code != 200 || body.Total != 1 || len(body.Data) != 1 || body.Data[0].ErrorMsg != string(status) {
			t.Errorf("status=%s 得到 %d 筆：%+v", status, body.Total, body.Data)
		}
	}
}
