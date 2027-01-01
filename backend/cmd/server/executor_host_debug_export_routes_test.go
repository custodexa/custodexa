package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/middleware"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/pkg/crypto"
)

// 偵錯資訊的匯出，照正式組裝走路由：附件標頭與內容、五種被拒，以及稽核寫不進去。

func (h *hostJobRoutes) get(user uint, path string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1"+path, nil)
	token, err := h.jwt.GenerateToken(user, fmt.Sprintf("u%d", user), "", model.RoleUser, crypto.AuthContext{})
	require.NoError(h.t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.r.ServeHTTP(w, req)
	return w
}

func TestExecutorHostDebugExportRoute(t *testing.T) {
	// 稽核中介層照正式組裝掛上：成功時只有交易內那一筆，被拒時只有一般的那一筆
	h := newHostJobRoutes(t, middleware.AuditLogMiddleware(newCoverageAuditService()))
	previous := database.DB
	database.DB = h.db
	t.Cleanup(func() { database.DB = previous })
	h.node("dbg-in", "")
	h.node("dbg-out", "")
	inside, outside := h.asset("dbg-inside", "dbg-in"), h.asset("dbg-outside", "dbg-out")
	manage := func(name, node string) uint {
		id := h.user(name)
		h.grantNodes(id, h.role(authz.PermAssetView, authz.PermAssetExecutorManage), node)
		return id
	}
	mate, stranger, none, global := manage("dbg-mate", "dbg-in"), manage("dbg-stranger", "dbg-out"), h.user("dbg-none"), h.user("dbg-global")
	h.grantGlobal(none, h.role(authz.PermAssetView))
	h.grantGlobal(global, h.role(authz.PermAssetView, authz.PermAssetExecutorManage))
	ended := time.Now().Add(-time.Hour).Truncate(time.Second)
	info, err := json.Marshal(model.ExecutorHostDebugInfo{Format: model.ExecutorHostDebugFormat, Reason: model.ExecutorHostEscalationDenied,
		StoppedAt: model.ExecutorHostStepConnect, SudoMessage: model.ExecutorHostMessageOther, SudoMessageExcerpt: "sudo: <account> on <host>"})
	require.NoError(t, err)
	job := func(status string, ids ...uint) (uint, []uint) {
		j := model.ExecutorHostJob{Action: model.ExecutorHostActionProvision, AccountName: "cx-exec", SourceMode: model.ExecutorHostSourceNone,
			ItemCount: len(ids), InitiatedBy: global, Status: status, EndedAt: &ended}
		require.NoError(t, h.db.Create(&j).Error)
		items := make([]uint, len(ids))
		for n, id := range ids {
			i := model.ExecutorHostJobItem{JobID: j.ID, AssetID: id, Status: model.ExecutorHostItemFailed, FailedStep: model.ExecutorHostStepConnect,
				ReasonCode: model.ExecutorHostEscalationDenied, EndedAt: &ended, DebugInfo: string(info),
				StepResults: `[{"step":"connect","result":"failed","reason":"EXECUTOR_HOST_ESCALATION_DENIED","cause":"su_only","has_debug_info":true,"at":"2026-12-31T00:00:00Z"}]`}
			require.NoError(t, h.db.Create(&i).Error)
			items[n] = i.ID
		}
		return j.ID, items
	}
	done, items := job(model.ExecutorHostJobCompleted, inside, outside)
	running, _ := job(model.ExecutorHostJobRunning, inside)
	path := func(id any) string { return fmt.Sprintf("/executor-host-jobs/%v/debug-export", id) }
	audits := func() (rows []model.AuditLog) {
		require.NoError(t, h.db.Where("details LIKE ?", `%executor_host_job_debug_export%`).Order("id").Find(&rows).Error)
		return rows
	}

	wantRows := int64(1)
	total := func() (n int64) {
		require.NoError(t, h.db.Model(&model.AuditLog{}).Count(&n).Error)
		return n
	}

	refused := func(user uint, id any, status int, code string, params map[string]any) string {
		t.Helper()
		before, all := len(audits()), total()
		w := h.get(user, path(id))
		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
		assert.Equal(t, []any{status, code}, []any{w.Code, body["code"]}, w.Body.String())
		if params != nil {
			assert.Equal(t, params, body["params"])
		}
		assert.Empty(t, w.Header().Get("Content-Disposition"), "沒有檔案就不是附件")
		assert.NotContains(t, w.Body.String(), "items")
		assert.Len(t, audits(), before)
		assert.Equal(t, all+wantRows, total(), "整個請求留下的稽核")
		return w.Body.String()
	}
	refused(none, done, http.StatusForbidden, "AUTH_PERMISSION_DENIED", nil)
	refused(mate, "x", http.StatusBadRequest, "VALIDATION_INVALID_ID", nil)
	refused(mate, running, http.StatusConflict, "RULE_EXECUTOR_HOST_JOB_NOT_ENDED", nil)
	assert.Equal(t, refused(mate, 999907, http.StatusNotFound, "NOTFOUND_EXECUTOR_HOST_JOB", nil), refused(stranger, running, http.StatusNotFound, "NOTFOUND_EXECUTOR_HOST_JOB", nil),
		"看不到與不存在相同")

	for user, want := range map[uint][]uint{global: items, mate: items[:1]} {
		before, all := len(audits()), total()
		w := h.get(user, path(done))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, []string{"application/json; charset=utf-8", fmt.Sprintf(`attachment; filename="custodexa-job-%d-debug.json"`, done), "no-store", "nosniff"},
			[]string{w.Header().Get("Content-Type"), w.Header().Get("Content-Disposition"), w.Header().Get("Cache-Control"), w.Header().Get("X-Content-Type-Options")})
		var file struct {
			ExportedCount int `json:"exported_count"`
			ExcerptCount  int `json:"excerpt_count"`
			Items         []struct {
				ItemID uint   `json:"item_id"`
				Cause  string `json:"cause"`
			} `json:"items"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &file))
		got := []uint{}
		for _, i := range file.Items {
			got = append(got, i.ItemID)
			assert.Equal(t, "su_only", i.Cause)
		}
		assert.Equal(t, want, got)
		assert.Equal(t, []int{len(want), len(want)}, []int{file.ExportedCount, file.ExcerptCount})
		assert.Contains(t, w.Body.String(), "sudo: <account> on <host>", "代號照原樣寫出")
		for _, word := range []string{"dbg-inside", "dbg-outside", "cx-exec", "out_of_scope"} {
			assert.NotContains(t, w.Body.String(), word)
		}
		rows := audits()
		require.Len(t, rows, before+1)
		assert.Equal(t, all+1, total(), "整個請求只有這一筆稽核")
		row := rows[before]
		assert.Equal(t, []any{user, "192.0.2.1", done}, []any{row.UserID, row.ClientIP, *row.ResourceID})
		assert.Contains(t, row.Details, fmt.Sprintf(`"exported_count":%d`, len(want)))
	}

	// 範圍外的那一台有沒有偵錯資訊，錯誤回應逐位元組相同
	require.NoError(t, h.db.Model(&model.ExecutorHostJobItem{}).Where("id = ?", items[0]).UpdateColumn("debug_info", "").Error)
	empty := func(reason string) string {
		return refused(mate, done, http.StatusConflict, "RULE_EXECUTOR_HOST_DEBUG_EXPORT_EMPTY", map[string]any{"unavailable_reason": reason})
	}
	with := empty("none_in_scope")
	assert.Contains(t, with, "沒有可匯出的偵錯資訊。")
	require.NoError(t, h.db.Model(&model.ExecutorHostJobItem{}).Where("id = ?", items[1]).UpdateColumns(map[string]any{"debug_info": "", "step_results": "[]"}).Error)
	assert.Equal(t, with, empty("none_in_scope"))
	single, one := job(model.ExecutorHostJobCompleted, inside)
	require.NoError(t, h.db.Model(&model.ExecutorHostJobItem{}).Where("id IN ?", one).UpdateColumn("debug_info", "").Error)
	refused(mate, single, http.StatusConflict, "RULE_EXECUTOR_HOST_DEBUG_EXPORT_EMPTY", map[string]any{"unavailable_reason": "expired"})

	// 稽核寫不進去：回錯誤，本文沒有檔案內容
	again, _ := job(model.ExecutorHostJobCompleted, inside)
	require.NoError(t, h.db.Callback().Create().Before("gorm:create").Register("audit-down", func(tx *gorm.DB) {
		if tx.Statement.Table == "audit_logs" || tx.Statement.Schema != nil && tx.Statement.Schema.Table == "audit_logs" {
			_ = tx.AddError(errors.New("audit down"))
		}
	}))
	wantRows = 0 // 這時一般的那一筆也寫不進去
	body := refused(mate, again, http.StatusInternalServerError, "INTERNAL_EXECUTOR_HOST_JOB", nil)
	assert.False(t, strings.Contains(body, "sudo") || strings.Contains(body, "audit down"), body)
	require.NoError(t, h.db.Callback().Create().Remove("audit-down"))
	assert.Equal(t, http.StatusOK, h.get(mate, path(again)).Code)
}
