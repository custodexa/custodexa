package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestSystemDetailSkippedChannels(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.Exec("CREATE TABLE command_alerts (id INTEGER PRIMARY KEY, kind TEXT)").Error)
	require.NoError(t, db.AutoMigrate(&model.SystemAlertDetail{}, &model.NotificationDelivery{}))
	h := SystemAlertHandler{service: audit.NewSystemAlertCatalogService(db, nil)}
	router := gin.New()
	router.GET("/command-alerts/:id/system-detail", h.SystemDetail)
	require.NoError(t, db.Exec("INSERT INTO command_alerts VALUES (1,?)", model.AlertKindSystemSecurity).Error)
	for _, tc := range []struct{ name, want string }{
		{"legacy", "null"}, {"none", "[]"}, {"skipped", `[{"channel_id":7,"name":"ops","min_severity":"high"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detail := model.SystemAlertDetail{AlertID: 1, AlertType: "management_role_granted", Params: "{}"}
			if tc.name != "legacy" {
				detail.SkippedChannels = &tc.want
			}
			require.NoError(t, db.Save(&detail).Error)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/command-alerts/1/system-detail", nil))
			require.Equal(t, http.StatusOK, w.Code)
			var body map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			require.JSONEq(t, tc.want, string(body["skipped_channels"]))
		})
	}
}
