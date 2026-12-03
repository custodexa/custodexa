package identity

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

// 只有 passkey 的管理者告警：以真實的有效權限判定與真實的系統告警落地面驗證。

type passkeyAdminAlertEnv struct {
	*pkFlowEnv
	alerter *PasskeyOnlyAdminAlerter
	role    uint
	clock   time.Time
}

func setupPasskeyAdminAlertEnv(t *testing.T) *passkeyAdminAlertEnv {
	t.Helper()
	e := setupPasskeyFlowEnv(t)
	migrateAuthzResolveTables(t, e.db)
	require.NoError(t, e.db.AutoMigrate(&model.CommandAlert{}, &model.SystemAlertDetail{}, &model.NotificationDelivery{},
		&model.SystemAlertSeverityOverride{}, &model.NotificationChannel{}))
	return &passkeyAdminAlertEnv{
		pkFlowEnv: e,
		alerter:   NewPasskeyOnlyAdminAlerter(e.db, audit.NewSystemAlertSink(nil), nil),
		role:      identityAdminRole(t, e.db),
		clock:     time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC),
	}
}

// scan 推進時鐘後檢查一次。
func (e *passkeyAdminAlertEnv) scan(t *testing.T) PasskeyOnlyAdminScanResult {
	t.Helper()
	e.clock = e.clock.Add(10 * time.Minute)
	res, err := e.alerter.ScanPasskeyOnlyAdmins(e.clock)
	require.NoError(t, err)
	return res
}

func (e *passkeyAdminAlertEnv) alertsFor(t *testing.T, userID uint) []model.SystemAlertDetail {
	t.Helper()
	var rows []model.SystemAlertDetail
	require.NoError(t, e.db.Where("alert_type = ? AND target_kind = ? AND target_id = ?",
		string(port.SystemAlertPasskeyOnlyAdmin), string(port.SystemAlertTargetUser), itoaUint(userID)).
		Order("alert_id").Find(&rows).Error)
	return rows
}

func itoaUint(v uint) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestPasskeyOnlyAdminAlertLifecycle 授予後出現一則；再檢查、再讀取不重發；補綁後再失去驗證器 App、
// 再次進入會再發一則；離開狀態期間不發。
func TestPasskeyOnlyAdminAlertLifecycle(t *testing.T) {
	e := setupPasskeyAdminAlertEnv(t)
	u := seedPasswordUser(t, e.db, "pk-admin")
	e.addKey(t, u, "k1")
	e.addKey(t, u, "k2")

	// 一般使用者（尚未授予）：不發
	require.Equal(t, 0, e.scan(t).Raised)
	require.Empty(t, e.alertsFor(t, u.ID))

	// 授予（直接指派）後第一次檢查：一則
	grantVia(t, e.db, "direct", u.ID, e.role)
	res := e.scan(t)
	require.Equal(t, 1, res.Raised)
	rows := e.alertsFor(t, u.ID)
	require.Len(t, rows, 1)
	var params map[string]string
	require.NoError(t, json.Unmarshal([]byte(rows[0].Params), &params))
	require.Equal(t, "pk-admin", params["target_username"])
	require.Equal(t, "2", params["passkey_count"])
	var alert struct {
		Kind, Severity, Disposition, ReasonCode string
		UserID                                  uint
	}
	require.NoError(t, e.db.Raw("SELECT kind, severity, disposition, reason_code, user_id FROM command_alerts WHERE id = ?",
		rows[0].AlertID).Scan(&alert).Error)
	require.Equal(t, model.AlertKindSystemSecurity, alert.Kind)
	require.Equal(t, model.AlertSeverityMedium, alert.Severity)
	require.Equal(t, model.AlertDispositionPending, alert.Disposition)
	require.Equal(t, uint(0), alert.UserID, "系統主體")
	require.Equal(t, string(port.SystemAlertPasskeyOnlyAdmin), alert.ReasonCode)

	// 再檢查兩次、讀取使用者清單與詳情：不重發
	require.Equal(t, 0, e.scan(t).Raised)
	users := NewUserService(e.db, nil)
	list := []model.User{e.userRow(t, u.ID)}
	users.fillSecondFactorFlags(list)
	require.True(t, *list[0].TOTPRequiredMissing)
	one := e.userRow(t, u.ID)
	require.NoError(t, users.MarkSecondFactor(&one))
	require.Equal(t, 0, e.scan(t).Raised)
	require.Len(t, e.alertsFor(t, u.ID), 1)

	// 補綁驗證器 App：離開狀態，標記清空、不發
	e.enableTOTPFor(t, u.ID)
	res = e.scan(t)
	require.Equal(t, 0, res.Raised)
	require.Equal(t, 1, res.Cleared)
	require.Nil(t, e.userRow(t, u.ID).PasskeyAdminAlertedAt)
	require.Len(t, e.alertsFor(t, u.ID), 1, "不做自動結案，也不另發")

	// 再失去驗證器 App（仍有 passkey、仍具權限）：再次進入，再發一則
	require.NoError(t, e.db.Model(&model.User{}).Where("id = ?", u.ID).
		Updates(map[string]any{"totp_enabled": false, "totp_secret_enc": ""}).Error)
	require.Equal(t, 1, e.scan(t).Raised)
	require.Len(t, e.alertsFor(t, u.ID), 2)
	require.Equal(t, 0, e.scan(t).Raised)

	// 失去權限：離開；再授予（經群組）：再次進入，再發一則
	require.NoError(t, e.db.Where("user_id = ?", u.ID).Delete(&model.UserRole{}).Error)
	res = e.scan(t)
	require.Equal(t, 0, res.Raised)
	require.Equal(t, 1, res.Cleared)
	grantVia(t, e.db, "group", u.ID, e.role)
	require.Equal(t, 1, e.scan(t).Raised)
	require.Len(t, e.alertsFor(t, u.ID), 3)
}

// TestPasskeyOnlyAdminAlertNotForOthers 一般使用者（只有 passkey）、已有驗證器 App 的管理者、沒有 passkey 的管理者不發；
// 外部群組映射的來源同樣涵蓋。
func TestPasskeyOnlyAdminAlertNotForOthers(t *testing.T) {
	e := setupPasskeyAdminAlertEnv(t)
	plain := seedPasswordUser(t, e.db, "pk-plain")
	e.addKey(t, plain, "k")

	withTOTP := seedPasswordUser(t, e.db, "admin-totp")
	e.enableTOTPFor(t, withTOTP.ID)
	e.addKey(t, withTOTP, "k")
	grantVia(t, e.db, "direct", withTOTP.ID, e.role)

	noKey := seedPasswordUser(t, e.db, "admin-nokey")
	grantVia(t, e.db, "direct", noKey.ID, e.role)

	mapped := seedPasswordUser(t, e.db, "admin-mapped")
	e.addKey(t, mapped, "k")
	grantVia(t, e.db, "mapped", mapped.ID, e.role)

	res := e.scan(t)
	require.Equal(t, 1, res.Raised)
	require.Empty(t, e.alertsFor(t, plain.ID))
	require.Empty(t, e.alertsFor(t, withTOTP.ID))
	require.Empty(t, e.alertsFor(t, noKey.ID))
	require.Len(t, e.alertsFor(t, mapped.ID), 1)
}

type failingAlertSink struct{}

func (failingAlertSink) RaiseInTx(*gorm.DB, port.SystemAlertEvent) (port.SystemAlertReceipt, error) {
	return port.SystemAlertReceipt{}, errors.New("注入的告警寫入失敗")
}

type errResolver struct{}

func (errResolver) RequiresTOTP(*gorm.DB, uint) (bool, error) {
	return false, errors.New("注入的判定失敗")
}

// TestPasskeyOnlyAdminAlertFailureKeepsRetrying 告警寫入失敗時標記一併回滾，下次檢查重試；
// 判定失敗時不動既有標記（不會因此在下次再發）。
func TestPasskeyOnlyAdminAlertFailureKeepsRetrying(t *testing.T) {
	e := setupPasskeyAdminAlertEnv(t)
	u := seedPasswordUser(t, e.db, "pk-admin-f")
	e.addKey(t, u, "k")
	grantVia(t, e.db, "direct", u.ID, e.role)

	failing := NewPasskeyOnlyAdminAlerter(e.db, failingAlertSink{}, nil)
	res, err := failing.ScanPasskeyOnlyAdmins(e.clock)
	require.NoError(t, err)
	require.Equal(t, 0, res.Raised)
	require.Equal(t, 1, res.Failed)
	require.Nil(t, e.userRow(t, u.ID).PasskeyAdminAlertedAt, "告警沒寫成，標記不得留下")

	require.Equal(t, 1, e.scan(t).Raised)

	undecided := NewPasskeyOnlyAdminAlerter(e.db, audit.NewSystemAlertSink(nil), errResolver{})
	res, err = undecided.ScanPasskeyOnlyAdmins(e.clock)
	require.NoError(t, err)
	require.Equal(t, 0, res.Cleared)
	require.NotNil(t, e.userRow(t, u.ID).PasskeyAdminAlertedAt, "判定失敗時不清標記")
	require.Equal(t, 0, e.scan(t).Raised)
	require.Len(t, e.alertsFor(t, u.ID), 1)
}
