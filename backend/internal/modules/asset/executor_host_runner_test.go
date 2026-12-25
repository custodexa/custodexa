package asset

import (
	"bytes"
	"golang.org/x/crypto/ssh"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
)

type hostTestFetcher struct {
	c     *AssetCredentials
	calls int
}

func (f *hostTestFetcher) GetWithCredentialsForAccount(uint, uint) (*AssetCredentials, error) {
	f.calls++
	if f.c == nil {
		return nil, net.ErrClosed
	}
	return f.c, nil
}

func hostTestDeploy(t *testing.T, account string) executorhost.DeployParams {
	signer, _ := testHostKey(t)
	line := strings.Join(strings.Fields(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))[:2], " ")
	return executorhost.DeployParams{Account: account, Marker: string(hostTestSecret()[:32]), PublicKey: line, KeyComment: "test"}
}

func TestHostProvisionMismatch(t *testing.T) {
	db := setupHostKeyDB(t)
	if err := db.Exec(`CREATE TABLE IF NOT EXISTS command_alerts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		rule_id INTEGER, rule_name TEXT NOT NULL,
		session_id INTEGER, user_id INTEGER NOT NULL, asset_id INTEGER,
		command TEXT NOT NULL, severity TEXT NOT NULL, triggered_at DATETIME NOT NULL,
		reviewed_by INTEGER, reviewed_at DATETIME,
		disposition TEXT NOT NULL DEFAULT 'pending', note TEXT NOT NULL DEFAULT '',
		blocked BOOLEAN NOT NULL DEFAULT 0,
		kind TEXT NOT NULL DEFAULT 'rule', reason_code TEXT NOT NULL DEFAULT ''
	)`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SystemAlertDetail{}, &model.NotificationDelivery{}, &model.SystemAlertSeverityOverride{}, &model.NotificationChannel{}, &model.NotificationMessage{}, &model.Asset{}); err != nil {
		t.Fatal(err)
	}
	svc := NewHostKeyService(db)
	svc.SetAuditTxSink(audit.NewTxSink())
	svc.SetSystemAlertSink(audit.NewSystemAlertSink(nil))
	addr, _, _ := hostTestSSH(t, func(ssh.Channel, string) int { return 1 })
	host, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	if err, _ := hostKeyDial(svc, 7, HostKeyPathExecutorHostProvision, addr, genHostKey(t)); err != nil {
		t.Fatal(err)
	}
	pw := hostTestSecret()
	f := &hostTestFetcher{c: &AssetCredentials{Asset: &model.Asset{ID: 7, Host: host, Port: port}, AccountID: 3, Username: "login", Password: material.Adopt(bytes.Clone(pw))}}
	d := hostTestDeploy(t, "demo")
	r := hostRequest{deploy: &d}.execute(t.Context(), f, svc, HostKeyDialContext{AssetID: 7, AccountID: 3, UserID: 42, Username: "hk"})
	var count int64
	if err := db.Model(&model.SystemAlertDetail{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if r.Reason != model.ExecutorHostHostKeyMismatch || r.ScriptSent || r.Unknown || count != 1 || countObservations(t, db, 7) != 1 || countAudit(t, db, model.ActionHostKeyMismatch) != 1 {
		t.Errorf("主機金鑰不符處置錯誤 %s，告警 %d", r.Reason, count)
	}
}

func TestHostCredentialUnavailable(t *testing.T) {
	d := hostTestDeploy(t, "demo")
	for _, id := range []uint{0, 3, 4} {
		f := &hostTestFetcher{c: &AssetCredentials{Asset: &model.Asset{ID: 7}, AccountID: 5}}
		if id == 3 {
			f.c = nil
		}
		r := hostRequest{deploy: &d}.execute(t.Context(), f, nil, HostKeyDialContext{AssetID: 7, AccountID: id})
		if r.Reason != "EXECUTOR_HOST_LOGIN_SECRET_UNAVAILABLE" || (id == 0 && f.calls != 0) {
			t.Error("無法取得指定憑證時未拒絕")
		}
	}
}
