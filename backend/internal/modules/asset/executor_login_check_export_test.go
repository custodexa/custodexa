package asset

import (
	"context"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
)

// ExternalLoginCheck 外部測試套件（asset_test）用的測試登入：真的服務，連到行程內的 SSH 靶機，並記下取用憑證的次數。
type ExternalLoginCheck struct {
	*ExecutorLoginCheckService
	srv      *execSSHServer
	resolved atomic.Int32
	dials    atomic.Int32
}

// NewLoginCheckForExternalTest 建立服務，並把 assetID 的位址改到靶機。發起者的重驗由呼叫端注入。
func NewLoginCheckForExternalTest(t *testing.T, db *gorm.DB, assetID uint) *ExternalLoginCheck {
	t.Helper()
	e := &ExternalLoginCheck{srv: newExecSSHServer(t)}
	host, port := splitHostPortT(t, e.srv.addr())
	if err := db.Model(&model.Asset{}).Where("id = ?", assetID).Updates(map[string]any{"host": host, "port": port}).Error; err != nil {
		t.Fatalf("改資產位址: %v", err)
	}
	e.ExecutorLoginCheckService = NewExecutorLoginCheckService(db, e, nil, audit.NewTxSink(), nil)
	e.hostKeyFor = func(HostKeyDialContext) ssh.HostKeyCallback {
		e.dials.Add(1) // 每次撥號前取一次
		return ssh.InsecureIgnoreHostKey()
	}
	return e
}

func (e *ExternalLoginCheck) ResolveExecutorCredentials(_ context.Context, _ uint, pin ExecutorPin) (*ExecutorCredentials, error) {
	e.resolved.Add(1)
	e.srv.addAccount(pin.Username, "test-pw", fakeSudoNopasswd).sudoersRead = true
	return &ExecutorCredentials{AccountID: pin.AccountID, Username: pin.Username, CredentialID: pin.CredentialID,
		VersionID: pin.EffectiveVersionID, Password: material.Adopt([]byte("test-pw"))}, nil
}

// Accepted 測試登入已受理、還沒開始等互斥時呼叫 fn。
func (e *ExternalLoginCheck) Accepted(fn func()) { e.afterPrecheck = fn }

// Logins 靶機收到的登入次數；Connections 撥號次數；Resolved 取用憑證的次數。
func (e *ExternalLoginCheck) Logins() int      { return len(e.srv.authAttempts()) }
func (e *ExternalLoginCheck) Connections() int { return int(e.dials.Load()) }
func (e *ExternalLoginCheck) Resolved() int    { return int(e.resolved.Load()) }
