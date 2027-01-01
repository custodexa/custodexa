package asset

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/sshmaterial"
)

// 專用帳號佈署使用登入帳號，指紋不符即拒絕。
const HostKeyPathExecutorHostProvision HostKeyPath = "executor_host_provision"

// 只能經由驗證參數的建構函式產生腳本，登入帳號由工作層指定。
type hostRequest struct {
	deploy *executorhost.DeployParams
	remove *executorhost.RemoveParams
	// dialing 憑證與腳本都備妥、即將撥號時呼叫；回錯就不撥號。可為 nil
	dialing func() error
	// ready 主機確認已取得 root、腳本送出之前呼叫一次，供工作層更新目前步驟；可為 nil
	ready func()
	// settle 登入主機之後、取得 root 之前就失敗，而且接下來要執行偵錯查詢時呼叫：工作層先保存結果，再決定查不查。
	// skip 非空表示不查及其原因；proceed 為假而 skip 為空表示保存不了，不查，記為沒有做完。
	// 為 nil 時不產生偵錯資訊，也不查詢：同一個項目先前的連線可能已改動過主機
	settle func(hostRunResult) (proceed bool, skip string)
	// names 平台上這一台的名稱與帳號名，由主機訊息的片段中換成代號
	names hostNames
}

// hostHooks 撥號前後的通知，見 hostRequest 的同名欄位。
type hostHooks struct {
	dialing func() error
	ready   func()
	settle  func(hostRunResult) (proceed bool, skip string)
	names   hostNames
}

func (q hostRequest) execute(ctx context.Context, fetch inventoryCredentialFetcher, keys *HostKeyService, dc HostKeyDialContext) hostRunResult {
	var script executorhost.Script
	var err error
	switch {
	case q.deploy != nil && q.remove == nil:
		script, err = executorhost.BuildDeploy(*q.deploy)
	case q.remove != nil && q.deploy == nil:
		script, err = executorhost.BuildRemove(*q.remove)
	default:
		return hostFailure(model.ExecutorHostParamInvalid)
	}
	if err != nil {
		var param *executorhost.ParamError
		if errors.As(err, &param) {
			return hostFailure(param.ReasonCode())
		}
		return hostFailure(model.ExecutorHostUnexpected)
	}
	if dc.AccountID == 0 {
		return hostFailure(model.ExecutorHostLoginSecretUnavailable)
	}
	creds, err := fetch.GetWithCredentialsForAccount(dc.AssetID, dc.AccountID)
	if err != nil {
		return hostFailure(model.ExecutorHostLoginSecretUnavailable)
	}
	defer creds.Destroy()
	if creds.AccountID != dc.AccountID || creds.Asset == nil || creds.Asset.ID != dc.AssetID {
		return hostFailure(model.ExecutorHostLoginSecretUnavailable)
	}
	dc.Path = HostKeyPathExecutorHostProvision
	callback, _ := keys.CallbackFor(dc)
	addr := fmt.Sprintf("%s:%d", creds.Asset.Host, creds.Asset.Port)
	return runHostSSH(ctx, addr, creds, callback, script, q.deploy != nil, hostReadyTimeout, hostHooks{q.dialing, q.ready, q.settle, q.names})
}

func runHostSSH(ctx context.Context, addr string, creds *AssetCredentials, callback ssh.HostKeyCallback, script executorhost.Script, deploy bool, timeout time.Duration, hooks ...hostHooks) (r hostRunResult) {
	var pw []byte
	if !creds.Password.IsEmpty() {
		err := creds.Password.Borrow(func(b []byte) error {
			if err := executorhost.ValidateLoginPassword(b); err != nil {
				return err
			}
			pw = bytes.Clone(b)
			return nil
		})
		if err != nil {
			return hostFailure(model.ExecutorHostLoginSecretInvalid)
		}
		defer clear(pw)
	}
	secret := model.ExecutorHostSecretKey
	if len(pw) > 0 {
		secret = model.ExecutorHostSecretPassword
	}
	defer func() { r.Secret = secret }()
	for _, h := range hooks {
		if h.dialing != nil && h.dialing() != nil {
			return hostFailure(model.ExecutorHostUnexpected)
		}
	}
	connCtx, closeConn := context.WithCancel(ctx)
	defer closeConn()
	socket := &hostSocket{close: closeConn}
	start, user := time.Now(), creds.Username
	dialCtx, cancel := context.WithTimeout(connCtx, executorCheckDialTimeout)
	client, err := dialSSHCredentials(dialCtx, addr, creds.Username, sshmaterial.NewPassword(creds.Password), creds.PrivateKey, callback, socket.wrap)
	creds.Password, creds.PrivateKey = nil, nil
	reason := hostDialReason(dialCtx, err)
	cancel()
	if err != nil {
		if socket.over() {
			reason = model.ExecutorHostOutputLimit
		}
		return hostFailure(reason)
	}
	defer client.Close()
	context.AfterFunc(connCtx, func() { client.Close() })
	conn := hostConnection{client: client, socket: socket, ctx: connCtx, close: closeConn, readyTimeout: timeout, dialed: time.Since(start)}
	for _, h := range hooks {
		conn.ready, conn.settle, conn.names = h.ready, h.settle, h.names
	}
	host, _, _ := net.SplitHostPort(addr)
	conn.names.accounts, conn.names.hosts = append(slices.Clone(conn.names.accounts), user), append(slices.Clone(conn.names.hosts), host)
	return conn.execute(ctx, user, pw, script, deploy)
}

func hostDialReason(ctx context.Context, err error) string {
	if err == nil {
		return ""
	}
	switch classifyExecutorCheckDialError(ctx, err) {
	case model.ExecCheckHostKeyMismatch:
		return model.ExecutorHostHostKeyMismatch
	case model.ExecCheckHostKeyCheckFailed:
		return model.ExecutorHostHostKeyCheckFailed
	case model.ExecCheckTimeout:
		return model.ExecutorHostTimeout
	case model.ExecCheckLoginFailed:
		return model.ExecutorHostLoginFailed
	default:
		return model.ExecutorHostConnectionFailed
	}
}

func (c *hostConnection) execute(ctx context.Context, user string, password []byte, script executorhost.Script, deploy bool) hostRunResult {
	cmd := hostRoot
	if user != "root" {
		cmd = hostNoPassword
		if len(password) > 0 {
			cmd = hostPassword
		}
	}
	c.began = time.Now()
	s := c.run(ctx, cmd, password, script.Text, script.ResultPrefix)
	defer func() {
		clear(s.raw)
		if s.validated != nil {
			clear(s.validated.raw)
		}
	}()
	if !s.sent {
		r := hostFailure(c.notReady(ctx, s))
		if c.settle != nil {
			c.diagnose(s, password, &r)
		}
		return r
	}
	defer clear(s.stdout.Bytes())
	r := parseHostResult(s.stdout.Bytes(), script.ResultPrefix, password, deploy)
	r.ScriptSent = true
	// 結束列已寫明主機停在哪裡，之後才超量、逾時或中斷都不改變結果。
	if s.reason != "" && !r.EndReceived {
		r.Reason, r.Unknown = s.reason, true
	}
	return r
}
