package asset

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
)

// 偵錯資訊在項目這一側：保存、定案、名額，以及查詢途中停止之後的收尾。主機是真的 SSH 假主機。

var (
	suOnlyHost = probingHost{refusingHost: refusingHost{noPassword: sudoReply{sudoNeedsPassword, 1}, validate: sudoReply{"", 0}},
		system: sudoReply{probeSystemText, 0}, rules: probeRules(1, 0, 0, probeRulesList)}
	probedCommands = []hostCommand{hostNoPassword, hostValidate, hostProbeSystem, hostProbeRules}
)

// debugCase 一個停在取得 root 的動作；prepare 建立動作之前平台上的樣子。
type debugCase struct {
	action  string
	prepare func(*itemEnv)
	mutate  func(*model.ExecutorHostJob, *model.ExecutorHostJobItem)
}

func debugCases() map[string]debugCase {
	uid, home := int64(1005), "/home/cx-exec"
	deployed := func(e *itemEnv) {
		e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStateDeployed, HostUID: &uid, HostHome: &home})
	}
	return map[string]debugCase{
		"建立，撤回專用帳號": {model.ExecutorHostActionProvision, func(*itemEnv) {}, nil},
		"接管，撤回專用帳號": {model.ExecutorHostActionProvision, func(*itemEnv) {}, func(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) { j.Adopt = true }},
		"重新佈署，刪除佈署紀錄": {model.ExecutorHostActionRedeploy, func(e *itemEnv) { e.preset(nil) },
			func(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) { j.Adopt = true }},
		"重新佈署，還原來源限定": {model.ExecutorHostActionRedeploy, deployed,
			func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) { i.SourceRestriction = itemTestSources }},
		"移除": {model.ExecutorHostActionRemove, deployed, nil},
	}
}

// debugEnv 一台會拒絕提權的主機與連它的項目服務。
type debugEnv struct {
	*itemEnv
	host     probingHost
	secret   string
	policy   *jobPolicy
	password []byte
	commands []hostCommand
	down     atomic.Bool
	serve    <-chan struct{}
	creds    *AssetCredentials
}

func newDebugEnv(t *testing.T, host probingHost, secret, probe string) *debugEnv {
	t.Helper()
	e := &debugEnv{itemEnv: newItemEnvOn(t, openCredentialDB(t, filepath.Join(t.TempDir(), "debug.db"))), host: host, secret: secret,
		policy: &jobPolicy{probe: probe}, password: hostTestSecret()}
	require.NoError(t, e.db.AutoMigrate(&model.AssetHostKey{}, &model.AssetHostKeyMismatch{}))
	gone := func(tx *gorm.DB) {
		if e.down.Load() {
			_ = tx.AddError(errors.New("gone"))
		}
	}
	require.NoError(t, e.db.Callback().Create().Before("gorm:create").Register("gone", gone))
	require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("gone", gone))
	require.NoError(t, e.db.Callback().Delete().Before("gorm:delete").Register("gone", gone))
	return e
}

// connect 換上真的執行器，連到一台新的假主機；假主機只收一條連線。
func (e *debugEnv) connect() {
	e.t.Helper()
	server, _ := testHostKey(e.t)
	_, priv := testHostKey(e.t)
	creds := &AssetCredentials{AccountID: e.login.ID, Username: "login", PrivateKey: material.Adopt(priv)}
	if e.secret == model.ExecutorHostSecretPassword {
		creds.Password = material.Adopt(bytes.Clone(e.password))
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	addr, done := hostTestServer(e.t, cfg, server, func(_ *ssh.ServerConn, ch ssh.Channel, req *ssh.Request) int {
		var p struct{ Command string }
		assert.NoError(e.t, ssh.Unmarshal(req.Payload, &p))
		req.Reply(true, nil)
		return e.host.serve(e.t, ch, p.Command, e.password, &e.commands)
	})
	h, p, err := net.SplitHostPort(addr)
	require.NoError(e.t, err)
	port, err := strconv.Atoi(p)
	require.NoError(e.t, err)
	creds.Asset = &model.Asset{ID: e.asset.ID, Name: e.asset.Name, Host: h, Port: port}
	keys, _ := newHostKeyTestService(e.db)
	e.svc = NewExecutorHostItemService(e.db, e.exec, &hostTestFetcher{c: creds}, keys, e, e)
	e.svc.policies, e.svc.version, e.serve, e.creds = e.policy, "1.29.0", done, creds
}

func (e *debugEnv) start(c debugCase) uint {
	e.t.Helper()
	c.prepare(e.itemEnv)
	e.connect()
	return e.item(c.action, c.mutate)
}

func (e *debugEnv) finish(id uint) model.ExecutorHostJobItem {
	e.t.Helper()
	_ = e.svc.Run(e.t.Context(), id)
	<-e.serve
	return e.reload(id)
}

// restart 換一個服務實例收束執行中的項目，等同行程重啟。
func (e *debugEnv) restart() int {
	e.t.Helper()
	jobs := NewExecutorHostJobService(e.db, ExecutorHostJobDeps{Executors: e.exec, Items: e.svc,
		Policies: e.policy, Ownership: globalOwnershipScopeForTest{}, Tokens: usableToken{}})
	n, err := jobs.RecoverInterrupted()
	require.NoError(e.t, err)
	return n
}

func debugOf(t *testing.T, item model.ExecutorHostJobItem) model.ExecutorHostDebugInfo {
	t.Helper()
	var d model.ExecutorHostDebugInfo
	require.NoError(t, json.Unmarshal([]byte(item.DebugInfo), &d), item.DebugInfo)
	return d
}

var (
	debugClock  = regexp.MustCompile(`_at$`)
	debugRandom = regexp.MustCompile(`_at$|_enc$|key|marker|fingerprint|hash|checksum|_id$`)
)

// tables 平台上的專用帳號、憑證與佈署紀錄，逐列逐欄；skip 的欄不比。
func (e *debugEnv) tables(skip *regexp.Regexp) string {
	e.t.Helper()
	out := map[string][]map[string]any{}
	for _, m := range []any{&model.AssetAccount{}, &model.Credential{}, &model.CredentialSecretVersion{}, &model.ExecutorHostProvision{}} {
		stmt := &gorm.Statement{DB: e.db}
		require.NoError(e.t, stmt.Parse(m))
		var rows []map[string]any
		require.NoError(e.t, e.db.Table(stmt.Schema.Table).Order("1").Find(&rows).Error)
		for _, row := range rows {
			for k, v := range row {
				if k == "deleted_at" {
					row[k] = v != nil
				} else if skip.MatchString(k) {
					delete(row, k)
				}
			}
		}
		out[stmt.Schema.Table] = rows
	}
	raw, err := json.MarshalIndent(out, "", " ")
	require.NoError(e.t, err)
	return string(raw)
}

// outcome 項目的結果與兩筆稽核，去掉時間、關聯識別與查詢本身的欄位，供與沒有查詢的對照組比較。
func (e *debugEnv) outcome(item model.ExecutorHostJobItem) string {
	e.t.Helper()
	var steps []model.ExecutorHostStepResult
	require.NoError(e.t, json.Unmarshal([]byte(item.StepResults), &steps))
	for i := range steps {
		steps[i].At, steps[i].Cause = time.Time{}, ""
	}
	end := e.pair(item)
	start := e.hostAudits(model.AccountOpExecutorHostStart)[0].details
	audits := []model.AssetAccountAuditDetails{start, end.details}
	for i := range audits {
		audits[i].CorrelationID = ""
		if audits[i].HostAction != nil {
			audits[i].HostAction.Probe = ""
		}
	}
	require.NotNil(e.t, item.EndedAt)
	raw, err := json.MarshalIndent([]any{item.Status, item.ReasonCode, item.FailedStep, item.CurrentStep, item.Diagnostic, steps, end.row.Status, end.row.UserID, audits}, "", " ")
	require.NoError(e.t, err)
	return debugUUID.ReplaceAllString(string(raw), "")
}

var debugUUID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{22}`)

// 四個動作都保存偵錯資訊；查完、查詢途中重啟、查詢途中非預期錯誤，結果、稽核與平台資料都和沒有查詢時相同。
func TestExecutorHostItemDebugSettled(t *testing.T) {
	for name, c := range debugCases() {
		t.Run(name, func(t *testing.T) {
			control := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "false")
			id := control.start(c)
			before := control.tables(debugClock)
			item := control.finish(id)
			require.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostEscalationDenied},
				[]string{item.Status, item.FailedStep, item.ReasonCode})
			require.Equal(t, probedCommands[:2], control.commands, "關閉時收到的指令與沒有這項功能時相同")
			d := debugOf(t, item)
			assert.Equal(t, []string{model.ExecutorHostProbeSkipped, model.ExecutorHostProbeSkipDisabled}, []string{d.Probe, d.ProbeSkipped})
			assert.Equal(t, model.ExecutorHostProbeSkipped, control.pair(item).details.HostAction.Probe)
			assert.Empty(t, stepsOf(t, item)[model.ExecutorHostStepConnect].Cause)
			if c.action != model.ExecutorHostActionProvision {
				assert.Equal(t, before, control.tables(debugClock), "退回到動作之前")
			}
			want, wantTables := control.outcome(item), control.tables(debugRandom)

			check := func(t *testing.T, e *debugEnv, item model.ExecutorHostJobItem, probe, cause string) {
				t.Helper()
				assert.Equal(t, want, e.outcome(item))
				assert.Equal(t, wantTables, e.tables(debugRandom))
				d := debugOf(t, item)
				assert.Equal(t, []any{probe, "", c.action, "1.29.0", "connect", "password_required"},
					[]any{d.Probe, d.ProbeSkipped, d.Action, d.PlatformVersion, d.StoppedAt, d.SudoMessage})
				assert.Equal(t, probe, e.pair(item).details.HostAction.Probe)
				connect := stepsOf(t, item)[model.ExecutorHostStepConnect]
				assert.Equal(t, []any{cause, true, (*model.ExecutorHostSettled)(nil)}, []any{connect.Cause, connect.HasDebugInfo, connect.Settled})
			}
			t.Run("查完", func(t *testing.T) {
				e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
				item := e.finish(e.start(c))
				assert.Equal(t, probedCommands, e.commands)
				check(t, e, item, model.ExecutorHostProbeDone, model.ExecutorHostCauseSuOnly)
				d := debugOf(t, item)
				assert.Equal(t, &model.ExecutorHostDebugSudoers{Sh: "no", Su: "yes", Noexec: "no"}, d.Rules)
				require.NotNil(t, d.System)
				assert.Equal(t, "no", d.System.LoginUIDIsRoot)
				assert.Equal(t, []any{1, 0, false, false}, []any{*d.SudoExitCode, *d.SudoValidateExitCode, d.RootReady, d.ScriptSent})
			})
			t.Run("查詢途中重新啟動", func(t *testing.T) {
				e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
				id := uint(0)
				e.host.during = func(cmd hostCommand) {
					if cmd == hostProbeSystem {
						settled := e.reload(id)
						assert.Equal(t, []string{model.ExecutorHostItemRunning, model.ExecutorHostStepConnect}, []string{settled.Status, settled.CurrentStep})
						assert.NotNil(t, stepsOf(t, settled)[model.ExecutorHostStepConnect].Settled, "查詢之前已保存")
						assert.Equal(t, model.ExecutorHostProbeIncomplete, debugOf(t, settled).Probe)
						e.down.Store(true)
					}
				}
				id = e.start(c)
				require.Equal(t, model.ExecutorHostItemRunning, e.finish(id).Status, "行程停在查詢途中")
				require.Empty(t, e.hostAudits(model.AccountOpExecutorHostDone))
				e.down.Store(false)
				assert.Equal(t, 1, e.restart())
				first := e.reload(id)
				check(t, e, first, model.ExecutorHostProbeIncomplete, "")
				assert.Equal(t, 0, e.restart())
				assert.Equal(t, first, e.reload(id), "再啟動一次結果不變")
				check(t, e, e.reload(id), model.ExecutorHostProbeIncomplete, "")
			})
			// 定案之後在執行器裡面，以及結果交回之前
			for name, inside := range map[string]bool{"查詢途中非預期錯誤": true, "交回結果時非預期錯誤": false} {
				t.Run(name, func(t *testing.T) {
					e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
					id := e.start(c)
					run := e.svc.runHost
					e.svc.runHost = func(ctx context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult {
						settle := q.settle
						q.settle = func(r hostRunResult) (bool, string) {
							settle(r)
							panic("boom")
						}
						r := run(ctx, q, dc)
						if !inside {
							panic("boom")
						}
						return r
					}
					check(t, e, e.finish(id), model.ExecutorHostProbeIncomplete, "")
				})
			}
		})
	}
}

// 結束稽核寫不進去、同一個實例再收尾一次時，照已定案的結果，不變成結果不確定。
func TestExecutorHostItemDebugCloseRetried(t *testing.T) {
	c := debugCases()["建立，撤回專用帳號"]
	e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
	id := e.start(c)
	var failed atomic.Bool
	require.NoError(t, e.db.Callback().Create().Before("gorm:create").Register("once", func(tx *gorm.DB) {
		if row, ok := tx.Statement.Dest.(*model.AuditLog); ok && strings.Contains(row.Details, model.AccountOpExecutorHostDone) && failed.CompareAndSwap(false, true) {
			_ = tx.AddError(errors.New("audit down"))
		}
	}))
	item := e.finish(id)
	require.True(t, failed.Load())
	if item.Status == model.ExecutorHostItemRunning {
		assert.Equal(t, 1, e.restart())
		item = e.reload(id)
	}
	assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostEscalationDenied}, []string{item.Status, item.ReasonCode})
	assert.Equal(t, model.StatusFailure, e.pair(item).row.Status)
}

// 五種不在範圍內的停下：沒有偵錯資訊，沒有細分，主機也沒有多收到指令。
func TestExecutorHostItemDebugOutOfScope(t *testing.T) {
	none := func(t *testing.T, e *itemEnv, item model.ExecutorHostJobItem) {
		t.Helper()
		assert.Empty(t, item.DebugInfo)
		for _, v := range stepsOf(t, item) {
			assert.Equal(t, []any{"", false, (*model.ExecutorHostSettled)(nil)}, []any{v.Cause, v.HasDebugInfo, v.Settled})
		}
		for _, a := range e.hostAudits(model.AccountOpExecutorHostDone) {
			assert.Empty(t, a.details.HostAction.Probe)
		}
	}
	c := debugCases()["建立，撤回專用帳號"]
	t.Run("連不上", func(t *testing.T) {
		e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
		id := e.start(c)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		e.creds.Asset.Port = ln.Addr().(*net.TCPAddr).Port
		require.NoError(t, ln.Close())
		require.NoError(t, e.svc.Run(t.Context(), id))
		item := e.reload(id)
		assert.Equal(t, model.ExecutorHostStepConnect, item.FailedStep, item.ReasonCode)
		assert.Empty(t, e.commands)
		none(t, e.itemEnv, item)
	})
	t.Run("主機拒絕登入", func(t *testing.T) {
		e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
		id := e.start(c)
		server, _ := testHostKey(t)
		cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, errors.New("no") }}
		addr, _ := hostTestServer(t, cfg, server, func(*ssh.ServerConn, ssh.Channel, *ssh.Request) int { t.Error("不該有指令"); return -1 })
		_, p, _ := net.SplitHostPort(addr)
		e.creds.Asset.Port, _ = strconv.Atoi(p)
		require.NoError(t, e.svc.Run(t.Context(), id))
		item := e.reload(id)
		assert.Equal(t, []string{model.ExecutorHostStepConnect, model.ExecutorHostLoginFailed}, []string{item.FailedStep, item.ReasonCode})
		none(t, e.itemEnv, item)
	})
	for name, set := range map[string]func(*itemEnv){
		"取得 root 之後失敗": func(e *itemEnv) {
			e.host = func(hostRequest) hostRunResult { return hostEnded("check", model.ExecutorHostSudoersInvalid) }
		},
		"測試登入沒有通過": func(e *itemEnv) {
			e.check = func() (*ExecutorLoginCheckResult, error) { return checkRejected(model.ExecutorHostSecretKey), nil }
		},
		"盤點不受理": func(e *itemEnv) {
			e.inventory = func() (*model.HostAccountScan, error) { return nil, errors.New("not accepted") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newItemEnv(t)
			set(e)
			e.svc.policies = &jobPolicy{probe: "true"}
			item := e.run(e.item(c.action, nil))
			assert.NotEmpty(t, item.ReasonCode)
			none(t, e, item)
		})
	}
}

// 移除接管帳號的第二次連線：主機在第一次已被改動，沒取得 root 也不查詢、不提前定案；此時重新啟動仍是結果不確定。
func TestExecutorHostItemDebugSecondDial(t *testing.T) {
	uid, home := int64(1005), "/home/cx-exec"
	setup := func(t *testing.T, probe string) (*debugEnv, uint) {
		e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, probe)
		id := e.start(debugCase{model.ExecutorHostActionRemove, func(e *itemEnv) {
			e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginAdopted, State: model.ExecutorHostStateDeployed,
				HostUID: &uid, HostHome: &home, DeployedPublicKey: "ssh-ed25519 " + strings.Repeat("A", 68)})
		}, nil})
		run, calls := e.svc.runHost, 0
		e.svc.runHost = func(ctx context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult {
			if calls++; calls == 1 {
				require.NotNil(t, q.settle)
				require.NoError(t, q.dialing())
				q.ready()
				return hostRunResult{Phase: "write", Origin: model.ExecutorHostOriginAdopted, ScriptSent: true, EndReceived: true, Secret: model.ExecutorHostSecretKey}
			}
			assert.Nil(t, q.settle)
			return run(ctx, q, dc)
		}
		return e, id
	}
	t.Run("沒取得 root", func(t *testing.T) {
		off, id := setup(t, "false")
		control := off.finish(id)
		e, id := setup(t, "true")
		item := e.finish(id)
		assert.Equal(t, probedCommands[:2], e.commands, "沒有查詢指令")
		assert.Empty(t, item.DebugInfo)
		assert.Equal(t, off.outcome(control), e.outcome(item))
		assert.Equal(t, off.tables(debugRandom), e.tables(debugRandom))
		assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostEscalationDenied}, []string{item.Status, item.ReasonCode})
		assert.Empty(t, e.pair(item).details.HostAction.Probe)
	})
	t.Run("途中重新啟動", func(t *testing.T) {
		e, id := setup(t, "true")
		run := e.svc.runHost
		e.svc.runHost = func(ctx context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult {
			r := run(ctx, q, dc)
			if q.settle == nil {
				e.down.Store(true)
			}
			return r
		}
		require.Equal(t, model.ExecutorHostItemRunning, e.finish(id).Status)
		e.down.Store(false)
		require.Equal(t, 1, e.restart())
		item := e.reload(id)
		assert.Equal(t, []string{model.ExecutorHostItemInterrupted, model.ExecutorHostInterrupted}, []string{item.Status, item.ReasonCode})
		assert.Equal(t, model.StatusUnknown, e.pair(item).row.Status)
		assert.Empty(t, item.DebugInfo)
	})
}

// 帳號名、主機名、密碼與它的片段都不進資料庫的欄位與日誌；整個偵錯資訊小於上限。
func TestExecutorHostItemDebugSecrets(t *testing.T) {
	var logs bytes.Buffer
	var mu sync.Mutex
	old := log.Writer()
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return logs.Write(p) }))
	defer log.SetOutput(old)
	for name, secret := range map[string]string{"送過密碼": model.ExecutorHostSecretPassword, "沒有密碼": model.ExecutorHostSecretKey} {
		t.Run(name, func(t *testing.T) {
			e := newDebugEnv(t, probingHost{}, secret, "true")
			e.password = []byte("Zq9wLongFragment 密碼 tailPart77")
			text := fmt.Sprintf("odd failure for account login on item-host.internal (item-host) 192.0.2.77 cx-exec %s\n", e.password)
			e.host = probingHost{refusingHost: refusingHost{noPassword: sudoReply{text, 1}, validate: sudoReply{"", 1}, password: sudoReply{text, 1}, prompts: true},
				system: sudoReply{strings.Replace(probeSystemText, "Linux 6.1.0-18-amd64", "Linux item-host login "+string(e.password), 1), 0}}
			item := e.finish(e.start(debugCases()["建立，撤回專用帳號"]))
			require.Equal(t, model.ExecutorHostStepConnect, item.FailedStep, item.ReasonCode)
			d := debugOf(t, item)
			if secret == model.ExecutorHostSecretPassword {
				assert.Empty(t, d.SudoMessageExcerpt, "送過密碼就不留片段")
			}
			mu.Lock()
			out := logs.String()
			mu.Unlock()
			require.Contains(t, out, "probe=")
			for _, column := range []string{item.DebugInfo, item.StepResults, item.Diagnostic, out} {
				for _, word := range []string{"Zq9wLongFragment", "tailPart77", "密碼", "item-host", "192.0.2.77", "cx-exec"} {
					if secret == model.ExecutorHostSecretKey && strings.Contains("Zq9wLongFragment tailPart77 密碼", word) {
						// 沒有保管密碼時，平台不知道這串文字是密碼
						continue
					}
					assert.NotContains(t, column, word)
				}
			}
			assert.NotRegexp(t, `\blogin\b`, strings.ReplaceAll(item.DebugInfo, "login_uid_is_root", ""))
			assert.Less(t, len(item.DebugInfo), model.ExecutorHostDebugMax)
		})
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// 剩餘時間不夠時不查；失敗的原因照舊。
func TestExecutorHostItemDebugNoTime(t *testing.T) {
	e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
	id := e.start(debugCases()["建立，撤回專用帳號"])
	ctx, cancel := context.WithTimeout(t.Context(), hostProbeMinLeft-time.Second)
	defer cancel()
	run := e.svc.runHost
	e.svc.runHost = func(_ context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult { return run(ctx, q, dc) }
	require.NoError(t, e.svc.Run(ctx, id))
	item := e.reload(id)
	assert.Equal(t, probedCommands[:2], e.commands)
	d := debugOf(t, item)
	assert.Equal(t, []string{model.ExecutorHostProbeSkipped, model.ExecutorHostProbeSkipNoTime, model.ExecutorHostEscalationDenied},
		[]string{d.Probe, d.ProbeSkipped, item.ReasonCode})
}

// probeQuota 一個工作 30 台都停在取得 root，回傳查詢的台數。
func probeQuota(t *testing.T, e *jobEnv, hosts int) (probed int) {
	t.Helper()
	e.policy.probe = "true"
	var asked atomic.Int64
	e.host = func(_ context.Context, _ uint, q hostRequest) hostRunResult {
		r := hostFailure(model.ExecutorHostEscalationDenied)
		r.Debug = &model.ExecutorHostDebugInfo{Format: 1, Reason: r.Reason, Probe: model.ExecutorHostProbeIncomplete}
		proceed, skip := q.settle(r)
		d := *r.Debug
		if r.Debug = &d; proceed {
			asked.Add(1)
			d.Probe = model.ExecutorHostProbeDone
		} else {
			assert.Equal(t, model.ExecutorHostProbeSkipJobLimit, skip)
			d.Probe, d.ProbeSkipped = model.ExecutorHostProbeSkipped, skip
		}
		return r
	}
	out := e.submit(provisionReq(e.hosts("quota", hosts)...))
	e.start()
	e.wait(out.ID)
	got := map[string]int{}
	for _, i := range e.itemsOf(out.ID) {
		got[debugOf(t, i).Probe]++
		assert.Equal(t, model.ExecutorHostEscalationDenied, i.ReasonCode)
	}
	assert.Equal(t, map[string]int{model.ExecutorHostProbeDone: hostJobProbeLimit, model.ExecutorHostProbeSkipped: hosts - hostJobProbeLimit}, got)
	return int(asked.Load())
}

func TestExecutorHostJobProbeQuota(t *testing.T) {
	assert.Equal(t, hostJobProbeLimit, probeQuota(t, newJobEnv(t, setupCredentialDB(t)), 23))
}

// 四個工作者同時失敗也不會超過名額。
func TestExecutorHostJobProbeQuotaPostgres(t *testing.T) {
	db, old := openPGTopologyDB(t), database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = old })
	assert.Equal(t, hostJobProbeLimit, probeQuota(t, newJobEnv(t, db), 30))
}

// 只剩一個名額時，後到的一台要等先到的交易提交才數得到它，不會兩台都取得。
func TestExecutorHostJobProbeQuotaLockPostgres(t *testing.T) {
	db, old := openPGTopologyDB(t), database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = old })
	e := newJobEnv(t, db)
	job := e.submit(provisionReq(e.hosts("slot", hostJobProbeLimit)...)).ID
	var items []uint
	for _, i := range e.itemsOf(job) {
		items = append(items, i.ID)
	}
	require.Len(t, items, hostJobProbeLimit)
	hold := func(tx *gorm.DB, id uint) error {
		return tx.Model(&model.ExecutorHostJobItem{}).Where("id = ?", id).Update("debug_info", `{"probe":"incomplete"}`).Error
	}
	for _, id := range items[1:] {
		require.NoError(t, hold(db, id))
	}
	first := db.Begin()
	require.NoError(t, first.Error)
	defer first.Rollback()
	require.NoError(t, takeHostProbe(first, job))
	require.NoError(t, hold(first, items[0]))

	pid, second := make(chan int, 1), make(chan error, 1)
	go func() {
		second <- db.Transaction(func(tx *gorm.DB) error {
			var id int
			if err := tx.Raw("SELECT pg_backend_pid()").Scan(&id).Error; err != nil {
				return err
			}
			pid <- id
			return takeHostProbe(tx, job)
		})
	}()
	waiter := <-pid
	require.Eventually(t, func() bool {
		var n int64
		require.NoError(t, db.Raw("SELECT count(*) FROM pg_locks WHERE pid = ? AND NOT granted", waiter).Scan(&n).Error)
		return n > 0
	}, 5*time.Second, 20*time.Millisecond, "後到的一台沒有等待先到的交易")
	require.NoError(t, first.Commit().Error)
	assert.ErrorIs(t, <-second, errHostProbesUsedUp)
}

// 查詢期間專用帳號被改名或清除，服務又在收尾前停止：重新啟動後的結果與稽核，和沒有重新啟動時相同。
func TestExecutorHostItemDebugChangedBeforeRestart(t *testing.T) {
	changes := map[string]func(*debugEnv){
		"改名": func(e *debugEnv) { e.rename(e.t, e.executorID(), "renamed") },
		"清除": func(e *debugEnv) {
			id := e.executorID()
			assert.NoError(e.t, e.exec.Clear(adminCtx(), e.asset.ID, &id))
		},
	}
	cases := debugCases()
	uid, home := int64(1005), "/home/cx-exec"
	cases["重新佈署接管過的帳號"] = debugCase{model.ExecutorHostActionRedeploy, func(e *itemEnv) {
		e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginAdopted, State: model.ExecutorHostStateDeployed, HostUID: &uid, HostHome: &home})
	}, nil}
	for name, c := range cases {
		for change, apply := range changes {
			t.Run(name+"／"+change, func(t *testing.T) {
				run := func(restart bool) (string, string) {
					e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
					var once sync.Once
					e.host.during = func(hostCommand) { once.Do(func() { apply(e) }); e.down.Store(restart) }
					id := e.start(c)
					item := e.finish(id)
					if restart {
						require.Equal(t, model.ExecutorHostItemRunning, item.Status, "行程停在查詢途中")
						e.down.Store(false)
						require.Equal(t, 1, e.restart())
						item = e.reload(id)
						require.Equal(t, 0, e.restart())
					}
					return e.outcome(item), e.tables(debugRandom)
				}
				want, tables := run(false)
				got, after := run(true)
				assert.Equal(t, want, got)
				assert.Equal(t, tables, after)
			})
		}
	}
}

func (e *debugEnv) executorID() uint {
	e.t.Helper()
	exec, err := findExecutor(e.db, e.asset.ID)
	require.NoError(e.t, err)
	require.NotNil(e.t, exec)
	return exec.ID
}

// 開關讀不到就不查：不知道管理者有沒有關閉。失敗的結果與關閉時相同，狀態是沒有做完，不寫成管理者關閉。
func TestExecutorHostItemDebugSwitchUnreadable(t *testing.T) {
	c := debugCases()["建立，撤回專用帳號"]
	control := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "false")
	want := control.outcome(control.finish(control.start(c)))
	e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
	e.policy.err = errors.New("policy unavailable")
	item := e.finish(e.start(c))
	assert.Equal(t, probedCommands[:2], e.commands, "沒有查詢指令")
	assert.Equal(t, want, e.outcome(item))
	d := debugOf(t, item)
	assert.Equal(t, []string{model.ExecutorHostProbeIncomplete, ""}, []string{d.Probe, d.ProbeSkipped})
	assert.Equal(t, model.ExecutorHostProbeIncomplete, e.pair(item).details.HostAction.Probe)
}

// 開關在要查的那一刻才讀：這一台開始之後才關閉的，也不查。
func TestExecutorHostItemDebugSwitchReadLate(t *testing.T) {
	e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
	id := e.start(debugCases()["建立，撤回專用帳號"])
	run := e.svc.runHost
	e.svc.runHost = func(ctx context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult {
		e.policy.probe = "false"
		return run(ctx, q, dc)
	}
	item := e.finish(id)
	assert.Equal(t, probedCommands[:2], e.commands)
	assert.Equal(t, model.ExecutorHostProbeSkipDisabled, debugOf(t, item).ProbeSkipped)
}

// 讀開關一直沒有回應時，在時限內放手，不查，結果不變。
func TestExecutorHostItemDebugSwitchBounded(t *testing.T) {
	e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
	id := e.start(debugCases()["建立，撤回專用帳號"])
	e.svc.stepWait, e.policy.stuck = 50*time.Millisecond, 3*time.Second
	start := time.Now()
	item := e.finish(id)
	assert.Less(t, time.Since(start), 2*time.Second, "讀開關沒有時限")
	assert.Equal(t, probedCommands[:2], e.commands)
	assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostEscalationDenied}, []string{item.Status, item.ReasonCode})
	assert.Equal(t, model.ExecutorHostProbeIncomplete, debugOf(t, item).Probe)
}

// 走真的連線時，版本欄位以平台上這台的名稱與兩個帳號名遮蔽；判斷細分不受影響。
func TestExecutorHostItemDebugSystemMasked(t *testing.T) {
	host := suOnlyHost
	host.system = sudoReply{strings.Replace(probeSystemText, "6.1.0-18-amd64", "6.1.0-item-host-cx-exec-login", 1), 0}
	e := newDebugEnv(t, host, model.ExecutorHostSecretKey, "true")
	item := e.finish(e.start(debugCases()["移除"]))
	d := debugOf(t, item)
	require.NotNil(t, d.System)
	assert.Equal(t, "Linux 6.1.0-<host>-<account>-<account>", d.System.Kernel)
	assert.NotContains(t, item.DebugInfo, "cx-exec")
	assert.Equal(t, model.ExecutorHostCauseSuOnly, stepsOf(t, item)[model.ExecutorHostStepConnect].Cause)
}

// 資料庫一直不回應時，查詢之前的保存在時限內放手，不查，結果不變。
func TestExecutorHostItemDebugSettleBounded(t *testing.T) {
	assert.Equal(t, 3*time.Second, hostStepWait)
	e := newDebugEnv(t, suOnlyHost, model.ExecutorHostSecretKey, "true")
	id := e.start(debugCases()["建立，撤回專用帳號"])
	e.svc.stepWait = 50 * time.Millisecond
	var once sync.Once
	released := make(chan bool, 1)
	require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("stuck", func(tx *gorm.DB) {
		fields, ok := tx.Statement.Dest.(map[string]any)
		if !ok || fields["debug_info"] == nil {
			return
		}
		once.Do(func() {
			select {
			case <-tx.Statement.Context.Done():
				released <- true
			case <-time.After(3 * time.Second):
				released <- false
			}
		})
	}))
	item := e.finish(id)
	assert.True(t, <-released, "保存沒有時限")
	assert.Equal(t, probedCommands[:2], e.commands)
	assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostEscalationDenied}, []string{item.Status, item.ReasonCode})
	assert.Equal(t, model.ExecutorHostProbeIncomplete, debugOf(t, item).Probe)
}
