package asset

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
)

// 取不到 root 的主機。訊息與結束碼取自真的 sshd 與 sudo（LC_ALL=C）。

const (
	sudoNeedsPassword = "sudo: a password is required\n"
	sudoNotAllowed    = "Sorry, user login is not allowed to execute '/usr/bin/sh -c ...' as root on fixture.\n"
	sudoNoRights      = "Sorry, user login may not run sudo on fixture.\n"
	sudoNeedsTTY      = "sudo: sorry, you must have a tty to run sudo\n"
	shellRefused      = "This account only accepts interactive sessions\n"
)

type sudoReply struct {
	text string
	exit int
}

// refusingHost 假主機對三種指令的回應。prompts 為真時，帶密碼的指令先顯示提示並收下一列密碼。
type refusingHost struct {
	noPassword, validate, password sudoReply
	prompts                        bool
	// validateOutput 驗證指令在標準輸出印的內容
	validateOutput string
}

// serve 處理一次指令並記下它；除了提示過的那一列密碼，收到任何輸入都是錯的。
func (h refusingHost) serve(t *testing.T, ch ssh.Channel, cmd string, password []byte, commands *[]hostCommand) int {
	*commands = append(*commands, hostCommand(cmd))
	input := bufio.NewReader(ch)
	reply := sudoReply{"", 0}
	switch hostCommand(cmd) {
	case hostNoPassword:
		reply = h.noPassword
	case hostValidate:
		reply = h.validate
		fmt.Fprint(ch, h.validateOutput)
		time.Sleep(20 * time.Millisecond)
	case hostPassword:
		reply = h.password
		if h.prompts {
			fmt.Fprint(ch.Stderr(), hostPrompt)
			if line, err := input.ReadBytes('\n'); err != nil || !bytes.Equal(line, append(bytes.Clone(password), '\n')) {
				t.Error("沒有收到密碼列")
			}
		}
	default:
		t.Errorf("未預期的指令 %q", cmd)
	}
	// 訊息拆成兩段送，辨認不能依賴它在同一個封包
	half := len(reply.text) / 2
	fmt.Fprint(ch.Stderr(), reply.text[:half])
	fmt.Fprint(ch.Stderr(), reply.text[half:])
	ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(reply.exit)}))
	ch.CloseWrite()
	ch.Close()
	if rest, _ := io.ReadAll(input); len(rest) > 0 {
		t.Error("取得 root 之前收到其他輸入")
	}
	return reply.exit
}

func TestHostEscalationReasons(t *testing.T) {
	allowed := sudoReply{"", 0}
	needs, notAllowed := sudoReply{sudoNeedsPassword, 1}, sudoReply{sudoNotAllowed, 1}
	noexec, refused := sudoReply{"sh: 0: Permission denied\n", 1}, sudoReply{shellRefused, 1}
	tty, silent := sudoReply{sudoNeedsTTY, 1}, sudoReply{"", 1}
	for _, tc := range []struct {
		name          string
		host          refusingHost
		key, password string
	}{
		{"只允許 su 免密碼", refusingHost{noPassword: needs, validate: allowed, password: silent, prompts: true},
			model.ExecutorHostEscalationDenied, model.ExecutorHostEscalationDenied},
		{"只允許特定指令免密碼", refusingHost{noPassword: needs, validate: allowed, password: notAllowed, prompts: true},
			model.ExecutorHostEscalationDenied, model.ExecutorHostEscalationDenied},
		{"只能以其他使用者執行", refusingHost{noPassword: needs, validate: allowed, password: notAllowed, prompts: true},
			model.ExecutorHostEscalationDenied, model.ExecutorHostEscalationDenied},
		// 驗證指令不取得 root，它印出就緒字串也不算
		{"驗證時才出現就緒字串", refusingHost{noPassword: silent, validate: silent, password: silent, validateOutput: hostReady + "\n"},
			model.ExecutorHostEscalationUnavailable, model.ExecutorHostEscalationUnavailable},
		{"允許全部但排除 sh", refusingHost{noPassword: notAllowed, validate: allowed, password: notAllowed},
			model.ExecutorHostEscalationDenied, model.ExecutorHostEscalationDenied},
		{"noexec", refusingHost{noPassword: noexec, validate: allowed, password: noexec},
			model.ExecutorHostEscalationUnavailable, model.ExecutorHostEscalationUnavailable},
		{"找不到 sh", refusingHost{noPassword: sudoReply{"sudo: sh: command not found\n", 1}, validate: allowed, password: sudoReply{"sudo: sh: command not found\n", 1}},
			model.ExecutorHostEscalationUnavailable, model.ExecutorHostEscalationUnavailable},
		{"殼層拒絕非互動指令", refusingHost{noPassword: refused, validate: refused, password: refused},
			model.ExecutorHostEscalationUnavailable, model.ExecutorHostEscalationUnavailable},
		{"啟動檔在非互動時結束", refusingHost{noPassword: silent, validate: silent, password: silent},
			model.ExecutorHostEscalationUnavailable, model.ExecutorHostEscalationUnavailable},
		// 帳號有權限、只缺密碼：有密碼時會成功，這裡的密碼一側是 noexec 加密碼的主機
		{"需要密碼", refusingHost{noPassword: needs, validate: needs, password: noexec, prompts: true},
			model.ExecutorHostEscalationNeedsPassword, model.ExecutorHostEscalationDenied},
		{"沒有 sudo 權限", refusingHost{noPassword: needs, validate: sudoReply{sudoNoRights, 1}, password: sudoReply{sudoNoRights, 1}, prompts: true},
			model.ExecutorHostEscalationDenied, model.ExecutorHostEscalationDenied},
		{"requiretty", refusingHost{noPassword: tty, validate: tty, password: tty},
			model.ExecutorHostSudoRequiresTTY, model.ExecutorHostSudoRequiresTTY},
		// 驗證沒有通過時，第一次的訊息不足以判為不允許
		{"排除 sh 而驗證沒有明確結果", refusingHost{noPassword: notAllowed, validate: silent, password: notAllowed},
			model.ExecutorHostEscalationUnavailable, model.ExecutorHostEscalationDenied},
		// 沒有出現提示卻說需要密碼：與有密碼的選路矛盾，不推斷
		{"有密碼而沒有提示", refusingHost{noPassword: needs, validate: allowed, password: needs},
			model.ExecutorHostEscalationDenied, model.ExecutorHostEscalationUnavailable},
		{"殼層對任何指令都回 0", refusingHost{noPassword: sudoReply{sudoNotAllowed, 0}, validate: allowed, password: sudoReply{sudoNotAllowed, 0}},
			model.ExecutorHostRootNotReady, model.ExecutorHostRootNotReady},
	} {
		for _, secret := range []string{model.ExecutorHostSecretKey, model.ExecutorHostSecretPassword} {
			t.Run(tc.name+"/"+secret, func(t *testing.T) {
				_, priv := testHostKey(t)
				pw := hostTestSecret()
				creds := &AssetCredentials{Username: "login", PrivateKey: material.Adopt(priv)}
				want, first := tc.key, hostNoPassword
				if secret == model.ExecutorHostSecretPassword {
					creds.Password = material.Adopt(bytes.Clone(pw))
					want, first = tc.password, hostPassword
				}
				defer creds.Destroy()
				var commands []hostCommand
				addr, key, done := hostTestSSH(t, func(ch ssh.Channel, cmd string) int {
					return tc.host.serve(t, ch, cmd, pw, &commands)
				})
				ready := 0
				r := runHostSSH(t.Context(), addr, creds, key, executorhost.Script{Text: []byte("test\n"), ResultPrefix: "p"}, true,
					hostReadyTimeout, hostHooks{ready: func() { ready++ }})
				<-done
				assert.Equal(t, want, r.Reason)
				assert.False(t, r.ScriptSent || r.Unknown || r.EndReceived)
				assert.Zero(t, ready, "沒有取得 root 就不通知就緒")
				expected := []hostCommand{first}
				if first == hostNoPassword && tc.host.noPassword.exit != 0 {
					expected = append(expected, hostValidate)
				}
				assert.Equal(t, expected, commands, "不增加對主機的指令")
			})
		}
	}
}

// 就緒通知只有一次：在主機說 root 就緒之後、腳本送出之前。
func TestHostReadyNotice(t *testing.T) {
	_, priv := testHostKey(t)
	creds := &AssetCredentials{Username: "login", PrivateKey: material.Adopt(priv)}
	defer creds.Destroy()
	var ready atomic.Int32
	addr, key, done := hostTestSSH(t, func(ch ssh.Channel, _ string) int {
		assert.Zero(t, ready.Load(), "登入之後、取得 root 之前")
		fmt.Fprintln(ch, hostReady)
		_, err := ch.Read(make([]byte, 1))
		assert.NoError(t, err)
		assert.EqualValues(t, 1, ready.Load(), "收到腳本之前已通知")
		io.Copy(io.Discard, ch)
		fmt.Fprint(ch, "p start\np end fail check account "+model.ExecutorHostAccountExists+"\n")
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{1}))
		return 1
	})
	r := runHostSSH(t.Context(), addr, creds, key, executorhost.Script{Text: []byte("test\n"), ResultPrefix: "p"}, true,
		hostReadyTimeout, hostHooks{ready: func() { ready.Add(1) }})
	<-done
	assert.Equal(t, model.ExecutorHostAccountExists, r.Reason)
	assert.EqualValues(t, 1, ready.Load())
}

// 通知期間連線已結束就不送腳本。
func TestHostReadyNoticeThenClosed(t *testing.T) {
	_, priv := testHostKey(t)
	creds := &AssetCredentials{Username: "login", PrivateKey: material.Adopt(priv)}
	defer creds.Destroy()
	addr, key, done := hostTestSSH(t, func(ch ssh.Channel, _ string) int {
		fmt.Fprintln(ch, hostReady)
		if got, _ := io.ReadAll(ch); len(got) > 0 {
			t.Error("連線結束後仍送出腳本")
		}
		return -1
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := runHostSSH(ctx, addr, creds, key, executorhost.Script{Text: []byte("test\n"), ResultPrefix: "p"}, true,
		hostReadyTimeout, hostHooks{ready: cancel})
	<-done
	assert.Equal(t, model.ExecutorHostRootNotReady, r.Reason)
	assert.False(t, r.ScriptSent || r.Unknown)
}

// 四個動作從撥號到收尾都用真的執行器：主機拒絕提權時停在連線這一步，腳本沒有送出，主機步驟沒有結果。
func TestExecutorHostItemEscalationStep(t *testing.T) {
	uid, home := int64(1005), "/home/cx-exec"
	deployed := func(e *itemEnv) {
		e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStateDeployed, HostUID: &uid, HostHome: &home})
	}
	for name, action := range map[string]struct {
		action string
		adopt  bool
		before func(*itemEnv)
	}{
		"建立":   {model.ExecutorHostActionProvision, false, nil},
		"接管":   {model.ExecutorHostActionProvision, true, nil},
		"重新佈署": {model.ExecutorHostActionRedeploy, false, deployed},
		"移除":   {model.ExecutorHostActionRemove, false, deployed},
	} {
		for _, secret := range []string{model.ExecutorHostSecretKey, model.ExecutorHostSecretPassword} {
			t.Run(name+"/"+secret, func(t *testing.T) {
				e := newItemEnv(t)
				require.NoError(t, e.db.AutoMigrate(&model.AssetHostKey{}, &model.AssetHostKeyMismatch{}))
				if action.before != nil {
					action.before(e)
				}
				before := e.state(t)
				keys, _ := newHostKeyTestService(e.db)
				server, _ := testHostKey(t)
				_, priv := testHostKey(t)
				pw := hostTestSecret()
				creds := &AssetCredentials{AccountID: e.login.ID, Username: "login", PrivateKey: material.Adopt(priv)}
				if secret == model.ExecutorHostSecretPassword {
					creds.Password = material.Adopt(bytes.Clone(pw))
				}
				id := e.item(action.action, func(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) { j.Adopt = action.adopt })
				host := refusingHost{noPassword: sudoReply{sudoNotAllowed, 1}, password: sudoReply{sudoNotAllowed, 1}}
				var commands []hostCommand
				cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
				addr, done := hostTestServer(t, cfg, server, func(_ *ssh.ServerConn, ch ssh.Channel, req *ssh.Request) int {
					var p struct{ Command string }
					assert.NoError(t, ssh.Unmarshal(req.Payload, &p))
					req.Reply(true, nil)
					assert.Equal(t, model.ExecutorHostStepConnect, e.reload(id).CurrentStep, "登入之後、取得 root 之前仍在連線這一步")
					return host.serve(t, ch, p.Command, pw, &commands)
				})
				h, p, err := net.SplitHostPort(addr)
				require.NoError(t, err)
				port, err := strconv.Atoi(p)
				require.NoError(t, err)
				creds.Asset = &model.Asset{ID: e.asset.ID, Host: h, Port: port}
				svc := NewExecutorHostItemService(e.db, e.exec, &hostTestFetcher{c: creds}, keys, e, e)
				require.NoError(t, svc.Run(t.Context(), id))
				<-done
				require.NotEmpty(t, commands)

				item := e.reload(id)
				assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostEscalationDenied},
					[]string{item.Status, item.FailedStep, item.ReasonCode})
				steps := stepsOf(t, item)
				connect := steps[model.ExecutorHostStepConnect]
				assert.Equal(t, []string{model.ExecutorHostStepResultFailed, model.ExecutorHostEscalationDenied, secret},
					[]string{connect.Result, connect.Reason, connect.Secret})
				assert.NotContains(t, steps, model.ExecutorHostStepHost, "主機步驟沒有開始")
				end := e.pair(item)
				assert.Equal(t, model.StatusFailure, end.row.Status)
				assert.Equal(t, []string{model.ExecutorHostStepConnect, model.ExecutorHostEscalationDenied},
					[]string{end.details.HostAction.Step, end.details.HostAction.ReasonCode})
				assert.Equal(t, before, e.state(t), "平台上的專用帳號回到動作之前")
				if action.before == nil {
					assert.Equal(t, model.ExecutorHostStepResultReverted, steps[model.ExecutorHostStepRegister].Result)
				} else {
					assert.NotNil(t, e.mount())
				}
				assert.False(t, strings.Contains(item.StepResults, string(pw)))
			})
		}
	}
}

// 就緒通知在收訊的 goroutine 執行：寫入時的非預期錯誤不能帶倒行程，主機動作照常進行。
func TestExecutorHostItemReadyNoticePanics(t *testing.T) {
	e := newItemEnv(t)
	hits := 0
	e.host = func(q hostRequest) hostRunResult {
		require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("ready", func(*gorm.DB) { hits++; panic("boom") }))
		assert.NotPanics(t, q.ready)
		require.NoError(t, e.db.Callback().Update().Remove("ready"))
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	item := e.run(e.item(model.ExecutorHostActionProvision, nil))
	assert.Equal(t, 1, hits)
	assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
}

// 較早的紀錄把提權失敗記在主機步驟、連線記為完成：重試類別、接續與「結果不確定」的判定與現在的記法相同。
func TestExecutorHostEscalationStepOldRecords(t *testing.T) {
	failed := func(step, reason string) model.ExecutorHostStepResult {
		return model.ExecutorHostStepResult{Step: step, Result: model.ExecutorHostStepResultFailed, Reason: reason}
	}
	for reason, category := range map[string]string{
		model.ExecutorHostEscalationDenied:           ExecutorHostRetryReady,
		model.ExecutorHostEscalationUnavailable:      ExecutorHostRetryReady,
		model.ExecutorHostEscalationPasswordRejected: ExecutorHostRetryCredentialCheck,
	} {
		for name, rec := range map[string]struct {
			step  string
			steps []model.ExecutorHostStepResult
		}{
			"較早": {model.ExecutorHostStepHost, []model.ExecutorHostStepResult{hostStepOK(model.ExecutorHostStepConnect), failed(model.ExecutorHostStepHost, reason)}},
			"現在": {model.ExecutorHostStepConnect, []model.ExecutorHostStepResult{failed(model.ExecutorHostStepConnect, reason)}},
		} {
			i := hostJobItem{steps: rec.steps, ExecutorHostJobItem: model.ExecutorHostJobItem{Status: model.ExecutorHostItemFailed,
				FailedStep: rec.step, ReasonCode: reason, CorrelationID: "c", ExecutorAccountID: uptr(3)}}
			assert.Equal(t, category, retryCategory(&i), "%s %s", name, reason)
			assert.False(t, i.outcomeUnknown(), name)
			assert.False(t, i.notReady(), name)
			for _, action := range []string{model.ExecutorHostActionProvision, model.ExecutorHostActionRedeploy, model.ExecutorHostActionRemove} {
				kept, rewrite := newRetryItem(&i.ExecutorHostJobItem, i.steps).resume(action, model.ExecutorHostSourceApply, 1,
					hostAssetState{exec: &model.AssetAccount{ID: 3}, removed: true})
				assert.Empty(t, kept, "%s %s 從頭做起", name, action)
				assert.False(t, rewrite)
			}
		}
	}
}

// 就緒之後、送出之前指令已經結束，而通道與輸出還開著：沒有程式會執行腳本，不送出，也不再多下指令。
func TestHostExitedBeforeSend(t *testing.T) {
	for kind, body := range map[string][]byte{
		"exit-status": ssh.Marshal(struct{ Code uint32 }{1}),
		"exit-signal": ssh.Marshal(struct {
			Signal            string
			Core              bool
			Message, Language string
		}{"TERM", false, "", ""}),
	} {
		t.Run(kind, func(t *testing.T) {
			_, priv := testHostKey(t)
			creds := &AssetCredentials{Username: "login", PrivateKey: material.Adopt(priv)}
			defer creds.Destroy()
			ready := make(chan struct{})
			var commands []string
			addr, key, done := hostTestSSH(t, func(ch ssh.Channel, cmd string) int {
				if commands = append(commands, cmd); len(commands) > 1 {
					return 0
				}
				fmt.Fprintln(ch, hostReady)
				<-ready
				_, err := ch.SendRequest(kind, false, body)
				assert.NoError(t, err)
				time.AfterFunc(600*time.Millisecond, func() { ch.Close() })
				if got, _ := io.ReadAll(ch); len(got) > 0 {
					t.Error("指令結束後仍送出腳本")
				}
				return 0
			})
			r := runHostSSH(t.Context(), addr, creds, key, executorhost.Script{Text: []byte("test\n"), ResultPrefix: "p"}, true,
				hostReadyTimeout, hostHooks{ready: func() {
					close(ready)
					time.Sleep(300 * time.Millisecond)
				}})
			<-done
			assert.Equal(t, model.ExecutorHostRootNotReady, r.Reason)
			assert.False(t, r.ScriptSent || r.Unknown)
			assert.Len(t, commands, 1, "已取得過 root，不必再問原因")
		})
	}
}

// 更新目前步驟卡住時，只等自己的時限；項目的期限已到則不送出。
func TestExecutorHostItemReadyNoticeSlow(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("期限已到 %t", expired), func(t *testing.T) {
			e := newItemEnvOn(t, openCredentialDB(t, filepath.Join(t.TempDir(), "item.db")))
			require.NoError(t, e.db.AutoMigrate(&model.AssetHostKey{}, &model.AssetHostKeyMismatch{}))
			keys, _ := newHostKeyTestService(e.db)
			server, _ := testHostKey(t)
			_, priv := testHostKey(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			hits := e.inject("update", "executor_host_job_items", 1, updates("current_step", model.ExecutorHostStepHost), func(tx *gorm.DB) {
				if expired {
					cancel()
				}
				select {
				case <-tx.Statement.Context.Done():
					_ = tx.AddError(tx.Statement.Context.Err())
				case <-time.After(3 * time.Second):
					t.Error("更新目前步驟沒有自己的時限")
				}
			})
			var received atomic.Int64
			cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
			addr, done := hostTestServer(t, cfg, server, func(_ *ssh.ServerConn, ch ssh.Channel, req *ssh.Request) int {
				req.Reply(true, nil)
				fmt.Fprintln(ch, hostReady)
				got, _ := io.ReadAll(ch)
				received.Store(int64(len(got)))
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
				return 0
			})
			h, p, err := net.SplitHostPort(addr)
			require.NoError(t, err)
			port, err := strconv.Atoi(p)
			require.NoError(t, err)
			svc := NewExecutorHostItemService(e.db, e.exec, &hostTestFetcher{c: &AssetCredentials{AccountID: e.login.ID, Username: "root",
				PrivateKey: material.Adopt(priv), Asset: &model.Asset{ID: e.asset.ID, Host: h, Port: port}}}, keys, e, e)
			assert.Equal(t, 3*time.Second, svc.stepWait)
			svc.stepWait = 50 * time.Millisecond
			id := e.item(model.ExecutorHostActionProvision, nil)
			require.NoError(t, svc.Run(ctx, id))
			<-done
			assert.Equal(t, 1, *hits)

			item := e.reload(id)
			got := []string{item.Status, item.FailedStep, item.ReasonCode}
			if expired {
				assert.Zero(t, received.Load(), "期限已到就不送出")
				assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostRootNotReady}, got)
				return
			}
			// 假主機收下腳本後沒有回報任何結果
			assert.NotZero(t, received.Load(), "照常送出")
			assert.Equal(t, []string{model.ExecutorHostItemInterrupted, model.ExecutorHostStepHost, model.ExecutorHostInterrupted}, got)
		})
	}
}

// 晚到的通知不改已結束的項目。
func TestExecutorHostItemReadyNoticeAfterEnd(t *testing.T) {
	e := newItemEnv(t)
	var late func()
	e.host = func(q hostRequest) hostRunResult {
		late = q.ready
		return hostFailure(model.ExecutorHostRootNotReady)
	}
	item := e.run(e.item(model.ExecutorHostActionProvision, nil))
	require.Equal(t, model.ExecutorHostItemFailed, item.Status)
	late()
	assert.Equal(t, item, e.reload(item.ID))
}
