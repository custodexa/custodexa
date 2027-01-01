package asset

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
)

func testHostKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, pem.EncodeToMemory(block)
}

func hostTestSecret() []byte {
	var b [20]byte
	rand.Read(b[:])
	return []byte(hex.EncodeToString(b[:]))
}

// 每筆測試只接一次連線，所有輸入只在記憶體比對。
func hostTestSSH(t *testing.T, handle func(ssh.Channel, string) int) (string, ssh.HostKeyCallback, <-chan struct{}) {
	t.Helper()
	return hostTestExec(t, func(ch ssh.Channel, cmd string, req *ssh.Request) int {
		req.Reply(true, nil)
		return handle(ch, cmd)
	})
}

func hostTestExec(t *testing.T, handle func(ssh.Channel, string, *ssh.Request) int) (string, ssh.HostKeyCallback, <-chan struct{}) {
	t.Helper()
	key, _ := testHostKey(t)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	addr, done := hostTestServer(t, cfg, key, func(_ *ssh.ServerConn, ch ssh.Channel, req *ssh.Request) int {
		var p struct{ Command string }
		if ssh.Unmarshal(req.Payload, &p) != nil {
			t.Error("不是執行指令")
			return -1
		}
		return handle(ch, p.Command, req)
	})
	return addr, ssh.FixedHostKey(key.PublicKey()), done
}

func hostTestServer(t *testing.T, cfg *ssh.ServerConfig, key ssh.Signer, handle func(*ssh.ServerConn, ssh.Channel, *ssh.Request) int) (string, <-chan struct{}) {
	t.Helper()
	cfg.AddHostKey(key)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { ln.Close(); <-done })
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(8 * time.Second))
		server, chans, requests, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		for next := range chans {
			ch, reqs, err := next.Accept()
			if err != nil {
				return
			}
			req := <-reqs
			if req == nil || req.Type != "exec" {
				t.Error("不是執行指令")
				return
			}
			rc := handle(server, ch, req)
			if rc < 0 {
				return
			}
			ch.Close()
		}
	}()
	return ln.Addr().String(), done
}

func TestHostCommandRegistry(t *testing.T) {
	if r := (&hostConnection{}).run(t.Context(), "unlisted", nil, nil, ""); r.reason != model.ExecutorHostParamInvalid {
		t.Fatal("未拒絕未登錄指令")
	}
	want := []hostCommand{
		"sh -c 'sh -c \"echo; echo CXP_ROOT_READY\" || exit 1; while IFS= read -r l; do [ \"$l\" = CXP_BEGIN ] && exec sh -s; done'",
		"env LC_ALL=C sudo -n sh -c 'sh -c \"echo; echo CXP_ROOT_READY\" || exit 1; while IFS= read -r l; do [ \"$l\" = CXP_BEGIN ] && exec sh -s; done'",
		"env LC_ALL=C sudo -k -S -p 'CXP_%U_PASSWORD>' sh -c 'sh -c \"echo; echo CXP_ROOT_READY\" || exit 1; while IFS= read -r l; do [ \"$l\" = CXP_BEGIN ] && exec sh -s; done'",
		"env LC_ALL=C sudo -n -v",
		"env LC_ALL=C sh -c 'echo; echo CXP_SYSTEM_BEGIN; echo \"uid $(id -u 2>/dev/null)\"; echo \"path $(command -v sudo 2>/dev/null)\"; sudo -V 2>/dev/null | { IFS= read -r l; printf \"%s\\n\" \"sudo $l\"; }; { while IFS= read -r l; do case \"$l\" in ID=*|VERSION_ID=*) printf \"%s\\n\" \"os $l\";; esac; done; } 2>/dev/null </etc/os-release; echo \"kernel $(uname -sr 2>/dev/null)\"; echo CXP_SYSTEM_END'",
		"env LC_ALL=C sh -c 'echo; echo CXP_RULES_BEGIN; l=$(sudo -n -l 2>/dev/null); c=$?; echo \"list $c\"; if [ \"$c\" = 0 ]; then sudo -n -l sh >/dev/null 2>&1; echo \"sh $?\"; sudo -n -l su >/dev/null 2>&1; echo \"su $?\"; sudo -n -l su - >/dev/null 2>&1; echo \"su- $?\"; printf \"%s\\n\" \"$l\"; fi; echo CXP_RULES_END'",
	}
	for i, v := range []hostCommand{hostRoot, hostNoPassword, hostPassword, hostValidate, hostProbeSystem, hostProbeRules} {
		if v != want[i] {
			t.Errorf("未登錄的指令 %d", i)
		}
	}
}

func TestHostReadySSH(t *testing.T) {
	for _, tc := range []struct {
		name          string
		command       hostCommand
		reason        string
		sent, unknown bool
	}{
		{"root", hostRoot, "", true, false},
		{"nopass", hostNoPassword, "", true, false},
		{"password", hostPassword, "", true, false},
		{"silent-sudo", hostPassword, "", true, false},
		{"changed-text", hostPassword, "", true, false},
		{"single", hostPassword, model.ExecutorHostEscalationPasswordRejected, false, false},
		{"double", hostPassword, model.ExecutorHostRootNotReady, false, false},
		{"rearm", hostPassword, "", true, false},
		{"signal-linger", hostRoot, model.ExecutorHostInterrupted, true, true},
		{"deadline-end", hostRoot, "", true, false},
		{"exit-linger", hostRoot, model.ExecutorHostRootNotReady, false, false},
		{"linger", hostRoot, "", true, false},
		{"duplicate", hostRoot, model.ExecutorHostOutputMalformed, true, true},
		{"denied", hostPassword, model.ExecutorHostEscalationDenied, false, false},
		{"reject-linger", hostPassword, model.ExecutorHostEscalationPasswordRejected, false, false},
		{"retry", hostPassword, model.ExecutorHostEscalationPasswordRejected, false, false},
		{"slow-retry", hostPassword, model.ExecutorHostEscalationPasswordRejected, false, false},
		{"tty", hostPassword, model.ExecutorHostSudoRequiresTTY, false, false},
		{"other", hostPassword, model.ExecutorHostEscalationUnavailable, false, false},
		{"missing", hostNoPassword, model.ExecutorHostSudoMissing, false, false},
		{"need", hostNoPassword, model.ExecutorHostEscalationNeedsPassword, false, false},
		{"forbidden", hostNoPassword, model.ExecutorHostEscalationDenied, false, false},
		{"unrecognized", hostNoPassword, model.ExecutorHostEscalationUnavailable, false, false},
		{"echo-command", hostPassword, model.ExecutorHostRootNotReady, false, false},
		{"late", hostPassword, model.ExecutorHostRootNotReady, false, false},
		{"late-after-password", hostPassword, model.ExecutorHostRootNotReady, false, false},
		{"disconnect", hostRoot, model.ExecutorHostRootNotReady, false, false},
		{"empty", hostRoot, model.ExecutorHostInterrupted, true, true},
		{"lost", hostRoot, model.ExecutorHostInterrupted, true, true},
		{"partial", hostRoot, model.ExecutorHostInterrupted, true, true},
		{"broken", hostRoot, model.ExecutorHostInterrupted, true, true},
		{"timeout", hostRoot, model.ExecutorHostTimeout, true, true},
		{"limit", hostRoot, model.ExecutorHostOutputLimit, true, true},
		{"home", hostRoot, model.ExecutorHostHostValueInvalid, true, false},
		{"uid", hostRoot, model.ExecutorHostHostValueInvalid, true, false},
		{"banner", hostRoot, model.ExecutorHostAccountExists, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pw := hostTestSecret()
			_, priv := testHostKey(t)
			creds := &AssetCredentials{Username: "login", PrivateKey: material.Adopt(bytes.Clone(priv))}
			defer creds.Destroy()
			if tc.command == hostRoot {
				creds.Username = "root"
			}
			if tc.command != hostNoPassword {
				creds.Password = material.Adopt(bytes.Clone(pw))
			}
			script := executorhost.Script{Text: append(hostTestSecret(), '\n'), ResultPrefix: string(hostTestSecret())}
			calls := 0
			addr, key, done := hostTestSSH(t, func(ch ssh.Channel, cmd string) (rc int) {
				calls++
				want := tc.command
				if calls == 2 {
					want = hostValidate
				}
				if cmd != string(want) || strings.Contains(cmd, string(script.Text)) || strings.Contains(cmd, string(pw)) || strings.Contains(cmd, string(priv)) {
					t.Error("指令不符或含參數")
				}
				input := bufio.NewReader(ch)
				defer func() {
					if rc >= 0 {
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(rc)}))
						ch.CloseWrite()
					}
					ch.Close()
					rest, _ := io.ReadAll(input)
					if len(rest) != 0 {
						t.Error("收到未授權的輸入")
					}
				}()
				if calls == 2 {
					fmt.Fprint(ch.Stderr(), map[string]string{"need": "sudo: a password is required", "forbidden": "Sorry, user login may not run sudo on fixture.", "unrecognized": "其他文字"}[tc.name])
					return 1
				}
				if tc.name == "password" || tc.name == "silent-sudo" {
					fmt.Fprintln(ch, cmd)
					fmt.Fprintln(ch.Stderr(), cmd)
					time.Sleep(30 * time.Millisecond)
				}
				switch tc.name {
				case "exit-linger":
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
					time.Sleep(6 * time.Second)
					return -1
				case "double":
					fmt.Fprint(ch.Stderr(), hostPrompt+hostPrompt)
					return 1
				case "need", "forbidden", "unrecognized":
					return 1
				case "missing":
					return 127
				case "tty":
					fmt.Fprint(ch.Stderr(), "sudo: sorry, you must have a tty to run sudo")
					return 1
				case "other":
					fmt.Fprint(ch.Stderr(), "其他文字")
					return 1
				case "echo-command":
					fmt.Fprintln(ch, cmd)
					fmt.Fprintln(ch, hostReady+" ")
					time.Sleep(50 * time.Millisecond)
					return 0
				case "disconnect":
					ch.CloseWrite()
					ch.Close()
					return -1
				case "late":
					time.Sleep(250 * time.Millisecond)
					fmt.Fprint(ch.Stderr(), hostPrompt)
					fmt.Fprintln(ch, hostReady)
					// 通道保持開著，直到平台關閉連線；期間收到任何位元組都算送出。
					if late, _ := io.ReadAll(input); len(late) > 0 {
						t.Error("期限過後仍送出輸入")
					}
					return -1
				case "reject-linger", "rearm", "single", "password", "retry", "slow-retry", "denied", "changed-text", "late-after-password":
					if tc.name == "changed-text" {
						fmt.Fprint(ch.Stderr(), "其他文字")
					}
					if tc.name == "rearm" {
						time.Sleep(300 * time.Millisecond)
					}
					fmt.Fprint(ch.Stderr(), hostPrompt[:4])
					fmt.Fprint(ch.Stderr(), hostPrompt[4:])
					line, err := input.ReadBytes('\n')
					if err != nil || !bytes.Equal(line, append(bytes.Clone(pw), '\n')) {
						t.Error("未收到唯一密碼列")
						return 1
					}
					switch tc.name {
					case "single":
						fmt.Fprint(ch.Stderr(), "1 incorrect password attempt")
						return 1
					case "rearm":
						time.Sleep(300 * time.Millisecond)
					case "denied":
						fmt.Fprint(ch.Stderr(), "其他文字")
						return 1
					case "late-after-password":
						time.Sleep(250 * time.Millisecond)
						fmt.Fprintln(ch, hostReady)
						time.Sleep(300 * time.Millisecond)
						return 1
					case "slow-retry":
						time.Sleep(2 * time.Second)
						fallthrough
					case "retry", "reject-linger":
						fmt.Fprint(ch.Stderr(), hostPrompt)
						time.Sleep(20 * time.Millisecond)
						fmt.Fprintln(ch, hostReady)
						started := time.Now()
						rest, err := io.ReadAll(input)
						if len(rest) > 0 || err != nil || time.Since(started) > time.Second {
							t.Error("拒絕後沒有立即結束輸入或送出多餘資料")
						}
						if tc.name == "reject-linger" {
							time.Sleep(6 * time.Second)
						}
						return 1
					}
				}
				fmt.Fprint(ch, "banner\n"+hostReady[:3])
				fmt.Fprintln(ch, hostReady[3:])
				data, _ := io.ReadAll(input)
				if !bytes.Equal(data, append([]byte("CXP_BEGIN\n"), script.Text...)) || bytes.Contains(data, priv) {
					t.Error("腳本位元組不符或含私鑰")
				}
				switch tc.name {
				case "signal-linger":
					ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
						Signal            string
						Core              bool
						Message, Language string
					}{"TERM", false, "", ""}))
					time.Sleep(6 * time.Second)
					return -1
				case "empty":
					return 0
				case "lost":
					fmt.Fprintln(ch, executorhost.HeadLostLine)
					return 1
				case "timeout":
					time.Sleep(800 * time.Millisecond)
					return 1
				case "broken":
					return -1
				case "limit":
					ch.Stderr().Write(bytes.Repeat([]byte("x"), hostOutputLimit/2))
					ch.Write(bytes.Repeat([]byte("x"), hostOutputLimit/2))
					return 0
				}
				emit := func(v string) { fmt.Fprintln(ch, script.ResultPrefix+" "+v) }
				fmt.Fprint(ch, "banner without newline\n")
				emit("start")
				if tc.name == "banner" {
					emit("end fail check account " + model.ExecutorHostAccountExists)
					return 1
				}
				if tc.name == "partial" {
					return 0
				}
				fmt.Fprint(ch.Stderr(), string(pw))
				if tc.command != hostNoPassword {
					emit("diag before " + string(pw) + " after")
				}
				emit("diag safe")
				emit("phase write")
				emit("value origin created")
				uid, home := "123", "/home/demo"
				if tc.name == "home" {
					home += "$invalid"
				}
				if tc.name == "uid" {
					uid = "4294967295"
				}
				emit("value uid " + uid)
				emit("value home " + home)
				emit("end ok")
				if tc.name == "deadline-end" {
					time.Sleep(800 * time.Millisecond)
				}
				if tc.name == "duplicate" {
					emit("end ok")
				}
				if tc.name == "linger" {
					time.Sleep(6 * time.Second)
				}
				return 0
			})
			timeout, limit := hostReadyTimeout, 5*time.Second
			if tc.name == "rearm" {
				timeout = 500 * time.Millisecond
			}
			if strings.HasSuffix(tc.name, "linger") {
				limit = 7 * time.Second
			}
			if strings.HasPrefix(tc.name, "late") {
				timeout, limit = 100*time.Millisecond, time.Second
			}
			if tc.name == "timeout" || tc.name == "deadline-end" {
				limit = 500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			started := time.Now()
			r := runHostSSH(ctx, addr, creds, key, script, true, timeout)
			if strings.HasSuffix(tc.name, "linger") && time.Since(started) > 5500*time.Millisecond {
				t.Error("超過收尾期限")
			}
			<-done
			if r.Reason != tc.reason || r.ScriptSent != tc.sent || r.Unknown != tc.unknown {
				t.Errorf("原因 %s 送出 %t 未知 %t", r.Reason, r.ScriptSent, r.Unknown)
			}
			if tc.reason == "" && (!r.EndReceived || r.Diagnostic != "safe" || r.Home != "/home/demo" || r.UID == nil || *r.UID != 123) {
				t.Error("回報值或診斷過濾錯誤")
			}
			if tc.name == "duplicate" && r.Home != "/home/demo" {
				t.Error("未保留合法家目錄")
			}
			if tc.name == "home" && (r.UID == nil || *r.UID != 123 || r.Diagnostic != "safe" || r.Origin != "created") {
				t.Error("錯誤的家目錄影響其他回報值")
			}
			if tc.name == "uid" {
				if r.UID != nil || r.Home != "/home/demo" || r.Diagnostic != "safe" || r.Origin != "created" {
					t.Error("錯誤的 uid 影響其他回報值")
				}
			} else if tc.reason != "" && tc.name != "duplicate" && r.Home != "" {
				t.Error("回傳失敗項目的家目錄")
			}
			if tc.name == "lost" && strings.Join(r.Flags, ",") != model.ExecutorHostFlagScriptHeadLost {
				t.Error("缺少開頭遺失旗標")
			}
			if calls == 0 || calls > 2 {
				t.Error("不符預期的連線步驟")
			}
		})
	}
}

func TestHostInvalidPasswordNoDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, v := range []byte{'\n', '\r', 0} {
		c := &AssetCredentials{Username: "login", Password: material.Adopt(append(hostTestSecret(), v))}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		r := runHostSSH(ctx, ln.Addr().String(), c, nil, executorhost.Script{}, true, hostReadyTimeout)
		cancel()
		c.Destroy()
		if r.Reason != model.ExecutorHostLoginSecretInvalid {
			t.Error("未拒絕密碼")
		}
	}
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond))
	if conn, err := ln.Accept(); err == nil {
		conn.Close()
		t.Error("不應撥號")
	}
}

func TestHostDialReasons(t *testing.T) {
	for err, want := range map[error]string{ErrHostKeyChanged: model.ExecutorHostHostKeyMismatch, ErrHostKeyCheckFailed: model.ExecutorHostHostKeyCheckFailed, errors.New("unable to authenticate"): model.ExecutorHostLoginFailed, io.EOF: model.ExecutorHostConnectionFailed} {
		if hostDialReason(t.Context(), err) != want {
			t.Error(want)
		}
	}
}

type closedHostInput struct{}

func (closedHostInput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (closedHostInput) Close() error              { return nil }
func TestHostZeroWrite(t *testing.T) {
	s := hostSession{ctx: t.Context(), cmd: hostRoot, timer: time.NewTimer(time.Minute), deadline: time.Now().Add(time.Minute), in: closedHostInput{}}
	s.receive([]byte(hostReady+"\n"), []byte("test"))
	if s.sent || s.reason != model.ExecutorHostRootNotReady {
		t.Error("寫入零位元組時未判為未就緒")
	}
}

func TestHostRequestDrain(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		// total 是連線的總期限，limit 是測試願意等的上限。limit 多留數秒給忙碌的機器；
		// 不靠總期限收尾的情形，limit 要小於 total，才分得出是不是等到總期限才回傳。
		total, limit time.Duration
	}{
		// 準備階段 0.4 秒收尾。
		{"before-exec", model.ExecutorHostRootNotReady, 10 * time.Second, 3 * time.Second},
		// 總期限 1 秒收尾。
		{"blocked-write", model.ExecutorHostTimeout, time.Second, 4 * time.Second},
		// 寫入停住時收到結束碼，同樣五秒收尾，不必等到總期限。limit 還要小於假主機的 8 秒連線期限，
		// 否則沒有收尾也會因對端斷線而回傳。
		{"blocked-exit", model.ExecutorHostInterrupted, 15 * time.Second, 7 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.name == "before-exec"
			// 包含用戶端、假主機與 SSH 程式庫的讀寫迴圈。
			baseline := runtime.NumGoroutine()
			_, priv := testHostKey(t)
			creds := &AssetCredentials{Username: "root", PrivateKey: material.Adopt(priv)}
			release := make(chan struct{})
			addr, key, done := hostTestExec(t, func(ch ssh.Channel, _ string, req *ssh.Request) int {
				if !before {
					req.Reply(true, nil)
					fmt.Fprintln(ch, hostReady)
					// 不讀取輸入，超出通道視窗的寫入會停住。
					time.Sleep(150 * time.Millisecond)
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
				}
				kind, body := "extra", []byte(nil)
				if tc.name == "blocked-exit" {
					kind, body = "exit-status", make([]byte, 4)
				}
				for range 40 {
					if _, err := ch.SendRequest(kind, false, body); err != nil {
						t.Error("請求未送完")
						return -1
					}
				}
				<-release
				return -1
			})
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			script := executorhost.Script{Text: make([]byte, 4<<20), ResultPrefix: "p"}
			ctx, cancel := context.WithTimeout(t.Context(), tc.total)
			defer cancel()
			result := make(chan hostRunResult, 1)
			go func() {
				defer creds.Destroy()
				result <- runHostSSH(ctx, addr, creds, key, script, true, 400*time.Millisecond)
			}()
			select {
			case r := <-result:
				if r.Reason != tc.reason || r.ScriptSent == before || r.Unknown == before {
					t.Errorf("回傳原因 %s，送出 %t", r.Reason, r.ScriptSent)
				}
			case <-time.After(tc.limit):
				t.Fatal("通道請求阻塞，期限後仍未回傳")
			}
			close(release)
			<-done
			hostTestSettled(t, baseline)
		})
	}
}

// 程式庫在關閉連線後仍不放行的情形：開通道沒有回應，或寫入停在程式庫內。
type stuckHostConn struct {
	ssh.Conn
	stuck   chan struct{}
	channel ssh.Channel
	alive   error
	opened  bool
}

func (*stuckHostConn) Close() error { return nil }
func (c *stuckHostConn) SendRequest(string, bool, []byte) (bool, []byte, error) {
	return false, nil, c.alive
}
func (c *stuckHostConn) OpenChannel(string, []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	c.opened = true
	if c.channel == nil {
		<-c.stuck
		return nil, nil, io.EOF
	}
	return c.channel, nil, nil
}

type stuckHostChannel struct {
	ssh.Channel
	stuck chan struct{}
	ready io.Reader
}

func (c *stuckHostChannel) SendRequest(string, bool, []byte) (bool, error) { return true, nil }
func (c *stuckHostChannel) Stderr() io.ReadWriter                          { return &bytes.Buffer{} }
func (c *stuckHostChannel) Read(p []byte) (int, error)                     { return c.ready.Read(p) }
func (c *stuckHostChannel) Write([]byte) (int, error)                      { <-c.stuck; return 0, io.EOF }
func (c *stuckHostChannel) CloseWrite() error                              { return nil }
func (c *stuckHostChannel) Close() error                                   { return nil }

func hostTestConn(ctx context.Context, conn ssh.Conn, timeout time.Duration) *hostConnection {
	ctx, cancel := context.WithCancel(ctx)
	return &hostConnection{client: &ssh.Client{Conn: conn}, socket: new(hostSocket), ctx: ctx, close: cancel, readyTimeout: timeout}
}

func TestHostRunAbandoned(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		sent         bool
	}{
		{"open", model.ExecutorHostRootNotReady, false},
		{"write", model.ExecutorHostTimeout, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stuck := make(chan struct{})
			defer close(stuck)
			conn := &stuckHostConn{stuck: stuck}
			if tc.sent {
				conn.channel = &stuckHostChannel{stuck: stuck, ready: strings.NewReader(hostReady + "\n")}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			result := make(chan *hostSession, 1)
			go func() {
				result <- hostTestConn(ctx, conn, time.Minute).run(ctx, hostRoot, nil, []byte("test"), "p")
			}()
			select {
			case r := <-result:
				if r.reason != tc.reason || r.sent != tc.sent {
					t.Errorf("原因 %s，送出 %t", r.reason, r.sent)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("連線已關閉仍未回傳")
			}
		})
	}
}

func TestHostValidateDisconnected(t *testing.T) {
	conn := &stuckHostConn{alive: io.EOF, stuck: make(chan struct{})}
	defer close(conn.stuck)
	c := hostTestConn(t.Context(), conn, 100*time.Millisecond)
	if r := c.run(t.Context(), hostValidate, nil, nil, ""); r.reason != model.ExecutorHostRootNotReady || conn.opened {
		t.Error("連線已中斷仍開通道")
	}
}

type hostTestSigner struct {
	ssh.Signer
	signed atomic.Int64
}

func (s *hostTestSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	s.signed.Add(1)
	return s.Signer.Sign(r, data)
}

func TestHostSocketLimit(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	go func() { far.Write([]byte("ab")); far.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &hostSocket{close: cancel}
	s.received.Store(hostReceiveLimit - 1)
	conn, one := s.wrap(near), make([]byte, 1)
	if n, err := conn.Read(one); n != 1 || err != nil || s.over() || ctx.Err() != nil {
		t.Error("剛好到上限就中斷")
	}
	// 必須主動關閉：寫入可能正停在底層連線，讀取出錯叫不醒它。
	if n, err := conn.Read(one); n != 0 || !errors.Is(err, errHostReceiveLimit) || !s.over() || ctx.Err() == nil {
		t.Error("超過上限沒有關閉連線")
	}
}

// 主機灌資料的各種途徑。伺服器只提供 chacha20，是程式庫主動重新交換金鑰門檻最低的一類；
// 每交換一次金鑰，主機金鑰就簽一次，超量前後都只能有開頭那一次。
func TestHostReceiveLimit(t *testing.T) {
	const values = "p start\np phase write\np value origin created\np value uid 123\np value home /home/demo\n"
	for _, tc := range []struct {
		name, reason       string
		sent, unknown, end bool
		// output 在腳本送出之後、灌資料之前送達；phase、step、home 是它應留下的結果。
		output, phase, step, home string
	}{
		{name: "banner", reason: model.ExecutorHostOutputLimit},
		{name: "global", reason: model.ExecutorHostOutputLimit},
		{name: "open", reason: model.ExecutorHostOutputLimit},
		{name: "request", reason: model.ExecutorHostOutputLimit},
		{name: "after-script", reason: model.ExecutorHostOutputLimit, sent: true, unknown: true},
		{name: "after-values", reason: model.ExecutorHostOutputLimit, sent: true, unknown: true, output: values, phase: "write", home: "/home/demo"},
		// 收到結束列之後才超量，已得到的結果不變。
		{name: "after-end", sent: true, end: true, output: values + "p end ok\n", phase: "write", home: "/home/demo"},
		{name: "after-check-fail", reason: model.ExecutorHostAccountExists, sent: true, end: true,
			output: "p start\np end fail check account " + model.ExecutorHostAccountExists + "\n", phase: "check", step: "account"},
		{name: "after-write-fail", reason: model.ExecutorHostKeyWriteFailed, sent: true, end: true,
			output: values + "p end fail write key " + model.ExecutorHostKeyWriteFailed + "\n", phase: "write", step: "key", home: "/home/demo"},
		{name: "after-second-end", reason: model.ExecutorHostOutputMalformed, sent: true, unknown: true, end: true,
			output: values + "p end ok\np end ok\n", phase: "write", home: "/home/demo"},
		{name: "after-bad-value", reason: model.ExecutorHostHostValueInvalid, sent: true, end: true,
			output: strings.Replace(values, "/home/demo", "relative", 1) + "p end ok\n", phase: "write"},
		{name: "below", sent: true, end: true, output: values + "p end ok\n", phase: "write", home: "/home/demo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseline := runtime.NumGoroutine()
			host, _ := testHostKey(t)
			key := &hostTestSigner{Signer: host}
			_, priv := testHostKey(t)
			data := make([]byte, 32<<10)
			var closed atomic.Bool
			flood := func(send func() error) {
				// 沒有被平台擋下時也會停，不會無止盡送。
				for range 8 * hostReceiveLimit / len(data) {
					if send() != nil {
						closed.Store(true)
						return
					}
				}
			}
			cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
			cfg.Ciphers = []string{ssh.CipherChaCha20Poly1305}
			if tc.name == "banner" {
				cfg.PreAuthConnCallback = func(c ssh.ServerPreAuthConn) {
					flood(func() error { return c.SendAuthBanner(string(data)) })
				}
			}
			addr, done := hostTestServer(t, cfg, key, func(server *ssh.ServerConn, ch ssh.Channel, req *ssh.Request) int {
				global := func() error { _, _, err := server.SendRequest("extra", false, data); return err }
				req.Reply(true, nil)
				switch tc.name {
				case "global":
					flood(global)
					return -1
				case "open":
					flood(func() error {
						_, _, err := server.OpenChannel("extra", data)
						if refused := (*ssh.OpenChannelError)(nil); errors.As(err, &refused) {
							return nil
						}
						return err
					})
					return -1
				case "request":
					flood(func() error { _, err := ch.SendRequest("extra", false, data); return err })
					return -1
				case "below":
					for range (4 << 20) / len(data) {
						if global() != nil {
							t.Error("上限之下連線中斷")
						}
					}
				}
				fmt.Fprintln(ch, hostReady)
				io.Copy(io.Discard, ch)
				io.WriteString(ch, tc.output)
				if tc.name != "below" {
					flood(global)
					return -1
				}
				return 0
			})
			ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
			defer cancel()
			creds := &AssetCredentials{Username: "root", PrivateKey: material.Adopt(priv)}
			started := time.Now()
			r := runHostSSH(ctx, addr, creds, ssh.FixedHostKey(host.PublicKey()), executorhost.Script{Text: []byte("test"), ResultPrefix: "p"}, true, hostReadyTimeout)
			// 結束列之後有 5 秒收尾，超量要在那之前就結束。
			if d := time.Since(started); tc.name != "below" && d > 4*time.Second {
				t.Errorf("超量後 %s 才回傳", d)
			}
			<-done
			if r.Reason != tc.reason || r.ScriptSent != tc.sent || r.Unknown != tc.unknown || r.EndReceived != tc.end {
				t.Errorf("原因 %s，送出 %t，未知 %t，結束 %t", r.Reason, r.ScriptSent, r.Unknown, r.EndReceived)
			}
			if r.Phase != tc.phase || r.Step != tc.step {
				t.Errorf("階段 %q，步驟 %q", r.Phase, r.Step)
			}
			if reported := strings.Contains(tc.output, "value uid 123"); reported != (r.UID != nil && *r.UID == 123) || r.Home != tc.home {
				t.Error("主機已回報的值沒有保留")
			}
			if closed.Load() != (tc.name != "below") {
				t.Error("超量後連線沒有關閉")
			}
			if n := key.signed.Load(); n != 1 {
				t.Errorf("交換金鑰 %d 次", n)
			}
			hostTestSettled(t, baseline)
		})
	}
}

func hostTestSettled(t *testing.T, baseline int) {
	t.Helper()
	until := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > baseline && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine() - baseline; n > 0 {
		t.Errorf("殘留 %d 條 goroutine", n)
	}
}

func TestHostInputAfterExit(t *testing.T) {
	// 結束通知本身就要阻止送出，不依賴計時器是否已停止。
	for _, prompt := range []bool{true, false} {
		var input bytes.Buffer
		s := hostSession{ctx: t.Context(), cmd: hostPassword, ended: true, timer: time.NewTimer(time.Minute), deadline: time.Now().Add(time.Minute), in: hostTestInput{&input}}
		if prompt {
			s.stderr(hostTestSecret())([]byte(hostPrompt))
		} else {
			s.receive([]byte(hostReady+"\n"), []byte("test"))
		}
		s.timer.Stop()
		if input.Len() != 0 {
			t.Errorf("結束後仍送出輸入，提示 %t", prompt)
		}
	}
}

type hostTestInput struct{ *bytes.Buffer }

func (hostTestInput) Close() error { return nil }
