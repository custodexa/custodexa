package asset

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
)

const (
	probeSystemText = "banner\n" + hostProbeSystemBegin + "\nuid 1000\npath /usr/bin/sudo\nsudo Sudo version 1.9.13p3\nos ID=debian\nos VERSION_ID=\"12\"\nkernel Linux 6.1.0-18-amd64\n" + hostProbeSystemEnd + "\n"
	probeRulesList  = "Matching Defaults entries for login on fixture:\n    env_reset, mail_badpass\n\nUser login may run the following commands on fixture:\n    (root) NOPASSWD: /usr/bin/su\n"
)

func probeRules(sh, su, suLogin int, list string) sudoReply {
	return sudoReply{fmt.Sprintf("%s\nlist 0\nsh %d\nsu %d\nsu- %d\n%s%s\n", hostProbeRulesBegin, sh, su, suLogin, list, hostProbeRulesEnd), 0}
}

// probingHost 拒絕提權之後還會被查詢的主機。查詢的回應在標準輸出；exit 小於 0 表示斷線。
type probingHost struct {
	refusingHost
	system, rules sudoReply
	// during 收到查詢指令時呼叫
	during func(hostCommand)
}

func (h probingHost) serve(t *testing.T, ch ssh.Channel, cmd string, password []byte, commands *[]hostCommand) int {
	reply := h.system
	switch hostCommand(cmd) {
	case hostProbeRules:
		reply = h.rules
	case hostProbeSystem:
	default:
		return h.refusingHost.serve(t, ch, cmd, password, commands)
	}
	*commands = append(*commands, hostCommand(cmd))
	if h.during != nil {
		h.during(hostCommand(cmd))
	}
	if got, _ := io.ReadAll(ch); len(got) > 0 {
		t.Error("查詢指令收到輸入")
	}
	fmt.Fprint(ch, reply.text)
	if reply.exit >= 0 {
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(reply.exit)}))
	}
	return reply.exit
}

// dialProbing 以真的執行器連假主機；settle 為 nil 時一律放行查詢。
func dialProbing(t *testing.T, h probingHost, secret string, ctx context.Context, settle func(hostRunResult) (bool, string), names hostNames) (hostRunResult, []hostCommand) {
	t.Helper()
	_, priv := testHostKey(t)
	pw := hostTestSecret()
	creds := &AssetCredentials{Username: "login", PrivateKey: material.Adopt(priv)}
	if secret == model.ExecutorHostSecretPassword {
		creds.Password = material.Adopt(bytes.Clone(pw))
	}
	defer creds.Destroy()
	var commands []hostCommand
	addr, key, done := hostTestSSH(t, func(ch ssh.Channel, cmd string) int { return h.serve(t, ch, cmd, pw, &commands) })
	if settle == nil {
		settle = func(hostRunResult) (bool, string) { return true, "" }
	}
	r := runHostSSH(ctx, addr, creds, key, executorhost.Script{Text: []byte("test\n"), ResultPrefix: "p"}, true,
		hostReadyTimeout, hostHooks{settle: settle, names: names})
	<-done
	return r, commands
}

// 哪一種失敗查哪一組、得到什麼細分。每一列都是假主機實際收到的完整指令。
func TestHostProbeTriggers(t *testing.T) {
	const key, password = model.ExecutorHostSecretKey, model.ExecutorHostSecretPassword
	ok, silent := sudoReply{"", 0}, sudoReply{"", 1}
	needs, notAllowed := sudoReply{sudoNeedsPassword, 1}, sudoReply{sudoNotAllowed, 1}
	noexec, tty := sudoReply{"sh: 1: sh: Permission denied\n", 126}, sudoReply{sudoNeedsTTY, 1}
	missing := sudoReply{"sh: 1: sudo: not found\n", 127}
	refused := sudoReply{"This account is currently not available.\n", 1}
	system := sudoReply{probeSystemText, 0}
	noexecList := strings.Replace(probeRulesList, "NOPASSWD:", "NOPASSWD: NOEXEC:", 1)
	keyFirst := []hostCommand{hostNoPassword, hostValidate}
	both, one := append(keyFirst[:2:2], hostProbeSystem, hostProbeRules), append(keyFirst[:2:2], hostProbeSystem)
	done, skipped := model.ExecutorHostProbeDone, model.ExecutorHostProbeSkipped
	for _, tc := range []struct {
		name, secret         string
		host                 probingHost
		reason, message      string
		probe, skip, cause   string
		commands             []hostCommand
		sh, su, noexecInRule string
	}{
		{"只允許 su", key, probingHost{refusingHost{noPassword: needs, validate: ok}, system, probeRules(1, 0, 0, probeRulesList), nil},
			model.ExecutorHostEscalationDenied, "password_required", done, "", "su_only", both, "no", "yes", "no"},
		{"規則寫成 su 加參數", key, probingHost{refusingHost{noPassword: needs, validate: ok}, system, probeRules(1, 1, 0, probeRulesList), nil},
			model.ExecutorHostEscalationDenied, "password_required", done, "", "su_only", both, "no", "yes", "no"},
		{"只允許特定指令", key, probingHost{refusingHost{noPassword: needs, validate: ok}, system, probeRules(1, 1, 1, probeRulesList), nil},
			model.ExecutorHostEscalationDenied, "password_required", done, "", "shell_denied", both, "no", "no", "no"},
		{"允許全部但排除 sh，su 可用", key, probingHost{refusingHost{noPassword: notAllowed, validate: ok}, system, probeRules(1, 0, 0, probeRulesList), nil},
			model.ExecutorHostEscalationDenied, "not_allowed", done, "", "shell_denied", both, "no", "yes", "no"},
		{"noexec", key, probingHost{refusingHost{noPassword: noexec, validate: ok}, system, probeRules(0, 0, 0, noexecList), nil},
			model.ExecutorHostEscalationUnavailable, "permission_denied", done, "", "noexec", both, "yes", "yes", "yes"},
		{"規則有 noexec 而訊息不是權限不足", key, probingHost{refusingHost{noPassword: sudoReply{"odd\n", 1}, validate: ok}, system, probeRules(0, 0, 0, noexecList), nil},
			model.ExecutorHostEscalationUnavailable, "other", done, "", "", both, "yes", "yes", "yes"},
		{"sh 其實允許", key, probingHost{refusingHost{noPassword: needs, validate: ok}, system, probeRules(0, 1, 1, probeRulesList), nil},
			model.ExecutorHostEscalationDenied, "password_required", done, "", "", both, "yes", "no", "no"},
		{"規則列不出來", key, probingHost{refusingHost{noPassword: needs, validate: ok}, system, sudoReply{hostProbeRulesBegin + "\nlist 1\n" + hostProbeRulesEnd + "\n", 0}, nil},
			model.ExecutorHostEscalationDenied, "password_required", done, "", "", both, "unknown", "unknown", "unknown"},
		{"殼層拒絕非互動", key, probingHost{refusingHost{noPassword: silent, validate: silent}, refused, sudoReply{}, nil},
			model.ExecutorHostEscalationUnavailable, "none", done, "", "noninteractive", one, "", "", ""},
		{"驗證沒有通過", key, probingHost{refusingHost{noPassword: sudoReply{"odd\n", 1}, validate: silent}, system, sudoReply{}, nil},
			model.ExecutorHostEscalationUnavailable, "other", done, "", "", one, "", "", ""},
		{"沒有 sudo", key, probingHost{refusingHost{noPassword: missing}, system, sudoReply{}, nil},
			model.ExecutorHostSudoMissing, "not_found", done, "", "", []hostCommand{hostNoPassword, hostProbeSystem}, "", "", ""},
		{"要求終端機", key, probingHost{refusingHost{noPassword: tty, validate: tty}, system, sudoReply{}, nil},
			model.ExecutorHostSudoRequiresTTY, "tty_required", done, "", "", one, "", "", ""},
		{"要求終端機，有密碼", password, probingHost{refusingHost{password: tty}, system, sudoReply{}, nil},
			model.ExecutorHostSudoRequiresTTY, "tty_required", done, "", "", []hostCommand{hostPassword, hostProbeSystem}, "", "", ""},
		{"有密碼、沒有提示就不允許", password, probingHost{refusingHost{password: notAllowed}, system, sudoReply{}, nil},
			model.ExecutorHostEscalationDenied, "not_allowed", done, "", "shell_denied", []hostCommand{hostPassword, hostProbeSystem}, "", "", ""},
		{"需要密碼", key, probingHost{refusingHost{noPassword: needs, validate: needs}, sudoReply{}, sudoReply{}, nil},
			model.ExecutorHostEscalationNeedsPassword, "password_required", skipped, "not_needed", "", keyFirst, "", "", ""},
		{"沒有 sudo 權限", key, probingHost{refusingHost{noPassword: needs, validate: sudoReply{sudoNoRights, 1}}, sudoReply{}, sudoReply{}, nil},
			model.ExecutorHostEscalationDenied, "password_required", skipped, "not_needed", "", keyFirst, "", "", ""},
		{"送出密碼後才不允許", password, probingHost{refusingHost{password: notAllowed, prompts: true}, sudoReply{}, sudoReply{}, nil},
			model.ExecutorHostEscalationDenied, "not_allowed", skipped, "not_needed", "shell_denied", []hostCommand{hostPassword}, "", "", ""},
		{"密碼被拒", password, probingHost{refusingHost{password: sudoReply{"sudo: 1 incorrect password attempt\n", 1}, prompts: true}, sudoReply{}, sudoReply{}, nil},
			model.ExecutorHostEscalationPasswordRejected, "password_required", skipped, "not_needed", "", []hostCommand{hostPassword}, "", "", ""},
		{"指令回 0 卻沒有就緒", key, probingHost{refusingHost{noPassword: ok}, sudoReply{}, sudoReply{}, nil},
			model.ExecutorHostRootNotReady, "none", skipped, "unreliable", "", []hostCommand{hostNoPassword}, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var settled *hostRunResult
			r, commands := dialProbing(t, tc.host, tc.secret, t.Context(), func(r hostRunResult) (bool, string) {
				assert.Equal(t, model.ExecutorHostProbeIncomplete, r.Debug.Probe, "查詢之前保存的是還沒做完")
				settled = &hostRunResult{Reason: r.Reason, Cause: r.Cause}
				return true, ""
			}, hostNames{})
			assert.Equal(t, tc.commands, commands)
			require.NotNil(t, r.Debug)
			assert.Equal(t, []string{tc.reason, tc.reason, tc.cause}, []string{r.Reason, r.Debug.Reason, r.Cause})
			assert.False(t, r.ScriptSent || r.Unknown || r.Debug.ScriptSent || r.Debug.RootReady)
			assert.Equal(t, []string{tc.probe, tc.skip, tc.message}, []string{r.Debug.Probe, r.Debug.ProbeSkipped, r.Debug.SudoMessage})
			assert.Equal(t, []string{"sudo", tc.secret, "connect"}, []string{r.Debug.RootVia, r.Debug.Secret, r.Debug.StoppedAt})
			if tc.probe == skipped {
				assert.Nil(t, settled, "不查就不必先保存")
				assert.Nil(t, r.Debug.Elapsed.Probe)
				assert.Nil(t, r.Debug.System)
			} else {
				require.NotNil(t, settled)
				assert.Equal(t, tc.reason, settled.Reason)
				if tc.cause == "shell_denied" && tc.message == "not_allowed" {
					assert.Equal(t, tc.cause, settled.Cause, "只靠訊息就能判斷的在查詢前就定")
				} else {
					assert.Empty(t, settled.Cause)
				}
				assert.NotNil(t, r.Debug.Elapsed.Probe)
			}
			if tc.sh == "" {
				assert.Nil(t, r.Debug.Rules)
			} else {
				assert.Equal(t, &model.ExecutorHostDebugSudoers{Sh: tc.sh, Su: tc.su, Noexec: tc.noexecInRule}, r.Debug.Rules)
			}
			if tc.cause == "noninteractive" {
				assert.Nil(t, r.Debug.System)
			} else if tc.probe == done {
				assert.Equal(t, &model.ExecutorHostDebugSystem{LoginUIDIsRoot: "no", SudoPath: "standard", SudoVersion: "1.9.13p3", OS: "debian 12", Kernel: "Linux 6.1.0-18-amd64"}, r.Debug.System)
			}
		})
	}
}

// 沒有 settle 就是修改前的行為：不多送指令，也沒有偵錯資訊。
func TestHostProbeWithoutSettle(t *testing.T) {
	h := refusingHost{noPassword: sudoReply{sudoNeedsPassword, 1}, validate: sudoReply{"", 0}}
	_, priv := testHostKey(t)
	creds := &AssetCredentials{Username: "login", PrivateKey: material.Adopt(priv)}
	defer creds.Destroy()
	var commands []hostCommand
	addr, key, done := hostTestSSH(t, func(ch ssh.Channel, cmd string) int { return h.serve(t, ch, cmd, nil, &commands) })
	r := runHostSSH(t.Context(), addr, creds, key, executorhost.Script{Text: []byte("test\n"), ResultPrefix: "p"}, true, hostReadyTimeout)
	<-done
	assert.Equal(t, []hostCommand{hostNoPassword, hostValidate}, commands)
	assert.Equal(t, model.ExecutorHostEscalationDenied, r.Reason)
	assert.Nil(t, r.Debug)
	assert.Empty(t, r.Cause)
}

// 查詢出任何狀況，原因與「沒有送出腳本」都不變；細分只留查詢前就能判斷的。
func TestHostProbeInterrupted(t *testing.T) {
	needs := refusingHost{noPassword: sudoReply{sudoNeedsPassword, 1}, validate: sudoReply{"", 0}}
	system, rules := sudoReply{probeSystemText, 0}, probeRules(1, 0, 0, probeRulesList)
	check := func(t *testing.T, r hostRunResult, cause string) {
		assert.Equal(t, []string{model.ExecutorHostEscalationDenied, cause}, []string{r.Reason, r.Cause})
		assert.False(t, r.ScriptSent || r.Unknown)
		require.NotNil(t, r.Debug)
		assert.Equal(t, model.ExecutorHostProbeIncomplete, r.Debug.Probe)
		assert.Empty(t, r.Debug.ProbeSkipped)
		assert.Equal(t, "password_required", r.Debug.SudoMessage)
	}
	for name, tc := range map[string]struct {
		host   probingHost
		system bool
	}{
		"第一組斷線":     {probingHost{needs, sudoReply{"", -1}, rules, nil}, false},
		"第二組斷線":     {probingHost{needs, system, sudoReply{hostProbeRulesBegin + "\nlist 0\nsh 1\n", -1}, nil}, true},
		"第一組少了結束標記": {probingHost{needs, sudoReply{hostProbeSystemBegin + "\nuid 1000\n", 0}, rules, nil}, true},
		"第二組沒有標記":   {probingHost{needs, system, sudoReply{"", 0}, nil}, true},
		"輸出超量":      {probingHost{needs, sudoReply{strings.Repeat("x", hostProbeLimit+1), 0}, rules, nil}, false},
		"兩組合計超量":    {probingHost{needs, sudoReply{strings.Repeat("x\n", hostProbeLimit/4) + probeSystemText, 0}, probeRules(1, 0, 0, strings.Repeat("y", hostProbeLimit/2)), nil}, true},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := dialProbing(t, tc.host, model.ExecutorHostSecretKey, t.Context(), nil, hostNames{})
			check(t, r, "")
			assert.Equal(t, tc.system, r.Debug.System != nil)
		})
	}
	t.Run("保存不了就不查", func(t *testing.T) {
		r, commands := dialProbing(t, probingHost{refusingHost: needs}, model.ExecutorHostSecretKey, t.Context(), func(hostRunResult) (bool, string) { return false, "" }, hostNames{})
		check(t, r, "")
		assert.Equal(t, []hostCommand{hostNoPassword, hostValidate}, commands)
	})
	t.Run("保存時 panic", func(t *testing.T) {
		r, commands := dialProbing(t, probingHost{refusingHost: needs}, model.ExecutorHostSecretKey, t.Context(), func(hostRunResult) (bool, string) { panic("boom") }, hostNames{})
		check(t, r, "")
		assert.Len(t, commands, 2)
	})
	t.Run("項目期限到了", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		h := probingHost{needs, system, rules, func(hostCommand) { cancel() }}
		start := time.Now()
		r, _ := dialProbing(t, h, model.ExecutorHostSecretKey, ctx, nil, hostNames{})
		check(t, r, "")
		assert.Less(t, time.Since(start), 5*time.Second)
	})
}

// 時限內沒有結束就關閉連線；panic 不離開查詢的範圍。
func TestHostProbeBounds(t *testing.T) {
	run := func(t *testing.T, mutate func(*hostConnection), serve func(ssh.Channel, string) int) (hostRunResult, time.Duration) {
		_, priv := testHostKey(t)
		addr, key, done := hostTestSSH(t, serve)
		signer, err := ssh.ParsePrivateKey(priv)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		socket := &hostSocket{close: cancel}
		client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "login", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: key})
		require.NoError(t, err)
		context.AfterFunc(ctx, func() { client.Close() })
		c := &hostConnection{client: client, socket: socket, ctx: ctx, close: cancel, readyTimeout: hostReadyTimeout,
			settle: func(hostRunResult) (bool, string) { return true, "" }}
		mutate(c)
		start := time.Now()
		r := c.execute(ctx, "login", nil, executorhost.Script{Text: []byte("test\n"), ResultPrefix: "p"}, true)
		took := time.Since(start)
		cancel()
		<-done
		return r, took
	}
	h := refusingHost{noPassword: sudoReply{sudoNeedsPassword, 1}, validate: sudoReply{"", 0}}
	var commands []hostCommand
	t.Run("主機不回應", func(t *testing.T) {
		r, took := run(t, func(c *hostConnection) { c.probeTimeout = 200 * time.Millisecond }, func(ch ssh.Channel, cmd string) int {
			if hostCommand(cmd) == hostProbeSystem {
				fmt.Fprint(ch, hostProbeSystemBegin+"\nuid 1000\n")
				time.Sleep(600 * time.Millisecond)
				return -1
			}
			return h.serve(t, ch, cmd, nil, &commands)
		})
		assert.Equal(t, model.ExecutorHostEscalationDenied, r.Reason)
		assert.Equal(t, model.ExecutorHostProbeIncomplete, r.Debug.Probe)
		assert.Less(t, took, 200*time.Millisecond+hostCloseGrace+500*time.Millisecond)
		assert.GreaterOrEqual(t, *r.Debug.Elapsed.Probe, int64(190))
	})
	t.Run("查詢 panic", func(t *testing.T) {
		r, _ := run(t, func(c *hostConnection) { c.probeWith = func(bool) hostProbeResult { panic("boom") } },
			func(ch ssh.Channel, cmd string) int { return h.serve(t, ch, cmd, nil, &commands) })
		assert.Equal(t, model.ExecutorHostEscalationDenied, r.Reason)
		assert.False(t, r.ScriptSent || r.Unknown)
		assert.Equal(t, model.ExecutorHostProbeIncomplete, r.Debug.Probe)
	})
	t.Run("未登錄的指令", func(t *testing.T) {
		left := hostProbeLimit
		out, ended := (&hostConnection{}).query("unlisted", &left)
		assert.Empty(t, out)
		assert.False(t, ended)
	})
	assert.Equal(t, []any{10 * time.Second, 16 << 10, 15 * time.Second, 20}, []any{hostProbeTimeout, hostProbeLimit, hostProbeMinLeft, hostJobProbeLimit})
}

// 指令文字交給真的殼層執行：os-release 的內容不會被執行，每一次 sudo 都沒有輸入，規則列不出來就不逐項問。
func TestHostProbeCommandText(t *testing.T) {
	dir := t.TempDir()
	mark := filepath.Join(dir, "executed")
	release := filepath.Join(dir, "os-release")
	require.NoError(t, os.WriteFile(release, []byte("NAME=x\nID=\"$(touch "+mark+")\"\nVERSION_ID=`touch "+mark+"`\ntouch "+mark+"\nID=evil\nVERSION_ID=9; touch "+mark+"\n"), 0o600))
	calls := filepath.Join(dir, "calls")
	fake := func(list int) {
		script := "#!/bin/sh\nif read -r x; then echo input >>" + calls + "; fi\necho \"$*\" >>" + calls + "\ncase \"$*\" in\n'-V') printf 'Sudo version 1.8.23\\nmore\\n';;\n" +
			"'-n -l') printf 'User x may run the following commands on y:\\n  (ALL) NOEXEC: ALL\\n'; exit " + fmt.Sprint(list) + ";;\n'-n -l su -') exit 0;;\n*) exit 1;;\nesac\n"
		require.NoError(t, os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700))
		require.NoError(t, os.RemoveAll(calls))
	}
	run := func(cmd hostCommand) []byte {
		text := strings.ReplaceAll(string(cmd), "/etc/os-release", release)
		c := exec.Command("sh", "-c", text)
		c.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		out, err := c.Output()
		require.NoError(t, err)
		return out
	}
	called := func() string { b, _ := os.ReadFile(calls); return string(b) }

	fake(0)
	lines, begun, complete := hostProbeLines(run(hostProbeSystem), hostProbeSystemBegin, hostProbeSystemEnd)
	assert.True(t, begun && complete)
	got := parseHostSystem(lines, complete, hostNames{})
	assert.Equal(t, []string{"nonstandard", "1.8.23", "unknown"}, []string{got.SudoPath, got.SudoVersion, got.OS})
	assert.NoFileExists(t, mark)
	assert.Equal(t, "-V\n", called())

	fake(0)
	lines, _, complete = hostProbeLines(run(hostProbeRules), hostProbeRulesBegin, hostProbeRulesEnd)
	assert.Equal(t, &model.ExecutorHostDebugSudoers{Sh: "no", Su: "yes", Noexec: "yes"}, parseHostRules(lines, complete))
	assert.Equal(t, "-n -l\n-n -l sh\n-n -l su\n-n -l su -\n", called())

	fake(1)
	lines, _, complete = hostProbeLines(run(hostProbeRules), hostProbeRulesBegin, hostProbeRulesEnd)
	assert.Equal(t, &model.ExecutorHostDebugSudoers{Sh: "unknown", Su: "unknown", Noexec: "unknown"}, parseHostRules(lines, complete))
	assert.Equal(t, "-n -l\n", called())

	require.NoError(t, os.Remove(release))
	require.NoError(t, os.Remove(filepath.Join(dir, "sudo")))
	lines, _, complete = hostProbeLines(run(hostProbeSystem), hostProbeSystemBegin, hostProbeSystemEnd)
	assert.True(t, complete, "檔案不存在時照樣做完")
	assert.Equal(t, "unknown", parseHostSystem(lines, complete, hostNames{}).OS)

	for _, cmd := range []hostCommand{hostProbeSystem, hostProbeRules} {
		for _, bad := range []string{"-S", "-A", "-s", "-i", "sudo -n sh", "sudo -n su", "-k", "-K", "sudo -u"} {
			assert.NotContains(t, " "+string(cmd)+" ", " "+bad+" ")
		}
		assert.NotRegexp(t, `>\s*[^/&]|>\s*/[^d]|\brm\b|\btee\b|\. /`, strings.ReplaceAll(string(cmd), "2>&1", ""), "不寫檔、不載入")
	}
}

func TestHostProbeParsing(t *testing.T) {
	t.Run("系統", func(t *testing.T) {
		for name, tc := range map[string]struct {
			lines []string
			want  model.ExecutorHostDebugSystem
		}{
			"什麼都沒有": {nil, model.ExecutorHostDebugSystem{LoginUIDIsRoot: "unknown", SudoPath: "unknown", SudoVersion: "unknown", OS: "unknown", Kernel: "unknown"}},
			"沒有 sudo": {[]string{"uid 0", "path ", "sudo ", "os ID='arch'", "kernel Linux 6"},
				model.ExecutorHostDebugSystem{LoginUIDIsRoot: "yes", SudoPath: "missing", SudoVersion: "unknown", OS: "arch", Kernel: "Linux 6"}},
			"不合規的值": {[]string{"uid x", "path alias sudo=x", "sudo Sudo version 1.9;<b>", "os ID=" + strings.Repeat("a", 65), "kernel \x1b[31mLinux"},
				model.ExecutorHostDebugSystem{LoginUIDIsRoot: "unknown", SudoPath: "unknown", SudoVersion: "unknown", OS: "unknown", Kernel: "unknown"}},
			"路徑不標準": {[]string{"uid 5", "path /opt/quest/bin/sudo"},
				model.ExecutorHostDebugSystem{LoginUIDIsRoot: "no", SudoPath: "nonstandard", SudoVersion: "unknown", OS: "unknown", Kernel: "unknown"}},
		} {
			assert.Equal(t, &tc.want, parseHostSystem(tc.lines, true, hostNames{}), name)
		}
	})
	t.Run("規則", func(t *testing.T) {
		const may = "User x may run the following\n        commands on y:\n"
		for name, tc := range map[string]struct {
			text     string
			complete bool
			noexec   string
		}{
			"標籤":          {may + "    (ALL) NOPASSWD: NOEXEC: ALL", true, "yes"},
			"預設":          {"Matching Defaults entries for x on y:\n    env_reset, noexec, !requiretty\n" + may + "    (ALL) ALL", true, "yes"},
			"關閉的不算":       {"Matching Defaults entries for x on y:\n    !noexec, noexec_file=/x/noexec.so\n" + may + "    (ALL) ALL", true, "no"},
			"指令名稱不算":      {may + "    (ALL) /usr/local/bin/noexec-tool", true, "no"},
			"讀不懂":         {"目前沒有規則", true, "unknown"},
			"沒收完不說沒有":     {may + "    (ALL) ALL", false, "unknown"},
			"沒收完但已看到標籤的算": {may + "    (ALL) NOEXEC: ALL", false, "yes"},
		} {
			lines := append([]string{"list 0", "sh 1", "su 127", "su- 1"}, strings.Split(tc.text, "\n")...)
			assert.Equal(t, &model.ExecutorHostDebugSudoers{Sh: "no", Su: "unknown", Noexec: tc.noexec}, parseHostRules(lines, tc.complete), name)
		}
	})
}

// 程式庫在關閉連線後仍不放行時，查詢準時放棄。
func TestHostProbeAbandoned(t *testing.T) {
	stuck := &stuckHostConn{stuck: make(chan struct{})}
	defer close(stuck.stuck)
	c := hostTestConn(t.Context(), stuck, time.Second)
	c.probeTimeout = 50 * time.Millisecond
	start := time.Now()
	assert.Equal(t, hostProbeResult{}, c.probe(true))
	assert.Less(t, time.Since(start), 50*time.Millisecond+hostCloseGrace+500*time.Millisecond)
}

// 標準錯誤也計入輸出上限。
func TestHostProbeStderrCounted(t *testing.T) {
	_, priv := testHostKey(t)
	creds := &AssetCredentials{Username: "login", PrivateKey: material.Adopt(priv)}
	defer creds.Destroy()
	h := refusingHost{noPassword: sudoReply{sudoNeedsPassword, 1}, validate: sudoReply{"", 0}}
	var commands []hostCommand
	addr, key, done := hostTestSSH(t, func(ch ssh.Channel, cmd string) int {
		if hostCommand(cmd) != hostProbeSystem {
			return h.serve(t, ch, cmd, nil, &commands)
		}
		fmt.Fprint(ch.Stderr(), strings.Repeat("e", hostProbeLimit+1))
		fmt.Fprint(ch, probeSystemText)
		// 結果與結束碼都齊全，沒做完只可能是因為超量
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
		return 0
	})
	r := runHostSSH(t.Context(), addr, creds, key, executorhost.Script{Text: []byte("test\n"), ResultPrefix: "p"}, true, hostReadyTimeout,
		hostHooks{settle: func(hostRunResult) (bool, string) { return true, "" }})
	<-done
	assert.Equal(t, model.ExecutorHostEscalationDenied, r.Reason)
	assert.Equal(t, model.ExecutorHostProbeIncomplete, r.Debug.Probe)
	assert.Equal(t, []hostCommand{hostNoPassword, hostValidate}, commands, "超量之後沒有第二組")
}

// 版本欄位也遮名稱與位址；名稱剛好是系統的常用字，或位址形狀其實是版本號時，不把正常的值遮掉。
func TestHostProbeSystemMasking(t *testing.T) {
	names := hostNames{accounts: []string{`CORP\svcops`, "al", "deb"}, hosts: []string{"asset-one", "linux", "amd64", "12", "198.51.100.7"}}
	for name, tc := range map[string]struct{ kernel, sudo, id, version, wantKernel, wantSudo, wantOS string }{
		"正常的值":    {"Linux 6.1.0-18-amd64", "1.9.13p3", "debian", "12", "Linux 6.1.0-18-amd64", "1.9.13p3", "debian 12"},
		"四段的核心版本": {"Linux 5.15.153.1-microsoft-standard-WSL2", "1.9.15p5", "alpine", "3.20.3", "Linux 5.15.153.1-microsoft-standard-WSL2", "1.9.15p5", "alpine 3.20.3"},
		"主機名":     {"Linux 5.4.0-asset-one", "1.8.31", "asset-one", "9", "Linux 5.4.0-<host>", "1.8.31", "<host> 9"},
		"帳號名":     {"Linux 5.4.0-svcops", "1.8.31", "svcops", "", "Linux 5.4.0-<account>", "1.8.31", "<account>"},
		"位址":      {"Linux 5.4.0-192.0.2.10", "192.0.2.10", "x", "198.51.100.7", "Linux 5.4.0-<address>", "<address>", "x <address>"},
	} {
		got := parseHostSystem([]string{"kernel " + tc.kernel, "sudo Sudo version " + tc.sudo, "os ID=" + tc.id, "os VERSION_ID=" + tc.version}, true, names)
		assert.Equal(t, []string{tc.wantKernel, tc.wantSudo, tc.wantOS}, []string{got.Kernel, got.SudoVersion, got.OS}, name)
	}
}

// 各發行版的核心版本原樣保留；夾在裡面的位址照遮，平台已知的位址即使長得像版本也遮。
func TestHostProbeKernelVersions(t *testing.T) {
	names := hostNames{accounts: []string{"cx-exec"}, hosts: []string{"db-prod-01", "198.51.100.7"}}
	for _, v := range []string{
		"3.10.0-1160.119.1.el7.x86_64",        // CentOS 7
		"3.10.0-1160.119.1.0.5.el7.x86_64",    // Oracle Linux 7 的 RHEL 相容核心
		"4.18.0-553.22.1.el8_10.x86_64",       // AlmaLinux 8
		"5.14.0-503.15.1.el9_5.x86_64",        // AlmaLinux 9
		"6.8.0-49-generic", "5.15.0-1073-aws", // Ubuntu
		"6.1.0-28-amd64", "6.12.41+deb13-amd64", // Debian
		"4.14.355-275.570.amzn2.x86_64", "6.1.115-126.197.amzn2023.x86_64", // Amazon Linux
		"5.15.0-209.161.7.2.el8uek.x86_64", "5.4.17-2136.330.7.1.el8uek.x86_64", "5.4.17-2136.330.7.1", "4.14.35-2047.527.2.el7uek.x86_64", // UEK
		"5.10.0-60.18.0.50.oe2203.x86_64", "5.14.21-150500.55.83-default", "5.15.167.4-microsoft-standard-WSL2",
	} {
		assert.Equal(t, "Linux "+v, hostVersionMasked("Linux "+v, names))
	}
	for v, want := range map[string]string{
		"5.4.0-192.0.2.10":                  "5.4.0-<address>",
		"5.4.0-10.1.2.3.x86_64":             "5.4.0-<address>.x86_64",
		"5.4.0-10.1.2.3.corp.example":       "5.4.0-<address>.corp.example",
		"5.4.0-10.1.2.3.elk.example":        "5.4.0-<address>.elk.example",
		"5.4.0-10.1.2.3-el8":                "5.4.0-<address>-el8",
		"5.4.0-172.16.0.9+":                 "5.4.0-<address>+",
		"5.15.0-198.51.100.7.el8uek.x86_64": "5.15.0-<address>.el8uek.x86_64",
	} {
		assert.Equal(t, "Linux "+want, hostVersionMasked("Linux "+v, names))
	}
}
