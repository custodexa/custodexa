package asset

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
)

type hostTargetData struct {
	Keys      map[string]string
	Passwords map[string]string
	Private   []byte
	Public    string
	Probe     *hostTargetProbe
}

// hostTargetProbe 一個取不到 root 的帳號。Off 時不查詢，供比對主機留下的紀錄。
type hostTargetProbe struct {
	Target, User, Reason, Cause string
	Message                     string
	Sh, Su, Noexec              string
	Off                         bool
	// Deploy 這個帳號取得到 root：實際建立帳號再移除
	Deploy bool
}

var hostTargetNames = []string{"ssh-sudo-alpine", "ssh-sudo-debian"}

// 標準輸入只能讀一次，兩支靶機測試共用。
var hostTargetInput = sync.OnceValues(func() (d hostTargetData, err error) {
	return d, json.NewDecoder(os.Stdin).Decode(&d)
})

// 開發靶機專用，從標準輸入取得一次性金鑰與主機公鑰。
func hostTargets(t *testing.T) hostTargetData {
	t.Helper()
	if os.Getenv("EHP_TARGET_ROUTES") != "1" {
		t.Skip("只在靶機測試執行")
	}
	data, err := hostTargetInput()
	if err != nil {
		t.Fatal("靶機資料格式錯誤")
	}
	return data
}

func (d hostTargetData) check(t *testing.T, target string) ssh.HostKeyCallback {
	t.Helper()
	pinned := map[string]bool{}
	for rest := []byte(d.Keys[target]); len(rest) > 0; {
		pub, _, _, next, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			t.Fatal("沒有主機公鑰")
		}
		pinned[string(pub.Marshal())] = true
		rest = next
	}
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if !pinned[string(key.Marshal())] {
			return ErrHostKeyChanged
		}
		return nil
	}
}

func (d hostTargetData) login(user, method string) *AssetCredentials {
	c := &AssetCredentials{Username: user}
	if method == "password" {
		c.Password = material.Adopt([]byte(d.Passwords[user]))
	} else {
		c.PrivateKey = material.Adopt(bytes.Clone(d.Private))
	}
	return c
}

// 實際建立帳號再移除，主機留下的狀態由執行測試的一方還原並比對。
func TestHostTargetDeployRemove(t *testing.T) {
	data := hostTargets(t)
	for _, target := range hostTargetNames {
		check := data.check(t, target)
		for user, method := range map[string]string{"root": "key", "prov-pass": "password"} {
			t.Run(target+"/"+user, func(t *testing.T) {
				data.deployRemove(t, target, user, method, check)
			})
		}
	}
}

func (d hostTargetData) deployRemove(t *testing.T, target, user, method string, check ssh.HostKeyCallback) {
	t.Helper()
	run := func(script executorhost.Script, err error, deploy bool) hostRunResult {
		if err != nil {
			t.Fatal("建立腳本失敗")
		}
		c := d.login(user, method)
		defer c.Destroy()
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
		defer cancel()
		r := runHostSSH(ctx, target+":22", c, check, script, deploy, hostReadyTimeout)
		t.Logf("reason=%s end=%t phase=%s", r.Reason, r.EndReceived, r.Phase)
		if r.Reason != "" || !r.EndReceived || r.Unknown {
			t.Fatal("主機動作沒有完成")
		}
		return r
	}
	p := hostTestDeploy(t, "prov-limit")
	script, err := executorhost.BuildDeploy(p)
	r := run(script, err, true)
	script, err = executorhost.BuildRemove(executorhost.RemoveParams{Account: p.Account, Origin: r.Origin, Marker: p.Marker, HostUID: r.UID, HostHome: r.Home})
	run(script, err, false)
}

// 使用已存在的帳號，停在檢查段。
func TestHostTargetRoutes(t *testing.T) {
	data := hostTargets(t)
	for _, target := range hostTargetNames {
		check := data.check(t, target)
		for _, user := range []string{"root", "prov-nopass", "prov-pass", "prov-nosudo"} {
			for _, method := range []string{"password", "key"} {
				t.Run(target+"/"+user+"/"+method, func(t *testing.T) {
					c := data.login(user, method)
					defer c.Destroy()
					script, err := executorhost.BuildDeploy(executorhost.DeployParams{Account: "prov-pass", Marker: string(hostTestSecret()[:32]), PublicKey: strings.Join(strings.Fields(data.Public)[:2], " "), KeyComment: "test"})
					if err != nil {
						t.Fatal("建立腳本失敗")
					}
					ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
					defer cancel()
					r := runHostSSH(ctx, target+":22", c, check, script, true, hostReadyTimeout)
					want := model.ExecutorHostAccountExists
					if user == "prov-nosudo" {
						want = model.ExecutorHostEscalationDenied
					}
					if user == "prov-pass" && method == "key" {
						want = model.ExecutorHostEscalationNeedsPassword
					}
					t.Logf("reason=%s sent=%t end=%t phase=%s", r.Reason, r.ScriptSent, r.EndReceived, r.Phase)
					sent := want == model.ExecutorHostAccountExists
					if r.Reason != want || r.ScriptSent != sent || r.EndReceived != sent || r.Unknown || (sent && r.Phase != "check") {
						t.Error("選路或主機結果不符")
					}
				})
			}
		}
	}
}

// 真的 sudo 與登入殼層對各種設定的回應，兩種登入憑證各跑一次；都用原本沒有 sudo 權限的帳號。
func TestHostTargetSudoRules(t *testing.T) {
	data := hostTargets(t)
	const user = "prov-nosudo"
	const file, shell = "/etc/sudoers.d/ehsh-rules", "/usr/local/bin/ehsh-shell"
	const denied, unavailable = model.ExecutorHostEscalationDenied, model.ExecutorHostEscalationUnavailable
	const passed = model.ExecutorHostAccountExists // 取得 root 之後停在檢查段
	for _, target := range hostTargetNames {
		h := targetHost{t: t, name: target, data: data}
		check := data.check(t, target)
		for _, tc := range []struct{ name, rule, key, password string }{
			{"只允許 su", "ALL=(ALL) NOPASSWD: $(command -v su)", denied, denied},
			{"只允許特定指令", "ALL=(ALL) NOPASSWD: $(command -v id)", denied, denied},
			{"只能以其他使用者執行", "ALL=(daemon) NOPASSWD: ALL", denied, denied},
			{"排除 sh", "ALL=(ALL) NOPASSWD: ALL, !/bin/sh, !/usr/bin/sh", denied, denied},
			{"noexec", "ALL=(ALL) NOEXEC: NOPASSWD: ALL", unavailable, unavailable},
			{"需要密碼", "ALL=(ALL) ALL", model.ExecutorHostEscalationNeedsPassword, passed},
			{"沒有權限", "", denied, denied},
			{"requiretty", "ALL=(ALL) NOPASSWD: ALL\nDefaults:" + user + " requiretty", model.ExecutorHostSudoRequiresTTY, model.ExecutorHostSudoRequiresTTY},
			{"殼層拒絕非互動指令", "ALL=(ALL) NOPASSWD: ALL", unavailable, unavailable},
			{"完整免密碼", "ALL=(ALL) NOPASSWD: ALL", passed, passed},
		} {
			for method, want := range map[string]string{"key": tc.key, "password": tc.password} {
				t.Run(target+"/"+tc.name+"/"+method, func(t *testing.T) {
					h := h
					h.t = t
					clean := func() { h.root("rm -f " + file + " " + shell); h.reset() }
					clean()
					t.Cleanup(clean)
					if tc.rule != "" {
						h.root("printf '%s\\n' \"" + user + " " + tc.rule + "\" > " + file + "; chmod 440 " + file + "; visudo -cqf " + file)
					}
					if tc.name == "殼層拒絕非互動指令" {
						h.root("printf '#!/bin/sh\\necho interactive sessions only >&2; exit 1\\n' > " + shell + "; chmod 755 " + shell +
							"; sed -i 's|^\\(" + user + ":.*:\\)[^:]*$|\\1" + shell + "|' /etc/passwd; grep -q '^" + user + ":.*" + shell + "$' /etc/passwd")
					}
					c := data.login(user, method)
					defer c.Destroy()
					p := hostTestDeploy(t, "prov-pass")
					script, err := executorhost.BuildDeploy(p)
					if err != nil {
						t.Fatal("建立腳本失敗")
					}
					ready := 0
					ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
					defer cancel()
					r := runHostSSH(ctx, target+":22", c, check, script, true, hostReadyTimeout, hostHooks{ready: func() { ready++ }})
					t.Logf("reason=%s sent=%t ready=%d", r.Reason, r.ScriptSent, ready)
					sent := want == passed
					if r.Reason != want || r.ScriptSent != sent || (ready == 1) != sent || ready > 1 || r.Unknown {
						t.Errorf("預期 %s", want)
					}
				})
			}
		}
	}
}

// 真的 sudo：一個帳號一次連線，結果與執行測試的一方指定的相同，並印出偵錯資訊供留存。
func TestHostTargetProbe(t *testing.T) {
	data := hostTargets(t)
	p := data.Probe
	if p == nil {
		t.Skip("沒有指定帳號")
	}
	method := "key"
	if data.Passwords[p.User] != "" {
		method = "password"
	}
	if p.Deploy {
		data.deployRemove(t, p.Target, p.User, method, data.check(t, p.Target))
		return
	}
	c := data.login(p.User, method)
	defer c.Destroy()
	script, err := executorhost.BuildDeploy(hostTestDeploy(t, "never-created"))
	if err != nil {
		t.Fatal("建立腳本失敗")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	settle := func(hostRunResult) (bool, string) {
		if p.Off {
			return false, model.ExecutorHostProbeSkipDisabled
		}
		return true, ""
	}
	r := runHostSSH(ctx, p.Target+":22", c, data.check(t, p.Target), script, true, hostReadyTimeout, hostHooks{settle: settle})
	raw, _ := json.Marshal(r.Debug)
	t.Logf("reason=%s cause=%q debug=%s", r.Reason, r.Cause, raw)
	if r.ScriptSent || r.Reason != p.Reason || !p.Off && r.Cause != p.Cause {
		t.Errorf("原因 %s，細分 %q，要的是 %s，%q", r.Reason, r.Cause, p.Reason, p.Cause)
	}
	if p.Message != "" && (r.Debug == nil || r.Debug.SudoMessage != p.Message) {
		t.Errorf("主機回應的分類不是 %s", p.Message)
	}
	var got [3]string
	if r.Debug != nil && r.Debug.Rules != nil {
		got = [3]string{r.Debug.Rules.Sh, r.Debug.Rules.Su, r.Debug.Rules.Noexec}
	}
	if want := [3]string{p.Sh, p.Su, p.Noexec}; !p.Off && got != want {
		t.Errorf("規則 %v，要的是 %v", got, want)
	}
}
