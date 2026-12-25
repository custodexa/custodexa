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
				run := func(script executorhost.Script, err error, deploy bool) hostRunResult {
					if err != nil {
						t.Fatal("建立腳本失敗")
					}
					c := data.login(user, method)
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
			})
		}
	}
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
