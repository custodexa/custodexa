package asset

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 帳號是平台建立的或原本就有的，在佈署途中停下之後的移除要分得出來。以包裝主機工具的方式在指定的時刻
// 結束腳本，兩個套件家族同一套做法。

const targetToolDir = "/run/ehsh-tools"

// killScriptShell 結束往上每一層殼層，也就是正在執行的腳本。
const killScriptShell = `p=$PPID; while [ "$p" -gt 1 ]; do n=$(sed -n "s/^PPid:[[:space:]]*//p" /proc/$p/status); ` +
	`[ "$(cat /proc/$p/comm)" != sh ] || kill -KILL $p; p=$n; done`

type targetTools struct {
	targetHost
	add, remove, check string
}

func newTargetTools(h targetHost) targetTools {
	x := targetTools{targetHost: h, add: h.root("command -v useradd || command -v adduser"),
		remove: h.root("command -v userdel || command -v deluser"), check: h.root("command -v visudo")}
	h.t.Cleanup(x.unwrap)
	return x
}

// wrap 工具照常執行，之後在 when 成立時做 body。
func (x targetTools) wrap(tool, when, body string) {
	name := tool[strings.LastIndex(tool, "/")+1:]
	real := targetToolDir + "/" + name
	x.root("mkdir -p " + targetToolDir + "/run && link=$(readlink " + tool + " || :) && mv " + tool + " " + real +
		" && ln -s \"${link:-" + real + "}\" " + targetToolDir + "/run/" + name + " && cat > " + tool + ` <<'WRAP'
#!/bin/sh
` + targetToolDir + "/run/" + name + ` "$@"
rc=$?
if ` + when + `; then ` + body + `; fi
exit $rc
WRAP
chmod 755 ` + tool)
}

func (x targetTools) unwrap() {
	for _, tool := range []string{x.add, x.remove, x.check} {
		kept := targetToolDir + tool[strings.LastIndex(tool, "/"):]
		x.root("if [ -e " + kept + " ] || [ -L " + kept + " ]; then mv -f " + kept + " " + tool + "; fi")
	}
	x.root("rm -rf " + targetToolDir)
}

func (x targetTools) addAccount(name string) {
	if strings.HasSuffix(x.add, "useradd") {
		x.root("useradd -m -s /bin/sh -p '*' " + name)
		return
	}
	x.root("adduser -D -s /bin/sh " + name + " && echo '" + name + ":*' | chpasswd -e")
}

func (x targetTools) deleteAccount(name string) {
	option := "--remove-home"
	if strings.HasSuffix(x.remove, "userdel") {
		option = "-r"
	}
	x.root(x.remove + " " + option + " " + name)
}

func (h targetHost) exists(path string) bool {
	return h.root("[ -e "+path+" ] && echo yes || echo no") == "yes"
}

// gone 主機上沒有留下平台建立的任何東西，平台上也沒有專用帳號。
func (e *targetEnv) gone(account string) {
	e.t.Helper()
	assert.Equal(e.t, []string{""}, e.h.entry(account), "帳號")
	assert.False(e.t, e.h.exists("/home/"+account), "家目錄")
	assert.False(e.t, e.h.exists(targetRule), "規則檔")
	assert.Empty(e.t, e.h.root("grep '^"+account+":' /etc/group || :"), "同名群組")
	assert.Nil(e.t, e.mount(), "平台上的專用帳號")
}

func TestExecutorHostItemOriginTarget(t *testing.T) {
	data := hostTargets(t)
	var names []string
	for n := range data.Keys {
		names = append(names, n)
	}
	slices.Sort(names)
	const account = "cx-exec"
	const onAccount = `case "$*" in *cx-exec*) true ;; *) false ;; esac`
	interrupted := targetWant{model.ExecutorHostItemInterrupted, model.ExecutorHostStepHost, model.ExecutorHostInterrupted}
	failed := func(step, reason string) targetWant { return targetWant{model.ExecutorHostItemFailed, step, reason} }
	marked := func(e *targetEnv) bool { return strings.HasSuffix(e.h.entry(account)[4], e.provision().Marker) }

	// 接管一個原有的帳號，之後在主機上刪掉；再由另一個帳號占掉它的 uid，重建時會拿到不同的
	adoptThenDelete := func(t *testing.T, x targetTools, e *targetEnv) (oldUID string) {
		x.addAccount(account)
		e.do(targetOK, model.ExecutorHostActionProvision, withAccount(account, true))
		e.deployed(account, model.ExecutorHostOriginAdopted, "")
		oldUID = x.entry(account)[2]
		x.deleteAccount(account)
		x.addAccount("cxfiller")
		x.root("rm -f " + targetRule)
		return oldUID
	}
	scenarios := []struct {
		name string
		run  func(*testing.T, targetTools, *targetEnv)
	}{
		{"指定接管而主機沒有帳號，建到一半", func(t *testing.T, x targetTools, e *targetEnv) {
			x.wrap(x.add, onAccount, killScriptShell)
			e.do(interrupted, model.ExecutorHostActionProvision, withAccount(account, true))
			x.unwrap()
			require.True(t, marked(e), "主機上的帳號是平台建的")
			e.do(targetOK, model.ExecutorHostActionRemove, nil)
			e.gone(account)
		}},
		{"接管的帳號已刪，重建到一半", func(t *testing.T, x targetTools, e *targetEnv) {
			old := adoptThenDelete(t, x, e)
			x.wrap(x.add, onAccount, killScriptShell)
			e.do(interrupted, model.ExecutorHostActionRedeploy, nil)
			x.unwrap()
			require.True(t, marked(e))
			require.NotEqual(t, old, x.entry(account)[2], "重建後是不同的 uid")
			e.do(targetOK, model.ExecutorHostActionRemove, nil)
			e.gone(account)
		}},
		{"主機完成而平台紀錄沒有更新", func(t *testing.T, x targetTools, e *targetEnv) {
			e.inject("update", "executor_host_provisions", -1, updates("state", model.ExecutorHostStateDeployed), injectError)
			e.do(failed(model.ExecutorHostStepRecord, model.ExecutorHostUnexpected), model.ExecutorHostActionProvision, withAccount(account, true))
			require.True(t, marked(e))
			assert.Equal(t, model.ExecutorHostOriginCreated, e.provision().Origin)
			e.do(targetOK, model.ExecutorHostActionRemove, nil)
			e.gone(account)
		}},
		{"接管的帳號已刪，由平台重建完成", func(t *testing.T, x targetTools, e *targetEnv) {
			old := adoptThenDelete(t, x, e)
			e.do(targetOK, model.ExecutorHostActionRedeploy, nil)
			e.deployed(account, model.ExecutorHostOriginCreated, "")
			require.NotEqual(t, old, x.entry(account)[2])
			e.do(targetOK, model.ExecutorHostActionRemove, nil)
			e.gone(account)
		}},
		{"原有的帳號，接管到一半", func(t *testing.T, x targetTools, e *targetEnv) {
			x.addAccount(account)
			x.root("ssh-keygen -q -t ed25519 -N '' -f " + targetToolDir + "-key && install -d -m 0700 -o " + account + " -g " + account + " /home/" + account + "/.ssh && " +
				"install -m 0600 -o " + account + " -g " + account + " " + targetToolDir + "-key.pub /home/" + account + "/.ssh/authorized_keys && rm -f " + targetToolDir + "-key* && echo kept > /home/" + account + "/kept")
			entry, own := x.entry(account), x.keys(account)
			before := x.state()
			// 規則就位之後的整體檢查時停下：公鑰與規則都已寫入
			x.wrap(x.check, "[ -e "+targetRule+" ]", killScriptShell)
			e.do(interrupted, model.ExecutorHostActionProvision, withAccount(account, true))
			x.unwrap()
			require.True(t, x.exists(targetRule))
			require.NotEqual(t, own, x.keys(account), "平台的公鑰已寫入")
			e.do(targetOK, model.ExecutorHostActionRemove, nil)
			assert.Equal(t, entry, x.entry(account), "帳號列沒有變")
			assert.Equal(t, own, x.keys(account), "只剩原有的公鑰")
			assert.Equal(t, "kept", x.root("cat /home/"+account+"/kept"))
			assert.False(t, x.exists(targetRule))
			assert.Equal(t, before, x.state(), "主機回到接管之前")
			assert.Nil(t, e.mount())
		}},
		{"紀錄為接管，刪帳號之後失敗", func(t *testing.T, x targetTools, e *targetEnv) {
			x.wrap(x.add, onAccount, killScriptShell)
			e.do(interrupted, model.ExecutorHostActionProvision, withAccount(account, true))
			x.unwrap()
			uid := x.entry(account)[2]
			x.wrap(x.remove, onAccount, "mkdir /home/"+account)
			e.do(failed(model.ExecutorHostStepHost, model.ExecutorHostRemoveAccountFailed), model.ExecutorHostActionRemove, nil)
			x.unwrap()
			require.Equal(t, []string{""}, x.entry(account), "帳號列已刪")
			p := e.provision()
			require.NotNil(t, p)
			assert.Equal(t, model.ExecutorHostOriginCreated, p.Origin)
			assert.Equal(t, uid, jsonNumber(*p.HostUID))
			// 家目錄的擁有者對不上：不刪、也不回報成功
			e.do(failed(model.ExecutorHostStepHost, model.ExecutorHostRemoveResidue), model.ExecutorHostActionRemove, nil)
			require.NotNil(t, e.provision())
			x.root("chown " + uid + " /home/" + account)
			e.do(targetOK, model.ExecutorHostActionRemove, nil)
			e.gone(account)
		}},
		{"移除後平台清除失敗，再佈署，再重試移除", func(t *testing.T, _ targetTools, e *targetEnv) {
			e.do(targetOK, model.ExecutorHostActionProvision, nil)
			scope := &revocableScope{denied: true}
			previous := e.exec.scope
			e.exec.scope = scope
			first := e.do(failed(model.ExecutorHostStepClear, model.ExecutorHostClearFailed), model.ExecutorHostActionRemove, nil)
			e.exec.scope = previous
			e.do(targetOK, model.ExecutorHostActionRedeploy, nil)
			e.deployed(account, model.ExecutorHostOriginCreated, "")
			e.do(targetOK, model.ExecutorHostActionRemove, withStepsOf(first))
			e.gone(account)
		}},
	}
	for _, name := range names {
		for _, s := range scenarios {
			t.Run(name+"/"+s.name, func(t *testing.T) {
				h := targetHost{t: t, name: name, data: data}
				h.reset()
				t.Cleanup(h.reset)
				s.run(t, newTargetTools(h), newTargetEnv(h, "prov-nopass"))
			})
		}
	}
}
