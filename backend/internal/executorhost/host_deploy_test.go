package executorhost

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
)

// ruleContent 這台主機上應有的規則檔全文。
func ruleContent(chpasswd, tar string) string {
	return fmt.Sprintf("%[1]s ALL=(root) NOPASSWD: %[2]s\n%[1]s ALL=(root) NOPASSWD: %[3]s -cf - -C /etc sudoers sudoers.d\n", account, chpasswd, tar)
}

// sudoTool 專用帳號執行 sudo 時會解析到的路徑：有 secure_path 用它，否則用一般帳號的搜尋路徑。
func (h *hostFixture) sudoTool(name string) string {
	h.t.Helper()
	search := h.sh(`sed -n 's/^Defaults[[:space:]]*secure_path[[:space:]]*=[[:space:]]*//p' /etc/sudoers | tr -d '"'`)
	if search == "" {
		search = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"
	}
	return h.sh("PATH=" + search + "; command -v " + name)
}

// assertDeployed 規則檔與公鑰檔的內容、權限、擁有者，以及 sudo 設定整體正確、沒有暫存檔。
func (h *hostFixture) assertDeployed(home, keyFile string) {
	h.t.Helper()
	if got, want := h.read(ruleFile), ruleContent(h.sudoTool("chpasswd"), h.sudoTool("tar")); got != want {
		h.t.Errorf("規則檔 = %q，預期 %q", got, want)
	}
	if got := h.stat(ruleFile); got != "regular file 440 root:root" {
		h.t.Errorf("規則檔權限 = %s", got)
	}
	if got := h.read(home + "/.ssh/authorized_keys"); got != keyFile {
		h.t.Errorf("公鑰檔 = %q，預期 %q", got, keyFile)
	}
	if got := h.stat(home + "/.ssh/authorized_keys"); got != "regular file 600 "+account+":"+account {
		h.t.Errorf("公鑰檔權限 = %s", got)
	}
	if got := h.stat(home + "/.ssh"); got != "directory 700 "+account+":"+account {
		h.t.Errorf(".ssh 權限 = %s", got)
	}
	h.sh("visudo -c")
	h.noLeftovers()
}

// assertOpenAccount 平台建立的帳號：註解欄、殼層、群組、家目錄、密碼欄與到期設定。
func (h *hostFixture) assertOpenAccount(o outcome) {
	h.t.Helper()
	entry := h.passwd(account)
	if len(entry) != 7 {
		h.t.Fatalf("帳號列 = %v", entry)
	}
	if entry[4] != "Custodexa executor "+testMarker || entry[5] != "/home/"+account || entry[6] != "/bin/sh" {
		h.t.Errorf("帳號列 = %v", entry)
	}
	if o.values["origin"] != "created" || o.values["uid"] != entry[2] || o.values["home"] != entry[5] {
		h.t.Errorf("回報值 = %v，帳號列 = %v", o.values, entry)
	}
	if group := h.sh("grep '^" + account + ":' /etc/group"); strings.Split(group, ":")[2] != entry[3] {
		h.t.Errorf("主要群組不是專屬群組: %s", group)
	}
	if got := h.stat(entry[5]); got != "directory 700 "+account+":"+account {
		h.t.Errorf("家目錄權限 = %s", got)
	}
	shadow := strings.Split(h.sh("grep '^"+account+":' /etc/shadow"), ":")
	if shadow[1] != "*" {
		h.t.Errorf("密碼欄 = %q，預期 *", shadow[1])
	}
	if shadow[2] == "0" || (shadow[4] != "" && shadow[4] != "-1" && shadow[4] != "99999") || strings.Trim(shadow[6], "-1") != "" || strings.Trim(shadow[7], "-1") != "" {
		h.t.Errorf("到期設定未取消: %v", shadow)
	}
}

func TestHostDeployState(t *testing.T) {
	t.Run("建立", func(t *testing.T) {
		h := newHost(t)
		// 主機的到期政策套到新帳號，驗證佈署後已取消
		h.sh(`[ ! -e /etc/login.defs ] || sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 30/' /etc/login.defs`)
		p := validDeploy(t)
		o := h.mustDeploy(p)
		h.assertOpenAccount(o)
		h.assertDeployed("/home/"+account, p.PublicKey+" "+p.KeyComment+"\n")
	})
	t.Run("重新佈署改來源限制與鑰匙", func(t *testing.T) {
		h := newHost(t)
		p := validDeploy(t)
		first := h.mustDeploy(p)
		// 上一次停在一半的帳號：密碼欄仍是鎖定值。BusyBox 沒有設定到期的工具，到期欄只在有 chage 的主機上改
		h.sh(`sed -i 's/^\(` + account + `\):[^:]*:/\1:!:/' /etc/shadow; ! command -v chage || chage -M 30 -I 5 -E 20000 ` + account)
		h.sh("cp /home/" + account + "/.ssh/authorized_keys /home/" + account + "/.ssh/authorized_keys2")
		p.PreviousPublicKey, p.PublicKey = p.PublicKey, testPublicKey(t)
		p.SourceRestriction, h.env = "192.0.2.0/24,2001:db8::/32", []string{"SSH_CONNECTION=192.0.2.9 50000 198.51.100.1 22"}
		o := h.mustDeploy(p)
		if o.values["uid"] != first.values["uid"] {
			t.Errorf("重新佈署換了帳號: %v → %v", first.values, o.values)
		}
		h.assertOpenAccount(o)
		h.assertDeployed("/home/"+account, `from="192.0.2.0/24,2001:db8::/32" `+p.PublicKey+" "+p.KeyComment+"\n")
		h.absent("/home/" + account + "/.ssh/authorized_keys2")
	})
	t.Run("接管保留其他公鑰", func(t *testing.T) {
		h := newHost(t)
		h.addUser(account, "someone else")
		p := validDeploy(t)
		p.Adopt, p.PreviousPublicKey = true, testPublicKey(t)
		other, sibling := testPublicKey(t), testPublicKey(t)
		body := strings.Fields(p.PreviousPublicKey)[1]
		kept := "# note " + p.PreviousPublicKey + "\n\n" +
			`command="echo ` + p.PreviousPublicKey + `",no-pty ` + other + " admin@host\n" +
			sibling + " custodexa-credential-99\n"
		ours := p.PreviousPublicKey + " renamed\n" + `from="10.0.0.1,10.0.0.2",command="a \" b"  ssh-ed25519` + "\t" + body + "\n"
		h.writeKeys(kept + ours + p.PublicKey)
		shadow, entry := h.sh("grep '^"+account+":' /etc/shadow"), h.passwd(account)
		o := h.mustDeploy(p)
		if o.values["origin"] != "adopted" {
			t.Errorf("來源 = %v", o.values)
		}
		if now := h.sh("grep '^" + account + ":' /etc/shadow"); now != shadow || strings.Join(h.passwd(account), ":") != strings.Join(entry, ":") {
			t.Error("接管不應改動帳號本身")
		}
		h.assertDeployed("/home/"+account, kept+p.PublicKey+" "+p.KeyComment+"\n")
	})
}

// TestHostRedeployAdopted 接管過的帳號不再指定接管、帶先前記下的 uid 重新佈署。
func TestHostRedeployAdopted(t *testing.T) {
	setup := func(t *testing.T) (*hostFixture, DeployParams, string) {
		h := newHost(t)
		h.addUser(account, "someone else")
		kept := testPublicKey(t) + " admin\n"
		h.writeKeys(kept)
		p := validDeploy(t)
		p.Adopt = true
		uid, err := ParseHostUID(h.mustDeploy(p).values["uid"])
		if err != nil {
			t.Fatal(err)
		}
		p.Adopt, p.ExpectedHostUID = false, &uid
		return h, p, kept
	}
	t.Run("uid 相同", func(t *testing.T) {
		h, p, kept := setup(t)
		p.PreviousPublicKey, p.PublicKey = p.PublicKey, testPublicKey(t)
		h.writeRule(ruleContent("/usr/sbin/chpasswd", "/opt/tar"))
		o := h.mustDeploy(p)
		if o.values["origin"] != "adopted" || o.values["uid"] != strconv.FormatInt(*p.ExpectedHostUID, 10) {
			t.Errorf("回報值 = %v", o.values)
		}
		h.assertDeployed("/home/"+account, kept+p.PublicKey+" "+p.KeyComment+"\n")
	})
	t.Run("uid 不同", func(t *testing.T) {
		h, p, _ := setup(t)
		// 主機上的同名帳號已被換成另一個：帳號列與檔案都屬於新的 uid
		h.setPasswdField(account, 3, "54321")
		h.sh("chown -R " + account + " /home/" + account)
		h.mustRefuse(func() outcome { return h.deploy(p) }, "account", model.ExecutorHostAdoptedUIDMismatch)
	})
}

// writeKeys 直接寫帳號的公鑰檔。
func (h *hostFixture) writeKeys(content string) {
	h.t.Helper()
	if err := os.WriteFile(workDir+"/keys", []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
	h.sh(fmt.Sprintf(`d=/home/%[1]s/.ssh; mkdir -p $d && cp %[2]s/keys $d/authorized_keys && chmod 700 $d && chmod 600 $d/authorized_keys && chown -R %[1]s $d && chgrp -R %[1]s $d`, account, workDir))
}

func TestHostDeployRefusals(t *testing.T) {
	cases := []struct {
		name, step, reason string
		setup              func(*hostFixture, *DeployParams)
	}{
		{"不是 root", "root", model.ExecutorHostNotRoot, func(h *hostFixture, _ *DeployParams) { h.uid = 65534 }},
		{"缺少 visudo", "tools", model.ExecutorHostToolMissing, func(h *hostFixture, _ *DeployParams) { h.replaceTool("visudo", "") }},
		{"缺少建帳號程式", "tools", model.ExecutorHostToolMissing, func(h *hostFixture, _ *DeployParams) {
			for _, tool := range []string{"useradd", "adduser"} {
				if h.sh("command -v "+tool+" || true") != "" {
					h.replaceTool(tool, "")
				}
			}
		}},
		{"另一支正在執行", "lock", model.ExecutorHostBusy, func(h *hostFixture, p *DeployParams) { h.holdRunning(*p) }},
		{"沒有規則目錄", "sudoers", model.ExecutorHostSudoersDirNotUsed, func(h *hostFixture, _ *DeployParams) { h.sh("rm -rf /etc/sudoers.d") }},
		{"沒有引入規則目錄", "sudoers", model.ExecutorHostSudoersDirNotUsed, func(h *hostFixture, _ *DeployParams) {
			h.sh(`sed -i 's/^[@#]includedir/# includedir/' /etc/sudoers`)
		}},
		{"規則目錄可被他人寫入", "sudoers", model.ExecutorHostSudoersDirNotUsed, func(h *hostFixture, _ *DeployParams) { h.sh("chmod 777 /etc/sudoers.d") }},
		{"現有設定語法有誤", "sudoers", model.ExecutorHostSudoersInvalid, func(h *hostFixture, _ *DeployParams) {
			h.sh("echo 'broken ALL=(root NOPASSWD' >/etc/sudoers.d/broken; chmod 440 /etc/sudoers.d/broken")
		}},
		{"規則路徑所在目錄可被他人寫入", "tool_path", model.ExecutorHostToolPathUnsafe, func(h *hostFixture, _ *DeployParams) {
			h.fakeTools("chmod 777 /srv/ehp/bin", "/srv/ehp/bin")
		}},
		{"規則路徑的上層目錄可被他人寫入", "tool_path", model.ExecutorHostToolPathUnsafe, func(h *hostFixture, _ *DeployParams) {
			h.fakeTools("chmod 775 /srv/ehp", "/srv/ehp/bin")
		}},
		{"規則程式不屬於 root", "tool_path", model.ExecutorHostToolPathUnsafe, func(h *hostFixture, _ *DeployParams) {
			h.fakeTools("chown 65534 /srv/ehp/bin/chpasswd", "/srv/ehp/bin")
		}},
		{"規則路徑經他人的連結", "tool_path", model.ExecutorHostToolPathUnsafe, func(h *hostFixture, _ *DeployParams) {
			h.fakeTools("mkdir /srv/ehp/u; chown 65534 /srv/ehp/u; ln -s /srv/ehp/bin /srv/ehp/u/mid; ln -s /srv/ehp/u/mid /srv/ehp/link", "/srv/ehp/link")
		}},
		{"搜尋路徑中沒有改密程式", "tool_path", model.ExecutorHostToolMissing, func(h *hostFixture, _ *DeployParams) {
			h.fakeTools("rm /srv/ehp/bin/chpasswd", "/srv/ehp/bin")
		}},
		{"帳號已存在", "account", model.ExecutorHostAccountExists, func(h *hostFixture, _ *DeployParams) { h.addUser(account, "someone else") }},
		{"標記不同的平台帳號", "account", model.ExecutorHostAccountExists, func(h *hostFixture, _ *DeployParams) {
			h.addUser(account, "Custodexa executor "+strings.Repeat("f", 32))
		}},
		{"家目錄路徑已被占用", "home", model.ExecutorHostHomePathOccupied, func(h *hostFixture, _ *DeployParams) { h.sh("mkdir /home/" + account) }},
		{"家目錄路徑是失效的連結", "home", model.ExecutorHostHomePathOccupied, func(h *hostFixture, _ *DeployParams) {
			h.sh("ln -s /nowhere /home/" + account)
		}},
		{"家目錄可被群組寫入", "files", model.ExecutorHostAccountFilesUnsafe, adopted("chmod 775 /home/" + account)},
		{"家目錄屬於別人", "files", model.ExecutorHostAccountFilesUnsafe, adopted("chown 65534 /home/" + account)},
		{"家目錄是連結", "files", model.ExecutorHostAccountFilesUnsafe, adopted("mv /home/" + account + " /home/real; ln -s /home/real /home/" + account)},
		{".ssh 是連結", "files", model.ExecutorHostAccountFilesUnsafe, adopted("cd /home/" + account + "; mv .ssh other; ln -s other .ssh")},
		{"authorized_keys 是連結", "files", model.ExecutorHostAccountFilesUnsafe, adopted("cd /home/" + account + "/.ssh; rm authorized_keys; ln -s /etc/shadow authorized_keys")},
		{"authorized_keys 是目錄", "files", model.ExecutorHostAccountFilesUnsafe, adopted("cd /home/" + account + "/.ssh; rm authorized_keys; mkdir authorized_keys; chown " + account + " authorized_keys")},
		{"authorized_keys 可被他人寫入", "files", model.ExecutorHostAccountFilesUnsafe, adopted("chmod 666 /home/" + account + "/.ssh/authorized_keys")},
		{"主機的家目錄含特殊字元", "account", model.ExecutorHostHostValueInvalid, func(h *hostFixture, p *DeployParams) {
			adopted("true")(h, p)
			h.setPasswdField(account, 6, "/home/a b$(id)")
		}},
		{"規則檔屬於另一個帳號", "rule_file", model.ExecutorHostRuleFileConflict, func(h *hostFixture, _ *DeployParams) {
			h.writeRule(strings.ReplaceAll(ruleContent("/usr/sbin/chpasswd", "/usr/bin/tar"), account, "other-exec"))
		}},
		{"規則檔被改過", "rule_file", model.ExecutorHostRuleFileConflict, func(h *hostFixture, _ *DeployParams) {
			h.writeRule(ruleContent("/usr/sbin/chpasswd", "/usr/bin/tar") + account + " ALL=(root) NOPASSWD: ALL\n")
		}},
		{"連線來源不在清單", "source", model.ExecutorHostSourceNotInList, sourceCase("192.0.2.10 1 198.51.100.1 22", "192.0.2.9,10.0.0.0/8,2001:db8::/32")},
		{"連線來源不在 IPv4 網段", "source", model.ExecutorHostSourceNotInList, sourceCase("10.0.1.0 1 198.51.100.1 22", "10.0.0.0/24")},
		{"連線來源不在 IPv6 網段", "source", model.ExecutorHostSourceNotInList, sourceCase("2001:db8:0:1::1 1 2001:db8::1 22", "2001:db8::/65")},
		{"同名群組已存在", "group", model.ExecutorHostGroupExists, func(h *hostFixture, _ *DeployParams) { h.sh("echo '" + account + ":x:4321:' >>/etc/group") }},
		{"同名群組只在名稱服務", "group", model.ExecutorHostGroupExists, func(h *hostFixture, _ *DeployParams) {
			h.replaceTool("getent", "[ \"$1 $2\" != 'group "+account+"' ] || { echo '"+account+":x:70000:'; exit 0; }\nexec $real \"$@\"\n")
		}},
		{"家目錄的上層不存在", "home", model.ExecutorHostHomeParentNotWritable, func(h *hostFixture, _ *DeployParams) { h.sh("rm -rf /home") }},
		{"家目錄的上層唯讀", "home", model.ExecutorHostHomeParentNotWritable, func(h *hostFixture, _ *DeployParams) {
			if !h.mount("/home", "ro") {
				h.t.Skip("容器沒有掛載權限")
			}
		}},
		{"讀不到連線來源", "source", model.ExecutorHostSourceUnknown, sourceCase("", "10.0.0.0/8")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			tc.setup(h, &p)
			h.mustRefuse(func() outcome { return h.deploy(p) }, tc.step, tc.reason)
		})
	}
}

// adopted 先有一個別人建立、已有公鑰的帳號並指定接管，再套用 damage。
func adopted(damage string) func(*hostFixture, *DeployParams) {
	return func(h *hostFixture, p *DeployParams) {
		h.addUser(account, "someone else")
		h.writeKeys(testPublicKey(h.t) + " admin\n")
		h.sh(damage)
		p.Adopt = true
	}
}

func sourceCase(connection, list string) func(*hostFixture, *DeployParams) {
	return func(h *hostFixture, p *DeployParams) {
		if connection != "" {
			h.env = []string{"SSH_CONNECTION=" + connection}
		}
		p.SourceRestriction = list
	}
}

func (h *hostFixture) writeRule(content string) {
	h.t.Helper()
	if err := os.WriteFile(ruleFile, []byte(content), 0o440); err != nil {
		h.t.Fatal(err)
	}
	h.sh("chown 0:0 " + ruleFile + " && visudo -c")
}

// fakeTools 把 sudo 的搜尋路徑指到自備的目錄，裡面放兩支同名程式，再套用 damage。
func (h *hostFixture) fakeTools(damage, search string) {
	h.t.Helper()
	h.sh(`mkdir -p /srv/ehp/bin && for f in chpasswd tar; do printf '#!/bin/sh\n' >/srv/ehp/bin/$f; done && chmod 755 /srv /srv/ehp /srv/ehp/bin /srv/ehp/bin/*
		sed -i '/^Defaults.*secure_path/d' /etc/sudoers && echo 'Defaults secure_path="` + search + `"' >>/etc/sudoers && visudo -c
		` + damage)
}

// holdRunning 讓另一支腳本停在檢查段的中途（已取得鎖、尚未寫入），直到測試結束。
func (h *hostFixture) holdRunning(p DeployParams) {
	h.t.Helper()
	s, err := BuildDeploy(p)
	if err != nil {
		h.t.Fatal(err)
	}
	s = inject(h.t, s, "\tflock -n 8 || cx_fail EXECUTOR_HOST_BUSY\n", "\techo held >"+workDir+"/held; sleep 60; exit 1\n")
	cmd := h.command(string(s.Text))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(workDir + "/held"); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	h.t.Fatal("另一支腳本沒有取得鎖")
}

func TestHostDeploySourceMatches(t *testing.T) {
	for name, tc := range map[string][2]string{
		"IPv4 位址":  {"192.0.2.9", "10.0.0.0/8,192.0.2.9"},
		"IPv4 網段":  {"10.255.1.2", "10.0.0.0/8"},
		"IPv4 非八位": {"10.0.3.255", "10.0.2.0/23"},
		"IPv6 位址":  {"2001:db8::9", "10.0.0.0/8,2001:db8::9"},
		"IPv6 網段":  {"2001:db8:0:0:7fff::1", "2001:db8::/65"},
	} {
		t.Run(name, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			sourceCase(tc[0]+" 1 198.51.100.1 22", tc[1])(h, &p)
			h.mustDeploy(p)
		})
	}
}

// TestHostScriptRevalidatesParams 略過伺服端驗證、直接把不合規的值填進腳本：腳本自己也要拒絕，且主機不變。
func TestHostScriptRevalidatesParams(t *testing.T) {
	deploy := map[string]func(*DeployParams){
		"帳號名含空白":    func(p *DeployParams) { p.Account = "bad name" },
		"帳號名含冒號":    func(p *DeployParams) { p.Account = "bad:0" },
		"帳號名過長":     func(p *DeployParams) { p.Account = strings.Repeat("a", 33) },
		"標記過短":      func(p *DeployParams) { p.Marker = "abc" },
		"標記含冒號":     func(p *DeployParams) { p.Marker = testMarker[:31] + ":" },
		"公鑰型別":      func(p *DeployParams) { p.PublicKey = "ssh-dss AAAA" },
		"公鑰含換行":     func(p *DeployParams) { p.PublicKey += "\nssh-ed25519 AAAA" },
		"公鑰帶選項":     func(p *DeployParams) { p.PublicKey = `command="id" ` + p.PublicKey },
		"註解含空白":     func(p *DeployParams) { p.KeyComment = "a b" },
		"先前公鑰":      func(p *DeployParams) { p.PreviousPublicKey = "x" },
		"預期 uid":    func(p *DeployParams) { uid := int64(-1); p.ExpectedHostUID = &uid },
		"來源含引號":     func(p *DeployParams) { p.SourceRestriction = `10.0.0.1" x` },
		"來源前綴長度為 0": func(p *DeployParams) { p.SourceRestriction = "0.0.0.0/0" },
		"來源為主機名":    func(p *DeployParams) { p.SourceRestriction = "beef" },
	}
	for name, damage := range deploy {
		t.Run("佈署/"+name, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			h.env = []string{"SSH_CONNECTION=10.0.0.1 1 198.51.100.1 22"}
			damage(&p)
			s, err := renderDeploy(p)
			if err != nil {
				t.Fatal(err)
			}
			h.mustRefuse(func() outcome { return h.run(s) }, "params", model.ExecutorHostParamInvalid)
		})
	}
	t.Run("佈署/接管旗標", func(t *testing.T) {
		h := newHost(t)
		s, err := renderDeploy(validDeploy(t))
		if err != nil {
			t.Fatal(err)
		}
		s = assign(t, s, "CX_ADOPT", "2")
		h.mustRefuse(func() outcome { return h.run(s) }, "params", model.ExecutorHostParamInvalid)
	})
	created, adopted := model.ExecutorHostOriginCreated, model.ExecutorHostOriginAdopted
	remove := []struct{ name, origin, variable, value string }{
		{"帳號名", created, "CX_ACCOUNT", "bad name"},
		{"來源", created, "CX_ORIGIN", "other"},
		{"標記", created, "CX_MARKER", ""},
		{"uid", created, "CX_UID", "-1"},
		{"家目錄含空白", created, "CX_HOME", "/home/a b"},
		{"公鑰", adopted, "CX_OLD_KEY", ""},
		{"標記", adopted, "CX_MARKER", "abc"},
		// 該來源用不到的欄位：正常的腳本裡沒有，出現時一樣要合形狀
		{"用不到的公鑰", created, "CX_OLD_KEY", "not a key"},
		{"用不到的 uid", adopted, "CX_UID", "-1"},
		{"用不到的家目錄", adopted, "CX_HOME", "/home/a b"},
	}
	for _, tc := range remove {
		t.Run("移除/"+tc.origin+"/"+tc.name, func(t *testing.T) {
			h := newHost(t)
			d := validDeploy(t)
			p := createdRecord(t, h.mustDeploy(d))
			p.Origin, p.DeployedPublicKey = tc.origin, d.PublicKey
			s, err := BuildRemove(p)
			if err != nil {
				t.Fatal(err)
			}
			s = assign(t, s, tc.variable, tc.value)
			h.mustRefuse(func() outcome { return h.run(s) }, "params", model.ExecutorHostParamInvalid)
		})
	}
}

// assign 把腳本開頭的變數指定換成 value；原本沒有這個變數時補一列。
func assign(t *testing.T, s Script, variable, value string) Script {
	t.Helper()
	line := variable + "='" + value + "'\n"
	text := string(s.Text)
	re := regexp.MustCompile(`(?m)^` + variable + `='[^'\n]*'\n`)
	if n := len(re.FindAllString(text, -1)); n == 1 {
		text = re.ReplaceAllLiteralString(text, line)
	} else if n == 0 {
		text = strings.Replace(text, "CX_ACCOUNT='", line+"CX_ACCOUNT='", 1)
	}
	if strings.Count(text, line) != 1 {
		t.Fatalf("沒有恰好指定一次 %s", variable)
	}
	s.Text = []byte(text)
	return s
}

// TestHostScriptChecksFixedValues 固定值遺失或不合形狀時不寫入主機。前綴不對時沒有結果列可用，只送出固定的提示。
func TestHostScriptChecksFixedValues(t *testing.T) {
	builds := map[string]func(*testing.T, *hostFixture) Script{
		"佈署": func(t *testing.T, _ *hostFixture) Script {
			s, err := BuildDeploy(validDeploy(t))
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		"移除": func(t *testing.T, h *hostFixture) Script {
			s, err := BuildRemove(createdRecord(t, h.mustDeploy(validDeploy(t))))
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
	}
	headLost := func(t *testing.T, h *hostFixture, s Script) {
		t.Helper()
		before := h.snapshot()
		out, _ := h.command(string(s.Text)).Output()
		if diff := diffState(before, h.snapshot()); len(diff) > 0 {
			t.Errorf("主機狀態有變化:\n%s", strings.Join(diff, "\n"))
		}
		if string(out) != "\n"+HeadLostLine+"\n" {
			t.Errorf("應只有固定的提示: %q", out)
		}
	}
	for action, build := range builds {
		for name, value := range map[string]string{
			"空值": "", "過短": "CXR-0123", "過長": "CXR-" + testMarker + "0", "沒有開頭": "0000" + testMarker, "大寫": "CXR-" + strings.ToUpper(testMarker), "含空白": "CXR-" + testMarker[:31] + " ",
		} {
			t.Run(action+"/前綴"+name, func(t *testing.T) {
				h := newHost(t)
				headLost(t, h, assign(t, build(t, h), "CX_PREFIX", value))
			})
		}
		// 登入殼層的啟動檔從標準輸入讀走開頭幾列時，前綴那一列就不見了
		for n := 1; n <= 2; n++ {
			t.Run(fmt.Sprintf("%s/開頭 %d 列遺失", action, n), func(t *testing.T) {
				h := newHost(t)
				s := build(t, h)
				lines := strings.SplitN(string(s.Text), "\n", n+1)
				if !strings.HasPrefix(lines[0], "CX_PREFIX=") {
					t.Fatalf("第一列不是前綴: %q", lines[0])
				}
				s.Text = []byte(lines[n])
				headLost(t, h, s)
			})
		}
		for _, tc := range [][2]string{
			{"CX_RULE_NAME", ""}, {"CX_RULE_NAME", "a.b"}, {"CX_RULE_NAME", "../x"}, {"CX_RULE_NAME", "a b"},
			{"CX_GECOS_PREFIX", ""}, {"CX_GECOS_PREFIX", "a:b"}, {"CX_GECOS_PREFIX", " a"},
			{"CX_LIMIT_SECONDS", ""}, {"CX_LIMIT_SECONDS", "0"}, {"CX_LIMIT_SECONDS", "9x"}, {"CX_LIMIT_SECONDS", "999999"},
			{"CX_DIAG_MAX", ""}, {"CX_DIAG_MAX", "x"}, {"CX_KEY_MAX", ""}, {"CX_KEY_MAX", "-1"},
		} {
			t.Run(fmt.Sprintf("%s/%s=%q", action, tc[0], tc[1]), func(t *testing.T) {
				h := newHost(t)
				s := assign(t, build(t, h), tc[0], tc[1])
				h.mustRefuse(func() outcome { return h.run(s) }, "params", model.ExecutorHostParamInvalid)
			})
		}
	}
}

// TestHostNameServiceFlag 查無帳號時的提示旗標：只有本機檔時不附；設定列了 sss 時要主機上有它的
// 服務端點才附；其餘外部來源照設定附。
func TestHostNameServiceFlag(t *testing.T) {
	const pipes = "/var/lib/sss/pipes"
	for _, tc := range []struct {
		name, passwd string
		endpoint     bool
		want         string
	}{
		{"映像的預設設定", "", false, ""},
		{"只有本機檔", "files systemd", false, ""},
		{"列了 sss 而沒有啟用", "files sss systemd", false, ""},
		{"列了 sss 且有服務端點", "files sss systemd", true, model.ExecutorHostFlagExternalNameService},
		{"有服務端點而設定沒有列 sss", "files", true, ""},
		{"其他外部來源", "files ldap", false, model.ExecutorHostFlagExternalNameService},
		{"未啟用的 sss 之後還有其他外部來源", "sss [NOTFOUND=continue] files winbind", false, model.ExecutorHostFlagExternalNameService},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t)
			if tc.passwd != "" {
				h.sh(`touch /etc/nsswitch.conf; sed -i '/^passwd:/d' /etc/nsswitch.conf; echo 'passwd: ` + tc.passwd + `' >>/etc/nsswitch.conf`)
			}
			t.Logf("設定: %q", h.sh("grep '^passwd:' /etc/nsswitch.conf || true"))
			if tc.endpoint {
				if _, err := os.Stat("/var/lib/sss"); os.IsNotExist(err) {
					t.Cleanup(func() { h.sh("rm -rf /var/lib/sss") })
				}
				h.sh("mkdir -p " + pipes + "; rm -f " + pipes + "/nss")
				// 端點在、服務不回應：正是「目錄服務暫時連不上」的情形
				l, err := net.ListenUnix("unix", &net.UnixAddr{Name: pipes + "/nss", Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				l.SetUnlinkOnClose(false)
				_ = l.Close()
				t.Cleanup(func() { h.sh("rm -f " + pipes + "/nss") })
			}
			if got := strings.Join(h.mustDeploy(validDeploy(t)).flags, ","); got != tc.want {
				t.Errorf("旗標 = %q，預期 %q", got, tc.want)
			}
		})
	}
}

// TestHostDeployWriteFailures 寫入段失敗後，原有的規則檔就是動手前的那一份、沒有暫存檔殘留。
func TestHostDeployWriteFailures(t *testing.T) {
	const (
		afterRuleWrite = "\t) || cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED \"rule file not written\"\n"
		// 新規則單獨檢查時看的是 .new 檔，整體檢查看的是主設定檔
		rejectSyntax = "case \"$*\" in *.new) echo 'parse error near line 1' >&2; exit 1;; esac\nexec $real \"$@\"\n"
		// 檢查段的整體檢查照常，規則檔換上之後的那一次失敗
		rejectOverall = "n=$(cat " + workDir + "/n 2>/dev/null || echo 0)\ncase \"$*\" in *' /etc/sudoers') n=$((n+1)); echo $n >" + workDir + "/n; [ $n -lt 2 ] || { echo 'other file broken' >&2; exit 1; };; esac\nexec $real \"$@\"\n"
	)
	cases := []struct {
		name, reason, diag string
		inject             func(*hostFixture, Script) Script
	}{
		{"規則語法檢查失敗", model.ExecutorHostRuleSyntaxFailed, "parse error near line 1", func(h *hostFixture, s Script) Script {
			h.replaceTool("visudo", rejectSyntax)
			return s
		}},
		{"整體檢查失敗", model.ExecutorHostRuleSyntaxFailed, "other file broken", func(h *hostFixture, s Script) Script {
			h.replaceTool("visudo", rejectOverall)
			return s
		}},
		{"寫入不完整而語法仍正確", model.ExecutorHostRuleWriteFailed, "rule file incomplete", func(h *hostFixture, s Script) Script {
			return inject(h.t, s, afterRuleWrite, "\tsed -i 2d \"${cx_rule_new}\"\n")
		}},
		{"內容落不到磁碟", model.ExecutorHostRuleWriteFailed, "rule file not flushed", func(h *hostFixture, s Script) Script {
			// 公鑰檔先寫也先落盤，讓它照常，只有規則檔失敗
			h.replaceTool("sync", "case \"$*\" in /etc/sudoers.d/*) echo 'Input/output error' >&2; exit 1;; esac\n")
			return s
		}},
		{"磁碟已滿", model.ExecutorHostRuleWriteFailed, "rule file not written", func(h *hostFixture, s Script) Script {
			h.sh("cp -a /etc/sudoers.d " + workDir + "/rules")
			if !h.mount("/etc/sudoers.d", "size=64k,mode=0755") {
				h.t.Skip("容器沒有掛載權限")
			}
			h.sh("cp -a " + workDir + "/rules/. /etc/sudoers.d/; dd if=/dev/zero of=/etc/sudoers.d/fill.er bs=4k 2>/dev/null || true")
			return s
		}},
	}
	for _, tc := range cases {
		for _, existing := range []bool{true, false} {
			name := tc.name + "/原本沒有規則檔"
			if existing {
				name = tc.name + "/重新佈署"
			}
			t.Run(name, func(t *testing.T) {
				h, p := newHost(t), validDeploy(t)
				if existing {
					h.mustDeploy(p)
					// 與這次要寫的內容不同但仍是平台的格式，才分得出是不是還原成原內容
					h.writeRule(ruleContent("/usr/sbin/chpasswd", "/opt/tar"))
				}
				s, err := BuildDeploy(p)
				if err != nil {
					t.Fatal(err)
				}
				s = tc.inject(h, s)
				before := h.ruleState()
				o := h.run(s)
				h.mustEnd(o, "fail write rule "+tc.reason)
				if !strings.Contains(o.diag, tc.diag) {
					t.Errorf("診斷文字 = %q，預期含 %q", o.diag, tc.diag)
				}
				if after := h.ruleState(); after != before {
					t.Errorf("規則目錄沒有回到原狀:\n前 %s\n後 %s", before, after)
				}
				h.noLeftovers()
			})
		}
	}
}

// ruleState 規則目錄每個檔的名稱、權限、擁有者、大小、inode、修改時間與內容雜湊。
func (h *hostFixture) ruleState() string {
	h.t.Helper()
	return h.sh(`cd /etc/sudoers.d; for f in * .[!.]*; do [ -e "$f" ] || continue; stat -c '%n %a %u:%g %s %i %Y' "$f"; sha256sum <"$f"; done`)
}

// TestHostScriptSurvivesStdinReaders 腳本中段有會讀標準輸入的程式時，其餘步驟仍然完整執行。
func TestHostScriptSurvivesStdinReaders(t *testing.T) {
	h, p := newHost(t), validDeploy(t)
	t.Logf("sh = %s", h.sh(`readlink -f "$(command -v sh)"`))
	reader := "\tcat >>" + workDir + "/eaten; head -c 1 >>" + workDir + "/eaten; read -r cx_eaten; sh -c 'cat' >>" + workDir + "/eaten; echo ran >>" + workDir + "/readers\n"
	s, err := BuildDeploy(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, anchor := range []string{"\tcx_check_sudoers_syntax\n\tcx_read_connection\n", "\tcx_begin_write\n", "\tcx_write_rule\n"} {
		s = inject(t, s, anchor, reader)
	}
	o := h.run(s)
	h.mustEnd(o, "ok")
	h.assertOpenAccount(o)
	h.assertDeployed("/home/"+account, p.PublicKey+" "+p.KeyComment+"\n")
	if got := h.read(workDir + "/eaten"); got != "" {
		t.Errorf("讀到了腳本內容: %q", got)
	}
	if got := h.read(workDir + "/readers"); got != "ran\nran\nran\n" {
		t.Errorf("插入的程式沒有都執行: %q", got)
	}
}
