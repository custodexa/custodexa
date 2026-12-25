package executorhost

import (
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/custodexa/backend/internal/model"
)

const accountHome = "/home/" + account

func TestHostRemoveCreated(t *testing.T) {
	t.Run("正常移除", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.sh("mkdir " + accountHome + "/data; ln -s /etc/passwd " + accountHome + "/data/link")
		before := h.read("/etc/passwd")
		h.mustEnd(h.remove(rec), "ok")
		h.assertRemoved()
		if want := strings.ReplaceAll(before, strings.Join(h.passwdIn(before), ":")+"\n", ""); h.read("/etc/passwd") != want {
			t.Error("帳號檔除了被移除的那一列之外有其他變化")
		}
		// 專屬群組也不留，同一個名稱可以再建立
		h.mustDeploy(validDeploy(t))
	})
	t.Run("帳號已不存在", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.sh("if command -v userdel; then userdel -r " + account + "; else deluser --remove-home " + account + "; fi")
		h.mustEnd(h.remove(rec), "ok")
		h.assertRemoved()
	})
	t.Run("規則檔屬於另一個帳號", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.writeRule(strings.ReplaceAll(h.read(ruleFile), account, "other-exec"))
		rules := h.ruleState()
		o := h.remove(rec)
		h.mustEnd(o, "ok")
		if strings.Join(o.flags, ",") != model.ExecutorHostFlagRuleFileKept {
			t.Errorf("旗標 = %v", o.flags)
		}
		if h.ruleState() != rules {
			t.Error("屬於另一個帳號的規則檔被動過")
		}
		if h.passwd(account) != nil {
			t.Error("帳號應已移除")
		}
		h.absent(accountHome)
	})
	t.Run("刪規則後刪帳號前中斷", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		s, err := BuildRemove(rec)
		if err != nil {
			t.Fatal(err)
		}
		o := h.run(inject(t, s, "\tcx_step=delete\n", "\tkill -9 $$\n"))
		if o.end != "" {
			t.Errorf("中斷後不應有結束列: %q", o.end)
		}
		h.absent(ruleFile)
		if h.passwd(account) == nil {
			t.Error("中斷時帳號應仍在")
		}
		h.sh("visudo -c")
		h.mustEnd(h.remove(rec), "ok")
		h.assertRemoved()
	})
}

// passwdIn 內容中專用帳號的那一列。
func (h *hostFixture) passwdIn(content string) []string {
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, account+":") {
			return strings.Split(line, ":")
		}
	}
	h.t.Fatal("沒有專用帳號的列")
	return nil
}

// adoptedRecord 紀錄為接管時送出的移除參數。
func adoptedRecord(p DeployParams) RemoveParams {
	return RemoveParams{Account: p.Account, Origin: model.ExecutorHostOriginAdopted, Marker: p.Marker, DeployedPublicKey: p.PublicKey}
}

// accountState 接管的帳號不能被動到的部分：帳號列、密碼檔的列、公鑰檔、家目錄裡的 file。
func (h *hostFixture) accountState() string {
	h.t.Helper()
	return strings.Join(h.passwd(account), ":") + "\n" + h.sh("grep '^"+account+":' /etc/shadow; cat "+accountHome+"/file "+accountHome+"/.ssh/authorized_keys")
}

func (h *hostFixture) assertKept(want string) {
	h.t.Helper()
	if h.passwd(account) == nil {
		h.t.Fatal("接管的帳號被刪掉了")
	}
	if got := h.accountState(); got != want {
		h.t.Errorf("接管的帳號有變化:\n%s\n原為:\n%s", got, want)
	}
	h.absent(ruleFile)
	h.sh("visudo -c")
	h.noLeftovers()
}

func (h *hostFixture) assertRemoved() {
	h.t.Helper()
	if h.passwd(account) != nil || h.sh("grep '^"+account+":' /etc/shadow /etc/group || true") != "" {
		h.t.Error("帳號或群組仍在")
	}
	h.absent(accountHome)
	h.absent(ruleFile)
	h.sh("visudo -c")
	h.noLeftovers()
}

// TestHostRemoveCreatedRefusals 平台建立的帳號，任一核對不符就停下、主機不變。
// 紀錄為接管的也逐項核對；例外是拿紀錄來比的那幾項：註解欄不符或空白就是接管的帳號，uid 與家目錄不與紀錄比對。
func TestHostRemoveCreatedRefusals(t *testing.T) {
	cases := []struct {
		name, step, reason string
		damage             func(*hostFixture, *RemoveParams)
	}{
		{"沒有刪帳號的程式", "tools", model.ExecutorHostToolMissing, func(h *hostFixture, _ *RemoveParams) {
			tool := "userdel"
			if h.busybox() {
				tool = "deluser"
			}
			h.replaceTool(tool, "")
		}},
		{"註解欄不符", "account", model.ExecutorHostRemoveMarkerMismatch, func(h *hostFixture, _ *RemoveParams) {
			h.setPasswdField(account, 5, "Custodexa executor "+strings.Repeat("f", 32))
		}},
		{"註解欄空白", "account", model.ExecutorHostRemoveMarkerMismatch, func(h *hostFixture, _ *RemoveParams) { h.setPasswdField(account, 5, "") }},
		{"uid 不符", "account", model.ExecutorHostRemoveUIDMismatch, func(_ *hostFixture, p *RemoveParams) { *p.HostUID += 7 }},
		{"家目錄被改成系統目錄", "home", model.ExecutorHostRemoveHomeUnsafe, func(h *hostFixture, _ *RemoveParams) {
			h.setPasswdField(account, 6, "/var")
		}},
		{"家目錄與紀錄都是系統目錄", "home", model.ExecutorHostRemoveHomeUnsafe, func(h *hostFixture, p *RemoveParams) {
			h.setPasswdField(account, 6, "/var")
			p.HostHome = "/var"
		}},
		{"家目錄末段不是帳號名", "home", model.ExecutorHostRemoveHomeUnsafe, func(h *hostFixture, p *RemoveParams) {
			p.HostHome = "/srv/ehp/shared"
			h.sh("mkdir -p /srv/ehp && cp -a " + accountHome + " " + p.HostHome)
			h.setPasswdField(account, 6, p.HostHome)
		}},
		{"家目錄是符號連結", "home", model.ExecutorHostRemoveHomeUnsafe, func(h *hostFixture, _ *RemoveParams) {
			h.sh("mv " + accountHome + " /home/real; ln -s /home/real " + accountHome + "; chown -h " + account + " " + accountHome)
		}},
		{"家目錄擁有者不符", "home", model.ExecutorHostRemoveHomeUnsafe, func(h *hostFixture, _ *RemoveParams) { h.sh("chown 0 " + accountHome) }},
		{"家目錄含上層參照", "home", model.ExecutorHostRemoveHomeUnsafe, func(h *hostFixture, p *RemoveParams) {
			p.HostHome = "/home/../home/" + account
			h.setPasswdField(account, 6, p.HostHome)
		}},
		{"家目錄不等於紀錄", "home", model.ExecutorHostRemoveHomeMismatch, func(h *hostFixture, _ *RemoveParams) {
			h.sh("mkdir -p /srv/ehp && cp -a " + accountHome + " /srv/ehp/" + account)
			h.setPasswdField(account, 6, "/srv/ehp/"+account)
		}},
		{"另一個帳號共用家目錄", "shared", model.ExecutorHostRemoveShared, func(h *hostFixture, _ *RemoveParams) {
			h.addUser("neighbour", "")
			h.setPasswdField("neighbour", 6, accountHome+"/")
		}},
		{"另一個帳號同 uid", "shared", model.ExecutorHostRemoveShared, func(h *hostFixture, _ *RemoveParams) {
			h.addUser("neighbour", "")
			h.setPasswdField("neighbour", 3, h.passwd(account)[2])
		}},
		{"家目錄下有掛載點", "mounts", model.ExecutorHostRemoveMountPoint, func(h *hostFixture, _ *RemoveParams) {
			h.sh("mkdir " + accountHome + "/data")
			if !h.mount(accountHome+"/data", "size=64k") {
				h.t.Skip("容器沒有掛載權限")
			}
		}},
		{"帳號仍有行程", "processes", model.ExecutorHostRemoveProcesses, func(h *hostFixture, p *RemoveParams) {
			cmd := exec.Command("sleep", "60")
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(*p.HostUID), Gid: uint32(*p.HostUID)}}
			if err := cmd.Start(); err != nil {
				h.t.Fatal(err)
			}
			h.t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		}},
	}
	againstRecord := []string{"註解欄不符", "註解欄空白", "uid 不符", "家目錄不等於紀錄"}
	for _, origin := range []string{model.ExecutorHostOriginCreated, model.ExecutorHostOriginAdopted} {
		for _, tc := range cases {
			if origin == model.ExecutorHostOriginAdopted && slices.Contains(againstRecord, tc.name) {
				continue
			}
			t.Run(origin+"/"+tc.name, func(t *testing.T) {
				h, p := newHost(t), validDeploy(t)
				rec := createdRecord(t, h.mustDeploy(p))
				rec.Origin, rec.DeployedPublicKey = origin, p.PublicKey
				tc.damage(h, &rec)
				// 狀態比對涵蓋規則檔：任一核對不符時規則檔也不能被動
				h.mustRefuse(func() outcome { return h.remove(rec) }, tc.step, tc.reason)
				if h.t.Failed() {
					return
				}
				if _, err := exec.Command("test", "-f", ruleFile).Output(); err != nil {
					t.Error("規則檔應仍在")
				}
			})
		}
	}
}

// TestHostRemoveRecordedAsAdopted 紀錄為接管，主機上的帳號卻是平台建立的（註解欄等於標記）：
// 帳號與家目錄一併刪除，不能留在主機上而回報成功。註解欄不等於標記的，帳號一律不動。
func TestHostRemoveRecordedAsAdopted(t *testing.T) {
	created := func(t *testing.T, o outcome, uid string) {
		t.Helper()
		if o.values["origin"] != model.ExecutorHostOriginCreated || o.values["uid"] != uid || o.values["home"] != accountHome {
			t.Errorf("動手前回報的值 = %v，預期由平台建立、uid %s", o.values, uid)
		}
	}
	t.Run("指定接管而主機上沒有這個帳號", func(t *testing.T) {
		h, p := newHost(t), validDeploy(t)
		p.Adopt = true
		h.mustDeploy(p)
		uid := h.passwd(account)[2]
		o := h.remove(adoptedRecord(p))
		h.mustEnd(o, "ok")
		created(t, o, uid)
		h.assertRemoved()
		h.mustRedeploy(validDeploy(t))
	})
	t.Run("接管的帳號被刪，由平台重建成不同 uid", func(t *testing.T) {
		h, p := newHost(t), validDeploy(t)
		adopted("true")(h, &p)
		rec := createdRecord(t, h.mustDeploy(p))
		if rec.Origin != model.ExecutorHostOriginAdopted {
			t.Fatalf("第一次佈署的來源 = %q", rec.Origin)
		}
		h.sh("if command -v userdel; then userdel -r " + account + "; else deluser --remove-home " + account + "; fi")
		h.addUser("neighbour", "")
		h.setPasswdField("neighbour", 3, strconv.FormatInt(*rec.HostUID, 10))
		h.mustDeploy(p)
		uid := h.passwd(account)[2]
		if uid == strconv.FormatInt(*rec.HostUID, 10) {
			t.Fatal("重建後的 uid 沒有改變，這一例沒有驗到東西")
		}
		// 紀錄裡是舊的 uid 與家目錄
		rec.DeployedPublicKey, rec.HostHome = p.PublicKey, "/srv/ehp/"+account
		o := h.remove(rec)
		h.mustEnd(o, "ok")
		created(t, o, uid)
		h.assertRemoved()
		if h.passwd("neighbour") == nil {
			t.Error("別的帳號被刪掉了")
		}
	})
	t.Run("刪到一半，依回報的來源再移除", func(t *testing.T) {
		h, p := newHost(t), validDeploy(t)
		p.Adopt = true
		h.mustDeploy(p)
		uid := h.passwd(account)[2]
		h.sh("echo x >" + accountHome + "/keep")
		h.setImmutable(accountHome+"/keep", true)
		o := h.remove(adoptedRecord(p))
		h.mustEnd(o, "fail write delete "+model.ExecutorHostRemoveAccountFailed)
		created(t, o, uid)
		if h.passwd(account) != nil {
			t.Fatal("這個情境應已刪掉帳號列")
		}
		rec := createdRecord(t, o)
		h.mustEnd(h.remove(rec), "fail write residue "+model.ExecutorHostRemoveResidue)
		h.setImmutable(accountHome+"/keep", false)
		o = h.remove(rec)
		h.mustEnd(o, "ok")
		if len(o.values) > 0 {
			t.Errorf("帳號列已不在，不應回報現況: %v", o.values)
		}
		h.assertRemoved()
	})
	for name, comment := range map[string]string{
		"空白": "", "另一個標記": "Custodexa executor " + strings.Repeat("f", 32), "只有開頭相同": "Custodexa executor", "標記之後還有文字": "Custodexa executor " + testMarker + " x",
	} {
		t.Run("註解欄是"+name, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			h.addUser(account, comment)
			// 建帳號的程式不一定照寫空白的註解欄，直接改成要驗的值
			h.setPasswdField(account, 5, comment)
			if got := h.passwd(account)[4]; got != comment {
				t.Fatalf("註解欄 = %q，這一例沒有驗到東西", got)
			}
			h.writeKeys(testPublicKey(t) + " admin\n")
			h.sh("echo keep >" + accountHome + "/file")
			kept := h.accountState()
			p.Adopt = true
			h.mustDeploy(p)
			o := h.remove(adoptedRecord(p))
			h.mustEnd(o, "ok")
			if len(o.values) != 1 || o.values["origin"] != model.ExecutorHostOriginAdopted {
				t.Errorf("回報的值 = %v", o.values)
			}
			h.assertKept(kept)
		})
	}
}

// TestHostRemoveAdoptedEntryGone 接管的帳號列已不在而家目錄還留著：家目錄是主機上原有的，不動它，只清規則檔並回報成功。
func TestHostRemoveAdoptedEntryGone(t *testing.T) {
	h, p := newHost(t), validDeploy(t)
	h.addUser(account, "someone else")
	h.writeKeys(testPublicKey(t) + " admin\n")
	h.sh("echo keep >" + accountHome + "/file")
	p.Adopt = true
	rec := createdRecord(t, h.mustDeploy(p))
	rec.DeployedPublicKey = p.PublicKey
	if rec.Origin != model.ExecutorHostOriginAdopted {
		t.Fatalf("佈署的來源 = %q", rec.Origin)
	}
	h.sh("if command -v userdel; then userdel " + account + "; else deluser " + account + "; fi")
	if h.passwd(account) != nil {
		t.Fatal("帳號列還在，這一例沒有驗到東西")
	}
	h.stat(ruleFile)
	home := func() map[string]string {
		kept := map[string]string{}
		for path, row := range h.snapshot() {
			if path == accountHome || strings.HasPrefix(path, accountHome+"/") {
				kept[path] = row
			}
		}
		return kept
	}
	before := home()
	for _, path := range []string{accountHome, accountHome + "/file", accountHome + "/.ssh/authorized_keys"} {
		if before[path] == "" {
			t.Fatalf("動手前沒有 %s，這一例沒有驗到東西", path)
		}
	}
	o := h.remove(rec)
	h.mustEnd(o, "ok")
	if len(o.values) > 0 {
		t.Errorf("帳號列已不在，不應回報現況: %v", o.values)
	}
	if diff := diffState(before, home()); len(diff) > 0 {
		t.Errorf("原有的家目錄有變化:\n%s", strings.Join(diff, "\n"))
	}
	h.absent(ruleFile)
	h.sh("visudo -c")
	h.noLeftovers()
}

// TestHostRemoveSystemDirectory 帳號名恰與系統目錄同名、目錄也屬於該帳號、紀錄也相同時，仍不刪系統目錄。
func TestHostRemoveSystemDirectory(t *testing.T) {
	h := newHost(t)
	h.addUser("opt", "Custodexa executor "+testMarker)
	h.setPasswdField("opt", 6, "/opt")
	h.sh("mkdir -p /opt && chown opt /opt")
	t.Cleanup(func() { h.sh("mkdir -p /opt && chown 0:0 /opt") })
	uid, err := strconv.ParseInt(h.passwd("opt")[2], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	p := RemoveParams{Account: "opt", Origin: model.ExecutorHostOriginCreated, Marker: testMarker, HostUID: &uid, HostHome: "/opt"}
	h.mustRefuse(func() outcome { return h.remove(p) }, "home", model.ExecutorHostRemoveHomeUnsafe)
}

// TestHostRemoveAdoptedRefusals 接管的帳號，公鑰檔的路徑不安全時停下，規則檔與連結指向的檔案都不動。
func TestHostRemoveAdoptedRefusals(t *testing.T) {
	for name, damage := range map[string]string{
		"公鑰檔是連結":    "mv authorized_keys /srv/ehp/keys && ln -s /srv/ehp/keys authorized_keys",
		"公鑰目錄是連結":   "mv ../.ssh /srv/ehp/ssh && ln -s /srv/ehp/ssh " + accountHome + "/.ssh",
		"家目錄可被他人寫入": "chmod 777 ..",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.addUser(account, "someone else")
			p := validDeploy(t)
			p.Adopt = true
			h.mustDeploy(p)
			h.sh("mkdir -p /srv/ehp && cd " + accountHome + "/.ssh && " + damage)
			rec := adoptedRecord(p)
			h.mustRefuse(func() outcome { return h.remove(rec) }, "files", model.ExecutorHostAccountFilesUnsafe)
		})
	}
}

// TestHostRemoveAdopted 接管的帳號只移除規則檔與本體相符的那一行公鑰。
func TestHostRemoveAdopted(t *testing.T) {
	h := newHost(t)
	h.addUser(account, "someone else")
	other, sibling := testPublicKey(t), testPublicKey(t)
	kept := "# note\n" + other + " admin\n" + sibling + " custodexa-credential-99\n"
	h.writeKeys(kept)
	p := validDeploy(t)
	p.Adopt = true
	h.mustDeploy(p)
	// 註解被主機上的人改過的那一行仍要認得出來
	h.sh("sed -i 's/" + p.KeyComment + "$/custodexa-credential-1000/' " + accountHome + "/.ssh/authorized_keys")
	h.sh("echo keep >" + accountHome + "/file")
	entry, shadow := h.passwd(account), h.sh("grep '^"+account+":' /etc/shadow")
	h.mustEnd(h.remove(adoptedRecord(p)), "ok")
	if got := h.read(accountHome + "/.ssh/authorized_keys"); got != kept {
		t.Errorf("公鑰檔 = %q，預期 %q", got, kept)
	}
	if strings.Join(h.passwd(account), ":") != strings.Join(entry, ":") || h.sh("grep '^"+account+":' /etc/shadow") != shadow || h.read(accountHome+"/file") != "keep\n" {
		t.Error("接管的帳號與家目錄不應被動")
	}
	h.absent(ruleFile)
	h.sh("visudo -c")
	h.noLeftovers()
}

// TestHostRemoveRenamed 以另一個名稱移除：主機上只有原來名稱的帳號。輸出要分得出這個組合（沒有回報來源，又附規則檔留著的
// 旗標），平台才不會當成已收回；原來的帳號、公鑰與規則檔都不動。
func TestHostRemoveRenamed(t *testing.T) {
	const next = "cx-next"
	for name, tc := range map[string]struct {
		adopt bool
		end   string
		edit  func(*RemoveParams)
	}{
		"接管": {true, "ok", func(*RemoveParams) {}},
		"由平台建立，沒有家目錄紀錄": {false, "ok", func(p *RemoveParams) { p.HostUID, p.HostHome = nil, "" }},
		"由平台建立，有家目錄紀錄":  {false, "fail write residue " + model.ExecutorHostRemoveResidue, func(*RemoveParams) {}},
	} {
		t.Run(name, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			if tc.adopt {
				h.addUser(account, "someone else")
				p.Adopt = true
			}
			rec := createdRecord(t, h.mustDeploy(p))
			if tc.adopt {
				rec.DeployedPublicKey = p.PublicKey
			}
			h.sh("echo keep >" + accountHome + "/file")
			kept, rules := h.accountState(), h.ruleState()
			rec.Account = next
			tc.edit(&rec)
			o := h.remove(rec)
			h.mustEnd(o, tc.end)
			if len(o.values) != 0 || strings.Join(o.flags, ",") != model.ExecutorHostFlagRuleFileKept {
				t.Errorf("回報的值 = %v，旗標 = %v", o.values, o.flags)
			}
			if h.accountState() != kept || h.ruleState() != rules {
				t.Error("原來名稱的帳號、公鑰或規則檔被動過")
			}
		})
	}
}
