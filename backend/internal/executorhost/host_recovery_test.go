package executorhost

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
)

// 中途失敗與中斷之後的狀態：主機上不能有沒確認完成的免密碼規則，而且重做或移除至少有一條走得通。

func markerOnly() RemoveParams {
	return RemoveParams{Account: account, Origin: model.ExecutorHostOriginCreated, Marker: testMarker}
}

// buildDeploy、buildRemove 產生腳本，供插入測試內容。
func buildDeploy(t *testing.T, p DeployParams) Script {
	t.Helper()
	s, err := BuildDeploy(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func buildRemove(t *testing.T, p RemoveParams) Script {
	t.Helper()
	s, err := BuildRemove(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (h *hostFixture) mustRedeploy(p DeployParams) {
	h.t.Helper()
	o := h.mustDeploy(p)
	h.assertOpenAccount(o)
	h.assertDeployed(accountHome, p.PublicKey+" "+p.KeyComment+"\n")
}

// halfCreated 帳號列已寫入，其餘沒有完成。
func (h *hostFixture) halfCreated(damage string) {
	h.t.Helper()
	h.addUser(account, "Custodexa executor "+testMarker)
	h.sh(damage)
}

// TestHostHomeUnavailable 家目錄所在位置寫不進去：障礙排除後重做成功，或只憑標記移除成功。
func TestHostHomeUnavailable(t *testing.T) {
	t.Run("唯讀", func(t *testing.T) {
		h, p := newHost(t), validDeploy(t)
		if !h.mount("/home", "ro") {
			t.Skip("容器沒有掛載權限")
		}
		h.mustRefuse(func() outcome { return h.deploy(p) }, "home", model.ExecutorHostHomeParentNotWritable)
		h.unmount("/home")
		h.mustRedeploy(p)
	})
	for _, next := range []string{"重做", "移除"} {
		t.Run("inode 用盡/"+next, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			if !h.mount("/home", "nr_inodes=1") {
				t.Skip("容器沒有掛載權限")
			}
			o := h.deploy(p)
			h.mustEnd(o, "fail write create "+model.ExecutorHostCreateAccountFailed)
			h.unmount("/home")
			// 有些版本的 useradd 先建家目錄才寫帳號列，此時不留帳號列；兩種狀態都要能收拾
			t.Logf("留下帳號列 = %v", h.passwd(account) != nil)
			h.absent(accountHome)
			h.absent(ruleFile)
			if next == "重做" {
				h.mustRedeploy(p)
				return
			}
			h.mustEnd(h.remove(markerOnly()), "ok")
			h.assertRemoved()
		})
	}
}

func TestHostResumeHalfMade(t *testing.T) {
	const temp = ".custodexa-authorized-keys.new"
	ssh := accountHome + "/.ssh"
	for name, damage := range map[string]string{
		"家目錄不存在":             "rm -rf " + accountHome,
		"家目錄屬於 root 且為空":     "rm -rf " + accountHome + "; mkdir " + accountHome + "; chmod 755 " + accountHome,
		".ssh 屬於 root 且為空":   "mkdir " + ssh + "; chmod 700 " + ssh,
		".ssh 屬於 root 只有暫存檔": "mkdir " + ssh + "; chmod 700 " + ssh + "; echo x >" + ssh + "/" + temp,
		"暫存檔屬於 root":         "mkdir " + ssh + "; chmod 700 " + ssh + "; echo x >" + ssh + "/" + temp + "; chown " + account + ":" + account + " " + ssh,
	} {
		t.Run("接續/"+name, func(t *testing.T) {
			h := newHost(t)
			h.halfCreated(damage)
			h.mustRedeploy(validDeploy(t))
		})
	}
	// 建帳號在寫完帳號列之後被強制結束：shadow-utils 會補上密碼檔的列；BusyBox 不會，此時移除可以收拾
	t.Run("只有帳號列", func(t *testing.T) {
		h := newHost(t)
		h.halfCreated("rm -rf " + accountHome + "; sed -i '/^" + account + ":/d' /etc/shadow /etc/group")
		if h.busybox() {
			o := h.deploy(validDeploy(t))
			h.mustEnd(o, "fail write create "+model.ExecutorHostCreateAccountFailed)
			if !strings.Contains(o.diag, "no entry in /etc/shadow") {
				t.Errorf("診斷 = %q", o.diag)
			}
			h.absent(ruleFile)
			h.mustEnd(h.remove(markerOnly()), "ok")
			h.assertRemoved()
		}
		h.mustDeploy(validDeploy(t))
	})
	unsafe := map[string]string{
		"家目錄屬於 root 而有內容":    "rm -rf " + accountHome + "; mkdir " + accountHome + "; echo x >" + accountHome + "/file",
		"家目錄屬於 root 而有隱藏檔":   "rm -rf " + accountHome + "; mkdir " + accountHome + "; echo x >" + accountHome + "/.x",
		"家目錄屬於 root 且他人可寫":   "rm -rf " + accountHome + "; mkdir " + accountHome + "; chmod 777 " + accountHome,
		".ssh 屬於 root 而有公鑰檔": "mkdir " + ssh + "; chmod 700 " + ssh + "; echo x >" + ssh + "/authorized_keys",
		"家目錄是失效的連結":          "rm -rf " + accountHome + "; ln -s /nowhere " + accountHome,
	}
	for name, damage := range unsafe {
		t.Run("停下/"+name, func(t *testing.T) {
			h := newHost(t)
			h.halfCreated(damage)
			h.mustRefuse(func() outcome { return h.deploy(validDeploy(t)) }, "files", model.ExecutorHostAccountFilesUnsafe)
		})
	}
	t.Run("停下/家目錄不存在且路徑不是平台建立的寫法", func(t *testing.T) {
		h := newHost(t)
		h.halfCreated("rm -rf " + accountHome)
		h.setPasswdField(account, 6, "/srv/shared")
		h.mustRefuse(func() outcome { return h.deploy(validDeploy(t)) }, "files", model.ExecutorHostAccountFilesUnsafe)
	})
	// 補齊只適用於標記相符的帳號
	for name, damage := range map[string]string{
		"家目錄不存在":           "rm -rf " + accountHome,
		".ssh 屬於 root 且為空": "rm -rf " + ssh + "; mkdir " + ssh + "; chmod 700 " + ssh,
	} {
		t.Run("接管不補齊/"+name, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			adopted(damage)(h, &p)
			h.mustRefuse(func() outcome { return h.deploy(p) }, "files", model.ExecutorHostAccountFilesUnsafe)
		})
	}
}

// TestHostToolLeftovers BusyBox 帳號工具的暫存檔：用這種工具的主機停下、檔案不動；其他主機不受影響。
func TestHostToolLeftovers(t *testing.T) {
	for _, name := range []string{"passwd", "shadow", "group"} {
		t.Run(name, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			file := "/etc/" + name + "+"
			t.Cleanup(func() { _ = os.Remove(file) })
			if !h.busybox() {
				// 這裡的帳號工具會自行取代同名的檔案，所以不檢查它是否還在
				h.sh("echo left >" + file)
				rec := createdRecord(t, h.mustDeploy(p))
				h.sh("echo left >" + file)
				h.mustEnd(h.remove(rec), "ok")
				h.assertRemoved()
				return
			}
			rec := createdRecord(t, h.mustDeploy(p))
			h.sh("echo left >" + file)
			for action, run := range map[string]func() outcome{"佈署": func() outcome { return h.deploy(p) }, "移除": func() outcome { return h.remove(rec) }} {
				var o outcome
				h.mustRefuse(func() outcome { o = run(); return o }, "leftover", model.ExecutorHostAccountToolLeftover)
				if !strings.Contains(o.diag, file) {
					t.Errorf("%s：診斷沒有指出檔名: %q", action, o.diag)
				}
			}
		})
	}
}

func TestHostEmptyRuleFile(t *testing.T) {
	t.Run("佈署", func(t *testing.T) {
		h := newHost(t)
		h.sh(": >" + ruleFile + "; chmod 440 " + ruleFile)
		h.mustRedeploy(validDeploy(t))
	})
	t.Run("移除", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.sh(": >" + ruleFile)
		o := h.remove(rec)
		h.mustEnd(o, "ok")
		if len(o.flags) != 0 {
			t.Errorf("旗標 = %v", o.flags)
		}
		h.assertRemoved()
	})
	t.Run("不屬於 root", func(t *testing.T) {
		h := newHost(t)
		h.sh(": >" + ruleFile + "; chown 65534 " + ruleFile)
		h.mustRefuse(func() outcome { return h.deploy(validDeploy(t)) }, "rule_file", model.ExecutorHostRuleFileConflict)
	})
}

// TestHostRuleFileModes 規則目錄有權限為 0644 的檔案：sudo 照常採用，佈署與移除都不應被它擋住，但要告知。
func TestHostRuleFileModes(t *testing.T) {
	h, p := newHost(t), validDeploy(t)
	h.sh(`echo 'nobody ALL=(root) NOPASSWD: /bin/true' >/etc/sudoers.d/hand-written; chmod 644 /etc/sudoers.d/hand-written
		echo x >/etc/sudoers.d/ignored.txt; chmod 440 /etc/sudoers.d/[!hi]* 2>/dev/null || true`)
	check := func(o outcome) {
		t.Helper()
		h.mustEnd(o, "ok")
		if strings.Join(o.flags, ",") != model.ExecutorHostFlagSudoersFileMode || strings.TrimSpace(o.diag) != "mode is not 0440: hand-written" {
			t.Errorf("旗標 = %v，診斷 = %q", o.flags, o.diag)
		}
	}
	o := h.deploy(p)
	check(o)
	if h.read(ruleFile) == "" {
		t.Error("規則檔沒有寫入")
	}
	check(h.remove(createdRecord(t, o)))
	h.absent(ruleFile)
}

// TestHostAdoptUnwritableKeys 接管的帳號公鑰檔寫不進去：失敗，而且沒有留下免密碼規則。
func TestHostAdoptUnwritableKeys(t *testing.T) {
	h, p := newHost(t), validDeploy(t)
	adopted("true")(h, &p)
	keys := accountHome + "/.ssh/authorized_keys"
	before := h.read(keys)
	h.setImmutable(keys, true)
	h.mustEnd(h.deploy(p), "fail write key "+model.ExecutorHostKeyWriteFailed)
	h.absent(ruleFile)
	h.noLeftovers()
	if h.read(keys) != before {
		t.Error("公鑰檔有變化")
	}
	h.setImmutable(keys, false)
	h.mustDeploy(p)
	h.assertDeployed(accountHome, before+p.PublicKey+" "+p.KeyComment+"\n")
}

// TestHostKeyFileNotFlushed 公鑰檔的新內容落不到磁碟：停在寫入公鑰，原檔就是動手前的那一份、沒有平台的規則檔，
// 恢復後重做成功。交給 sync 的是還沒改名、內容已經完整的暫存檔。
func TestHostKeyFileNotFlushed(t *testing.T) {
	const flushed = workDir + "/flushed"
	keys := accountHome + "/.ssh/authorized_keys"
	// 公鑰檔的內容、權限、擁有者、inode 與時間；沒有這個檔時為空
	state := func(h *hostFixture) string {
		h.t.Helper()
		if _, err := os.Stat(keys); os.IsNotExist(err) {
			return ""
		}
		return h.sh("stat -c '%a %u:%g %s %i %Y %Z' "+keys) + "\n" + h.read(keys)
	}
	// mustStop 在 sync 失敗時執行 run；want 是應該已經寫進暫存檔的內容
	mustStop := func(h *hostFixture, want string, run func() outcome) {
		h.t.Helper()
		sync := h.toolPath("sync")
		h.replaceTool("sync", "[ $# = 1 ] && cat \"$1\" >"+flushed+"\necho 'Input/output error' >&2; exit 1\n")
		before := state(h)
		o := run()
		h.mustEnd(o, "fail write key "+model.ExecutorHostKeyWriteFailed)
		if !strings.Contains(o.diag, "key file not flushed") || !strings.Contains(o.diag, "Input/output error") {
			h.t.Errorf("診斷文字 = %q", o.diag)
		}
		if after := state(h); after != before {
			h.t.Errorf("公鑰檔有變化:\n前 %s\n後 %s", before, after)
		}
		h.absent(ruleFile)
		h.noLeftovers()
		if got := h.read(flushed); got != want {
			h.t.Errorf("落盤時的內容 = %q，預期 %q", got, want)
		}
		h.sh("cp " + sync + ".ehp-real " + sync)
	}
	t.Run("佈署", func(t *testing.T) {
		h, p := newHost(t), validDeploy(t)
		line := p.PublicKey + " " + p.KeyComment + "\n"
		mustStop(h, line, func() outcome { return h.deploy(p) })
		h.absent(keys)
		h.mustDeploy(p)
		h.assertDeployed(accountHome, line)
	})
	for _, tc := range []struct {
		name   string
		remove bool
	}{{"接管", false}, {"接管的移除", true}} {
		t.Run(tc.name, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			h.addUser(account, "someone else")
			kept := "# note\n" + testPublicKey(t) + " admin\n"
			h.writeKeys(kept)
			p.Adopt = true
			line := p.PublicKey + " " + p.KeyComment + "\n"
			if !tc.remove {
				mustStop(h, kept+line, func() outcome { return h.deploy(p) })
				h.mustDeploy(p)
				h.assertDeployed(accountHome, kept+line)
				return
			}
			h.mustDeploy(p)
			rec := adoptedRecord(p)
			mustStop(h, kept, func() outcome { return h.remove(rec) })
			h.mustEnd(h.remove(rec), "ok")
			if got := h.read(keys); got != kept {
				t.Errorf("公鑰檔 = %q，預期 %q", got, kept)
			}
			h.absent(ruleFile)
		})
	}
}

// swapTool 把系統程式換成先執行 before、照常執行、再執行 after 的版本，用來重現
// 「公鑰目錄的主人剛好在這一步的前後動手」。BusyBox 依程式名分派，所以不能直接執行改了名的那一個。
func (h *hostFixture) swapTool(name, before, after string) {
	h.t.Helper()
	real := `"$real"`
	if strings.Contains(h.sh("readlink -f "+h.toolPath(name)), "busybox") {
		real = "busybox " + name
	}
	h.replaceTool(name, before+"\n"+real+" \"$@\"; rc=$?\n"+after+"\nexit $rc\n")
}

// runWithin 執行腳本，超過期限時連同同一個行程群組的程式一起強制結束並記為失敗。
func (h *hostFixture) runWithin(s Script, limit time.Duration) outcome {
	h.t.Helper()
	var stdout bytes.Buffer
	cmd := h.command(string(s.Text))
	cmd.Stdout = &stdout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	timer := time.AfterFunc(limit, func() {
		h.t.Errorf("超過 %s 仍在執行", limit)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	})
	defer timer.Stop()
	_ = cmd.Wait()
	return parseOutcome(stdout.String(), s.ResultPrefix)
}

// TestHostKeyFileReplaced 接管的帳號在檢查通過之後把自己的公鑰檔換掉：不讀、不寫別的檔案，也不會卡住。
func TestHostKeyFileReplaced(t *testing.T) {
	const secret = "/etc/ehp-secret"
	// 檔案屬於該帳號，但所在目錄只有 root 進得去：帳號自己讀不到
	const enclosed = "/srv/ehp/enclosed/file"
	ssh := accountHome + "/.ssh"
	keys := ssh + "/authorized_keys"
	for _, tc := range []struct {
		name, swap string
		remove     bool
		limit      string
		reason     string
	}{
		{"佈署/連到只有 root 能讀的檔案", "ln -s " + secret, false, "90", model.ExecutorHostKeyWriteFailed},
		{"移除/連到只有 root 能讀的檔案", "ln -s " + secret, true, "90", model.ExecutorHostKeyWriteFailed},
		{"佈署/連到自己讀不到的自己的檔案", "ln -s " + enclosed, false, "90", model.ExecutorHostKeyWriteFailed},
		{"移除/連到自己讀不到的自己的檔案", "ln -s " + enclosed, true, "90", model.ExecutorHostKeyWriteFailed},
		// 硬連結就是同一個檔，裝置與 inode 都相符，只有擁有者不同
		{"佈署/只有 root 能讀的檔案的硬連結", "ln " + secret, false, "90", model.ExecutorHostKeyWriteFailed},
		{"移除/只有 root 能讀的檔案的硬連結", "ln " + secret, true, "90", model.ExecutorHostKeyWriteFailed},
		{"佈署/具名管道", "mkfifo", false, "4", model.ExecutorHostTimeout},
		{"移除/具名管道", "mkfifo", true, "4", model.ExecutorHostTimeout},
		// 開得起來但不是一般檔案：不必等到時限
		{"佈署/有人在寫的具名管道", "hold_fifo", false, "90", model.ExecutorHostKeyWriteFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			adopted("true")(h, &p)
			t.Cleanup(func() { _ = os.Remove(secret) })
			h.sh("umask 077; echo 'root:secret-value:1::::::' >" + secret)
			// 內含平台的公鑰：移除時判定有變化才會改寫
			h.sh("umask 077; mkdir -p " + filepath.Dir(enclosed) + "; { echo secret-value; echo '" + p.PublicKey + "'; } >" + enclosed + "; chown " + account + " " + enclosed)
			s := buildDeploy(t, p)
			if tc.remove {
				h.mustDeploy(p)
				s = buildRemove(t, adoptedRecord(p))
			}
			kept := h.read(keys)
			s = assign(t, inject(t, s, "\tcx_begin_write\n", "\thold_fifo() { mkfifo \"$1\"; chown "+account+" \"$1\"; { sleep 30 >\"$1\" & } 3>&- 8<&-; }\n\tmv "+keys+" "+ssh+"/aside; "+tc.swap+" "+keys+"\n"), "CX_LIMIT_SECONDS", tc.limit)
			h.mustEnd(h.runWithin(s, 20*time.Second), "fail write key "+tc.reason)
			h.absent(ruleFile)
			h.noLeftovers()
			original, err := os.Stat(secret)
			if err != nil {
				t.Fatal(err)
			}
			// 帳號讀得到的檔案都不能有那份內容；硬連結就是原檔，它的權限在下面另外核對
			if err := filepath.WalkDir(accountHome, func(path string, d os.DirEntry, err error) error {
				if err != nil || !d.Type().IsRegular() {
					return err
				}
				if fi, err := d.Info(); err != nil || os.SameFile(fi, original) {
					return err
				}
				if strings.Contains(h.read(path), "secret-value") {
					t.Errorf("內容被抄進帳號的檔案: %s", path)
				}
				return nil
			}); err != nil {
				t.Errorf("無法逐檔檢查: %v", err)
			}
			if got := h.stat(secret); got != "regular file 600 root:root" {
				t.Errorf("原檔的權限或擁有者被改: %s", got)
			}
			// 換回來之後照常做完，不會回報忙碌
			h.sh("mv -f " + ssh + "/aside " + keys)
			if tc.remove {
				h.mustEnd(h.remove(adoptedRecord(p)), "ok")
				return
			}
			h.mustDeploy(p)
			h.assertDeployed(accountHome, kept+p.PublicKey+" "+p.KeyComment+"\n")
		})
	}
}

// TestHostKeyFileSwappedWhileReading 開檔與核對之後才把公鑰檔換成連到只有 root 能讀的檔案：
// 讀到的一律是已開啟的那一個，內容不會從別的檔案來。
func TestHostKeyFileSwappedWhileReading(t *testing.T) {
	const secret = "/etc/ehp-secret"
	ssh := accountHome + "/.ssh"
	keys := ssh + "/authorized_keys"
	swap := "rm -f " + keys + "; ln -s " + secret + " " + keys + "; : >" + workDir + "/swapped"
	for _, tc := range []struct {
		name, tool, before, after, end string
	}{
		{"核對描述子之後", "stat", ":", "case \"$*\" in *%u:%f*/proc/self/fd/0) " + swap + " ;; esac", "fail write key " + model.ExecutorHostKeyWriteFailed},
		{"讀取之前", "cat", "[ -e " + workDir + "/swapped ] || [ \"$(pwd -P)\" != " + ssh + " ] || { " + swap + "; }", ":", "ok"},
	} {
		for _, action := range []string{"佈署", "移除"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				h, p := newHost(t), validDeploy(t)
				adopted("true")(h, &p)
				t.Cleanup(func() { _ = os.Remove(secret) })
				want := h.read(keys)
				s := buildDeploy(t, p)
				if action == "移除" {
					h.mustDeploy(p)
					s = buildRemove(t, adoptedRecord(p))
				} else {
					want += p.PublicKey + " " + p.KeyComment + "\n"
				}
				h.sh("umask 077; { echo 'root:secret-value:1::::::'; echo '" + p.PublicKey + "'; } >" + secret)
				h.swapTool(tc.tool, tc.before, tc.after)
				o := h.runWithin(s, 20*time.Second)
				if _, err := os.Stat(workDir + "/swapped"); err != nil {
					t.Fatal("沒有換成，這一例沒有驗到東西")
				}
				h.mustEnd(o, tc.end)
				if got := h.stat(secret); got != "regular file 600 root:root" {
					t.Errorf("原檔的權限或擁有者被改: %s", got)
				}
				if tc.end != "ok" {
					h.absent(ruleFile)
					if got := h.sh("readlink " + keys); got != secret {
						t.Errorf("公鑰檔被改寫了")
					}
				} else if got := h.read(keys); got != want || !strings.HasPrefix(h.stat(keys), "regular file 600 "+account+":") {
					t.Errorf("公鑰檔 = %s %q，預期 %q", h.stat(keys), got, want)
				}
				h.noLeftovers()
			})
		}
	}
}

// TestHostKeyFileTooLarge 公鑰檔大到讀不完，或有一行長到比對不完：時限內停下，公鑰檔不變，鎖不會留著。
func TestHostKeyFileTooLarge(t *testing.T) {
	keys := accountHome + "/.ssh/authorized_keys"
	// 長度要讓讀取很快做完、比對遠超過時限：BusyBox 的 awk 時間隨行長平方成長，2 MB 就夠；太長反而停在讀取
	size := "$(case $(readlink -f \"$(command -v awk)\") in *busybox*) echo 2097152 ;; *) echo 67108864 ;; esac)"
	for _, tc := range []struct{ name, fill string }{
		{"一行很長", "{ printf 'x=\"'; head -c " + size + " /dev/zero | tr '\\000' a; echo; } >>" + keys},
		{"讀不完", "truncate -s 1099511627776 " + keys},
	} {
		for _, action := range []string{"佈署", "移除"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				h, p := newHost(t), validDeploy(t)
				adopted("true")(h, &p)
				s := buildDeploy(t, p)
				if action == "移除" {
					h.mustDeploy(p)
					s = buildRemove(t, adoptedRecord(p))
				}
				kept := h.read(keys)
				h.sh(tc.fill)
				identity := "stat -c '%d:%i:%s:%Y:%u:%a' " + keys
				before := h.sh(identity)
				// 時限 5 秒，另加強制結束前的 5 秒寬限
				h.mustEnd(h.runWithin(assign(t, s, "CX_LIMIT_SECONDS", "5"), 13*time.Second), "fail write key "+model.ExecutorHostTimeout)
				if got := h.sh(identity); got != before {
					t.Errorf("公鑰檔有變化: %s，原為 %s", got, before)
				}
				h.absent(ruleFile)
				h.noLeftovers()
				// 緊接的下一次不回報忙碌
				h.writeKeys(kept)
				if action == "移除" {
					h.mustEnd(h.run(s), "ok")
					return
				}
				h.mustDeploy(p)
				h.assertDeployed(accountHome, kept+p.PublicKey+" "+p.KeyComment+"\n")
			})
		}
	}
}

// TestHostKeyFileReadOnce 移除時只讀一次公鑰檔：讀完之後才被換掉，不影響比對，也不會卡在第二次讀取。
func TestHostKeyFileReadOnce(t *testing.T) {
	h, p := newHost(t), validDeploy(t)
	adopted("true")(h, &p)
	keys := accountHome + "/.ssh/authorized_keys"
	before := h.read(keys)
	h.mustDeploy(p)
	s := buildRemove(t, adoptedRecord(p))
	s = inject(t, s, "\"existing keys not readable\"\n", "\trm -f "+keys+"; mkfifo "+keys+"\n")
	h.mustEnd(h.runWithin(s, 20*time.Second), "ok")
	if got := h.stat(keys); !strings.HasPrefix(got, "regular file 600 ") || h.read(keys) != before {
		t.Errorf("公鑰檔 = %s", got)
	}
}

// TestHostKeyFileIncomplete 暫存檔只寫進一部分：停在寫入公鑰，原檔不動。
func TestHostKeyFileIncomplete(t *testing.T) {
	h, p := newHost(t), validDeploy(t)
	adopted("true")(h, &p)
	keys := accountHome + "/.ssh/authorized_keys"
	before := h.read(keys)
	s := inject(t, buildDeploy(t, p), "\t\tprintf \"%s\" \"${text%x}\" >&4 || exit 1\n", "\t\ttruncate -s 20 \"$1\"\n")
	h.mustEnd(h.run(s), "fail write key "+model.ExecutorHostKeyWriteFailed)
	if h.read(keys) != before {
		t.Error("公鑰檔有變化")
	}
	h.absent(ruleFile)
	h.noLeftovers()
}

// TestHostKeyPathReplaced 寫入公鑰的途中，帳號把暫存檔或剛建立的 .ssh 換成別的東西：別的檔案的內容與擁有者不變。
func TestHostKeyPathReplaced(t *testing.T) {
	const victim = "/home/ehp-root-file"
	ssh := accountHome + "/.ssh"
	temp := ssh + "/.custodexa-authorized-keys.new"
	setup := func(t *testing.T, keys bool) (*hostFixture, DeployParams) {
		h, p := newHost(t), validDeploy(t)
		h.addUser(account, "someone else")
		if keys {
			h.writeKeys(testPublicKey(t) + " admin\n")
		}
		h.sh("echo keep >" + victim + "; chmod 666 " + victim)
		p.Adopt = true
		return h, p
	}
	untouched := func(h *hostFixture) {
		h.t.Helper()
		if got := h.stat(victim); got != "regular file 666 root:root" || h.read(victim) != "keep\n" {
			h.t.Errorf("別的檔案被改: %s %q", got, h.read(victim))
		}
	}
	once := func(body string) string {
		return "if [ ! -e " + workDir + "/swapped ] && " + body + "; then : >" + workDir + "/swapped; fi"
	}
	swapped := func(h *hostFixture) {
		h.t.Helper()
		if _, err := os.Stat(workDir + "/swapped"); err != nil {
			h.t.Fatal("沒有換成，這一例沒有驗到東西")
		}
	}
	t.Run("改擁有者前把暫存檔換成硬連結", func(t *testing.T) {
		h, p := setup(t, true)
		h.swapTool("chown", once("[ -e "+temp+" ] && rm -f "+temp+" && ln "+victim+" "+temp), ":")
		h.deploy(p)
		swapped(h)
		untouched(h)
	})
	t.Run("改擁有者前把 .ssh 換成硬連結", func(t *testing.T) {
		h, p := setup(t, false)
		h.swapTool("chown", once("[ -d "+ssh+" ] && mv "+ssh+" "+accountHome+"/moved && ln "+victim+" "+ssh), ":")
		h.deploy(p)
		swapped(h)
		untouched(h)
	})
	t.Run("進入前把 .ssh 換成連到空目錄的連結", func(t *testing.T) {
		h, p := setup(t, false)
		const empty = "/srv/ehp/empty"
		h.sh("mkdir -p " + empty + "; chmod 755 " + empty)
		s := inject(t, buildDeploy(t, p), "\t[ ! -L .ssh ] && [ -d .ssh ] || return 1\n", "\trmdir .ssh; ln -s "+empty+" .ssh\n")
		h.mustEnd(h.run(s), "fail write key "+model.ExecutorHostKeyWriteFailed)
		if got := h.stat(empty); got != "directory 755 root:root" {
			t.Errorf("別的目錄被改: %s", got)
		}
		h.absent(ruleFile)
	})
	t.Run("進入前把 .ssh 換成自己家目錄裡屬於 root 的目錄", func(t *testing.T) {
		h, p := setup(t, false)
		h.sh("mkdir -m 700 " + accountHome + "/private; echo x >" + accountHome + "/private/file")
		s := inject(t, buildDeploy(t, p), "\t[ ! -L .ssh ] && [ -d .ssh ] || return 1\n", "\trmdir .ssh; mv private .ssh\n")
		h.mustEnd(h.run(s), "fail write key "+model.ExecutorHostKeyWriteFailed)
		if got := h.stat(ssh); got != "directory 700 root:root" {
			t.Errorf("屬於 root 的目錄被改: %s", got)
		}
		h.absent(ruleFile)
	})
	for name, target := range map[string]string{"別的檔案": victim, "不存在的路徑": "/home/ehp-absent-file"} {
		t.Run("建立前把暫存檔換成連到"+name+"的連結", func(t *testing.T) {
			h, p := setup(t, true)
			h.absent("/home/ehp-absent-file")
			h.swapTool("rm", ":", once("[ \"$*\" = '-f ./.custodexa-authorized-keys.new' ] && ln -s "+target+" "+temp))
			o := h.runWithin(buildDeploy(t, p), 20*time.Second)
			swapped(h)
			h.mustEnd(o, "fail write key "+model.ExecutorHostKeyWriteFailed)
			untouched(h)
			h.absent("/home/ehp-absent-file")
			h.absent(ruleFile)
		})
	}
	// 殼層的「不存在才建立」不拒絕具名管道與裝置檔
	t.Run("建立前把暫存檔換成有人在讀的具名管道", func(t *testing.T) {
		h, p := setup(t, true)
		h.swapTool("rm", ":", once("[ \"$*\" = '-f ./.custodexa-authorized-keys.new' ] && mkfifo "+temp+" && { timeout 20 cat "+temp+" >"+workDir+"/read & }"))
		o := h.runWithin(buildDeploy(t, p), 20*time.Second)
		swapped(h)
		h.mustEnd(o, "fail write key "+model.ExecutorHostKeyWriteFailed)
		if got := h.read(workDir + "/read"); got != "" {
			t.Errorf("寫進了具名管道: %q", got)
		}
		h.absent(ruleFile)
	})
	t.Run("建立前把暫存檔換成沒有人讀的具名管道", func(t *testing.T) {
		h, p := setup(t, true)
		h.swapTool("rm", ":", once("[ \"$*\" = '-f ./.custodexa-authorized-keys.new' ] && mkfifo "+temp))
		o := h.runWithin(assign(t, buildDeploy(t, p), "CX_LIMIT_SECONDS", "4"), 20*time.Second)
		swapped(h)
		h.mustEnd(o, "fail write key "+model.ExecutorHostTimeout)
		h.absent(ruleFile)
	})
}

// TestHostKeyRenameReplaced 改名取代公鑰檔的前後，帳號把其中一個名稱換成別的東西：
// 沒有檔案落進別的目錄，而且只有公鑰檔確實是剛寫的那個檔時才回報成功。
func TestHostKeyRenameReplaced(t *testing.T) {
	ssh := accountHome + "/.ssh"
	keys, temp := ssh+"/authorized_keys", ssh+"/.custodexa-authorized-keys.new"
	const other = "/srv/ehp/rename-dir"
	marked := "&& : >" + workDir + "/swapped"
	for _, tc := range []struct {
		name, before, after string
		// 兩種 mv 都正確：直接取代連結，或拒絕；其餘情形一律要失敗
		mayReplace bool
	}{
		{"改名前換成連到目錄的連結", "rm -f " + keys + " && ln -s " + other + " " + keys + marked, ":", true},
		{"改名前換成目錄", "rm -f " + keys + " && mkdir " + keys + marked, ":", false},
		{"改名前把暫存檔換成別的檔", "cp " + temp + " " + ssh + "/copy && ln -f " + ssh + "/copy " + temp + marked, ":", false},
		{"改名前把暫存檔換成連結", "cp " + temp + " " + ssh + "/copy && ln -sf " + ssh + "/copy " + temp + marked, ":", false},
		{"改名前把 .ssh 換成另一個目錄", "cp -a " + ssh + " " + accountHome + "/copy && rm -f " + accountHome + "/copy/.custodexa* && mv " + ssh + " " + accountHome + "/aside && mv " + accountHome + "/copy " + ssh + marked, ":", false},
		{"改名後把 .ssh 移走並換成連過去的連結", ":", "mv " + ssh + " " + accountHome + "/aside && ln -s aside " + ssh + marked, false},
		{"改名後換成連到同內容檔案的連結", ":", "ln " + keys + " " + ssh + "/copy && ln -sf " + ssh + "/copy " + keys + marked, false},
	} {
		for _, action := range []string{"佈署", "移除"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				h, p := newHost(t), validDeploy(t)
				adopted("true")(h, &p)
				s := buildDeploy(t, p)
				if action == "移除" {
					h.mustDeploy(p)
					s = buildRemove(t, adoptedRecord(p))
				}
				h.sh("rm -rf " + other + "; mkdir -p " + other + "; chmod 755 " + other)
				when := func(body string) string {
					return "case \"$*\" in *authorized-keys.new*authorized_keys) " + body + " ;; esac"
				}
				h.swapTool("mv", when(tc.before), when(tc.after))
				o := h.runWithin(s, 20*time.Second)
				if _, err := os.Stat(workDir + "/swapped"); err != nil {
					t.Fatal("沒有換成，這一例沒有驗到東西")
				}
				if got := h.sh("ls -A " + other); got != "" {
					t.Errorf("別的目錄裡多了檔案: %s", got)
				}
				if tc.before == ":" || !tc.mayReplace || o.end != "ok" {
					h.mustEnd(o, "fail write key "+model.ExecutorHostKeyWriteFailed)
					h.absent(ruleFile)
				} else if got := h.stat(keys); !strings.HasPrefix(got, "regular file 600 "+account+":") {
					t.Errorf("回報成功而公鑰檔 = %s", got)
				}
				if entries, err := os.ReadDir(ssh); err != nil {
					t.Error(err)
				} else {
					for _, e := range entries {
						if ssh+"/"+e.Name() == temp {
							t.Error("留下暫存檔")
						}
					}
				}
			})
		}
	}
}

// TestHostKeyRenameSameInode 改名後公鑰檔被換成連結，而且連結拿到同一個 inode：型別不同，仍不回報成功。
// 空出來的號碼可能先被同一個檔案系統的其他行程拿走，所以整個重來幾次；每次都沒拿到才略過。
func TestHostKeyRenameSameInode(t *testing.T) {
	ssh := accountHome + "/.ssh"
	keys := ssh + "/authorized_keys"
	h := newHost(t)
	// 只包裝一次：重做時 reset 會還原帳號與檔案，但不動系統程式。
	// 刪掉後反覆建連結，直到拿到同一個 inode；沒拿到的移開，讓下一次換一個號碼
	h.swapTool("mv", ":", "case \"$*\" in *authorized-keys.new*authorized_keys) want=$(stat -c %i "+keys+"); cp "+keys+" "+ssh+"/copy; rm -f "+keys+
		"; n=0; while [ $n -lt 50 ]; do n=$((n+1)); ln -s copy "+keys+"; [ \"$(stat -c %i "+keys+")\" != $want ] || { : >"+workDir+"/same; break; }; mv "+keys+" "+ssh+"/other.$n; done; : >"+workDir+"/swapped ;; esac")
	for range 10 {
		h.reset()
		p := validDeploy(t)
		adopted("true")(h, &p)
		o := h.runWithin(buildDeploy(t, p), 60*time.Second)
		if _, err := os.Stat(workDir + "/swapped"); err != nil {
			t.Fatal("沒有換成，這一例沒有驗到東西")
		}
		if _, err := os.Stat(workDir + "/same"); err != nil {
			continue
		}
		h.mustEnd(o, "fail write key "+model.ExecutorHostKeyWriteFailed)
		h.absent(ruleFile)
		return
	}
	t.Skip("這個檔案系統沒有重用 inode")
}

// TestHostRenameUnsupported mv 沒有把目標一律當成檔名的選項：會改寫公鑰檔的動作在寫入之前停下，刪帳號的移除不受影響。
func TestHostRenameUnsupported(t *testing.T) {
	const old = "case $1 in -*T*) echo \"mv: unrecognized option: T\" >&2; exit 1 ;; esac"
	for _, action := range []string{"建立", "接管", "接管的移除", "平台帳號的移除", "平台帳號的移除（紀錄為接管）"} {
		t.Run(action, func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			if strings.HasPrefix(action, "接管") {
				adopted("true")(h, &p)
			}
			s := buildDeploy(t, p)
			switch action {
			case "接管的移除":
				h.mustDeploy(p)
				s = buildRemove(t, adoptedRecord(p))
			case "平台帳號的移除":
				h.mustDeploy(p)
				s = buildRemove(t, markerOnly())
			case "平台帳號的移除（紀錄為接管）":
				h.mustDeploy(p)
				s = buildRemove(t, adoptedRecord(p))
			}
			h.swapTool("mv", old, ":")
			before := h.snapshot()
			o := h.run(s)
			if strings.HasPrefix(action, "平台帳號的移除") {
				h.mustEnd(o, "ok")
				h.assertRemoved()
				return
			}
			h.mustEnd(o, "fail check tools "+model.ExecutorHostToolMissing)
			if !strings.Contains(o.diag, "unsupported: mv -T") {
				t.Errorf("diag = %q", o.diag)
			}
			if diff := diffState(before, h.snapshot()); len(diff) > 0 {
				t.Errorf("主機狀態有變化:\n%s", strings.Join(diff, "\n"))
			}
		})
	}
}

// TestHostStartupOutput 啟動檔輸出沒有換行的文字時，每一列結果仍以前綴開頭。
func TestHostStartupOutput(t *testing.T) {
	h, p := newHost(t), validDeploy(t)
	h.addUser(account, "someone else")
	h.startup = `printf '\033]0;host\007'`
	o := h.deploy(p)
	if o.end != "fail check account "+model.ExecutorHostAccountExists || !o.started {
		t.Errorf("結果 = %q、開始列 = %v", o.end, o.started)
	}
}

// TestHostStartupReadsScript 啟動檔讀走腳本開頭任意列數時，主機沒有任何變化，也沒有任何一列結果。
func TestHostStartupReadsScript(t *testing.T) {
	for _, lines := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("讀走 %d 列", lines), func(t *testing.T) {
			h, p := newHost(t), validDeploy(t)
			h.startup = strings.TrimSuffix(strings.Repeat("read -r x; ", lines), "; ")
			before := h.snapshot()
			out, _ := h.command(string(buildDeploy(t, p).Text)).Output()
			if diff := diffState(before, h.snapshot()); len(diff) > 0 {
				t.Errorf("主機狀態有變化:\n%s", strings.Join(diff, "\n"))
			}
			if string(out) != "\n"+HeadLostLine+"\n" {
				t.Errorf("輸出 = %q", out)
			}
		})
	}
	t.Run("讀走任意列數", func(t *testing.T) {
		h := newHost(t)
		p := validDeploy(t)
		remove := RemoveParams{Account: account, Origin: model.ExecutorHostOriginCreated, Marker: testMarker}
		before := h.snapshot()
		hints := 0
		for name, s := range map[string]Script{"佈署": buildDeploy(t, p), "移除": buildRemove(t, remove)} {
			lines := strings.SplitAfter(string(s.Text), "\n")
			for n := 1; n < len(lines)-1; n++ {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				cmd := exec.CommandContext(ctx, "sh", "-s")
				cmd.Dir, cmd.Env = "/root", []string{"PATH=" + systemPath, "HOME=/root"}
				cmd.Stdin = strings.NewReader(strings.Join(lines[n:], ""))
				out, _ := cmd.Output()
				if ctx.Err() != nil {
					t.Errorf("%s：讀走 %d 列後沒有結束", name, n)
				}
				cancel()
				if bytes.Contains(out, []byte(s.ResultPrefix)) {
					t.Errorf("%s：讀走 %d 列後仍有結果列: %q", name, n, out)
				}
				if bytes.Contains(out, []byte(HeadLostLine)) {
					hints++
				}
			}
		}
		if diff := diffState(before, h.snapshot()); len(diff) > 0 {
			t.Errorf("主機狀態有變化:\n%s", strings.Join(diff, "\n"))
		}
		if hints < 20 {
			t.Errorf("只有 %d 次送出提示", hints)
		}
	})
}

// TestHostToolBackgroundProcess 建帳號的掛勾留下一直持有輸出的背景程式：腳本不等它，緊接的另一次也不忙碌。
func TestHostToolBackgroundProcess(t *testing.T) {
	h, p := newHost(t), validDeploy(t)
	h.wrapAccountTool("", "sleep 40 & echo $! >"+workDir+"/pid")
	t.Cleanup(func() { _ = exec.Command("sh", "-c", "kill $(cat "+workDir+"/pid)").Run() })
	start := time.Now()
	h.mustRedeploy(p)
	h.mustRedeploy(p)
	if took := time.Since(start); took > 25*time.Second {
		t.Errorf("花了 %s，等到了背景程式", took)
	}
	h.sh("kill -0 $(cat " + workDir + "/pid)")
}

// TestHostToolIgnoresTerm 工具不理會結束要求：時限到了之後強制結束，回報逾時。
func TestHostToolIgnoresTerm(t *testing.T) {
	h, p := newHost(t), validDeploy(t)
	h.wrapAccountTool("trap '' TERM; sleep 40", "")
	s := assign(t, buildDeploy(t, p), "CX_LIMIT_SECONDS", "3")
	start := time.Now()
	h.mustEnd(h.run(s), "fail write create "+model.ExecutorHostTimeout)
	if took := time.Since(start); took > 25*time.Second {
		t.Errorf("花了 %s", took)
	}
	h.absent(ruleFile)
}

// TestHostInterrupted 在寫入段每一步之間終止：主機上沒有這次寫的規則，sudo 設定正確，之後重做與移除都成功。
func TestHostInterrupted(t *testing.T) {
	steps := []struct{ name, anchor, step string }{
		{"開始寫入", "\tcx_begin_write\n", "params"},
		{"建帳號後", "\t[ \"${cx_mode_of_work}\" != create ] || cx_create_account\n", "create"},
		{"家目錄完成後", "\t[ \"${cx_origin}\" != created ] || cx_settle_home\n", "create"},
		{"密碼欄設定後", "\t[ \"${cx_origin}\" != created ] || cx_open_account\n", "create"},
		{"公鑰寫入後", "\tcx_write_key\n", "key"},
		{"規則檔換上前", "\tcx_rule_stage=swapped\n", "rule"},
	}
	for _, at := range steps {
		for signal, code := range map[string]string{"強制結束": "kill -9 $$", "要求結束": "kill -TERM $$"} {
			for _, next := range []string{"重做", "移除", "移除（紀錄為接管）"} {
				t.Run("建立/"+at.name+"/"+signal+"/"+next, func(t *testing.T) {
					h, p := newHost(t), validDeploy(t)
					o := h.run(inject(t, buildDeploy(t, p), at.anchor, "\t"+code+"\n"))
					h.assertStopped(o, signal)
					h.absent(ruleFile)
					if next == "重做" {
						h.mustRedeploy(p)
						return
					}
					rec := markerOnly()
					if next != "移除" {
						rec = adoptedRecord(p)
					}
					h.mustEnd(h.remove(rec), "ok")
					h.assertRemoved()
				})
			}
			t.Run("接管/"+at.name+"/"+signal+"/移除", func(t *testing.T) {
				h, p := newHost(t), validDeploy(t)
				adopted("echo keep >"+accountHome+"/file")(h, &p)
				kept := h.accountState()
				h.assertStopped(h.run(inject(t, buildDeploy(t, p), at.anchor, "\t"+code+"\n")), signal)
				h.mustEnd(h.remove(adoptedRecord(p)), "ok")
				h.assertKept(kept)
			})
			t.Run("接管/"+at.name+"/"+signal, func(t *testing.T) {
				h, p := newHost(t), validDeploy(t)
				adopted("true")(h, &p)
				before := h.read(accountHome + "/.ssh/authorized_keys")
				h.assertStopped(h.run(inject(t, buildDeploy(t, p), at.anchor, "\t"+code+"\n")), signal)
				h.absent(ruleFile)
				h.mustDeploy(p)
				h.assertDeployed(accountHome, before+p.PublicKey+" "+p.KeyComment+"\n")
			})
			t.Run("重新佈署/"+at.name+"/"+signal, func(t *testing.T) {
				h, p := newHost(t), validDeploy(t)
				h.mustDeploy(p)
				h.writeRule(ruleContent("/usr/sbin/chpasswd", "/opt/tar"))
				h.assertStopped(h.run(inject(t, buildDeploy(t, p), at.anchor, "\t"+code+"\n")), signal)
				if h.read(ruleFile) != ruleContent("/usr/sbin/chpasswd", "/opt/tar") {
					t.Error("原有的規則檔被換掉了")
				}
				h.mustRedeploy(p)
			})
		}
	}
}

func (h *hostFixture) assertStopped(o outcome, signal string) {
	h.t.Helper()
	if signal == "強制結束" && o.end != "" {
		h.t.Errorf("被強制結束後不應有結束列: %q", o.end)
	}
	if signal == "要求結束" && !strings.HasSuffix(o.end, " "+model.ExecutorHostInterrupted) {
		h.t.Errorf("結果 = %q", o.end)
	}
	h.sh("visudo -c")
}

func TestHostRemoveMarkerOnly(t *testing.T) {
	t.Run("完整的帳號", func(t *testing.T) {
		h := newHost(t)
		deployed := h.mustDeploy(validDeploy(t))
		o := h.remove(markerOnly())
		h.mustEnd(o, "ok")
		if o.values["uid"] != deployed.values["uid"] || o.values["home"] != accountHome {
			t.Errorf("動手前回報的值 = %v", o.values)
		}
		h.assertRemoved()
	})
	t.Run("有帳號列沒有家目錄", func(t *testing.T) {
		h := newHost(t)
		h.halfCreated("rm -rf " + accountHome)
		h.mustEnd(h.remove(markerOnly()), "ok")
		h.assertRemoved()
		h.mustRedeploy(validDeploy(t))
	})
	t.Run("沒有家目錄而刪帳號程式回報家目錄沒刪掉", func(t *testing.T) {
		h := newHost(t)
		if h.busybox() {
			t.Skip("只有 userdel 有這個結束碼")
		}
		h.halfCreated("rm -rf " + accountHome)
		h.replaceTool("userdel", "$real \"$@\"; exit 12\n")
		h.mustEnd(h.remove(markerOnly()), "ok")
		h.assertRemoved()
	})
	for _, tc := range []struct {
		name, step, reason string
		damage             func(*hostFixture)
	}{
		{"註解欄不符", "account", model.ExecutorHostRemoveMarkerMismatch, func(h *hostFixture) { h.setPasswdField(account, 5, "someone else") }},
		{"家目錄末段不是帳號名", "home", model.ExecutorHostRemoveHomeUnsafe, func(h *hostFixture) {
			h.sh("mkdir -p /srv/ehp && cp -a " + accountHome + " /srv/ehp/shared")
			h.setPasswdField(account, 6, "/srv/ehp/shared")
		}},
		{"家目錄不存在而路徑是系統目錄底下", "home", model.ExecutorHostRemoveHomeUnsafe, func(h *hostFixture) { h.setPasswdField(account, 6, "/etc/"+account) }},
		{"家目錄不存在而上層是指到系統目錄的連結", "home", model.ExecutorHostRemoveHomeUnsafe, func(h *hostFixture) {
			h.sh("mkdir -p /srv/ehp && ln -s /etc /srv/ehp/link")
			h.setPasswdField(account, 6, "/srv/ehp/link/"+account)
		}},
		{"另一個帳號同 uid", "shared", model.ExecutorHostRemoveShared, func(h *hostFixture) {
			h.addUser("neighbour", "")
			h.setPasswdField("neighbour", 3, h.passwd(account)[2])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t)
			h.mustDeploy(validDeploy(t))
			tc.damage(h)
			h.mustRefuse(func() outcome { return h.remove(markerOnly()) }, tc.step, tc.reason)
		})
	}
}

// TestHostRemoveResidue 帳號列已不在時逐項核對殘留：清得掉的清掉，清不掉或認不出的以失敗回報，不說成功。
func TestHostRemoveResidue(t *testing.T) {
	const residue = "fail write residue " + model.ExecutorHostRemoveResidue
	// removed 佈署後正常移除，回傳紀錄；之後再擺上殘留
	removed := func(t *testing.T) (*hostFixture, RemoveParams) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.mustEnd(h.remove(rec), "ok")
		h.assertRemoved()
		return h, rec
	}
	mustLeave := func(h *hostFixture, o outcome, what string) {
		h.t.Helper()
		h.mustEnd(o, residue)
		if !strings.Contains(o.diag, what) {
			h.t.Errorf("診斷沒有指出 %s: %q", what, o.diag)
		}
	}
	t.Run("家目錄有不可變更的檔案", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.sh("echo x >" + accountHome + "/keep")
		h.setImmutable(accountHome+"/keep", true)
		o := h.remove(rec)
		h.mustEnd(o, "fail write delete "+model.ExecutorHostRemoveAccountFailed)
		if o.values["home"] != accountHome || o.values["uid"] == "" {
			t.Errorf("動手前沒有回報 uid 與家目錄: %v", o.values)
		}
		if h.passwd(account) != nil {
			t.Fatal("這個情境應已刪掉帳號列")
		}
		mustLeave(h, h.remove(rec), accountHome)
		mustLeave(h, h.remove(rec), accountHome)
		h.setImmutable(accountHome+"/keep", false)
		h.mustEnd(h.remove(rec), "ok")
		h.assertRemoved()
		h.mustRedeploy(validDeploy(t))
	})
	t.Run("家目錄屬於別的 uid", func(t *testing.T) {
		h, rec := removed(t)
		h.sh("mkdir " + accountHome + "; chown 65534 " + accountHome)
		mustLeave(h, h.remove(rec), accountHome)
		h.stat(accountHome)
	})
	t.Run("uid 已由另一個帳號使用", func(t *testing.T) {
		h, rec := removed(t)
		h.addUser("neighbour", "")
		h.setPasswdField("neighbour", 3, fmt.Sprint(*rec.HostUID))
		h.sh(fmt.Sprintf("mkdir %s; chown %d %s", accountHome, *rec.HostUID, accountHome))
		mustLeave(h, h.remove(rec), accountHome)
		h.stat(accountHome)
	})
	t.Run("家目錄下有掛載點", func(t *testing.T) {
		h, rec := removed(t)
		h.sh(fmt.Sprintf("mkdir -p %s/data; chown %d %s", accountHome, *rec.HostUID, accountHome))
		if !h.mount(accountHome+"/data", "size=64k") {
			t.Skip("容器沒有掛載權限")
		}
		h.sh("echo data >" + accountHome + "/data/file")
		mustLeave(h, h.remove(rec), accountHome)
		if h.read(accountHome+"/data/file") != "data\n" {
			t.Error("掛載點內的檔案被動過")
		}
	})
	t.Run("沒有紀錄而預設位置有目錄", func(t *testing.T) {
		h, _ := removed(t)
		h.sh("mkdir " + accountHome)
		mustLeave(h, h.remove(markerOnly()), accountHome)
		h.stat(accountHome)
	})
	t.Run("同名群組", func(t *testing.T) {
		h, rec := removed(t)
		h.sh("echo '" + account + ":x:4321:' >>/etc/group")
		h.mustEnd(h.remove(rec), "ok")
		h.assertRemoved()
		h.mustRedeploy(validDeploy(t))
	})
	t.Run("同名群組另有成員", func(t *testing.T) {
		h, rec := removed(t)
		h.sh("echo '" + account + ":x:4321:nobody' >>/etc/group")
		before := h.read("/etc/group")
		mustLeave(h, h.remove(rec), "group:"+account)
		if h.read("/etc/group") != before {
			t.Error("群組被動過")
		}
	})
	t.Run("同名群組是另一個帳號的主要群組", func(t *testing.T) {
		h, rec := removed(t)
		h.addUser("neighbour", "")
		h.sh("echo '" + account + ":x:4321:' >>/etc/group")
		h.setPasswdField("neighbour", 4, "4321")
		mustLeave(h, h.remove(rec), "group:"+account)
		h.sh("grep -q '^" + account + ":' /etc/group")
	})
	t.Run("密碼檔殘列", func(t *testing.T) {
		h, rec := removed(t)
		h.sh("echo '" + account + ":*:20000:0:99999:7:::' >>/etc/shadow")
		o := h.remove(rec)
		h.mustEnd(o, "ok")
		if strings.Join(o.flags, ",") != model.ExecutorHostFlagShadowEntryLeft {
			t.Errorf("旗標 = %v", o.flags)
		}
		// 殘列會不會擋住重建：不會，而且重建之後只有一列
		h.mustRedeploy(validDeploy(t))
		if got := h.sh("grep -c '^" + account + ":' /etc/shadow"); got != "1" {
			t.Errorf("重建後密碼檔有 %s 列", got)
		}
	})
	t.Run("規則改名為備份後中斷", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		// 只中斷到規則移開為止：下一行就是移開之後的整體檢查
		o := h.run(inject(t, buildRemove(t, rec), "\t\tcx_fail EXECUTOR_HOST_RULE_WRITE_FAILED \"rule file not removed\"\n\t}\n", "\tkill -9 $$\n"))
		if o.end != "" {
			t.Fatalf("沒有中斷: %q", o.end)
		}
		h.stat(ruleFile + ".prev")
		h.sh(": >" + ruleFile + ".new")
		h.mustEnd(h.remove(rec), "ok")
		h.assertRemoved()
	})
	t.Run("備份檔不是平台的內容", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.sh("echo mine >" + ruleFile + ".prev")
		h.mustRefuse(func() outcome { return h.remove(rec) }, "rule_file", model.ExecutorHostRuleFileConflict)
	})
}

// TestHostRemoveSharedThroughLink 上層目錄是連結，另一個帳號的家目錄以實際路徑或另一條連結登記在其下。
func TestHostRemoveSharedThroughLink(t *testing.T) {
	for name, home := range map[string]string{
		"實際路徑":      "/srv/ehp/home/" + account + "/other",
		"實際路徑多一條斜線": "/srv/ehp//home/" + account + "/other/",
		"另一條連結":     "/srv/ehp/alias/" + account + "/other",
		"登記的路徑":     accountHome + "/other",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.sh("mkdir -p /srv/ehp && mv /home /srv/ehp/home && ln -s /srv/ehp/home /home && ln -s /srv/ehp/home /srv/ehp/alias")
			rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
			h.addUser("neighbour", "")
			h.sh("mkdir " + accountHome + "/other && echo data >" + accountHome + "/other/file")
			h.setPasswdField("neighbour", 6, home)
			h.mustRefuse(func() outcome { return h.remove(rec) }, "shared", model.ExecutorHostRemoveShared)
			if h.read("/srv/ehp/home/"+account+"/other/file") != "data\n" {
				t.Error("另一個帳號的檔案有變化")
			}
		})
	}
	t.Run("沒有共用時照常移除", func(t *testing.T) {
		h := newHost(t)
		h.sh("mkdir -p /srv/ehp && mv /home /srv/ehp/home && ln -s /srv/ehp/home /home")
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.addUser("neighbour", "")
		h.mustEnd(h.remove(rec), "ok")
		h.assertRemoved()
	})
}

// TestHostRemoveSharedEntries 同名群組另有成員、帳號列重複：BusyBox 的工具會一起刪掉，所以動手前停下；
// shadow-utils 會保留群組，重複的帳號列則由它自己拒絕。
func TestHostRemoveSharedEntries(t *testing.T) {
	t.Run("群組另有成員", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.sh(`sed -i 's/^\(` + account + `:.*:\)[^:]*$/\1nobody/' /etc/group`)
		if h.busybox() {
			h.mustRefuse(func() outcome { return h.remove(rec) }, "entries", model.ExecutorHostRemoveEntriesShared)
		} else {
			h.mustEnd(h.remove(rec), "ok")
			h.absent(accountHome)
		}
		h.sh("grep -q '^" + account + ":.*:nobody$' /etc/group")
	})
	t.Run("群組是另一個帳號的主要群組", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.addUser("neighbour", "")
		h.setPasswdField("neighbour", 4, h.sh("sed -n 's/^"+account+":[^:]*:\\([0-9]*\\):.*/\\1/p' /etc/group"))
		if h.busybox() {
			h.mustRefuse(func() outcome { return h.remove(rec) }, "entries", model.ExecutorHostRemoveEntriesShared)
		} else {
			h.mustEnd(h.remove(rec), "ok")
			h.absent(accountHome)
		}
		h.sh("grep -q '^" + account + ":' /etc/group")
	})
	t.Run("帳號列重複", func(t *testing.T) {
		h := newHost(t)
		rec := createdRecord(t, h.mustDeploy(validDeploy(t)))
		h.sh("grep '^" + account + ":' /etc/passwd >>/etc/passwd.dup; cat /etc/passwd.dup >>/etc/passwd; rm /etc/passwd.dup")
		if h.busybox() {
			h.mustRefuse(func() outcome { return h.remove(rec) }, "entries", model.ExecutorHostRemoveEntriesShared)
		} else if o := h.remove(rec); o.end != "fail write delete "+model.ExecutorHostRemoveAccountFailed {
			t.Errorf("結果 = %q", o.end)
		}
		if got := h.sh("grep -c '^" + account + ":' /etc/passwd"); got != "2" {
			t.Errorf("帳號列剩 %s 列", got)
		}
	})
}

// TestHostScriptNeedsEveryValue 開頭的變數指定少了任何一個都在檢查參數時停下，主機不變。
func TestHostScriptNeedsEveryValue(t *testing.T) {
	h := newHost(t)
	p := validDeploy(t)
	rec := createdRecord(t, h.mustDeploy(p))
	adoptedRec := adoptedRecord(p)
	before := h.snapshot()
	tested := 0
	for name, s := range map[string]Script{"佈署": buildDeploy(t, p), "移除/created": buildRemove(t, rec), "移除/adopted": buildRemove(t, adoptedRec)} {
		lines := strings.SplitAfter(string(s.Text), "\n")
		for i, line := range lines {
			if !strings.HasPrefix(line, "CX_") {
				break
			}
			variable, _, _ := strings.Cut(line, "=")
			o := h.run(Script{Text: []byte(strings.Join(lines[:i], "") + strings.Join(lines[i+1:], "")), ResultPrefix: s.ResultPrefix})
			if want := "fail check params " + model.ExecutorHostParamInvalid; variable != "CX_PREFIX" && o.end != want {
				t.Errorf("%s：少了 %s 時結果 = %q", name, variable, o.end)
			}
			if variable == "CX_PREFIX" && (o.end != "" || o.writes || o.started) {
				t.Errorf("%s：少了前綴時仍有結果", name)
			}
			tested++
		}
	}
	if tested != 14+11+10 {
		t.Errorf("測了 %d 個變數", tested)
	}
	if diff := diffState(before, h.snapshot()); len(diff) > 0 {
		t.Errorf("主機狀態有變化:\n%s", strings.Join(diff, "\n"))
	}
}
