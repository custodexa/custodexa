package executorhost

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// 主機端腳本的實跑測試。這些測試會以 root 改動所在主機的帳號與 sudo 設定，所以只在用完即丟的
// 容器內執行：容器的準備步驟建立 disposableMarker，沒有這個檔時一律略過。
// 執行方式見 scripts/dev/executor-host-script/matrix.sh。

const (
	disposableMarker = "/ehp/disposable"
	baselineDir      = "/ehp/baseline"
	workDir          = "/ehp/work"
	account          = "custodexa-exec"
	ruleFile         = "/etc/sudoers.d/custodexa-executor"
	systemPath       = "/usr/sbin:/usr/bin:/sbin:/bin"
)

type hostFixture struct {
	t *testing.T
	// env 執行腳本時另加的環境變數
	env []string
	// uid 不為 0 時以該身分執行腳本
	uid uint32
	// startup 登入殼層在腳本之前執行的內容（啟動檔）
	startup string
}

// newHost 取得一台回到初始狀態的主機；測試結束時再還原一次。
func newHost(t *testing.T) *hostFixture {
	t.Helper()
	if _, err := os.Stat(disposableMarker); err != nil {
		t.Skip("只在用完即丟的容器內執行（scripts/dev/executor-host-script/matrix.sh）")
	}
	h := &hostFixture{t: t}
	if _, err := os.Stat(baselineDir); err != nil {
		h.sh(`mkdir -p ` + baselineDir + ` && for f in passwd group shadow gshadow subuid subgid sudoers sudoers.d login.defs nsswitch.conf; do
			[ ! -e /etc/$f ] || cp -a /etc/$f ` + baselineDir + `/$f; done; cp -a /home ` + baselineDir + `/home`)
	}
	h.reset()
	t.Cleanup(h.reset)
	return h
}

func (h *hostFixture) reset() {
	h.sh(`cd /; for f in passwd group shadow gshadow subuid subgid sudoers login.defs nsswitch.conf; do
		if [ -e ` + baselineDir + `/$f ]; then cp -a ` + baselineDir + `/$f /etc/$f; else rm -f /etc/$f; fi; done
		rm -rf /etc/sudoers.d /home; cp -a ` + baselineDir + `/sudoers.d /etc/sudoers.d; cp -a ` + baselineDir + `/home /home
		rm -rf ` + workDir + ` /srv/ehp /var/mail/` + account + ` /var/spool/mail/` + account + `; mkdir -p ` + workDir)
}

// sh 執行夾具指令，失敗即中止測試。
func (h *hostFixture) sh(command string) string {
	h.t.Helper()
	cmd := exec.Command("sh", "-c", command)
	cmd.Env = []string{"PATH=" + systemPath, "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		h.t.Fatalf("夾具指令失敗: %v\n%s\n%s", err, command, out)
	}
	return strings.TrimSpace(string(out))
}

// addUser 建一個一般帳號（不經正式腳本）。
func (h *hostFixture) addUser(name, gecos string) {
	h.t.Helper()
	h.sh(fmt.Sprintf(`if command -v useradd >/dev/null; then useradd -m -U -s /bin/sh -c '%[2]s' %[1]s
		else adduser -D -s /bin/sh -g '%[2]s' %[1]s; fi; chmod 755 /home/%[1]s`, name, gecos))
}

// setPasswdField 直接改 /etc/passwd 的一欄（1 起算）。
func (h *hostFixture) setPasswdField(name string, field int, value string) {
	h.t.Helper()
	h.sh(fmt.Sprintf(`awk -F: -v OFS=: -v n='%s' -v v='%s' '$1==n{$%d=v}{print}' /etc/passwd >%s/passwd && cat %s/passwd >/etc/passwd`,
		name, value, field, workDir, workDir))
}

func (h *hostFixture) passwd(name string) []string {
	h.t.Helper()
	line := h.sh(`grep '^` + name + `:' /etc/passwd || true`)
	if line == "" {
		return nil
	}
	return strings.Split(line, ":")
}

// outcome 一次執行的結果列，依種類分開。
type outcome struct {
	started bool
	writes  bool
	flags   []string
	values  map[string]string
	diag    string
	end     string
	stray   string
}

func (h *hostFixture) command(script string) *exec.Cmd {
	cmd := exec.Command("sh", "-s")
	if h.startup != "" {
		cmd = exec.Command("sh", "-c", h.startup+"; exec sh -s")
	}
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append([]string{"PATH=/nonexistent:" + systemPath, "HOME=/root"}, h.env...)
	if h.uid != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: h.uid, Gid: h.uid}}
	}
	return cmd
}

func (h *hostFixture) run(s Script) outcome {
	h.t.Helper()
	var stdout bytes.Buffer
	cmd := h.command(string(s.Text))
	cmd.Stdout = &stdout
	_ = cmd.Run()
	return parseOutcome(stdout.String(), s.ResultPrefix)
}

func parseOutcome(stdout, prefix string) outcome {
	o := outcome{values: map[string]string{}}
	for _, line := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
		row, ok := strings.CutPrefix(line, prefix+" ")
		kind, rest, _ := strings.Cut(row, " ")
		switch {
		case !ok || o.end != "":
			o.stray += line + "\n"
		case kind == "start":
			o.started = true
		case kind == "phase":
			o.writes = true
		case kind == "flag":
			o.flags = append(o.flags, rest)
		case kind == "value":
			name, value, _ := strings.Cut(rest, " ")
			o.values[name] = value
		case kind == "diag":
			o.diag += rest + "\n"
		case kind == "end":
			o.end = rest
		}
	}
	return o
}

func (h *hostFixture) deploy(p DeployParams) outcome {
	h.t.Helper()
	s, err := BuildDeploy(p)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.run(s)
}

func (h *hostFixture) remove(p RemoveParams) outcome {
	h.t.Helper()
	s, err := BuildRemove(p)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.run(s)
}

func (h *hostFixture) mustEnd(o outcome, want string) {
	h.t.Helper()
	if o.end != want {
		h.t.Errorf("結果 = %q（diag %q），預期 %q", o.end, o.diag, want)
	}
	if strings.TrimSpace(o.stray) != "" {
		h.t.Errorf("標準輸出有結果列以外的內容: %q", o.stray)
	}
}

// mustDeploy 以正式腳本佈署一次並回傳結果，供後續情境使用。
func (h *hostFixture) mustDeploy(p DeployParams) outcome {
	h.t.Helper()
	o := h.deploy(p)
	h.mustEnd(o, "ok")
	if h.t.Failed() {
		h.t.FailNow()
	}
	return o
}

// inject 在腳本中唯一一處 anchor 之後插入一段文字，得到測試版。
func inject(t *testing.T, s Script, anchor, code string) Script {
	t.Helper()
	text := string(s.Text)
	if strings.Count(text, anchor) != 1 {
		t.Fatalf("插入點 %q 出現 %d 次，應恰為 1 次", anchor, strings.Count(text, anchor))
	}
	s.Text = []byte(strings.Replace(text, anchor, anchor+code, 1))
	return s
}

// snapshot 整個檔案系統的狀態。每一列含型別與權限、擁有者、大小、inode、內容修改時間與狀態
// 變更時間；狀態變更時間在任何寫入、改權限、改擁有者後都會變，而且不能由程式設回去。
// 帳號、設定、家目錄與執行期資料所在的目錄另記內容雜湊。
func (h *hostFixture) snapshot() map[string]string {
	h.t.Helper()
	state := map[string]string{}
	skip := map[string]bool{"/proc": true, "/sys": true, "/dev": true, "/ehp": true}
	err := filepath.WalkDir("/", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if skip[path] {
			return filepath.SkipDir
		}
		var st syscall.Stat_t
		if err := syscall.Lstat(path, &st); err != nil {
			return err
		}
		row := fmt.Sprintf("mode=%o uid=%d gid=%d size=%d ino=%d nlink=%d mtime=%d.%d ctime=%d.%d",
			st.Mode, st.Uid, st.Gid, st.Size, st.Ino, st.Nlink, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec)
		if d.Type().IsRegular() && hashed(path) {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			row += fmt.Sprintf(" sha256=%x", sha256.Sum256(data))
		}
		state[path] = row
		return nil
	})
	if err != nil {
		h.t.Fatalf("讀取主機狀態失敗: %v", err)
	}
	if len(state) < 500 {
		h.t.Fatalf("只讀到 %d 個檔案，狀態比對沒有意義", len(state))
	}
	return state
}

func hashed(path string) bool {
	for _, dir := range []string{"/etc/", "/home/", "/root/", "/run/", "/tmp/", "/var/", "/srv/"} {
		if strings.HasPrefix(path, dir) {
			return true
		}
	}
	return false
}

func diffState(before, after map[string]string) []string {
	var out []string
	for path, row := range before {
		if now, ok := after[path]; !ok {
			out = append(out, "- "+path)
		} else if now != row {
			out = append(out, "~ "+path+"\n    前 "+row+"\n    後 "+now)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			out = append(out, "+ "+path)
		}
	}
	sort.Strings(out)
	return out
}

// mustRefuse 執行後停在檢查段的指定步驟與原因碼、沒有回報現況，且主機狀態與執行前完全相同。
func (h *hostFixture) mustRefuse(run func() outcome, step, reason string) {
	h.t.Helper()
	before := h.snapshot()
	o := run()
	if diff := diffState(before, h.snapshot()); len(diff) > 0 {
		h.t.Errorf("主機狀態有變化:\n%s", strings.Join(diff, "\n"))
	}
	h.mustEnd(o, "fail check "+step+" "+reason)
	if o.writes {
		h.t.Error("停在檢查段時不應回報開始寫入")
	}
	if len(o.values) > 0 {
		h.t.Errorf("停在檢查段時不應回報現況: %v", o.values)
	}
}

func (h *hostFixture) stat(path string) string {
	h.t.Helper()
	return h.sh("stat -c '%F %a %U:%G' " + path)
}

func (h *hostFixture) read(path string) string {
	h.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}

func (h *hostFixture) absent(path string) {
	h.t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		h.t.Errorf("%s 應不存在", path)
	}
}

// noLeftovers 規則目錄與 .ssh 沒有暫存檔。
func (h *hostFixture) noLeftovers() {
	h.t.Helper()
	h.absent("/run/custodexa-executor.out")
	for _, root := range []string{"/etc/sudoers.d", "/home"} {
		err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
			if err == nil && (strings.HasSuffix(path, ".new") || strings.HasSuffix(path, ".prev")) {
				h.t.Errorf("有暫存檔殘留: %s", path)
			}
			return err
		})
		if err != nil {
			h.t.Fatal(err)
		}
	}
}

// createdRecord 平台建立後會存下的佈署紀錄，換成移除的參數。
func createdRecord(t *testing.T, o outcome) RemoveParams {
	t.Helper()
	uid, err := strconv.ParseInt(o.values["uid"], 10, 64)
	if err != nil {
		t.Fatalf("沒有回報 uid: %v", o.values)
	}
	return RemoveParams{Account: account, Origin: o.values["origin"], Marker: testMarker, HostUID: &uid, HostHome: o.values["home"]}
}

// toolPath 程式在系統目錄中的位置。
func (h *hostFixture) toolPath(name string) string {
	h.t.Helper()
	return h.sh("command -v " + name)
}

// replaceTool 以 body 取代系統程式，原程式移到 workDir 之外的同名 .ehp-real；測試結束時放回。
// 同一個程式只能取代一次：再包一層會把前一個包裝當成原程式，變成無止盡地呼叫自己。
func (h *hostFixture) replaceTool(name, body string) {
	h.t.Helper()
	path := h.toolPath(name)
	real := path + ".ehp-real"
	if _, err := os.Lstat(real); err == nil {
		h.t.Fatalf("%s 已經被取代過", name)
	}
	h.sh("mv " + path + " " + real)
	h.t.Cleanup(func() { h.sh("mv -f " + real + " " + path) })
	if body == "" {
		return
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\nreal="+real+"\n"+body), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

// mount 掛上一個小的暫存檔案系統；容器沒有掛載權限時回 false。
func (h *hostFixture) mount(target, options string) bool {
	h.t.Helper()
	var flags uintptr
	if options == "ro" {
		flags, options = syscall.MS_RDONLY, ""
	}
	if err := syscall.Mount("tmpfs", target, "tmpfs", flags, options); err != nil {
		if err == syscall.EPERM {
			return false
		}
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = syscall.Unmount(target, syscall.MNT_DETACH) })
	return true
}

func (h *hostFixture) unmount(target string) {
	h.t.Helper()
	if err := syscall.Unmount(target, 0); err != nil {
		h.t.Fatal(err)
	}
}

// setImmutable 設定或取消檔案的不可變更屬性；測試結束時一定取消。容器沒有這個能力時略過測試。
func (h *hostFixture) setImmutable(path string, on bool) {
	h.t.Helper()
	const getFlags, setFlags, immutable = 0x80086601, 0x40086602, 0x10
	change := func(on bool) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		var flags int
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), getFlags, uintptr(unsafe.Pointer(&flags))); errno != 0 {
			return errno
		}
		flags &^= immutable
		if on {
			flags |= immutable
		}
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), setFlags, uintptr(unsafe.Pointer(&flags))); errno != 0 {
			return errno
		}
		return nil
	}
	err := change(on)
	if err == syscall.EPERM {
		h.t.Skip("容器不能設定不可變更屬性")
	}
	if err != nil {
		h.t.Fatal(err)
	}
	if on {
		h.t.Cleanup(func() { _ = change(false) })
	}
}

// busybox 主機的帳號工具是不是 BusyBox 的
func (h *hostFixture) busybox() bool {
	h.t.Helper()
	return h.sh("command -v useradd || true") == ""
}

// wrapAccountTool 建帳號程式換成先照常執行、再做 after 的版本；$rc 是原程式的結束碼。
func (h *hostFixture) wrapAccountTool(before, after string) {
	h.t.Helper()
	tool, real := "useradd", `"$real"`
	if h.busybox() {
		tool, real = "adduser", "busybox adduser"
	}
	h.replaceTool(tool, "case \" $* \" in *\" "+account+" \"*) ;; *) exec "+real+" \"$@\";; esac\n"+before+"\n"+real+" \"$@\"; rc=$?\n"+after+"\nexit $rc\n")
}
