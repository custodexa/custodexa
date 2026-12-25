//go:build linux

package shareddrive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/prochardening"
	"golang.org/x/sys/unix"
)

// 這些測試以真正的子程序執行：測試執行檔的進入點與產品的 main 相同（先加固，再分流），
// 需要後端容器的權限（切換身分、改擁有者）。

// 測試專用的進入點：略過字面檢查、在檢查與開啟之間停住、扮演會被強制結束的父程序。
const (
	testArgUnchecked = "test-unchecked"
	testArgPause     = "test-pause"
	testArgParent    = "test-parent"
	testArgReport    = "test-report"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case ChildArg, testArgUnchecked, testArgPause, testArgReport:
			if err := prochardening.Harden(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		if code, handled := RunHelper(os.Args[1:]); handled {
			os.Exit(code)
		}
		switch os.Args[1] {
		case testArgUnchecked:
			os.Exit((&helper{skipLexical: true}).main())
		case testArgPause:
			os.Exit((&helper{afterCheck: func(in *json.Decoder, out *json.Encoder) {
				_ = out.Encode(reply{N: 1}) // 已檢查，等對方換掉名稱
				var c command
				_ = in.Decode(&c)
			}}).main())
		case testArgReport:
			os.Exit((&helper{afterCheck: func(_ *json.Decoder, out *json.Encoder) {
				_ = out.Encode(reply{Names: selfReport()})
			}}).main())
		case testArgParent:
			os.Exit(parentMain(os.Args[2]))
		}
	}
	os.Exit(m.Run())
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("需要在後端容器內以 root 執行")
	}
}

// newDrive 建立共用根目錄與兩個連線目錄，回傳已啟用的管理器與第一個連線。
func newDrive(t *testing.T) (*Manager, *Session, string) {
	t.Helper()
	root := newRoot(t)
	m := NewManager(Config{Dir: root})
	s := m.Acquire(context.Background(), "rdp-1001")
	if s.Status() != StatusAvailable {
		t.Fatalf("狀態 = %s, want available", s.Status())
	}
	t.Cleanup(s.End)
	gatewayMkdir(t, s.DrivePath())
	return m, s, root
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// asGateway 以圖形閘道的檔案身分執行 fn（只影響目前的執行緒）。
func asGateway(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan error, 1)
	go func() { // 不解除鎖定，執行緒隨 goroutine 結束
		lockThread()
		if err := unix.Setfsgid(helperGID); err != nil {
			done <- err
			return
		}
		if err := unix.Setfsuid(helperUID); err != nil {
			done <- err
			return
		}
		fn()
		done <- nil
	}()
	must(t, <-done)
}

func gatewayMkdir(t *testing.T, dir string) {
	t.Helper()
	parent := openPath(t, filepath.Dir(dir))
	defer parent.Close()
	asGateway(t, func() {
		if e := unix.Mkdirat(int(parent.Fd()), filepath.Base(dir), 0o700); e != nil {
			t.Errorf("mkdir %s: %v", dir, e)
		}
	})
}

// openPath 取得 p 的定位描述子。後端的 root 走不進圖形閘道的目錄，所以先以 root 開到走得到的
// 最後一層，其餘以圖形閘道的身分往下開。
func openPath(t *testing.T, p string) *os.File {
	t.Helper()
	fd, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
	for up := p; err != nil; {
		up = filepath.Dir(up)
		base, berr := unix.Open(up, unix.O_PATH|unix.O_CLOEXEC, 0)
		if berr != nil {
			if up == "/" {
				t.Fatal(berr)
			}
			continue
		}
		rel, rerr := filepath.Rel(up, p)
		must(t, rerr)
		asGateway(t, func() { fd, err = unix.Openat(base, rel, unix.O_PATH|unix.O_CLOEXEC, 0) })
		unix.Close(base)
		must(t, err)
	}
	return os.NewFile(uintptr(fd), p)
}

// inDir 以圖形閘道的身分，在 dir 之內執行 fn；fn 收到的路徑前綴經描述子定位，
// 不受上層目錄（測試暫存目錄只有 root 走得進去）的權限影響。
func inDir(t *testing.T, dir string, fn func(base string)) {
	t.Helper()
	d := openPath(t, dir)
	defer d.Close()
	asGateway(t, func() { fn(fmt.Sprintf("/proc/self/fd/%d", d.Fd())) })
}

func put(t *testing.T, dir, name, content string) {
	t.Helper()
	inDir(t, dir, func(b string) {
		if e := os.WriteFile(b+"/"+name, []byte(content), 0o600); e != nil {
			t.Errorf("write %q: %v", name, e)
		}
	})
}

func readAll(t *testing.T, s *Session, p string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f, err := s.Open(ctx, p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var out strings.Builder
	buf := make([]byte, ChunkSize)
	for {
		n, err := f.ReadChunk(ctx, buf)
		out.Write(buf[:n])
		if errors.Is(err, io.EOF) {
			return out.String(), nil
		}
		if err != nil {
			return out.String(), err
		}
	}
}

func wantCode(t *testing.T, what string, err error, codes ...ErrCode) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: 沒有被拒絕", what)
		return
	}
	for _, c := range codes {
		if CodeOf(err) == c {
			return
		}
	}
	t.Errorf("%s: 錯誤 = %v, want %v", what, err, codes)
}

// 一般檔案讀得到、內容與大小相同；子目錄、空檔與特殊檔名也一樣
func TestReadFile(t *testing.T) {
	_, s, _ := newDrive(t)
	big := strings.Repeat("0123456789abcdef", 50_000) // 800 KB，跨過數個區塊
	inDir(t, s.DrivePath(), func(b string) { _ = os.MkdirAll(b+"/子 目錄/b", 0o700) })
	for name, content := range map[string]string{
		"big.bin": big, "empty": "", "子 目錄/b/報表 一.txt": "深層",
		"line\nbreak": "換行", `quote"'\.txt`: "引號與反斜線", " spaces ": "空白", "rtl\u202etxt.exe": "方向控制字元",
	} {
		put(t, s.DrivePath(), name, content)
		got, err := readAll(t, s, name)
		if err != nil || got != content {
			t.Errorf("%q: 長度 %d, err %v; want 長度 %d", name, len(got), err, len(content))
		}
	}
	f, err := s.Open(context.Background(), "big.bin")
	must(t, err)
	defer f.Close()
	if f.Info().Size != int64(len(big)) || f.Info().Writer != WriterNone {
		t.Errorf("狀態 = %+v", f.Info())
	}
	if again, err := f.Inspect(context.Background()); err != nil || !again.Same(f.Info()) {
		t.Errorf("沒有變動的檔案再查一次 = %+v, %v", again, err)
	}
}

// 不屬於這次連線的內容都拿不到，而且不會停住。檔案與被拒的目標在同一個檔案系統，
// 排除「剛好被其他檢查擋下」。
func TestUnreachableTargets(t *testing.T) {
	m, s, root := newDrive(t)
	other := m.Acquire(context.Background(), "rdp-2002")
	t.Cleanup(other.End)
	gatewayMkdir(t, other.DrivePath())
	const secret = "其他連線的內容"
	put(t, other.DrivePath(), "secret.txt", secret)
	put(t, s.DrivePath(), "mine.txt", "自己的內容")
	must(t, os.WriteFile(filepath.Join(filepath.Dir(root), "root-only"), []byte(secret), 0o600))

	otherDir := openPath(t, other.DrivePath())
	defer otherDir.Close()
	inDir(t, s.DrivePath(), func(b string) {
		for _, err := range []error{
			os.Mkdir(b+"/sub", 0o700),
			os.Symlink("../guacdrive-rdp-2002/secret.txt", b+"/link-file"),
			os.Symlink("../guacdrive-rdp-2002", b+"/link-dir"),
			os.Symlink("mine.txt", b+"/link-inside"),
			os.Symlink("../../guacdrive-rdp-2002/secret.txt", b+"/sub/deep-link"),
			os.Symlink("/etc/passwd", b+"/link-system"),
			unix.Mkfifo(b+"/pipe", 0o600),
			os.Link(fmt.Sprintf("/proc/self/fd/%d/secret.txt", otherDir.Fd()), b+"/hard"),
		} {
			if err != nil {
				t.Errorf("準備: %v", err)
			}
		}
	})
	// 通訊端：路徑長度有上限，經描述子建立
	inDir(t, s.DrivePath(), func(b string) {
		l, err := net.Listen("unix", b+"/sock")
		if err != nil {
			t.Errorf("socket: %v", err)
			return
		}
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		l.Close()
	})

	bad := []string{
		"..", "../guacdrive-rdp-2002/secret.txt", "../guacdrive-rdp-1001/../guacdrive-rdp-2002/secret.txt",
		"sub/../../guacdrive-rdp-2002/secret.txt", "/etc/passwd", filepath.Join(other.DrivePath(), "secret.txt"),
		"sub//x", "./mine.txt", "mine.txt/", "a\x00b",
	}
	links := []string{"link-file", "link-dir/secret.txt", "link-inside", "sub/deep-link", "link-system", "pipe", "sock", "hard", "mine.txt/x"}

	unchecked := NewManager(m.cfg)
	unchecked.run = runner{exe: "/proc/self/exe", arg: testArgUnchecked, uncheckedPath: true}
	if !unchecked.ensureRoot(context.Background(), true) {
		t.Fatal("略過字面檢查的版本沒有準備好")
	}
	raw := &Session{m: unchecked, name: s.name, status: StatusAvailable, ctx: s.ctx}

	try := func(s *Session, what, p string) {
		t.Helper()
		start := time.Now()
		got, err := readAll(t, s, p)
		if strings.Contains(got, secret) || got != "" {
			t.Errorf("%s %q: 取得了內容 %q", what, p, got)
		}
		wantCode(t, what+" "+strconv.Quote(p), err, CodeInvalidPath, CodeNotAllowed, CodeNotFound)
		if _, err := s.List(context.Background(), p); err == nil {
			t.Errorf("%s %q: 列得出目錄", what, p)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s %q: %v 才返回", what, p, d)
		}
	}
	for _, p := range append(append([]string{}, bad...), links...) {
		try(s, "一般", p)
	}
	// 不靠字面檢查，逐層開啟本身也要擋下
	for _, p := range append(append([]string{}, bad[:len(bad)-1]...), links...) {
		try(raw, "略過字面檢查", p)
	}
	if got, err := readAll(t, raw, "mine.txt"); err != nil || got != "自己的內容" {
		t.Errorf("略過字面檢查的版本讀不到一般檔案，上面的結果不算數: %q %v", got, err)
	}

	l, err := s.List(context.Background(), "")
	must(t, err)
	if names := entryNames(l); names != "sub/ mine.txt" || l.Skipped != 7 {
		t.Errorf("清單 = %q 略過 %d, want 只有 sub/ 與 mine.txt、略過 7", names, l.Skipped)
	}
}

func entryNames(l *Listing) string {
	var out []string
	for _, e := range l.Entries {
		n := e.Name
		if e.Dir {
			n += "/"
		}
		out = append(out, n)
	}
	return strings.Join(out, " ")
}

// 裝置與其他檔案系統上的一般檔案都被拒；直接驗逐層開啟，因為測試容器不能自行掛載
func TestWalkRefusesDevicesAndOtherFileSystems(t *testing.T) {
	requireRoot(t)
	base, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY, 0)
	must(t, err)
	defer unix.Close(base)
	f, err := os.CreateTemp("/dev/shm", "shared-drive-*")
	must(t, err)
	defer os.Remove(f.Name())
	f.Close()
	for _, p := range []string{strings.TrimPrefix(f.Name(), "/"), "proc/version", "dev/null", "dev"} {
		fd, _, err := walk(base, strings.Split(p, "/"))
		wantCode(t, p, err, CodeNotAllowed)
		if err == nil {
			unix.Close(fd)
		}
	}
	dev, err := unix.Open("/dev", unix.O_PATH|unix.O_DIRECTORY, 0)
	must(t, err)
	defer unix.Close(dev)
	fd, st, err := walk(dev, []string{"null"})
	must(t, err)
	unix.Close(fd)
	if isPlainFile(st) || isDir(st) {
		t.Error("裝置被當成一般檔案")
	}
}

// 檢查之後、開啟之前名稱被換掉：讀到的是檢查過的檔案
func TestSwapAfterCheck(t *testing.T) {
	m, s, _ := newDrive(t)
	other := m.Acquire(context.Background(), "rdp-2002")
	t.Cleanup(other.End)
	gatewayMkdir(t, other.DrivePath())
	put(t, other.DrivePath(), "secret.txt", "其他連線的內容")

	swaps := map[string]func(b string) error{
		"換成連結": func(b string) error {
			if err := os.Remove(b + "/f"); err != nil {
				return err
			}
			return os.Symlink("../guacdrive-rdp-2002/secret.txt", b+"/f")
		},
		"換成另一個檔案": func(b string) error {
			if err := os.WriteFile(b+"/g", []byte("換上來的內容"), 0o600); err != nil {
				return err
			}
			return os.Rename(b+"/g", b+"/f")
		},
		"換成管線": func(b string) error {
			if err := os.Remove(b + "/f"); err != nil {
				return err
			}
			return unix.Mkfifo(b+"/f", 0o600)
		},
	}
	for name, swap := range swaps {
		t.Run(name, func(t *testing.T) {
			put(t, s.DrivePath(), "f", "檢查過的內容")
			r := runner{exe: "/proc/self/exe", arg: testArgPause}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			p, err := r.start(ctx, m.rootFile(), request{Op: opRead, Dir: s.name, Path: "f"})
			must(t, err)
			defer p.stop()
			if rep, err := p.receive(); err != nil || rep.N != 1 {
				t.Fatalf("沒有停在檢查之後: %+v %v", rep, err)
			}
			inDir(t, s.DrivePath(), func(b string) {
				if err := swap(b); err != nil {
					t.Error(err)
				}
			})
			must(t, p.send(command{}))
			rep, err := p.receive()
			if err != nil {
				return // 沒有送出內容也可以
			}
			f := &File{p: p, info: *rep.Info, remaining: rep.Info.Size}
			buf := make([]byte, ChunkSize)
			n, err := f.ReadChunk(ctx, buf)
			if err != nil || string(buf[:n]) != "檢查過的內容" {
				t.Errorf("讀到 %q, %v; want 檢查過的內容", buf[:n], err)
			}
			inDir(t, s.DrivePath(), func(b string) { _ = os.Remove(b + "/f") })
		})
	}
}

// 子程序的身分、環境、程序列表與描述子
func TestHelperProcessIsConfined(t *testing.T) {
	m, s, _ := newDrive(t)
	const marker = "shared-drive-test-secret-value"
	t.Setenv("JWT_SECRET", marker)
	extra, err := os.Open("/etc/passwd") // 後端另外開著的檔案，不應該交給子程序
	must(t, err)
	defer extra.Close()
	put(t, s.DrivePath(), "f.txt", "x")
	f, err := s.Open(context.Background(), "f.txt")
	must(t, err)
	defer f.Close()
	proc := func(name string) string {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", f.p.pid, name))
		if err != nil {
			t.Fatalf("讀不到 %s: %v", name, err)
		}
		return string(b)
	}
	status := proc("status")
	for _, want := range []string{"Uid:\t1000\t1000\t1000\t1000", "Gid:\t1000\t1000\t1000\t1000", "Groups:\t \n", "CapEff:\t0000000000000000", "CapPrm:\t0000000000000000"} {
		if !strings.Contains(status, want) {
			t.Errorf("子程序狀態缺 %q:\n%s", want, status)
		}
	}
	if cmd := proc("cmdline"); cmd != "/proc/self/exe\x00"+ChildArg+"\x00" {
		t.Errorf("程序列表 = %q，應只有保留參數", cmd)
	}
	// 加固後的程序不讓別的程序讀環境與描述子，改由子程序在檢查完檔案的當下自己回報
	r := runner{exe: "/proc/self/exe", arg: testArgReport}
	p, err := r.start(context.Background(), m.rootFile(), request{Op: opRead, Dir: s.name, Path: "f.txt"})
	must(t, err)
	defer p.stop()
	rep, err := p.receive()
	must(t, err)
	if len(rep.Names) == 0 || rep.Names[0] != "" {
		t.Errorf("子程序的環境不是空的: 含測試值=%t", len(rep.Names) > 0 && strings.Contains(rep.Names[0], marker))
	}
	if len(rep.Names) < 6 {
		t.Fatalf("描述子清單不完整，結果不算數: %q", rep.Names)
	}
	for _, l := range rep.Names[1:] {
		if strings.Contains(l, "/etc/passwd") || strings.HasSuffix(l, "/rdp-shared") {
			t.Errorf("子程序留著不需要的描述子: %s", l)
		}
	}
}

// 沒有保留參數時不攔截，伺服器照常啟動
func TestRunHelperIgnoresNormalStart(t *testing.T) {
	for _, args := range [][]string{nil, {}, {"permission-meta"}, {"serve", ChildArg}, {""}} {
		if _, handled := RunHelper(args); handled {
			t.Errorf("%q 被當成子程序", args)
		}
	}
}

// 父程序被強制結束時，讀檔中的子程序一併結束
func TestHelperDiesWithParent(t *testing.T) {
	_, s, root := newDrive(t)
	put(t, s.DrivePath(), "f.txt", "x")
	pid, kill := startParent(t, root)
	if !alive(pid) {
		t.Fatal("子程序沒有在執行，後面的結果不算數")
	}
	kill()
	for i := 0; i < 100 && alive(pid); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(pid) {
		t.Error("父程序結束後子程序還在")
	}
}

// 反覆使用不留下程序與描述子
func TestNoLeaks(t *testing.T) {
	_, s, _ := newDrive(t)
	put(t, s.DrivePath(), "f.txt", "內容")
	use := func(i int) {
		switch i % 4 {
		case 0:
			if _, err := s.List(context.Background(), ""); err != nil {
				t.Error(err)
			}
		case 1:
			if got, err := readAll(t, s, "f.txt"); err != nil || got != "內容" {
				t.Error(got, err)
			}
		case 2:
			_, _ = readAll(t, s, "missing")
		case 3: // 開了不讀就關
			f, err := s.Open(context.Background(), "f.txt")
			if err != nil {
				t.Error(err)
				return
			}
			f.Close()
		}
	}
	for i := range 4 {
		use(i)
	}
	fds, kids := countFDs(t), countChildren(t)
	for i := range 200 {
		use(i)
	}
	if n := countFDs(t); n > fds+3 {
		t.Errorf("描述子 %d -> %d", fds, n)
	}
	if n := countChildren(t); n > kids {
		t.Errorf("子程序 %d -> %d", kids, n)
	}
}

func countFDs(t *testing.T) int {
	t.Helper()
	d, err := os.ReadDir("/proc/self/fd")
	must(t, err)
	return len(d)
}

func countChildren(t *testing.T) int {
	t.Helper()
	n := 0
	tasks, err := filepath.Glob("/proc/self/task/*/children")
	must(t, err)
	for _, p := range tasks {
		b, _ := os.ReadFile(p)
		n += len(strings.Fields(string(b)))
	}
	return n
}

// 以可寫入的方式開著的檔案看得出來；只讀開著、關閉之後都不算
func TestWriterState(t *testing.T) {
	_, s, _ := newDrive(t)
	put(t, s.DrivePath(), "f.txt", "內容")
	state := func() WriterState {
		f, err := s.Open(context.Background(), "f.txt")
		must(t, err)
		defer f.Close()
		return f.Info().Writer
	}
	if got := state(); got != WriterNone {
		t.Fatalf("沒有人開著 = %s", got)
	}
	hold := func(flags int) *os.File {
		var f *os.File
		inDir(t, s.DrivePath(), func(b string) {
			var err error
			if f, err = os.OpenFile(b+"/f.txt", flags, 0); err != nil {
				t.Error(err)
			}
		})
		return f
	}
	r := hold(os.O_RDONLY)
	if got := state(); got != WriterNone {
		t.Errorf("只讀開著 = %s, want none", got)
	}
	r.Close()
	w := hold(os.O_WRONLY)
	if got := state(); got != WriterPresent {
		t.Errorf("可寫入開著 = %s, want present", got)
	}
	w.Close()
	if got := state(); got != WriterNone {
		t.Errorf("關閉之後 = %s, want none", got)
	}
}

// 讀取只到開檔時的大小；變短時回錯，不當成正常結束
func TestReadStopsAtOpeningSize(t *testing.T) {
	_, s, _ := newDrive(t)
	ctx := context.Background()
	put(t, s.DrivePath(), "grow", "12345")
	f, err := s.Open(ctx, "grow")
	must(t, err)
	defer f.Close()
	put(t, s.DrivePath(), "grow", "1234567890")
	buf := make([]byte, ChunkSize)
	if n, err := f.ReadChunk(ctx, buf); err != nil || string(buf[:n]) != "12345" {
		t.Errorf("讀到 %q %v", buf[:n], err)
	}
	if _, err := f.ReadChunk(ctx, buf); !errors.Is(err, io.EOF) {
		t.Errorf("結尾 = %v, want EOF", err)
	}
	put(t, s.DrivePath(), "short", "12345")
	g, err := s.Open(ctx, "short")
	must(t, err)
	defer g.Close()
	put(t, s.DrivePath(), "short", "")
	if _, err := g.ReadChunk(ctx, buf); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("變短 = %v, want 提早結束", err)
	}
	if now, err := g.Inspect(ctx); err != nil || now.Same(g.Info()) {
		t.Errorf("變短之後的狀態 = %+v %v", now, err)
	}
}

// 清單：資料夾在前、依名稱；超過上限時截斷並標示；無效編碼的名稱列出但有標記
func TestListing(t *testing.T) {
	_, s, _ := newDrive(t)
	const files = MaxEntries + 1
	inDir(t, s.DrivePath(), func(b string) {
		for i := range files {
			if err := os.WriteFile(fmt.Sprintf("%s/f%05d", b, i), nil, 0o600); err != nil {
				t.Error(err)
				return
			}
		}
		_ = os.MkdirAll(b+"/zz/sub", 0o700)
		_ = os.WriteFile(b+"/zz/bad\xff", []byte("1"), 0o600)
		_ = os.WriteFile(b+"/zz/bad\xfe", []byte("2"), 0o600)
		_ = os.WriteFile(b+"/zz/a", []byte("abc"), 0o600)
	})
	l, err := s.List(context.Background(), "")
	must(t, err)
	if len(l.Entries) != MaxEntries || !l.Truncated || l.Total != files+1 {
		t.Errorf("筆數 %d 截斷 %t 總數 %d", len(l.Entries), l.Truncated, l.Total)
	}
	if l.Entries[0].Name != "zz" || !l.Entries[0].Dir || l.Entries[1].Name != "f00000" || l.Entries[MaxEntries-1].Name != fmt.Sprintf("f%05d", MaxEntries-2) {
		t.Errorf("次序不對: %q %q … %q", l.Entries[0].Name, l.Entries[1].Name, l.Entries[MaxEntries-1].Name)
	}
	l, err = s.List(context.Background(), "zz")
	must(t, err)
	if got := entryNames(l); got != "sub/ a bad\uFFFD bad\uFFFD" || l.Truncated {
		t.Errorf("子目錄 = %q", got)
	}
	for _, e := range l.Entries {
		if e.InvalidName != strings.HasPrefix(e.Name, "bad") {
			t.Errorf("%q 的標記 = %t", e.Name, e.InvalidName)
		}
		if e.Name == "a" && (e.Size != 3 || time.Since(e.ModTime()) > time.Minute) {
			t.Errorf("大小或時間不對: %+v", e)
		}
	}
	if _, err := readAll(t, s, "zz/bad\uFFFD"); CodeOf(err) != CodeNotFound {
		t.Errorf("以顯示的名稱要求 = %v, want not_found", err)
	}
	_, err = readAll(t, s, "zz/bad\xff")
	wantCode(t, "無效編碼", err, CodeInvalidPath)
	_, err = s.List(context.Background(), "zz/none")
	wantCode(t, "不存在的資料夾", err, CodeNotFound)
	_, err = s.List(context.Background(), "zz/a")
	wantCode(t, "列檔案", err, CodeWrongType)
	_, err = readAll(t, s, "zz")
	wantCode(t, "讀資料夾", err, CodeWrongType)
}

// 逾時與取消在期限內返回，不留下程序
func TestDeadlineAndCancel(t *testing.T) {
	m, s, _ := newDrive(t)
	put(t, s.DrivePath(), "f", "x")
	kids := countChildren(t)
	m.time.listTimeout = time.Nanosecond
	_, err := s.List(context.Background(), "")
	wantCode(t, "逾時", err, CodeTimeout, CodeClosed)
	m.time.listTimeout = 10 * time.Second

	r := runner{exe: "/proc/self/exe", arg: testArgPause} // 停住不回覆的子程序
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	p, err := r.start(context.Background(), m.rootFile(), request{Op: opRead, Dir: s.name, Path: "f"})
	must(t, err)
	_, err = p.receive()
	must(t, err)
	start := time.Now()
	_, err = p.exchange(ctx, p.receive)
	wantCode(t, "停住", err, CodeTimeout)
	p.stop()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("%v 才返回", d)
	}
	if n := countChildren(t); n > kids {
		t.Errorf("留下 %d 個程序", n-kids)
	}
}
