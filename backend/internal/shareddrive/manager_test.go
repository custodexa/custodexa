//go:build linux

package shareddrive

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// captureLog 收集測試期間的日誌；背景工作也會寫，所以要有鎖。
func captureLog(t *testing.T) func() string {
	t.Helper()
	b := &lockedBuffer{}
	old := log.Writer()
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(old) })
	return b.String
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func newRoot(t *testing.T) string {
	t.Helper()
	requireRoot(t)
	root := filepath.Join(t.TempDir(), "rdp-shared")
	must(t, os.Mkdir(root, 0o755))
	// 目錄交給圖形閘道之後，測試的 root 刪不掉裡面的東西，由閘道的身分清空
	t.Cleanup(func() {
		inDir(t, root, func(b string) {
			entries, _ := os.ReadDir(b)
			for _, e := range entries {
				_ = os.RemoveAll(b + "/" + e.Name())
			}
		})
	})
	return root
}

func startManager(t *testing.T, m *Manager) {
	t.Helper()
	m.Start(context.Background())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = m.Shutdown(ctx)
	})
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("等不到：%s", what)
		}
	}
}

// has 目錄項目是否存在；不跟隨連結。
func has(t *testing.T, dir, name string) bool {
	t.Helper()
	var err error
	inDir(t, dir, func(b string) { _, err = os.Lstat(b + "/" + name) })
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func contentOf(t *testing.T, dir, name string) string {
	t.Helper()
	var out []byte
	inDir(t, dir, func(b string) { out, _ = os.ReadFile(b + "/" + name) })
	return string(out)
}

// fakeSpace 可注入的可用空間。
type fakeSpace struct {
	free  atomic.Uint64
	fail  atomic.Bool
	calls atomic.Int64
}

func (f *fakeSpace) stat(*os.File) (space, error) {
	f.calls.Add(1)
	if f.fail.Load() {
		return space{}, errors.New("statfs")
	}
	return space{free: f.free.Load()}, nil
}

const testMin = 1000

func newSpaceManager(t *testing.T) (*Manager, *fakeSpace, string) {
	root := newRoot(t)
	m := NewManager(Config{Dir: root, MinFree: testMin})
	f := &fakeSpace{}
	f.free.Store(testMin * 10)
	m.statFS = f.stat
	return m, f, root
}

// 空間不足時：新連線沒有共用磁碟、既有連線擋下新的上傳，列目錄與讀檔照常；
// 在門檻與恢復值之間仍擋下，到恢復值才放開；連線時決定的狀態不變
func TestLowSpaceStopsNewTransfersOnly(t *testing.T) {
	logs := captureLog(t)
	m, f, _ := newSpaceManager(t)
	old := m.Acquire(context.Background(), "rdp-1")
	defer old.End()
	if old.Status() != StatusAvailable || old.UploadBlock() != "" {
		t.Fatalf("空間充足：狀態 %s、上傳原因 %q", old.Status(), old.UploadBlock())
	}
	gatewayMkdir(t, old.DrivePath())
	put(t, old.DrivePath(), "f", "內容")

	f.free.Store(testMin - 1)
	low := m.Acquire(context.Background(), "rdp-2")
	defer low.End()
	if low.Status() != StatusLowSpace || low.DrivePath() != "" || low.UploadBlock() != ReasonLowSpace {
		t.Errorf("空間不足時的新連線：%s %q %q", low.Status(), low.DrivePath(), low.UploadBlock())
	}
	if _, err := low.List(context.Background(), ""); CodeOf(err) != CodeUnavailable {
		t.Errorf("沒有共用磁碟的連線列目錄 = %v", err)
	}
	if old.UploadBlock() != ReasonLowSpace || old.Status() != StatusAvailable {
		t.Errorf("既有連線：%s %q", old.Status(), old.UploadBlock())
	}
	if got, err := readAll(t, old, "f"); err != nil || got != "內容" {
		t.Errorf("空間不足時讀檔 = %q, %v", got, err)
	}
	if l, err := old.List(context.Background(), ""); err != nil || l.Total != 1 {
		t.Errorf("空間不足時列目錄 = %+v, %v", l, err)
	}

	f.free.Store(testMin + testMin/10)
	if !m.checkSpace() || old.UploadBlock() != ReasonLowSpace {
		t.Error("高於門檻但還沒到恢復值，應該仍擋下上傳")
	}
	f.free.Store(testMin + testMin/5)
	if m.checkSpace() || old.UploadBlock() != "" {
		t.Error("到恢復值後應該放開")
	}
	if low.Status() != StatusLowSpace || low.UploadBlock() != ReasonLowSpace {
		t.Error("建立時沒有共用磁碟的連線，恢復後仍然沒有")
	}
	for _, line := range []string{"可用空間低於設定值", "可用空間已恢復"} {
		if n := strings.Count(logs(), line); n != 1 {
			t.Errorf("%q 有 %d 列，want 1", line, n)
		}
	}
}

// 查不到可用空間時視為充足並記一次警告；原本不足的也因此離開
func TestSpaceReadFailureCountsAsEnough(t *testing.T) {
	logs := captureLog(t)
	m, f, _ := newSpaceManager(t)
	f.free.Store(0)
	s := m.Acquire(context.Background(), "rdp-1")
	defer s.End()
	if s.Status() != StatusLowSpace {
		t.Fatalf("狀態 = %s", s.Status())
	}
	f.fail.Store(true)
	for range 3 {
		if m.checkSpace() {
			t.Error("查不到時應視為充足")
		}
	}
	if n := strings.Count(logs(), "查不到共用目錄的可用空間"); n != 1 {
		t.Errorf("警告 %d 列，want 1", n)
	}
	f.free.Store(0)
	f.fail.Store(false)
	if !m.checkSpace() {
		t.Error("查得到之後應恢復判斷")
	}
}

// 沒有任何連線時仍會查；進入一次通知一則，失敗會補送，恢復不通知，再次進入是新的一則
func TestIdleCheckAndNotifier(t *testing.T) {
	m, f, _ := newSpaceManager(t)
	m.time.tick, m.time.idleCheck = 5*time.Millisecond, 10*time.Millisecond
	var mu sync.Mutex
	var sent []LowSpace
	failures := 2
	m.SetLowSpaceNotifier(func(_ context.Context, l LowSpace) error {
		mu.Lock()
		defer mu.Unlock()
		if failures > 0 {
			failures--
			return errors.New("暫時寫不進去")
		}
		sent = append(sent, l)
		return nil
	})
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(sent) }
	settle := func() { // 再查過幾輪
		n := f.calls.Load()
		eventually(t, "再查幾次", func() bool { return f.calls.Load() >= n+4 })
	}
	startManager(t, m)
	settle()
	if count() != 0 {
		t.Error("空間充足時不應通知")
	}
	f.free.Store(900)
	eventually(t, "第一則", func() bool { return count() == 1 })
	settle()
	if count() != 1 || sent[0] != (LowSpace{Free: 900, Min: 1000, Resume: 1200}) {
		t.Errorf("通知 = %+v", sent)
	}
	f.free.Store(5000)
	settle()
	if count() != 1 {
		t.Error("恢復時不應通知")
	}
	f.free.Store(1)
	eventually(t, "第二則", func() bool { return count() == 2 })
}

// 沒有連線時照較長的週期查，不是每個節拍
func TestIdleCheckInterval(t *testing.T) {
	if d := defaultTiming(); d.idleCheck != time.Minute || d.tick != 2*time.Second || d.reap != 10*time.Minute {
		t.Errorf("預設週期 = %+v", d)
	}
	m, f, _ := newSpaceManager(t)
	m.time.tick, m.time.idleCheck = 2*time.Millisecond, time.Hour
	startManager(t, m)
	time.Sleep(50 * time.Millisecond)
	if n := f.calls.Load(); n != 1 {
		t.Errorf("沒有連線卻查了 %d 次", n)
	}
	s := m.Acquire(context.Background(), "rdp-1")
	defer s.End()
	n := f.calls.Load()
	eventually(t, "有連線時每個節拍查一次", func() bool { return f.calls.Load() >= n+3 })
}

// 結束連線會刪掉自己的整個目錄；連結指向的檔案與其他連線的檔案不變
func TestEndRemovesOwnDirectoryOnly(t *testing.T) {
	m, s, root := newDrive(t)
	other := m.Acquire(context.Background(), "rdp-2002")
	defer other.End()
	gatewayMkdir(t, other.DrivePath())
	put(t, other.DrivePath(), "keep", "別人的")
	outside := filepath.Join(root, "outside")
	gatewayMkdir(t, outside)
	put(t, outside, "target", "外面的")
	inDir(t, s.DrivePath(), func(b string) {
		for _, err := range []error{
			os.MkdirAll(b+"/a/b/c", 0o700),
			os.WriteFile(b+"/a/b/c/deep", []byte("x"), 0o400),
			os.WriteFile(b+"/.hidden", nil, 0o000),
			os.Symlink("../../outside/target", b+"/a/file-link"),
			os.Symlink("../outside", b+"/dir-link"),
			os.Symlink("../guacdrive-rdp-2002", b+"/other-link"),
			os.Symlink("/nonexistent", b+"/broken"),
			unix.Mkfifo(b+"/pipe", 0o600),
			os.Mkdir(b+"/locked", 0o700),
			os.WriteFile(b+"/locked/in", nil, 0o600),
			os.Chmod(b+"/locked", 0o500),
		} {
			if err != nil {
				t.Error(err)
			}
		}
	})
	s.End()
	s.End() // 可重複呼叫
	if has(t, root, s.name) {
		t.Error("連線目錄還在")
	}
	if got := contentOf(t, outside, "target"); got != "外面的" {
		t.Errorf("連結指向的檔案變成 %q", got)
	}
	if got, err := readAll(t, other, "keep"); err != nil || got != "別人的" {
		t.Errorf("另一個連線的檔案 = %q, %v", got, err)
	}
	if _, err := s.List(context.Background(), ""); CodeOf(err) != CodeClosed {
		t.Errorf("結束後列目錄 = %v, want closed", err)
	}
	if n := len(m.leftover); n != 0 {
		t.Errorf("待重試 %d 個", n)
	}
}

// 結束時先中止進行中的讀取、等它們停下，才刪除目錄
func TestEndStopsReadsBeforeRemoving(t *testing.T) {
	m, s, root := newDrive(t)
	kids := countChildren(t)
	put(t, s.DrivePath(), "big", strings.Repeat("x", 4*ChunkSize))
	f, err := s.Open(context.Background(), "big")
	must(t, err)
	buf := make([]byte, ChunkSize)
	if n, err := f.ReadChunk(context.Background(), buf); n == 0 || err != nil {
		t.Fatal(n, err)
	}
	s.ops.Add(1) // 扮演一個還沒停下的動作
	done := make(chan struct{})
	go func() { s.End(); close(done) }()
	eventually(t, "讀取被中止", func() bool { return s.ctx.Err() != nil && countChildren(t) <= kids })
	time.Sleep(50 * time.Millisecond)
	if !has(t, root, s.name) {
		t.Error("動作還沒停下就刪了目錄")
	}
	if !m.owned(s.name) {
		t.Error("等待期間目錄應仍屬於這個連線")
	}
	s.ops.Done()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("End 沒有返回")
	}
	if has(t, root, s.name) {
		t.Error("目錄還在")
	}
	total := 0
	for err = nil; err == nil; {
		var n int
		n, err = f.ReadChunk(context.Background(), buf)
		total += n
	}
	wantCode(t, "結束後繼續讀", err, CodeClosed)
	if total >= 3*ChunkSize {
		t.Error("結束後仍讀完整個檔案")
	}
}

func makeStale(t *testing.T, root string, names ...string) {
	t.Helper()
	for _, n := range names {
		gatewayMkdir(t, filepath.Join(root, n))
		put(t, filepath.Join(root, n), "f", n)
	}
}

func exclusiveWhen(ok *atomic.Bool) ExclusiveCheck {
	return func(context.Context) (bool, string) {
		if ok.Load() {
			return true, ""
		}
		return false, "peers"
	}
}

// 啟動時清掉前一次留下的連線目錄，不認得的名稱不動
func TestStartRemovesLeftovers(t *testing.T) {
	root := newRoot(t)
	first := NewManager(Config{Dir: root})
	first.ensureRoot(context.Background(), true)
	stale := []string{"guacdrive-rdp-1", "guacdrive-rdp-1755000000000000000"}
	strange := []string{"guacdrive-rdp-1.bak", "guacdrive-rdp-", "guacdrive-vnc-1", "notes", "x-guacdrive-rdp-1"}
	makeStale(t, root, stale...)
	makeStale(t, root, strange...)
	var ok atomic.Bool
	ok.Store(true)
	m := NewManager(Config{Dir: root, Exclusive: exclusiveWhen(&ok)})
	startManager(t, m)
	for _, n := range stale {
		eventually(t, "清除 "+n, func() bool { return !has(t, root, n) })
	}
	for _, n := range strange {
		if got := contentOf(t, filepath.Join(root, n), "f"); got != n {
			t.Errorf("%s 不該被動到：%q", n, got)
		}
	}
}

// 不能確認沒有別的實例時不清別人的目錄並警告一次；自己結束的照刪；條件恢復後補清
func TestReapWaitsForExclusive(t *testing.T) {
	logs := captureLog(t)
	root := newRoot(t)
	var ok atomic.Bool
	m := NewManager(Config{Dir: root, Exclusive: exclusiveWhen(&ok)})
	m.time.reap, m.time.tick = 10*time.Millisecond, 10*time.Millisecond
	must(t, m.prepareForTest())
	makeStale(t, root, "guacdrive-rdp-77")
	startManager(t, m)
	eventually(t, "警告", func() bool { return strings.Contains(logs(), "無法確認沒有其他實例") })
	own := m.Acquire(context.Background(), "rdp-78")
	gatewayMkdir(t, own.DrivePath())
	own.End()
	if has(t, root, own.name) {
		t.Error("自己結束的連線沒有清除")
	}
	time.Sleep(100 * time.Millisecond)
	if !has(t, root, "guacdrive-rdp-77") {
		t.Fatal("不能確認時刪了別人的目錄")
	}
	if n := strings.Count(logs(), "無法確認沒有其他實例"); n != 1 {
		t.Errorf("同一個原因警告 %d 次，want 1", n)
	}
	ok.Store(true)
	eventually(t, "條件恢復後補清", func() bool { return !has(t, root, "guacdrive-rdp-77") })

	// 沒有提供判斷時同樣不清；另用一個根目錄，上面那個管理器還在清它自己的
	alone := newRoot(t)
	none := NewManager(Config{Dir: alone})
	must(t, none.prepareForTest())
	makeStale(t, alone, "guacdrive-rdp-79")
	none.reap(context.Background())
	if !has(t, alone, "guacdrive-rdp-79") {
		t.Error("沒有判斷依據時刪了別人的目錄")
	}
}

func (m *Manager) prepareForTest() error {
	if !m.ensureRoot(context.Background(), true) {
		return errors.New(m.rootErr)
	}
	return nil
}

// 每刪一個之前都重新確認：清到一半出現別的實例時停手
func TestReapRechecksBeforeEachRemoval(t *testing.T) {
	root := newRoot(t)
	n := 0
	m := NewManager(Config{Dir: root, Exclusive: func(context.Context) (bool, string) { n++; return n <= 1, "peers" }})
	must(t, m.prepareForTest())
	makeStale(t, root, "guacdrive-rdp-1", "guacdrive-rdp-2", "guacdrive-rdp-3")
	m.reap(context.Background())
	left := 0
	for i := 1; i <= 3; i++ {
		if has(t, root, fmt.Sprintf("guacdrive-rdp-%d", i)) {
			left++
		}
	}
	if left != 2 {
		t.Errorf("剩 %d 個，want 2", left)
	}
}

// 建立連線與清除同時進行：進行中的連線目錄不會被刪
func TestReapNeverTouchesActive(t *testing.T) {
	root := newRoot(t)
	var ok atomic.Bool
	ok.Store(true)
	m := NewManager(Config{Dir: root, Exclusive: exclusiveWhen(&ok)})
	must(t, m.prepareForTest())
	long := m.Acquire(context.Background(), "rdp-9000")
	defer long.End()
	gatewayMkdir(t, long.DrivePath())
	put(t, long.DrivePath(), "f", "一直在")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					m.reap(context.Background())
				}
			}
		})
	}
	for i := range 40 {
		s := m.Acquire(context.Background(), fmt.Sprintf("rdp-%d", i+1))
		gatewayMkdir(t, s.DrivePath())
		put(t, s.DrivePath(), "f", s.name)
		if got, err := readAll(t, s, "f"); err != nil || got != s.name {
			t.Errorf("%s: 進行中的檔案 = %q, %v", s.name, got, err)
		}
		s.End()
		if has(t, root, s.name) {
			t.Errorf("%s: 結束後還在", s.name)
		}
	}
	close(stop)
	wg.Wait()
	if got, err := readAll(t, long, "f"); err != nil || got != "一直在" {
		t.Errorf("進行中的連線 = %q, %v", got, err)
	}
}

// 正常停止時刪掉進行中連線的目錄；期限內做不完的，下一次啟動時清除
func TestShutdown(t *testing.T) {
	root := newRoot(t)
	var ok atomic.Bool
	ok.Store(true)
	cfg := Config{Dir: root, Exclusive: exclusiveWhen(&ok)}
	open := func(m *Manager, from int) {
		for i := range 6 {
			s := m.Acquire(context.Background(), fmt.Sprintf("rdp-%d", from+i))
			gatewayMkdir(t, s.DrivePath())
			put(t, s.DrivePath(), "f", "x")
		}
	}
	left := func() int {
		n := 0
		inDir(t, root, func(b string) { d, _ := os.ReadDir(b); n = len(d) })
		return n
	}
	m := NewManager(cfg)
	m.Start(context.Background())
	open(m, 100)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	must(t, m.Shutdown(ctx))
	if n := left(); n != 0 {
		t.Errorf("正常停止後剩 %d 個", n)
	}
	if s := m.Acquire(context.Background(), "rdp-900"); s.Status() != StatusUnavailable {
		t.Errorf("停止後的新連線 = %s", s.Status())
	}

	m = NewManager(cfg)
	m.Start(context.Background())
	open(m, 200)
	expired, cancel2 := context.WithCancel(context.Background())
	cancel2()
	start := time.Now()
	must(t, m.Shutdown(expired))
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("期限已過仍等了 %v", d)
	}
	if left() == 0 {
		t.Fatal("期限已過卻全部刪完，這一段沒有驗到")
	}
	startManager(t, NewManager(cfg))
	eventually(t, "下次啟動清除", func() bool { return left() == 0 })
}

// 自己的目錄刪不掉時不影響結束，之後重試到成功
func TestRemovalFailureIsRetried(t *testing.T) {
	logs := captureLog(t)
	root := newRoot(t)
	m := NewManager(Config{Dir: root})
	s := m.Acquire(context.Background(), "rdp-1")
	gatewayMkdir(t, s.DrivePath())
	put(t, s.DrivePath(), "f", "x")
	good := m.run
	m.run.exe = "/nonexistent" // 子程序啟動不了，扮演刪除失敗
	s.End()
	if !has(t, root, s.name) || !strings.Contains(logs(), "刪除失敗，稍後重試") {
		t.Fatalf("沒有走到刪除失敗：%s", logs())
	}
	m.run = good
	m.retryLeftovers(context.Background())
	if !has(t, root, s.name) {
		t.Error("還沒到重試的時間就重試")
	}
	m.time.retry = 10 * time.Millisecond
	m.time.tick = 10 * time.Millisecond
	startManager(t, m) // 重試由背景工作進行，而且不必確認有沒有別的實例
	eventually(t, "重試後刪除", func() bool { return !has(t, root, s.name) })
}

// 根目錄權限不對時修正；已經正確就不動；不能用時沒有共用磁碟，恢復後不必重啟
func TestRootDirectory(t *testing.T) {
	logs := captureLog(t)
	root := newRoot(t)
	stat := func() (st unix.Stat_t) { must(t, unix.Stat(root, &st)); return st }
	m := NewManager(Config{Dir: root})
	must(t, m.prepareForTest())
	st := stat()
	if st.Uid != 1000 || st.Gid != 1000 || st.Mode&0o7777 != 0o700 {
		t.Fatalf("根目錄 = %d:%d %o", st.Uid, st.Gid, st.Mode)
	}
	time.Sleep(20 * time.Millisecond)
	if err := prepareRoot(m.root); err != nil || stat().Ctim != st.Ctim {
		t.Errorf("已經正確的根目錄被改動：%v", err)
	}

	missing := filepath.Join(filepath.Dir(root), "later")
	m = NewManager(Config{Dir: missing})
	m.time.recheck = 0
	s := m.Acquire(context.Background(), "rdp-1")
	if s.Status() != StatusUnavailable || s.DrivePath() != "" || s.UploadBlock() != ReasonUnavailable {
		t.Errorf("目錄不存在：%s %q %q", s.Status(), s.DrivePath(), s.UploadBlock())
	}
	s.End()
	if !strings.Contains(logs(), "錯誤：共用目錄無法使用") {
		t.Error("沒有錯誤日誌")
	}
	must(t, os.Symlink(root, missing))
	if s := m.Acquire(context.Background(), "rdp-2"); s.Status() != StatusUnavailable {
		t.Errorf("根目錄是連結：%s", s.Status())
	}
	must(t, os.Remove(missing))
	must(t, os.Mkdir(missing, 0o755))
	s = m.Acquire(context.Background(), "rdp-3")
	defer s.End()
	if s.Status() != StatusAvailable || !strings.Contains(logs(), "共用目錄已恢復") {
		t.Errorf("恢復後 = %s", s.Status())
	}
}

// 部署沒有提供共用目錄：沿用閘道的暫存目錄、不擋上傳、不能讀也不清除，啟動時記錄
func TestNotConfigured(t *testing.T) {
	logs := captureLog(t)
	m := NewManager(Config{MinFree: DefaultMinFree})
	startManager(t, m)
	s := m.Acquire(context.Background(), "rdp-5")
	defer s.End()
	if s.Status() != StatusNotConfigured || s.DrivePath() != "/tmp/guacdrive-rdp-5" || s.UploadBlock() != "" {
		t.Errorf("%s %q %q", s.Status(), s.DrivePath(), s.UploadBlock())
	}
	_, err := s.List(context.Background(), "")
	wantCode(t, "列目錄", err, CodeUnavailable)
	if !strings.Contains(logs(), "沒有設定 RDP_SHARED_DIR") {
		t.Error("啟動時沒有記錄")
	}
}

// 以會話編號找到進行中的連線；結束後找不到，編號重用也不影響
func TestLookup(t *testing.T) {
	m := NewManager(Config{})
	s := m.Acquire(context.Background(), "rdp-5")
	if _, ok := m.Lookup(0); ok {
		t.Error("編號 0 不該找到")
	}
	s.Bind(0)
	s.Bind(7)
	if got, ok := m.Lookup(7); !ok || got != s {
		t.Error("找不到進行中的連線")
	}
	s.End()
	s.Bind(7)
	if _, ok := m.Lookup(7); ok {
		t.Error("結束後仍找得到")
	}
	for _, name := range []string{"vnc-5", "rdp-5/../rdp-6", "rdp-", ""} {
		bad := NewManager(Config{Dir: "/nonexistent"}).Acquire(context.Background(), name)
		if bad.Status() != StatusUnavailable || bad.DrivePath() != "" {
			t.Errorf("%q = %s %q", name, bad.Status(), bad.DrivePath())
		}
	}
}
