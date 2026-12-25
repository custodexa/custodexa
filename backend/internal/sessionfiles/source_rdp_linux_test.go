//go:build linux

package sessionfiles

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/custodexa/backend/internal/shareddrive"
)

// 以真正的共用磁碟（含切換身分的子程序）接到下載流程，需要後端容器的權限。

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		if code, handled := shareddrive.RunHelper(os.Args[1:]); handled {
			os.Exit(code)
		}
	}
	os.Exit(m.Run())
}

const gatewayID = 1000 // 圖形閘道的執行身分

// asGateway 以圖形閘道的檔案身分執行 fn。
func asGateway(t *testing.T, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // 不解除，執行緒隨 goroutine 結束
		if err := unix.Setfsgid(gatewayID); err != nil {
			done <- err
			return
		}
		if err := unix.Setfsuid(gatewayID); err != nil {
			done <- err
			return
		}
		done <- fn()
	}()
	require.NoError(t, <-done)
}

func openDrive(t *testing.T) (*shareddrive.Session, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("需要在後端容器內以 root 執行")
	}
	top := t.TempDir()
	for _, d := range []string{top, filepath.Dir(top)} {
		require.NoError(t, os.Chmod(d, 0o711)) // 讓圖形閘道的身分走得進來
	}
	root := filepath.Join(top, "drive")
	require.NoError(t, os.Mkdir(root, 0o755))
	s := shareddrive.NewManager(shareddrive.Config{Dir: root}).Acquire(context.Background(), "rdp-1001")
	require.Equal(t, shareddrive.StatusAvailable, s.Status())
	dir := s.DrivePath()
	asGateway(t, func() error { return os.Mkdir(dir, 0o700) })
	t.Cleanup(func() {
		s.End()
		asGateway(t, func() error { return os.RemoveAll(dir) })
	})
	return s, dir
}

func gwWrite(t *testing.T, p string, b []byte) {
	t.Helper()
	asGateway(t, func() error { return os.WriteFile(p, b, 0o600) })
}

func gwOpen(t *testing.T, p string, flag int) *os.File {
	t.Helper()
	var f *os.File
	asGateway(t, func() (err error) { f, err = os.OpenFile(p, flag, 0o600); return err })
	t.Cleanup(func() { f.Close() })
	return f
}

// rdpRig 檔案來源換成真正的共用磁碟；before 在讀取 off 之前呼叫。
func rdpRig(t *testing.T) (r *rig, dir string, src *hookedSource) {
	t.Helper()
	s, dir := openDrive(t)
	real := NewRDPSource(s).(*rdpSource)
	real.gap = 30 * time.Millisecond
	src = &hookedSource{Source: real}
	r = newRig(t, 0, nil)
	r.live.Close()
	r.live = r.register(1001, 5, src)
	return r, dir, src
}

// hookedSource 在真正的來源之外插入動作。
type hookedSource struct {
	Source
	beforeRead    func(off int64)
	beforeInspect func()
}

func (h *hookedSource) Open(ctx context.Context, rel string) (File, error) {
	f, err := h.Source.Open(ctx, rel)
	if err != nil {
		return nil, err
	}
	return &hookedFile{File: f, h: h}, nil
}

func (h *hookedSource) Recheck(ctx context.Context, rel string, f File) (Stamp, error) {
	return h.Source.Recheck(ctx, rel, f.(*hookedFile).File)
}

type hookedFile struct {
	File
	h   *hookedSource
	off int64
}

func (f *hookedFile) Read(ctx context.Context, p []byte) (int, error) {
	if f.h.beforeRead != nil {
		f.h.beforeRead(f.off)
	}
	n, err := f.File.Read(ctx, p)
	f.off += int64(n)
	return n, err
}

func (f *hookedFile) Inspect(ctx context.Context) (Stamp, error) {
	if f.h.beforeInspect != nil {
		f.h.beforeInspect()
	}
	return f.File.Inspect(ctx)
}

func TestSharedDriveDownload(t *testing.T) {
	const size = 2*chunkSize + 77
	content := contentOf(size)

	t.Run("只讀開著的照常下載", func(t *testing.T) {
		r, dir, _ := rdpRig(t)
		gwWrite(t, dir+"/a.bin", content)
		gwOpen(t, dir+"/a.bin", os.O_RDONLY)
		_, body, err := r.download(r.request("a.bin"))
		require.NoError(t, err)
		require.Equal(t, content, body)
		require.Equal(t, sum(content), r.onePair().SHA256, "與原檔相同")
	})
	t.Run("還開著寫入的不開始", func(t *testing.T) {
		r, dir, _ := rdpRig(t)
		gwWrite(t, dir+"/idle.bin", content)
		w := gwOpen(t, dir+"/idle.bin", os.O_WRONLY) // 開著、停頓、大小與時間都不變
		_, err := r.live.Request(context.Background(), "idle.bin")
		require.Equal(t, KindBusy, KindOf(err))

		pre := gwOpen(t, dir+"/pre.bin", os.O_CREATE|os.O_RDWR) // 先配好大小再填
		require.NoError(t, pre.Truncate(size))
		_, err = r.live.Request(context.Background(), "pre.bin")
		require.Equal(t, KindBusy, KindOf(err))

		require.NoError(t, w.Close())
		r.request("idle.bin")
	})
	t.Run("最後一塊之前被開啟寫入", func(t *testing.T) {
		r, dir, src := rdpRig(t)
		gwWrite(t, dir+"/a.bin", content)
		is := r.request("a.bin")
		src.beforeInspect = func() { gwOpen(t, dir+"/a.bin", os.O_WRONLY) }
		_, body, err := r.download(is)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.Len(t, body, 2*chunkSize)
		require.Equal(t, string(ReasonSourceChanged), r.onePair().Reason)
	})
	t.Run("傳送期間另開寫入不被擋住，變短與改寫都不是完成", func(t *testing.T) {
		for name, change := range map[string]func(*os.File) error{
			"變短":    func(f *os.File) error { return f.Truncate(chunkSize) },
			"變大":    func(f *os.File) error { _, err := f.WriteAt([]byte("x"), size); return err },
			"同大小改寫": func(f *os.File) error { _, err := f.WriteAt([]byte("x"), size-1); return err },
		} {
			t.Run(name, func(t *testing.T) {
				r, dir, src := rdpRig(t)
				gwWrite(t, dir+"/a.bin", content)
				is := r.request("a.bin")
				src.beforeRead = func(off int64) {
					if off != chunkSize {
						return
					}
					began := time.Now()
					f := gwOpen(t, dir+"/a.bin", os.O_RDWR)
					if err := change(f); err != nil {
						t.Error(err)
					}
					f.Close()
					if took := time.Since(began); took > 5*time.Second {
						t.Errorf("寫入等了 %s", took)
					}
				}
				_, _, err := r.download(is)
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				require.Equal(t, string(ReasonSourceChanged), r.onePair().Reason)
			})
		}
	})
	t.Run("改名與刪除照常完成", func(t *testing.T) {
		for name, change := range map[string]func(p string) error{
			"改名": func(p string) error { return os.Rename(p, p+".old") }, "刪除": os.Remove,
		} {
			t.Run(name, func(t *testing.T) {
				r, dir, src := rdpRig(t)
				gwWrite(t, dir+"/a.bin", content)
				is := r.request("a.bin")
				src.beforeRead = func(off int64) {
					if off == chunkSize {
						asGateway(t, func() error { return change(dir + "/a.bin") })
					}
				}
				_, body, err := r.download(is)
				require.NoError(t, err)
				require.Equal(t, content, body)
				require.Equal(t, PhaseCompleted, r.onePair().Phase)
			})
		}
	})
	t.Run("簽票後換成同名的另一個檔案", func(t *testing.T) {
		r, dir, _ := rdpRig(t)
		gwWrite(t, dir+"/a.bin", content)
		is := r.request("a.bin")
		gwWrite(t, dir+"/b.bin", content)
		asGateway(t, func() error { return os.Rename(dir+"/b.bin", dir+"/a.bin") })
		_, _, _ = r.download(is)
		require.Equal(t, KindChanged, KindOf(r.lastRefusal().Err))
		require.Empty(t, r.store.rowsOf(t))
	})
	t.Run("稀疏檔依宣告的大小送完", func(t *testing.T) {
		r, dir, _ := rdpRig(t)
		f := gwOpen(t, dir+"/sparse", os.O_CREATE|os.O_RDWR)
		require.NoError(t, f.Truncate(5<<20))
		f.Close()
		_, body, err := r.download(r.request("sparse"))
		require.NoError(t, err)
		require.Equal(t, make([]byte, 5<<20), body)
	})
}

// 特殊檔名：列得出、照列出的名稱下載得到；無法辨識的列出但不能下載，也不會拿到同名的另一個檔案。
func TestSharedDriveNames(t *testing.T) {
	r, dir, _ := rdpRig(t)
	names := []string{"a\nb.txt", "tab\tbell\a.txt", "\u202etxt.exe", " 前後空白 ", `引號"反斜線\.txt`, "報表.txt", "日本語ファイル.txt"}
	for i, n := range names {
		gwWrite(t, filepath.Join(dir, n), []byte{byte(i)})
	}
	gwWrite(t, dir+"/bad\xff", []byte("one"))
	gwWrite(t, dir+"/bad\xfe", []byte("two"))
	gwWrite(t, dir+"/bad\ufffd", []byte("three"))
	asGateway(t, func() error { return os.Mkdir(dir+"/z資料夾", 0o700) })

	out, err := r.live.List(context.Background(), "198.51.100.7", "")
	require.NoError(t, err)
	require.Len(t, out.Entries, len(names)+4)
	require.Equal(t, "z資料夾", out.Entries[0].Name, "資料夾在前")
	listed := map[string]Entry{}
	invalid := 0
	for _, e := range out.Entries {
		listed[e.Name] = e
		if e.InvalidName {
			invalid++
			require.Equal(t, "bad\ufffd", e.Name)
		}
	}
	require.Equal(t, 3, invalid)
	for i, n := range names {
		require.Contains(t, listed, n)
		require.False(t, listed[n].InvalidName)
		_, body, err := r.download(r.request(n))
		require.NoError(t, err, "%q", n)
		require.Equal(t, []byte{byte(i)}, body)
	}
	_, err = r.live.Request(context.Background(), "bad\ufffd")
	require.Equal(t, KindNotFound, KindOf(err))
	_, err = r.live.Request(context.Background(), "z資料夾")
	require.Equal(t, KindNotFound, KindOf(err), "資料夾不能下載")
	_, err = r.live.List(context.Background(), "198.51.100.7", "不存在")
	require.Equal(t, KindNotFound, KindOf(err))
}

func TestSharedDriveClosed(t *testing.T) {
	s, dir := openDrive(t)
	gwWrite(t, dir+"/a", []byte("x"))
	src := NewRDPSource(s)
	s.Stop()
	_, err := src.Open(context.Background(), "a")
	require.Equal(t, KindClosed, KindOf(err))
	require.Nil(t, NewRDPSource(nil))
	require.False(t, strings.Contains(err.Error(), "a\""), "錯誤不含檔名")
}

// 查有沒有人在寫入時不影響寫入的一方：連續查 1,000 次，同時不停開檔附加的程式沒有錯誤、內容一個位元組都不差。
func TestInspectDoesNotDisturbWriter(t *testing.T) {
	s, dir := openDrive(t)
	gwWrite(t, filepath.Join(dir, "w.log"), nil)
	f, err := s.Open(context.Background(), "w.log")
	require.NoError(t, err)
	defer f.Close()

	stop, finished := make(chan struct{}), make(chan error, 1)
	var want bytes.Buffer // 寫入的一方結束後才讀
	go func() {
		runtime.LockOSThread() // 不解除，執行緒隨 goroutine 結束
		err := errors.Join(unix.Setfsgid(gatewayID), unix.Setfsuid(gatewayID))
		for n := 0; err == nil; n++ {
			select {
			case <-stop:
				finished <- nil
				return
			default:
			}
			line := fmt.Sprintf("%06d\n", n)
			var w *os.File
			if w, err = os.OpenFile(filepath.Join(dir, "w.log"), os.O_WRONLY|os.O_APPEND, 0); err == nil {
				_, err = w.WriteString(line)
				err = errors.Join(err, w.Close())
				want.WriteString(line)
			}
		}
		finished <- err
	}()
	seen := 0
	for range 1000 {
		i, err := f.Inspect(context.Background())
		require.NoError(t, err)
		if i.Writer == shareddrive.WriterPresent {
			seen++
		}
	}
	close(stop)
	require.NoError(t, <-finished)
	var got []byte
	asGateway(t, func() (err error) { got, err = os.ReadFile(filepath.Join(dir, "w.log")); return err })
	require.NotZero(t, want.Len())
	require.Equal(t, want.String(), string(got))
	t.Logf("1,000 次裡有 %d 次剛好遇到開著寫入；寫入 %d 列", seen, want.Len()/7)
}
