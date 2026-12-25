package proxy

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/sessionfiles"
	"github.com/custodexa/backend/internal/shareddrive"
)

// 共用磁碟以子程序切換檔案身分，子程序就是測試執行檔自己。
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		if code, handled := shareddrive.RunHelper(os.Args[1:]); handled {
			os.Exit(code)
		}
	}
	os.Exit(m.Run())
}

// asGateway 以圖形閘道的檔案身分執行 fn。
func asGateway(t *testing.T, fn func() error) {
	t.Helper()
	const gatewayID = 1000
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

// 登記的下載從旁路取序號：上傳用掉幾個，下載就接著往下編，兩邊不會重複。
func TestDownloadContinuesUploadSequence(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要在後端容器內以 root 執行")
	}
	top := t.TempDir()
	for _, d := range []string{top, filepath.Dir(top)} {
		require.NoError(t, os.Chmod(d, 0o711)) // 讓圖形閘道的身分走得進來
	}
	root := filepath.Join(top, "drive")
	require.NoError(t, os.Mkdir(root, 0o755))

	h, sess, a := fileSession(t, model.ProtocolRDP)
	h.SetSessionFiles(sessionfiles.NewHub(sessionfiles.Config{}), nil)
	h.SetSharedDrive(shareddrive.NewManager(shareddrive.Config{Dir: root}))
	drive := h.acquireDrive(t.Context(), "rdp-1001")
	require.Equal(t, shareddrive.StatusAvailable, drive.Status())
	dir := drive.DrivePath()
	asGateway(t, func() error {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o600)
	})
	t.Cleanup(func() {
		drive.End()
		asGateway(t, func() error { return os.RemoveAll(dir) })
	})

	tap := h.newFileTap(sess, a.Name, drive)
	for _, stream := range []string{"1", "2"} {
		require.True(t, tap.Observe(gi("file", stream, "x/y", "up")).Forward)
	}
	l := h.registerFiles(sess, a, "", drive, tap, &Tunnel{})
	t.Cleanup(l.Close)
	is, err := l.Request(context.Background(), "a.txt")
	require.NoError(t, err)
	require.Equal(t, 3, is.Transfer)
	require.Equal(t, 4, tap.NextTransfer())
}
