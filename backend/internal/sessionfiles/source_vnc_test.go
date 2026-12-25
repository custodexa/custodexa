package sessionfiles

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
)

const vncPassword = "correct-horse-battery"

// fileHost 行程內的 SSH 檔案服務，計算連入、認證與仍開著的連線。
type fileHost struct {
	host        string
	port        int
	home        string
	dials       atomic.Int64
	auths       atomic.Int64
	open        atomic.Int64
	noFileProto atomic.Bool
	// script 不為 nil 時由它回應，取代真正的檔案服務
	script func(ch io.ReadWriter)
}

func startFileHost(t *testing.T) *fileHost {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	h := &fileHost{home: t.TempDir()}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		h.auths.Add(1)
		if c.User() == "files" && string(pass) == vncPassword {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	at := ln.Addr().(*net.TCPAddr)
	h.host, h.port = at.IP.String(), at.Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.dials.Add(1)
			h.open.Add(1)
			go h.serve(c, cfg)
		}
	}()
	return h
}

func (h *fileHost) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer h.open.Add(-1)
	defer c.Close()
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for req := range creqs {
				ok := req.Type == "subsystem" && len(req.Payload) > 4 && string(req.Payload[4:]) == "sftp" && !h.noFileProto.Load()
				_ = req.Reply(ok, nil)
				if ok && h.script != nil {
					h.script(ch)
					return
				}
				if ok {
					if srv, err := sftp.NewServer(ch); err == nil {
						_ = srv.Serve()
					}
					return
				}
			}
		}()
	}
}

type fakeAssets struct {
	mu   sync.Mutex
	a    model.Asset
	gone bool
	// secrets 交出的憑證；用完都要清除
	secrets []*material.Secret
}

func (f *fakeAssets) GetByID(uint) (*model.Asset, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone {
		return nil, asset.ErrAssetNotFound
	}
	a := f.a
	return &a, nil
}

func (f *fakeAssets) GetSftpPassword(*model.Asset) (*material.Secret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := material.Adopt([]byte(vncPassword))
	f.secrets = append(f.secrets, s)
	return s, nil
}

type fakeKeys struct {
	err  error
	seen []asset.HostKeyDialContext
}

func (k *fakeKeys) CallbackForRecorded(dc asset.HostKeyDialContext) ssh.HostKeyCallback {
	k.seen = append(k.seen, dc)
	return func(string, net.Addr, ssh.PublicKey) error { return k.err }
}

type vncRig struct {
	*rig
	host   *fileHost
	assets *fakeAssets
	keys   *fakeKeys
}

func newVNCRig(t *testing.T) *vncRig {
	t.Helper()
	h := startFileHost(t)
	v := &vncRig{rig: newRig(t, 0, nil), host: h, keys: &fakeKeys{}, assets: &fakeAssets{a: model.Asset{
		Protocol: model.ProtocolVNC, Host: h.host, SftpEnabled: true, SftpPort: h.port, SftpUsername: "files"}}}
	src := NewVNCSource(v.assets, v.keys, VNCTarget{SessionID: 1001, AssetID: 9, UserID: 5, Username: "op5",
		ClientIP: "198.51.100.7", Host: h.host, Port: h.port, Account: "files", Root: h.home}).(*vncSource)
	src.gap = time.Millisecond
	v.live.Close()
	v.live = v.register(1001, 5, src)
	return v
}

func (v *vncRig) write(name string, b []byte) string {
	v.t.Helper()
	p := filepath.Join(v.host.home, name)
	require.NoError(v.t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(v.t, os.WriteFile(p, b, 0o600))
	return p
}

func (v *vncRig) list(rel string) (*Listing, error) {
	return v.live.List(context.Background(), "198.51.100.7", rel)
}

func captureLog(t *testing.T) func() string {
	t.Helper()
	var mu sync.Mutex
	var b bytes.Buffer
	old := log.Writer()
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return b.Write(p) }))
	t.Cleanup(func() { log.SetOutput(old) })
	return func() string { mu.Lock(); defer mu.Unlock(); return b.String() }
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestVNCListAndDownload(t *testing.T) {
	logged := captureLog(t)
	v := newVNCRig(t)
	const size = chunkSize + 9
	v.write("報表.bin", contentOf(size))
	target := v.write("子/原檔.txt", []byte("linked"))
	require.NoError(t, os.Symlink(target, filepath.Join(v.host.home, "連結.txt")))
	require.NoError(t, os.Symlink(filepath.Dir(target), filepath.Join(v.host.home, "連結夾")))
	require.NoError(t, os.Symlink("/不存在", filepath.Join(v.host.home, "斷掉")))
	require.NoError(t, syscall.Mkfifo(filepath.Join(v.host.home, "管線"), 0o600))

	out, err := v.list("")
	require.NoError(t, err)
	names := []string{}
	for _, e := range out.Entries {
		names = append(names, fmt.Sprintf("%s:%t:%d", e.Name, e.Dir, e.Size))
	}
	require.Equal(t, []string{"子:true:0", "連結夾:true:0", "報表.bin:false:" + strconv.Itoa(size), "連結.txt:false:6"}, names)
	require.Equal(t, 2, out.Skipped, "斷掉的連結與管線")
	out, err = v.list("連結夾")
	require.NoError(t, err)
	require.Equal(t, "原檔.txt", out.Entries[0].Name)

	_, body, err := v.download(v.request("報表.bin"))
	require.NoError(t, err)
	require.Equal(t, contentOf(size), body)
	_, body, err = v.download(v.request("連結.txt"))
	require.NoError(t, err)
	require.Equal(t, "linked", string(body))
	rows := v.store.rowsOf(t)
	require.Len(t, rows, 4)
	require.Empty(t, rows[1].RealPath, "沒有經過連結的不記")
	require.Equal(t, ViaVNC, rows[3].Via)

	for name, want := range map[string]Kind{"管線": KindNotFound, "子": KindNotFound, "沒有": KindNotFound, "斷掉": KindNotFound} {
		_, err := v.live.Request(context.Background(), name)
		require.Equal(t, want, KindOf(err), name)
	}
	_, err = v.list("報表.bin")
	require.Equal(t, KindNotFound, KindOf(err))
	require.NoError(t, os.RemoveAll(filepath.Join(v.host.home, "子")))
	_, err = v.list("子")
	require.Equal(t, KindNotFound, KindOf(err), "移走後回錯誤，不回空清單")
	_, err = v.list("")
	require.NoError(t, err)

	eventually(t, "連線都關閉", func() bool { return v.host.open.Load() == 0 })
	require.NotContains(t, logged(), vncPassword)
	for _, s := range v.assets.secrets {
		require.True(t, s.IsEmpty(), "用完要清除")
	}
}

func TestVNCNamesAndLimits(t *testing.T) {
	v := newVNCRig(t)
	names := []string{"a\nb", "bell\a", "\u202etxt", " 前後 ", `"\`, "中文", "日本語"}
	for i, n := range names {
		v.write("names/"+n, []byte{byte(i)})
	}
	v.write("names/x\xff", []byte("one"))
	v.write("names/x\xfe", []byte("two"))
	out, err := v.list("names")
	require.NoError(t, err)
	require.Len(t, out.Entries, len(names)+2)
	invalid := 0
	for _, e := range out.Entries {
		if e.InvalidName {
			invalid++
			require.Equal(t, "x\ufffd", e.Name)
		}
	}
	require.Equal(t, 2, invalid)
	for i, n := range names {
		_, body, err := v.download(v.request("names/" + n))
		require.NoError(t, err, "%q", n)
		require.Equal(t, []byte{byte(i)}, body)
	}
	_, err = v.live.Request(context.Background(), "names/x\ufffd")
	require.Equal(t, KindNotFound, KindOf(err))

	for i := range maxEntries + 1 {
		v.write(fmt.Sprintf("many/%05d", i), nil)
		if i == 999 {
			out, err := v.list("many")
			require.NoError(t, err)
			require.Len(t, out.Entries, 1000)
			require.False(t, out.Truncated)
		}
	}
	out, err = v.list("many")
	require.NoError(t, err)
	require.Len(t, out.Entries, maxEntries)
	require.True(t, out.Truncated)
	require.Equal(t, maxEntries+1, out.Total)

	// 沒有列出的那一項，複製到項目較少的資料夾後列得出、下載得到
	shown := map[string]bool{}
	for _, e := range out.Entries {
		shown[e.Name] = true
	}
	for i := range maxEntries + 1 {
		if name := fmt.Sprintf("%05d", i); !shown[name] {
			v.write("few/"+name, []byte("last"))
			out, err = v.list("few")
			require.NoError(t, err)
			require.Len(t, out.Entries, 1)
			_, body, err := v.download(v.request("few/" + name))
			require.NoError(t, err)
			require.Equal(t, "last", string(body))
		}
	}

	require.NoError(t, os.Mkdir(filepath.Join(v.host.home, "none"), 0o700))
	require.NoError(t, syscall.Mkfifo(filepath.Join(v.host.home, "none/p"), 0o600))
	out, err = v.list("none")
	require.NoError(t, err)
	require.Empty(t, out.Entries)
	require.Equal(t, 1, out.Skipped, "全部不列出時仍回數量")
}

// 金鑰核對沒有通過時，目標主機收不到任何認證。
func TestVNCRefusedBeforeAuthentication(t *testing.T) {
	for err, want := range map[error]Kind{asset.ErrHostKeyChanged: KindHostKeyMismatch, asset.ErrHostKeyCheckFailed: KindRead} {
		v := newVNCRig(t)
		v.write("a", []byte("x"))
		v.keys.err = err
		_, got := v.list("")
		require.Equal(t, want, KindOf(got))
		_, got = v.live.Request(context.Background(), "a")
		require.Equal(t, want, KindOf(got))
		require.EqualValues(t, 2, v.host.dials.Load())
		require.Zero(t, v.host.auths.Load(), "沒有送出憑證")
		require.Equal(t, asset.HostKeyPathGraphicsFileDownload, v.keys.seen[0].Path)
	}
}

// 連線期間改了檔案傳輸的設定：不連到任何一台主機。
func TestVNCAssetChangedDuringSession(t *testing.T) {
	for name, change := range map[string]func(*fakeAssets){
		"位址":     func(f *fakeAssets) { f.a.Host = "192.0.2.9" },
		"埠":      func(f *fakeAssets) { f.a.SftpPort++ },
		"帳號":     func(f *fakeAssets) { f.a.SftpUsername = "root" },
		"停用檔案傳輸": func(f *fakeAssets) { f.a.SftpEnabled = false },
		"改成其他協定": func(f *fakeAssets) { f.a.Protocol = model.ProtocolRDP },
		"資產移除":   func(f *fakeAssets) { f.gone = true },
	} {
		t.Run(name, func(t *testing.T) {
			v := newVNCRig(t)
			v.write("a", []byte("x"))
			is := v.request("a")
			before := v.host.dials.Load()
			change(v.assets)
			_, err := v.list("")
			require.Equal(t, KindAssetChanged, KindOf(err))
			_, _, err = v.download(is)
			require.NoError(t, err)
			require.Equal(t, ReasonAssetChanged, v.snapshot(is.Transfer).Reason)
			require.Equal(t, before, v.host.dials.Load(), "沒有連線")
		})
	}
}

func TestVNCUnreachable(t *testing.T) {
	v := newVNCRig(t)
	v.host.noFileProto.Store(true)
	_, err := v.list("")
	require.Equal(t, KindTargetUnreachable, KindOf(err))
	v.assets.mu.Lock()
	v.assets.a.SftpUsername = "files"
	v.assets.mu.Unlock()
	eventually(t, "連線關閉", func() bool { return v.host.open.Load() == 0 })
}

// 下載期間取消許多次之後，目標主機沒有殘留的連線。
func TestVNCNoConnectionsLeft(t *testing.T) {
	v := newVNCRig(t)
	v.write("big", make([]byte, 24<<20))
	for i := range 100 {
		is := v.request("big")
		resp, err := v.fetch(context.Background(), is)
		require.NoError(t, err)
		if i%2 == 0 { // 一半在送出途中取消，一半在剛開始時
			_, _ = io.ReadFull(resp.Body, make([]byte, chunkSize))
		}
		s, ok := v.live.Cancel(context.Background(), is.Transfer)
		require.True(t, ok)
		require.Equal(t, StateEnded, s.State)
		resp.Body.Close()
		waitFor(t, "請求返回", v.served)
	}
	eventually(t, "連線都關閉", func() bool { return v.host.open.Load() == 0 })
}
