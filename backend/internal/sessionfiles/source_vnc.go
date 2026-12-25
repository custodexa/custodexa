package sessionfiles

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/sshmaterial"
)

const (
	// vncCheckGap 要求下載時兩次檢查的間隔；目標主機的修改時間只到秒，所以比共用磁碟長
	vncCheckGap = 2 * time.Second
	// vncDialLimit 連上目標主機並完成認證的時限
	vncDialLimit = 10 * time.Second
	// maxEntries 一次列目錄的項目上限
	maxEntries = 5000
	// linkLookups 列目錄時同時查詢的連結數
	linkLookups = 16
)

// VNCAssets 讀取資產現在的設定與檔案傳輸帳號的密碼。
type VNCAssets interface {
	GetByID(id uint) (*model.Asset, error)
	GetSftpPassword(asset *model.Asset) (*material.Secret, error)
}

// VNCHostKeys 目標主機金鑰的核對：與記錄不符時在送出憑證之前拒絕並留痕；沒有記錄時照連、不記錄。
type VNCHostKeys interface {
	CallbackForRecorded(dc asset.HostKeyDialContext) ssh.HostKeyCallback
}

// VNCTarget 建立連線當時的檔案傳輸目標，以及留痕需要的操作者。
type VNCTarget struct {
	SessionID uint
	AssetID   uint
	UserID    uint
	Username  string
	ClientIP  string
	Host      string
	Port      int
	Account   string
	// Root 帳號的家目錄；rel 都以它為起點
	Root string
}

// vncSource 直接以 SFTP 讀目標主機。每次操作開一條短連線，做完就關；密碼只在認證時存在。
type vncSource struct {
	assets VNCAssets
	keys   VNCHostKeys
	at     VNCTarget
	gap    time.Duration
}

// NewVNCSource 以 VNC 資產的檔案傳輸帳號為檔案來源。
func NewVNCSource(assets VNCAssets, keys VNCHostKeys, at VNCTarget) Source {
	return &vncSource{assets: assets, keys: keys, at: at, gap: vncCheckGap}
}

func (s *vncSource) Via() string             { return ViaVNC }
func (s *vncSource) CheckGap() time.Duration { return s.gap }

// Compare 只有變大的不算變動：主機上的日誌會一直附加，否則永遠下載不了。
func (s *vncSource) Compare(base, now Stamp) Change {
	switch {
	case now.Size > base.Size:
		return Grown
	case now.Size != base.Size || now.ModTimeNano != base.ModTimeNano:
		return Changed
	}
	return Unchanged
}

// remote 一條到目標主機的短連線。
type remote struct {
	*sftp.Client
	packets   *packetReader
	closeOnce func()
}

func (r *remote) close() { r.closeOnce() }

// guard 執行一個不支援 context 的動作；ctx 結束時關閉連線，動作隨之返回，之後這條連線不能再用。
func (r *remote) guard(ctx context.Context, fn func() error) error {
	stop := context.AfterFunc(ctx, r.close)
	err := fn()
	if !stop() || ctx.Err() != nil {
		if cerr := ctx.Err(); cerr != nil {
			return fail(KindOf(cerr), "sftp")
		}
	}
	return err
}

// connect 核對資產設定沒有改過，再連上目標主機。
func (s *vncSource) connect(ctx context.Context) (*remote, error) {
	a, err := s.assets.GetByID(s.at.AssetID)
	switch {
	case errors.Is(err, asset.ErrAssetNotFound):
		return nil, fail(KindAssetChanged, "asset removed")
	case err != nil:
		return nil, fail(KindRead, "asset lookup")
	}
	// 位址、埠或帳號在連線期間改過就不連，避免把新設定的密碼送到舊的主機
	if a.Protocol != model.ProtocolVNC || !a.SftpEnabled || a.Host != s.at.Host || a.SftpPort != s.at.Port || a.SftpUsername != s.at.Account {
		return nil, fail(KindAssetChanged, "asset settings changed")
	}
	secret, err := s.assets.GetSftpPassword(a)
	if err != nil {
		return nil, fail(KindRead, "credential unavailable")
	}
	password := sshmaterial.NewPassword(secret)
	defer password.Destroy()
	if password.Empty() {
		return nil, fail(KindTargetUnreachable, "no credential")
	}
	dctx, cancel := context.WithTimeout(ctx, vncDialLimit)
	defer cancel()
	client, err := sshmaterial.Dial(dctx, net.JoinHostPort(s.at.Host, strconv.Itoa(s.at.Port)), &ssh.ClientConfig{
		User: s.at.Account, Auth: []ssh.AuthMethod{ssh.PasswordCallback(password.Callback)}, Timeout: vncDialLimit,
		HostKeyCallback: s.keys.CallbackForRecorded(asset.HostKeyDialContext{
			AssetID: s.at.AssetID, Path: asset.HostKeyPathGraphicsFileDownload, UserID: s.at.UserID, Username: s.at.Username,
			ClientIP: s.at.ClientIP, ConnectionRef: strconv.FormatUint(uint64(s.at.SessionID), 10),
		}),
	})
	if err != nil {
		switch {
		case errors.Is(err, asset.ErrHostKeyChanged):
			return nil, fail(KindHostKeyMismatch, "host key")
		case errors.Is(err, asset.ErrHostKeyCheckFailed):
			return nil, fail(KindRead, "host key check")
		case errors.Is(ctx.Err(), context.Canceled):
			return nil, fail(KindClosed, "cancelled")
		}
		// 遠端能控制錯誤的文字，只留分類
		return nil, fail(KindTargetUnreachable, sshmaterial.RemoteErrorClass(err))
	}
	shut := sync.OnceFunc(func() { _ = client.Close() })
	r := &remote{closeOnce: shut}
	if err := r.guard(dctx, func() error {
		c, packets, err := newFileClient(client)
		r.Client, r.packets = c, packets
		return err
	}); err != nil {
		shut()
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, fail(KindClosed, "cancelled")
		}
		return nil, fail(KindTargetUnreachable, "file service")
	}
	return r, nil
}

func (s *vncSource) abs(rel string) string { return path.Join(s.at.Root, rel) }

func (s *vncSource) List(ctx context.Context, rel string) (*Listing, error) {
	r, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer r.close()
	dir := s.abs(rel)
	var infos []os.FileInfo
	err = r.guard(ctx, func() error {
		st, err := r.Stat(dir)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return fail(KindNotFound, "not a folder")
		}
		if infos, err = r.ReadDirContext(ctx, dir); err != nil {
			return err
		}
		resolveLinks(r.Client, dir, infos)
		return ctx.Err()
	})
	if err != nil {
		return nil, remoteError(err)
	}
	out := &Listing{Entries: make([]Entry, 0, len(infos))}
	for _, i := range infos {
		if i == nil || !i.IsDir() && !i.Mode().IsRegular() {
			out.Skipped++
			continue
		}
		out.Entries = append(out.Entries, remoteEntry(i))
	}
	sort.Slice(out.Entries, func(a, b int) bool {
		x, y := out.Entries[a], out.Entries[b]
		if x.Dir != y.Dir {
			return x.Dir
		}
		return x.Name < y.Name
	})
	out.Total = len(out.Entries)
	if r.packets.cut.Load() {
		// 沒有讀完整個資料夾。讀到的湊不滿一份清單時，不說成只列出前幾項
		if out.Total < maxEntries {
			return nil, fail(KindRead, "folder too large")
		}
		out.Truncated = true
	}
	if out.Total > maxEntries {
		out.Entries, out.Truncated = out.Entries[:maxEntries], true
	}
	return out, nil
}

// resolveLinks 把連結換成它指到的檔案或資料夾的狀態，名稱不變；指不到的設為 nil。
func resolveLinks(c *sftp.Client, dir string, infos []os.FileInfo) {
	slots := make(chan struct{}, linkLookups)
	var wg sync.WaitGroup
	for i, info := range infos {
		if info.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			infos[i] = nil
			if st, err := c.Stat(path.Join(dir, info.Name())); err == nil {
				infos[i] = linkedInfo{name: info.Name(), size: st.Size(), mode: st.Mode(), at: st.ModTime()}
			}
		}()
	}
	wg.Wait()
}

// linkedInfo 只留清單要用的值：目標主機可以在每個連結的狀態附上大量延伸屬性，整份留著會一直累積。
type linkedInfo struct {
	name string
	size int64
	mode fs.FileMode
	at   time.Time
}

func (l linkedInfo) Name() string       { return l.name }
func (l linkedInfo) Size() int64        { return l.size }
func (l linkedInfo) Mode() fs.FileMode  { return l.mode }
func (l linkedInfo) ModTime() time.Time { return l.at }
func (l linkedInfo) IsDir() bool        { return l.mode.IsDir() }
func (l linkedInfo) Sys() any           { return nil }

func remoteEntry(i os.FileInfo) Entry {
	name, invalid := displayName(i.Name())
	e := Entry{Name: name, Dir: i.IsDir(), ModTime: i.ModTime(), InvalidName: invalid}
	if !e.Dir {
		e.Size = i.Size()
	}
	return e
}

func (s *vncSource) Open(ctx context.Context, rel string) (File, error) {
	r, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	f := &vncFile{r: r, path: s.abs(rel)}
	err = r.guard(ctx, func() error {
		// 先查類型再開：開啟具名管線會一直等到有人寫入
		st, err := r.Stat(f.path)
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fail(KindNotFound, "not a regular file")
		}
		if f.f, err = r.Open(f.path); err != nil {
			return err
		}
		if st, err = f.f.Stat(); err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fail(KindNotFound, "not a regular file")
		}
		f.stamp = remoteStamp(st)
		if real, err := r.RealPath(f.path); err == nil && real != f.path {
			f.real = real
		}
		return nil
	})
	if err != nil {
		r.close()
		return nil, remoteError(err)
	}
	return f, nil
}

// Recheck 沿用同一條連線再查一次。
func (s *vncSource) Recheck(ctx context.Context, _ string, f File) (Stamp, error) {
	return f.Inspect(ctx)
}

type vncFile struct {
	r     *remote
	f     *sftp.File
	path  string
	real  string
	stamp Stamp
}

func remoteStamp(i os.FileInfo) Stamp {
	return Stamp{Size: i.Size(), ModTimeNano: i.ModTime().UnixNano()}
}

func (f *vncFile) RealPath() string { return f.real }
func (f *vncFile) Stamp() Stamp     { return f.stamp }

func (f *vncFile) Inspect(ctx context.Context) (Stamp, error) {
	var out Stamp
	err := f.r.guard(ctx, func() error {
		st, err := f.f.Stat()
		if err == nil {
			out = remoteStamp(st)
		}
		return err
	})
	return out, remoteError(err)
}

func (f *vncFile) Read(ctx context.Context, p []byte) (n int, err error) {
	err = f.r.guard(ctx, func() error {
		n, err = f.f.Read(p)
		return err
	})
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	return n, remoteError(err)
}

// Close 直接關閉連線：目標主機隨之關掉它開著的檔案，不必等進行中的讀取。
func (f *vncFile) Close() error {
	f.r.close()
	return nil
}

// remoteError 把目標主機回的錯誤換成這一層的種類，不帶原文。
func remoteError(err error) error {
	var e *Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &e):
		return e
	case errors.Is(err, fs.ErrNotExist):
		return fail(KindNotFound, "missing")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return fail(KindOf(err), "sftp")
	}
	return fail(KindRead, "sftp")
}
