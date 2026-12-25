package sessionfiles

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/custodexa/backend/internal/shareddrive"
)

// rdpCheckGap 要求下載時兩次檢查的間隔。
const rdpCheckGap = time.Second

type rdpSource struct {
	drive *shareddrive.Session
	gap   time.Duration
}

// NewRDPSource 以連線的共用磁碟為檔案來源；這次連線沒有共用磁碟時回 nil。
func NewRDPSource(drive *shareddrive.Session) Source {
	if drive == nil || drive.Status() != shareddrive.StatusAvailable {
		return nil
	}
	return &rdpSource{drive: drive, gap: rdpCheckGap}
}

func (s *rdpSource) Via() string             { return ViaRDP }
func (s *rdpSource) CheckGap() time.Duration { return s.gap }

func (s *rdpSource) List(ctx context.Context, rel string) (*Listing, error) {
	in, err := s.drive.List(ctx, rel)
	if err != nil {
		return nil, driveError(err)
	}
	out := &Listing{Entries: make([]Entry, 0, len(in.Entries)), Total: in.Total, Truncated: in.Truncated, Skipped: in.Skipped}
	for _, e := range in.Entries {
		size := e.Size
		if e.Dir {
			size = 0
		}
		name, unusable := displayName(e.Name)
		out.Entries = append(out.Entries, Entry{Name: name, Dir: e.Dir, Size: size, ModTime: e.ModTime(),
			InvalidName: e.InvalidName || unusable})
	}
	return out, nil
}

func (s *rdpSource) Open(ctx context.Context, rel string) (File, error) {
	f, err := s.drive.Open(ctx, rel)
	if err != nil {
		return nil, driveError(err)
	}
	if info := f.Info(); info.Writer == shareddrive.WriterUnknown {
		log.Printf("[SessionFiles] 儲存位置查不到檔案是否仍開著寫入，只比較大小與修改時間: %s", info.WriterDetail)
	}
	return &rdpFile{f: f}, nil
}

// Recheck 重新從路徑開一次：檢查期間被換成同名的另一個檔案時，編號會不同。
func (s *rdpSource) Recheck(ctx context.Context, rel string, _ File) (Stamp, error) {
	f, err := s.Open(ctx, rel)
	if err != nil {
		return Stamp{}, err
	}
	defer f.Close()
	return f.Stamp(), nil
}

// Compare 共用磁碟上的檔案不得有任何變動：變大的多半是遠端還沒複製完。
func (s *rdpSource) Compare(base, now Stamp) Change {
	switch {
	case now.Writing:
		return Busy
	case now.Size != base.Size || now.ModTimeNano != base.ModTimeNano || now.Inode != base.Inode || now.Device != base.Device:
		return Changed
	}
	return Unchanged
}

type rdpFile struct{ f *shareddrive.File }

func rdpStamp(i shareddrive.FileInfo) Stamp {
	return Stamp{Size: i.Size, ModTimeNano: i.ModTimeNano, Inode: i.Inode, Device: i.Device,
		Writing: i.Writer == shareddrive.WriterPresent}
}

func (f *rdpFile) RealPath() string { return "" }
func (f *rdpFile) Stamp() Stamp     { return rdpStamp(f.f.Info()) }
func (f *rdpFile) Close() error     { return f.f.Close() }

func (f *rdpFile) Inspect(ctx context.Context) (Stamp, error) {
	i, err := f.f.Inspect(ctx)
	if err != nil {
		return Stamp{}, driveError(err)
	}
	return rdpStamp(i), nil
}

func (f *rdpFile) Read(ctx context.Context, p []byte) (int, error) {
	n, err := f.f.ReadChunk(ctx, p)
	return n, driveError(err)
}

// driveError 把共用磁碟的錯誤換成這一層的種類；讀到結尾的標記原樣回傳。
func driveError(err error) error {
	var e *shareddrive.Error
	if err == nil || !errors.As(err, &e) {
		return err
	}
	switch e.Code {
	case shareddrive.CodeInvalidPath:
		return fail(KindInvalidPath, e.Detail)
	case shareddrive.CodeNotFound, shareddrive.CodeNotAllowed, shareddrive.CodeWrongType:
		return fail(KindNotFound, e.Detail)
	case shareddrive.CodeTimeout:
		return fail(KindTimeout, e.Detail)
	case shareddrive.CodeClosed:
		return fail(KindClosed, e.Detail)
	case shareddrive.CodeUnavailable:
		return fail(KindUnavailable, e.Detail)
	}
	return fail(KindRead, e.Detail)
}
