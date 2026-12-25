package sessionfiles

import (
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"sync/atomic"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	// maxScan 一次列目錄最多讀取的項目數；超過時停止讀取，只從已讀到的裡面挑出要列的
	maxScan = 50000
	// maxScanBytes 一次列目錄最多讀取的位元組數；檔名都用到 255 位元組時約可放 27,000 項
	maxScanBytes = 16 << 20
	// maxPacket 單一回應的長度上限，與程式庫相同
	maxPacket = 256 << 10
	// extSize 程式庫為每一組延伸屬性配置的大小
	extSize = 32
)

// 檔案傳輸協定第 3 版的封包類型與屬性旗標。
const (
	packetStatus = 101
	packetHandle = 102
	packetData   = 103
	packetName   = 104
	packetAttrs  = 105

	statusEOF = 1

	attrSize     = 0x1
	attrOwner    = 0x2
	attrMode     = 0x4
	attrTime     = 0x8
	attrExtended = 0x80000000
)

var errPacket = errors.New("malformed file service packet")

// packetReader 站在目標主機與程式庫之間。程式庫會照回應裡宣稱的數量配置記憶體，
// 列目錄時也會一直讀到對方說結束為止，所以在交給它之前：
//   - 核對各個長度與數量都在封包之內，不符就中斷；
//   - 目錄項目超過上限時改回「沒有更多項目」，連線仍可繼續使用。
//
// 只由程式庫的接收 goroutine 讀取。
type packetReader struct {
	src io.Reader
	buf []byte
	// out 已核對、還沒交出去的部分；pass 是接著直接轉交的檔案內容長度
	out     []byte
	pass    int64
	entries int
	bytes   int
	cut     atomic.Bool
}

func (r *packetReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.out) == 0 && r.pass == 0 {
		if err := r.next(); err != nil {
			return 0, err
		}
	}
	if len(r.out) > 0 {
		n := copy(p, r.out)
		r.out = r.out[n:]
		return n, nil
	}
	n, err := r.src.Read(p[:min(int64(len(p)), r.pass)])
	r.pass -= int64(n)
	return n, err
}

// next 讀入下一個封包的長度與類型；檔案內容之外的，整個讀完並核對。
func (r *packetReader) next() error {
	r.buf = slices.Grow(r.buf[:0], 5)[:5]
	if _, err := io.ReadFull(r.src, r.buf); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(r.buf)
	if size == 0 || size > maxPacket {
		return errPacket
	}
	if r.buf[4] == packetData {
		r.out, r.pass = r.buf, int64(size)-1
		return nil
	}
	r.buf = slices.Grow(r.buf, int(size)-1)[:4+size]
	if _, err := io.ReadFull(r.src, r.buf[5:]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	return r.check(r.buf[4], r.buf[5:])
}

func (r *packetReader) check(kind byte, body []byte) error {
	r.out = r.buf
	f := fields{rest: body}
	switch kind {
	case packetStatus:
		f.skip(8)
	case packetHandle:
		f.skip(4)
		f.text()
	case packetAttrs:
		f.skip(4)
		f.attrs()
	case packetName:
		id := f.number()
		count := f.number()
		for i := uint32(0); i < count && !f.bad; i++ {
			f.text()
			f.text()
			f.attrs()
		}
		r.entries += int(count)
		r.bytes += len(body) + f.ext*extSize
		if !f.bad && (r.entries > maxScan || r.bytes > maxScanBytes) {
			r.cut.Store(true)
			r.out = endOfFolder(id)
		}
	}
	if f.bad {
		r.out = nil
		return errPacket
	}
	return nil
}

// endOfFolder 目錄已經讀完的回應；說明與語言都是空字串。
func endOfFolder(id uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, 17)
	b = append(b, packetStatus)
	for _, v := range []uint32{id, statusEOF, 0, 0} {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

// fields 依序走過封包的欄位。長度不夠時 bad 為 true，之後的讀取都沒有作用。
type fields struct {
	rest []byte
	bad  bool
	// ext 走過的延伸屬性組數
	ext int
}

func (f *fields) skip(n uint32) {
	if uint64(n) > uint64(len(f.rest)) {
		f.rest, f.bad = nil, true
		return
	}
	f.rest = f.rest[n:]
}

func (f *fields) number() uint32 {
	b := f.rest
	if f.skip(4); f.bad {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (f *fields) text() { f.skip(f.number()) }

func (f *fields) attrs() {
	flags := f.number()
	for _, part := range []struct{ flag, size uint32 }{{attrSize, 8}, {attrOwner, 8}, {attrMode, 4}, {attrTime, 8}} {
		if flags&part.flag != 0 {
			f.skip(part.size)
		}
	}
	if flags&attrExtended == 0 {
		return
	}
	for n := f.number(); n > 0 && !f.bad; n-- {
		f.text()
		f.text()
		f.ext++
	}
}

// newFileClient 在連線上開啟檔案服務，回應先經過 packetReader。
func newFileClient(conn *ssh.Client) (*sftp.Client, *packetReader, error) {
	s, err := conn.NewSession()
	if err != nil {
		return nil, nil, err
	}
	in, err := s.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	out, err := s.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	diag, err := s.StderrPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := s.RequestSubsystem("sftp"); err != nil {
		return nil, nil, err
	}
	// 錯誤輸出不看，但要讀掉，否則對方寫滿之後會停住；連線關閉時結束
	go func() { _, _ = io.Copy(io.Discard, diag) }()
	r := &packetReader{src: out}
	c, err := sftp.NewClientPipe(r, in)
	if err != nil {
		return nil, nil, err
	}
	return c, r, nil
}
