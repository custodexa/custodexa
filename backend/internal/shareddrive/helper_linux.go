//go:build linux

package shareddrive

import (
	"bufio"
	"container/heap"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// RunHelper 判斷 args（不含執行檔名）是否為子程序的呼叫；是則執行並回傳結束碼。
// SHALL 在讀取任何設定之前呼叫。
func RunHelper(args []string) (code int, handled bool) {
	if len(args) == 0 || args[0] != ChildArg {
		return 0, false
	}
	return (&helper{}).main(), true
}

// helper 子程序端。欄位只在測試中設定，用來單獨驗證其中一層檢查。
type helper struct {
	// skipLexical 略過字面檢查，驗證逐層開啟本身擋得住
	skipLexical bool
	// afterCheck 在類型檢查之後、開啟內容之前執行，驗證名稱在這段期間被換掉的情形
	afterCheck func(cmds *json.Decoder, out *json.Encoder)
}

func (h *helper) main() int {
	// 身分不對就什麼都不做：以 root 讀遠端寫入的目錄，等於放棄這個子程序存在的理由
	if unix.Geteuid() != helperUID || unix.Getuid() != helperUID {
		fmt.Fprintln(os.Stderr, "unexpected identity")
		return 1
	}
	out := json.NewEncoder(os.NewFile(childFDReply, "reply"))
	in := json.NewDecoder(bufio.NewReader(os.Stdin))
	var req request
	if err := in.Decode(&req); err != nil {
		return 1
	}
	if err := h.run(req, in, out); err != nil {
		e := toError(err)
		if out.Encode(reply{Err: e.Code, Detail: e.Detail}) != nil {
			return 1
		}
	}
	return 0
}

func (h *helper) run(req request, in *json.Decoder, out *json.Encoder) error {
	switch req.Op {
	case opDirs:
		names, err := listDirs(childFDRoot)
		if err != nil {
			return err
		}
		return out.Encode(reply{Names: names})
	case opProbe:
		if err := probe(childFDRoot); err != nil {
			return err
		}
		return out.Encode(reply{})
	case opRemove:
		if !ValidDirName(req.Dir) {
			return newError(CodeInvalidPath, "directory name")
		}
		if err := removeDir(childFDRoot, req.Dir); err != nil {
			return err
		}
		return out.Encode(reply{})
	case opList, opRead:
	default:
		return newError(CodeInvalidPath, "operation")
	}

	base, err := enterSession(req.Dir)
	if err != nil {
		return err
	}
	parts, err := h.split(req.Path)
	if err != nil {
		return err
	}
	if req.Op == opList {
		l, err := listDir(base, parts, req.Limit)
		if err != nil {
			return err
		}
		return out.Encode(reply{Listing: l})
	}
	return h.read(base, parts, in, out)
}

func (h *helper) split(p string) ([]string, error) {
	if h.skipLexical {
		if p == "" {
			return nil, nil
		}
		return strings.Split(p, "/"), nil
	}
	return splitPath(p)
}

// enterSession 從共用根目錄開到這次連線的目錄，之後關掉根目錄的描述子：
// 往下的每一步都以連線目錄為起點，其他連線的目錄不在可以走到的範圍。
func enterSession(dir string) (int, error) {
	if !ValidDirName(dir) {
		return -1, newError(CodeInvalidPath, "directory name")
	}
	root, err := statFD(childFDRoot)
	if err != nil {
		return -1, err
	}
	fd, st, err := openAt(childFDRoot, dir)
	if err != nil {
		return -1, err
	}
	if !isDir(st) || st.Dev != root.Dev {
		unix.Close(fd)
		return -1, newError(CodeNotAllowed, "session directory")
	}
	if err := unix.Close(childFDRoot); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// openAt 取得 dir 之下單一名稱的定位描述子。不跟隨連結，也不讀取內容，
// 所以遇到管線或裝置不會停住，也不會觸發它們。
func openAt(dir int, name string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := unix.Openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, err
	}
	if st, err = statFD(fd); err != nil {
		unix.Close(fd)
		return -1, st, err
	}
	return fd, st, nil
}

func statFD(fd int) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	return st, err
}

func fileType(st unix.Stat_t) uint32 { return uint32(st.Mode) & unix.S_IFMT }
func isDir(st unix.Stat_t) bool      { return fileType(st) == unix.S_IFDIR }

// isPlainFile 只有一個名稱的一般檔案才提供下載。
func isPlainFile(st unix.Stat_t) bool { return fileType(st) == unix.S_IFREG && st.Nlink == 1 }

// walk 從 base 逐層開到 parts 指的項目，每一層都不跟隨連結、必須在同一個檔案系統；
// 中間層必須是目錄。回傳的描述子由呼叫端關閉，base 不受影響。
func walk(base int, parts []string) (int, unix.Stat_t, error) {
	origin, err := statFD(base)
	if err != nil {
		return -1, origin, err
	}
	cur, st := base, origin
	closeCur := func() {
		if cur != base {
			unix.Close(cur)
		}
	}
	for _, name := range parts {
		// 這裡與字面檢查各自獨立：少了任何一個，另一個仍擋得住往上走
		if !plainName(name) {
			closeCur()
			return -1, st, newError(CodeInvalidPath, "component")
		}
		if !isDir(st) {
			closeCur()
			return -1, st, newError(CodeNotAllowed, "not a directory")
		}
		fd, next, err := openAt(cur, name)
		closeCur()
		if err != nil {
			return -1, st, err
		}
		cur, st = fd, next
		if st.Dev != origin.Dev {
			closeCur()
			return -1, st, newError(CodeNotAllowed, "other file system")
		}
	}
	if cur == base {
		if cur, err = unix.FcntlInt(uintptr(base), unix.F_DUPFD_CLOEXEC, 0); err != nil {
			return -1, st, err
		}
	}
	return cur, st, nil
}

// reopen 從已檢查的定位描述子開啟內容。不再使用名稱，名稱之後指向別的檔案也不影響。
func reopen(fd, flags int) (*os.File, error) {
	return os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", fd), flags|unix.O_CLOEXEC, 0)
}

// dirBatch 一次取回的目錄項目數。
const dirBatch = 1024

func listDir(base int, parts []string, limit int) (*Listing, error) {
	fd, st, err := walk(base, parts)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if !isDir(st) {
		if isPlainFile(st) {
			return nil, newError(CodeWrongType, "not a directory")
		}
		return nil, newError(CodeNotAllowed, "not a directory")
	}
	d, err := reopen(fd, os.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	if limit <= 0 || limit > MaxEntries {
		limit = MaxEntries
	}
	l, keep := &Listing{Entries: []Entry{}}, &entryHeap{}
	for {
		names, err := d.Readdirnames(dirBatch)
		for _, name := range names {
			e, state := statEntry(int(d.Fd()), name, st.Dev)
			switch state {
			case entryGone:
				continue
			case entrySkipped:
				l.Skipped++
				continue
			}
			l.Total++
			if keep.Len() < limit {
				heap.Push(keep, e)
			} else if entryLess(e, (*keep)[0]) {
				(*keep)[0] = e
				heap.Fix(keep, 0)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	l.Truncated = l.Total > keep.Len()
	kept := *keep
	sort.Slice(kept, func(i, j int) bool { return entryLess(kept[i], kept[j]) })
	for _, e := range kept {
		l.Entries = append(l.Entries, e.Entry)
	}
	return l, nil
}

type entryState int

const (
	entryListed entryState = iota
	entrySkipped
	entryGone
)

func statEntry(dir int, name string, dev uint64) (rawEntry, entryState) {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return rawEntry{}, entryGone // 列出名稱之後才被刪除或改名
		}
		return rawEntry{}, entrySkipped
	}
	if uint64(st.Dev) != dev || !(isDir(st) || isPlainFile(st)) {
		return rawEntry{}, entrySkipped
	}
	e := rawEntry{raw: name, Entry: Entry{Name: name, Dir: isDir(st), ModTimeNano: st.Mtim.Nano()}}
	if !e.Dir {
		e.Size = st.Size
	}
	if !utf8.ValidString(name) {
		e.Name, e.InvalidName = strings.ToValidUTF8(name, "\uFFFD"), true
	}
	return e, entryListed
}

// rawEntry 排序用檔案系統裡的原名；換過替代字元的名稱可能相同。
type rawEntry struct {
	Entry
	raw string
}

func entryLess(a, b rawEntry) bool {
	if a.Dir != b.Dir {
		return a.Dir
	}
	return a.raw < b.raw
}

// entryHeap 最大堆：堆頂是目前留下的項目中排最後的一個，讓記憶體只與上限有關。
type entryHeap []rawEntry

func (h entryHeap) Len() int           { return len(h) }
func (h entryHeap) Less(i, j int) bool { return entryLess(h[j], h[i]) }
func (h entryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *entryHeap) Push(x any)        { *h = append(*h, x.(rawEntry)) }
func (h *entryHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

func (h *helper) read(base int, parts []string, in *json.Decoder, out *json.Encoder) error {
	fd, st, err := walk(base, parts)
	if err != nil {
		return err
	}
	if isDir(st) {
		return newError(CodeWrongType, "is a directory")
	}
	if !isPlainFile(st) {
		return newError(CodeNotAllowed, "file type")
	}
	if h.afterCheck != nil {
		h.afterCheck(in, out)
	}
	f, err := reopen(fd, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	unix.Close(fd)
	unix.Close(base)
	info, err := inspect(f)
	if err != nil {
		return err
	}
	if info.Inode != st.Ino || info.Device != st.Dev {
		return newError(CodeNotAllowed, "file changed")
	}
	if err := out.Encode(reply{Info: info}); err != nil {
		return err
	}
	content := os.NewFile(childFDContent, "content")
	buf := make([]byte, ChunkSize)
	for {
		var c command
		if err := in.Decode(&c); err != nil {
			return nil // 父程序關閉輸入或結束：做完了
		}
		if c.Stat {
			if info, err = inspect(f); err != nil {
				return err
			}
			if err := out.Encode(reply{Info: info}); err != nil {
				return err
			}
			continue
		}
		n, err := io.ReadFull(f, buf[:min(max(c.Read, 0), len(buf))])
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		if err := out.Encode(reply{N: n}); err != nil {
			return err
		}
		if _, err := content.Write(buf[:n]); err != nil {
			return err
		}
	}
}

func inspect(f *os.File) (*FileInfo, error) {
	st, err := statFD(int(f.Fd()))
	if err != nil {
		return nil, err
	}
	i := &FileInfo{Size: st.Size, ModTimeNano: st.Mtim.Nano(), Inode: st.Ino, Device: st.Dev}
	i.Writer, i.WriterDetail = writerState(f.Fd())
	return i, nil
}

// writerState 以讀取租約查有沒有程式以可寫入的方式開著檔案。取得後立刻還回去，
// 不在之後的讀取期間持有，遠端的寫入不會因此等待。
func writerState(fd uintptr) (WriterState, string) {
	_, err := unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_RDLCK)
	switch {
	case err == nil:
		if _, err := unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_UNLCK); err != nil {
			return WriterUnknown, err.Error()
		}
		return WriterNone, ""
	case errors.Is(err, unix.EAGAIN):
		return WriterPresent, ""
	}
	return WriterUnknown, err.Error()
}

// listDirs 列出根目錄下的連線目錄；名稱不符格式或不是目錄的不列。
func listDirs(root int) ([]string, error) {
	d, err := reopen(root, os.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	found := []string{}
	for {
		names, err := d.Readdirnames(dirBatch)
		for _, n := range names {
			var st unix.Stat_t
			if ValidDirName(n) && unix.Fstatat(int(d.Fd()), n, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && isDir(st) {
				found = append(found, n)
			}
		}
		if errors.Is(err, io.EOF) {
			sort.Strings(found)
			return found, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// probeName 試寫用的檔名；不符合連線目錄的格式，不會被當成別人的目錄。
const probeName = ".custodexa-write-check"

// probe 確認根目錄能以圖形閘道的身分寫入。空間不足不算不能寫，由空間檢查處理。
func probe(root int) error {
	_ = unix.Unlinkat(root, probeName, 0) // 上一次中斷留下的
	fd, err := unix.Openat(root, probeName, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
			return nil
		}
		return err
	}
	_, werr := unix.Write(fd, []byte{'0'})
	cerr := unix.Close(fd)
	uerr := unix.Unlinkat(root, probeName, 0)
	for _, e := range []error{werr, cerr} {
		if e != nil && !errors.Is(e, unix.ENOSPC) && !errors.Is(e, unix.EDQUOT) {
			return e
		}
	}
	return uerr
}

// removeAttempts 刪除期間仍有內容寫入時，重新清一遍的次數。
const removeAttempts = 5

// removeDir 刪除根目錄下的一個連線目錄。不跟隨連結、不跨到其他檔案系統；已經不在時視為成功。
func removeDir(root int, name string) error {
	origin, err := statFD(root)
	if err != nil {
		return err
	}
	return removeTree(root, name, uint64(origin.Dev))
}

func removeTree(parent int, name string, dev uint64) error {
	fd, st, err := openAt(parent, name)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if !isDir(st) || uint64(st.Dev) != dev {
		return newError(CodeNotAllowed, "not a removable directory")
	}
	if st.Mode&0o700 != 0o700 {
		// 目錄是同一個身分建立的；少了權限時補上，否則內容永遠刪不掉
		if err := unix.Fchmodat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), 0o700, 0); err != nil {
			return err
		}
	}
	for range removeAttempts {
		if err := removeEntries(fd, dev); err != nil {
			return err
		}
		err = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
		if err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		if !errors.Is(err, unix.ENOTEMPTY) && !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	return newError(CodeNotEmpty, "still being written")
}

func removeEntries(dir int, dev uint64) error {
	d, err := reopen(dir, os.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer d.Close()
	for {
		names, err := d.Readdirnames(dirBatch)
		for _, n := range names {
			// 刪除名稱本身：連結只刪連結，指向的檔案不動
			uerr := unix.Unlinkat(int(d.Fd()), n, 0)
			if uerr == nil || errors.Is(uerr, unix.ENOENT) {
				continue
			}
			if !errors.Is(uerr, unix.EISDIR) && !errors.Is(uerr, unix.EPERM) {
				return uerr
			}
			if err := removeTree(int(d.Fd()), n, dev); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func toError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	var no unix.Errno
	detail := "io"
	if errors.As(err, &no) {
		detail = unix.ErrnoName(no)
	}
	switch {
	case errors.Is(err, unix.ENOENT):
		return newError(CodeNotFound, detail)
	case errors.Is(err, unix.ENAMETOOLONG):
		return newError(CodeInvalidPath, detail)
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		return newError(CodeNotAllowed, detail)
	}
	return newError(CodeRead, detail)
}
