//go:build linux

package shareddrive

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// helperProcAttr 子程序的身分：圖形閘道的帳號、沒有補充群組、自成一個工作階段（沒有終端），
// 啟動它的父程序結束時由核心一併結束。
func helperProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: helperUID, Gid: helperGID},
		Setsid:     true,
		Pdeathsig:  syscall.SIGKILL,
	}
}

// openRoot 取得共用根目錄的定位描述子。根目錄本身是連結時不處理。
func openRoot(dir string) (*os.File, error) {
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	st, err := statFD(fd)
	if err == nil && !isDir(st) {
		err = errors.New("not a directory")
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "rdp-shared"), nil
}

// prepareRoot 把根目錄設為只有圖形閘道的帳號可用。已經是這個狀態就不動，
// 以免短暫擋住正在使用的連線。只處理根目錄，不往下改。
//
// 次序固定：後端的 root 沒有越權改別人檔案的能力，要先收回擁有權才能改權限，最後才交出去。
func prepareRoot(root *os.File) error {
	fd := int(root.Fd())
	st, err := statFD(fd)
	if err != nil {
		return err
	}
	if st.Uid == helperUID && st.Gid == helperGID && st.Mode&0o7777 == 0o700 {
		return nil
	}
	if err := unix.Fchownat(fd, "", 0, 0, unix.AT_EMPTY_PATH); err != nil {
		return fmt.Errorf("take ownership: %w", err)
	}
	merr := unix.Fchmodat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), 0o700, 0)
	// 改權限失敗也要交還，不把目錄留在閘道不能用的狀態
	if err := unix.Fchownat(fd, "", helperUID, helperGID, unix.AT_EMPTY_PATH); err != nil {
		return fmt.Errorf("hand over: %w", err)
	}
	if merr != nil {
		return fmt.Errorf("set mode: %w", merr)
	}
	return nil
}

// diskSpace 共用根目錄所在檔案系統的可用空間，不含保留給 root 的部分。
func diskSpace(root *os.File) (space, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(root.Fd()), &st); err != nil {
		return space{}, err
	}
	// 區塊數以 Frsize 計；部分檔案系統的 Bsize 是建議的讀寫大小，兩者可以相差很多倍
	unit := uint64(st.Frsize)
	if unit == 0 {
		unit = uint64(st.Bsize)
	}
	return space{free: st.Bavail * unit, memory: int64(st.Type) == unix.TMPFS_MAGIC}, nil
}
