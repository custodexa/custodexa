// Package sessionfiles 圖形會話的檔案清單與下載：列出這次連線讀得到的檔案、簽發一次性的下載票證，
// 並把內容經 HTTP 回應送出。
//
// 三件不變的規則：
//   - 開始紀錄寫入成功、而且最後核對通過之前，不送出任何內容；
//   - 沒有全部送出，或送出期間檔案有變動的，一律不是完成；
//   - 每一筆開始紀錄恰有一筆結果。
package sessionfiles

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// 檔案來源。值寫進操作日誌的 via。
const (
	ViaRDP = "rdp-shared"
	ViaVNC = "vnc-sftp"
)

// Kind 檔案操作失敗的種類。值固定，供上層對應到錯誤碼與結束原因。
type Kind string

const (
	KindInvalidPath       Kind = "invalid_path"
	KindNotFound          Kind = "not_found"
	KindUnavailable       Kind = "unavailable"
	KindRead              Kind = "read_error"
	KindTimeout           Kind = "timeout"
	KindClosed            Kind = "closed"
	KindBusy              Kind = "file_busy"
	KindChanged           Kind = "file_changed"
	KindTargetUnreachable Kind = "target_unreachable"
	KindHostKeyMismatch   Kind = "host_key_mismatch"
	KindAssetChanged      Kind = "asset_changed"
)

// Error 帶種類的錯誤。Detail 只含固定的說明，不含檔名、內容與憑證。
type Error struct {
	Kind   Kind
	Detail string
}

func (e *Error) Error() string { return fmt.Sprintf("session files: %s (%s)", e.Kind, e.Detail) }

func fail(kind Kind, detail string) *Error { return &Error{Kind: kind, Detail: detail} }

// KindOf 取出錯誤的種類；認不得的錯誤當成讀取失敗，context 的期限與取消另外分辨。
func KindOf(err error) Kind {
	if err == nil {
		return ""
	}
	var e *Error
	switch {
	case errors.As(err, &e):
		return e.Kind
	case errors.Is(err, context.DeadlineExceeded):
		return KindTimeout
	case errors.Is(err, context.Canceled):
		return KindClosed
	}
	return KindRead
}

// Entry 清單的一項。
type Entry struct {
	// Name 原樣的名稱。InvalidName 為 true 時，無法辨識的位元組已換成替代字元，只供顯示
	Name string
	Dir  bool
	// Size 位元組數；資料夾為 0
	Size    int64
	ModTime time.Time
	// InvalidName 名稱不是合法的文字編碼：列出但不能下載或進入
	InvalidName bool
}

// Listing 一個資料夾的內容：資料夾在前，其餘依名稱。
type Listing struct {
	Entries []Entry
	// Total 可列出的項目數；資料夾大到沒有讀完時，是已讀到的數量
	Total     int
	Truncated bool
	Skipped   int
}

// Stamp 檔案當下的狀態，供判斷有沒有變動。
type Stamp struct {
	Size        int64
	ModTimeNano int64
	Inode       uint64
	Device      uint64
	// Writing 有程式以可寫入的方式開著（來源查得到時）
	Writing bool
}

// Change 與基準相比的結果。
type Change int

const (
	Unchanged Change = iota
	// Grown 只有變大；只有允許這種情形的來源會回這個值
	Grown
	// Changed 換成別的檔案、變短，或大小相同而時間改變
	Changed
	// Busy 還在寫入，或有程式以可寫入的方式開著
	Busy
)

// File 一個已開啟的檔案。一次只由一個 goroutine 使用；Close 可以由別的 goroutine 呼叫以中止等待。
type File interface {
	// RealPath 經由連結開啟時的實際路徑；沒有經過連結時為空字串
	RealPath() string
	// Stamp 開檔時的狀態
	Stamp() Stamp
	// Inspect 再查一次同一個檔案的狀態
	Inspect(ctx context.Context) (Stamp, error)
	// Read 讀下一段。讀到結尾回 io.EOF；檔案比開檔時短則回 io.ErrUnexpectedEOF
	Read(ctx context.Context, p []byte) (int, error)
	Close() error
}

// Source 一次連線的檔案來源。範圍固定在該連線的根目錄，rel 是相對路徑，空字串為根目錄。
type Source interface {
	Via() string
	// CheckGap 要求下載時兩次檢查的間隔
	CheckGap() time.Duration
	List(ctx context.Context, rel string) (*Listing, error)
	Open(ctx context.Context, rel string) (File, error)
	// Recheck 隔一段時間後再查一次 f 所在路徑的狀態
	Recheck(ctx context.Context, rel string, f File) (Stamp, error)
	// Compare 以 base 為基準判斷 now 有沒有變動
	Compare(base, now Stamp) Change
}
