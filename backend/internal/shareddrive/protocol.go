package shareddrive

import "time"

// ChildArg 子程序的保留參數。執行檔的第一個參數等於它時，只執行一次受限的檔案動作就結束，
// 不讀設定、不連資料庫、不開監聽。要求經標準輸入送入，不出現在程序列表。
const ChildArg = "shared-drive-helper"

// 子程序的描述子配置：0 為要求與後續指令，1、2 為診斷輸出，其餘由父程序明確交付。
const (
	childFDRoot    = 3 // 共用根目錄（只供定位的描述子）
	childFDReply   = 4 // 回覆：每列一個 JSON
	childFDContent = 5 // 檔案內容，與回覆分開
)

// 執行身分：與圖形閘道寫入共用目錄的帳號相同。
const (
	helperUID = 1000
	helperGID = 1000
)

const (
	opList   = "list"
	opRead   = "read"
	opRemove = "remove"
	opDirs   = "dirs"
	opProbe  = "probe"
)

// request 一次動作。Dir 是連線目錄名，Path 是目錄內的相對路徑。
type request struct {
	Op    string `json:"op"`
	Dir   string `json:"dir,omitempty"`
	Path  string `json:"path,omitempty"`
	Limit int    `json:"limit,omitempty"`
}

// command 讀檔開始之後的後續指令：再查一次狀態，或讀下一段。
type command struct {
	Stat bool `json:"stat,omitempty"`
	Read int  `json:"read,omitempty"`
}

// reply 子程序的一列回覆。
type reply struct {
	Err     ErrCode   `json:"err,omitempty"`
	Detail  string    `json:"detail,omitempty"`
	Listing *Listing  `json:"listing,omitempty"`
	Info    *FileInfo `json:"info,omitempty"`
	Names   []string  `json:"names,omitempty"`
	N       int       `json:"n,omitempty"`
}

// ChunkSize 一次讀取的上限。
const ChunkSize = 256 << 10

// MaxEntries 一次列目錄的項目上限。
const MaxEntries = 5000

// Entry 清單的一項。
type Entry struct {
	// Name 名稱。InvalidName 為 true 時，無法辨識的位元組已換成替代字元，只供顯示
	Name string `json:"name"`
	Dir  bool   `json:"dir,omitempty"`
	Size int64  `json:"size"`
	// ModTimeNano 修改時間（Unix 奈秒）
	ModTimeNano int64 `json:"mtime"`
	// InvalidName 名稱不是合法的文字編碼：列出但不能下載或進入
	InvalidName bool `json:"invalid_name,omitempty"`
}

// ModTime 修改時間。
func (e Entry) ModTime() time.Time { return time.Unix(0, e.ModTimeNano) }

// Listing 一個資料夾的內容：資料夾在前，其餘依名稱。
type Listing struct {
	Entries []Entry `json:"entries"`
	// Total 可以列出的項目總數；Truncated 為 true 時大於 len(Entries)
	Total     int  `json:"total"`
	Truncated bool `json:"truncated,omitempty"`
	// Skipped 不提供下載而沒有列出的項目數（連結、特殊檔案、多個硬連結、其他檔案系統）
	Skipped int `json:"skipped,omitempty"`
}

// WriterState 有沒有程式以可寫入的方式開著檔案。
type WriterState string

const (
	WriterNone    WriterState = "none"
	WriterPresent WriterState = "present"
	// WriterUnknown 儲存位置不支援這項檢查；只能比較大小與修改時間
	WriterUnknown WriterState = "unknown"
)

// FileInfo 已開啟檔案的狀態。四個識別欄位都相同才是同一個、沒有改變的檔案。
type FileInfo struct {
	Size        int64       `json:"size"`
	ModTimeNano int64       `json:"mtime"`
	Inode       uint64      `json:"ino"`
	Device      uint64      `json:"dev"`
	Writer      WriterState `json:"writer"`
	// WriterDetail Writer 為 unknown 時系統回的原因，供日誌使用
	WriterDetail string `json:"writer_detail,omitempty"`
}

// ModTime 修改時間。
func (i FileInfo) ModTime() time.Time { return time.Unix(0, i.ModTimeNano) }

// Same 是否為同一個檔案，而且大小與修改時間都沒有變。
func (i FileInfo) Same(o FileInfo) bool {
	return i.Size == o.Size && i.ModTimeNano == o.ModTimeNano && i.Inode == o.Inode && i.Device == o.Device
}
