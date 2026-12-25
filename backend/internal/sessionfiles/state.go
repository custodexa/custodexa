package sessionfiles

import (
	"context"
	"errors"
	"sync"
	"time"
)

// State 一次下載的狀態。
type State string

const (
	// StateWaiting 已簽票，等瀏覽器來兌換
	StateWaiting State = "waiting"
	// StatePreparing 已兌換：觀察、寫開始紀錄、最後核對
	StatePreparing State = "preparing"
	// StateSending 已放行，送出內容中
	StateSending State = "sending"
	// StateEnded 結束，不再改變
	StateEnded State = "ended"
)

// Reason 結束而沒有完成的原因。
type Reason string

const (
	ReasonCancelled        Reason = "cancelled"
	ReasonClientAborted    Reason = "client_aborted"
	ReasonConnectionClosed Reason = "connection_closed"

	// 以下只用在放行之前
	ReasonTicketExpired     Reason = "ticket_expired"
	ReasonFileBusy          Reason = "file_busy"
	ReasonFileChanged       Reason = "file_changed"
	ReasonTargetUnreachable Reason = "target_unreachable"
	ReasonHostKeyMismatch   Reason = "host_key_mismatch"
	ReasonAssetChanged      Reason = "asset_changed"
	ReasonGlobalPolicy      Reason = "global_policy"
	ReasonUserInactive      Reason = "user_inactive"
	ReasonAccountLocked     Reason = "account_locked"
	ReasonSourceNotAllowed  Reason = "source_not_allowed"
	ReasonServerError       Reason = "server_error"

	// 以下只用在放行之後
	ReasonSourceChanged Reason = "source_changed"
	ReasonReadError     Reason = "read_error"
	ReasonStalled       Reason = "stalled"

	// ReasonInterrupted 服務重新啟動後查無結果；只用在操作日誌
	ReasonInterrupted Reason = "interrupted"
)

// keepEnded 已結束的下載在記憶體保留的筆數。
const keepEnded = 100

var (
	// ErrActive 同一次連線已有一個下載在進行
	ErrActive = errors.New("a download is already active for this session")
	// ErrSessionClosed 連線已結束
	ErrSessionClosed = errors.New("session closed")
)

// Snapshot 一次下載的現況，供查詢與回應使用。
type Snapshot struct {
	Transfer  int
	Path      string
	State     State
	Size      int64
	Sent      int64
	Released  bool
	Completed bool
	Grew      bool
	Reason    Reason
}

// Name 檔名。
func (s Snapshot) Name() string { return baseName(s.Path) }

// table 一次連線的全部下載。狀態只在持鎖時改變；查政策、讀寫檔案與寫資料庫都不在持鎖時做，
// 做完回來以狀態轉移的回傳值得知是否仍然成立。
type table struct {
	mu     sync.Mutex
	closed bool
	// reserved 正在檢查檔案、還沒有配發序號的要求；與進行中的下載互斥
	reserved *reservation
	active   *Download
	ended    []*Download
	// next 配發傳輸序號，與上傳共用
	next func() int
}

// reservation 一次檢查佔用的位置。以指標辨識：晚到的釋放不會放掉後來的要求。
type reservation struct{ t *table }

func newTable(next func() int) *table { return &table{next: next} }

// reserve 佔住這次連線唯一的下載位置，讓檢查檔案期間不會有第二個要求。
func (t *table) reserve() (*reservation, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.closed:
		return nil, ErrSessionClosed
	case t.reserved != nil || t.active != nil:
		return nil, ErrActive
	}
	t.reserved = &reservation{t: t}
	return t.reserved, nil
}

// release 放掉位置；已經配發序號或已放掉時沒有作用。
func (r *reservation) release() {
	r.t.mu.Lock()
	defer r.t.mu.Unlock()
	if r.t.reserved == r {
		r.t.reserved = nil
	}
}

// add 配發序號並進入「等待瀏覽器」，同時用掉這個位置。
func (r *reservation) add(path string, size int64) (*Download, error) {
	t := r.t
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrSessionClosed
	}
	if t.reserved != r || t.active != nil {
		return nil, ErrActive
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Download{t: t, ctx: ctx, cancel: cancel, settled: make(chan struct{}),
		s: Snapshot{Transfer: t.next(), Path: path, State: StateWaiting, Size: size}}
	t.active, t.reserved = d, nil
	return d, nil
}

// find 依序號找下載。
func (t *table) find(transfer int) *Download {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active != nil && t.active.s.Transfer == transfer {
		return t.active
	}
	for _, d := range t.ended {
		if d.s.Transfer == transfer {
			return d
		}
	}
	return nil
}

// list 全部下載，依序號由小到大。
func (t *table) list() []Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Snapshot, 0, len(t.ended)+1)
	for _, d := range t.ended {
		out = append(out, d.s)
	}
	if t.active != nil {
		out = append(out, t.active.s)
	}
	return out
}

// close 連線結束：不再接受新的下載，進行中的以 connection_closed 結束。
func (t *table) close() {
	t.mu.Lock()
	t.closed = true
	d := t.active
	t.mu.Unlock()
	if d != nil {
		d.end(ReasonConnectionClosed)
	}
}

// Download 一次下載。
type Download struct {
	t *table
	s Snapshot // 由 t.mu 保護
	// ctx 在下載結束時取消，讀檔、等待與寫開始紀錄隨之中止
	ctx    context.Context
	cancel context.CancelFunc
	timer  *time.Timer
	// abortWrite 解開卡住的寫入；只在送出期間有值
	abortWrite func()
	// settled 處理這次下載的請求已經收尾，送出的量不再變動
	settled   chan struct{}
	serving   bool
	closeOnce sync.Once
}

// Snapshot 現況。
func (d *Download) Snapshot() Snapshot {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	return d.s
}

// expireAfter 時限內沒有兌換就結束。
func (d *Download) expireAfter(ttl time.Duration) {
	t := time.AfterFunc(ttl, func() { d.expire() })
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	d.timer = t
	if d.s.State != StateWaiting {
		t.Stop()
	}
}

// expire 只結束還在等待瀏覽器的下載；已兌換的不受影響。
func (d *Download) expire() bool {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	if d.s.State != StateWaiting {
		return false
	}
	return d.endLocked(ReasonTicketExpired)
}

// redeem 等待瀏覽器 → 準備中。只有一次會成功。
func (d *Download) redeem() bool {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	if d.s.State != StateWaiting {
		return false
	}
	d.s.State = StatePreparing
	d.serving = true
	if d.timer != nil {
		d.timer.Stop()
	}
	return true
}

// release 準備中 → 傳送中。回 false 時不得送出任何內容。
func (d *Download) release() bool {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	if d.s.State != StatePreparing {
		return false
	}
	d.s.State, d.s.Released = StateSending, true
	return true
}

// sending 是否仍在傳送中。
func (d *Download) sending() bool {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	return d.s.State == StateSending
}

// addSent 記下已寫進回應的位元組數。結束之後、收尾之前仍可能有一段剛寫完，照實計入。
func (d *Download) addSent(n int64) {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	d.s.Sent += n
}

// markGrew 檔案在下載期間變大，已依開始時的大小送出。
func (d *Download) markGrew() {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	d.s.Grew = true
}

// complete 傳送中 → 結束（完成）。已被取消或中止時回 false，不得當成完成。
func (d *Download) complete() bool {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	if d.s.State != StateSending || d.s.Sent != d.s.Size {
		return false
	}
	d.s.Completed = true
	return d.endLocked("")
}

// end 結束而沒有完成。已經結束的不改變結果並回 false。
func (d *Download) end(reason Reason) bool {
	d.t.mu.Lock()
	ended := d.endLocked(reason)
	abort := d.abortWrite
	d.t.mu.Unlock()
	if ended && abort != nil {
		abort()
	}
	return ended
}

func (d *Download) endLocked(reason Reason) bool {
	if d.s.State == StateEnded {
		return false
	}
	d.s.State, d.s.Reason = StateEnded, reason
	if !d.s.Completed {
		d.s.Grew = false
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	t := d.t
	if t.active == d {
		t.active = nil
	}
	t.ended = append(t.ended, d)
	if over := len(t.ended) - keepEnded; over > 0 {
		t.ended = append([]*Download(nil), t.ended[over:]...)
	}
	d.cancel()
	if !d.serving {
		d.settle()
	}
	return true
}

// setAbort 設定或清除解開寫入的方法。
func (d *Download) setAbort(fn func()) {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	d.abortWrite = fn
}

// settle 標記收尾完成。
func (d *Download) settle() { d.closeOnce.Do(func() { close(d.settled) }) }
