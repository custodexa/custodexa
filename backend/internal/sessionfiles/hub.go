package sessionfiles

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

// Timing 各步驟的時限。測試可以縮短；零值以預設補上。
type Timing struct {
	// TicketTTL 簽票後多久沒有兌換就結束
	TicketTTL time.Duration
	// ReadLimit 清單與要求下載讀取檔案的總時限，短於畫面的等待上限
	ReadLimit time.Duration
	// Observe 送出標頭之後、放行之前的觀察時間
	Observe time.Duration
	// StartLimit 寫入開始紀錄的總時限
	StartLimit time.Duration
	// WriteStall 這麼久寫不出去就中止
	WriteStall time.Duration
	// ReadStall 這麼久讀不到就中止
	ReadStall time.Duration
	// RecordAttempt 單次寫入稽核的時限；RecordRetry 結果重試的間隔
	RecordAttempt time.Duration
	RecordRetry   time.Duration
	// Reconcile 對帳條件的檢查間隔
	Reconcile time.Duration
	// CancelSettle 取消時等待送出端收尾的時限
	CancelSettle time.Duration
}

func (t Timing) withDefaults() Timing {
	set := func(v *time.Duration, d time.Duration) {
		if *v == 0 {
			*v = d
		}
	}
	set(&t.TicketTTL, 60*time.Second)
	set(&t.ReadLimit, 25*time.Second)
	set(&t.Observe, 500*time.Millisecond)
	set(&t.StartLimit, 5*time.Second)
	set(&t.WriteStall, 45*time.Second)
	set(&t.ReadStall, 30*time.Second)
	set(&t.RecordAttempt, 2*time.Second)
	set(&t.RecordRetry, 5*time.Second)
	set(&t.Reconcile, time.Minute)
	set(&t.CancelSettle, 3*time.Second)
	return t
}

// Notes 不需要同步確認的紀錄（清單、登記之前被拒）的投遞面。
type Notes interface {
	Submit(ctx context.Context, ev gatewayapi.AuditEvent) error
}

// Config 建立 Hub 需要的外部作用。
type Config struct {
	Store KeyedStore
	Notes Notes
	// OnRecordFailure 開始或結果寫不進去時的通報
	OnRecordFailure func(error)
	Timing          Timing
}

// Hub 本實例上進行中的圖形會話，以及它們的票證與紀錄。
type Hub struct {
	timing   Timing
	tickets  *tickets
	recorder *Recorder
	notes    Notes

	mu       sync.Mutex
	live     map[uint]*Live
	stopping bool
	// serving 進行中的兌換請求；關機時等它們寫完結果
	serving sync.WaitGroup

	stop context.CancelFunc
	done sync.WaitGroup
}

// NewHub 建立 Hub。
func NewHub(cfg Config) *Hub {
	tm := cfg.Timing.withDefaults()
	return &Hub{timing: tm, tickets: newTickets(tm.TicketTTL), notes: cfg.Notes,
		recorder: newRecorder(cfg.Store, tm, cfg.OnRecordFailure), live: make(map[uint]*Live), stop: func() {}}
}

// Start 啟動結果重試與對帳。rec 為 nil 時不對帳。
func (h *Hub) Start(ctx context.Context, rec *Reconciler) {
	ctx, cancel := context.WithCancel(ctx)
	h.mu.Lock()
	h.stop = cancel
	h.mu.Unlock()
	h.every(ctx, h.timing.RecordRetry, func() { h.recorder.flush(ctx) })
	if rec != nil {
		rec.recorder = h.recorder
		h.every(ctx, h.timing.Reconcile, func() { rec.tick(ctx) })
	}
}

// every 立即執行一次，之後定時執行。
func (h *Hub) every(ctx context.Context, d time.Duration, fn func()) {
	h.done.Add(1)
	go func() {
		defer h.done.Done()
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			fn()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// Interrupt 中止全部進行中的下載，並等它們寫完結果（以 ctx 為限）。之後不再接受新的下載。
// 停止服務時要在等待 HTTP 請求結束之前呼叫，否則一個還在傳的檔案會讓等待用完期限。
func (h *Hub) Interrupt(ctx context.Context) error {
	h.mu.Lock()
	h.stopping = true
	all := make([]*Live, 0, len(h.live))
	for _, l := range h.live {
		all = append(all, l)
	}
	h.mu.Unlock()
	for _, l := range all {
		l.Close()
	}
	return waitGroup(ctx, &h.serving)
}

// Shutdown 中止進行中的下載、停止背景工作，並最後一次重試還沒寫成的結果。
func (h *Hub) Shutdown(ctx context.Context) error {
	err := h.Interrupt(ctx)
	h.mu.Lock()
	stop := h.stop
	h.mu.Unlock()
	stop()
	err = errors.Join(err, waitGroup(ctx, &h.done))
	if left := h.recorder.flush(ctx); left > 0 {
		log.Printf("[SessionFiles] 停止服務時仍有 %d 筆下載結果沒有寫入，下次啟動時補記為結果不確定", left)
	}
	return err
}

func waitGroup(ctx context.Context, wg *sync.WaitGroup) error {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// beginServe 登記一個兌換請求；停止服務之後回 false。
func (h *Hub) beginServe() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping {
		return false
	}
	h.serving.Add(1)
	return true
}

// LiveConfig 一條圖形連線提供檔案清單與下載所需要的資料。
type LiveConfig struct {
	SessionID uint
	UserID    uint
	Username  string
	AssetID   uint
	AssetName string
	// Source 檔案來源；nil 代表這次連線沒有可讀的檔案
	Source Source
	// SharedDrive RDP 共用磁碟的狀態；VNC 為空字串
	SharedDrive string
	// FileAccount VNC 檔案傳輸帳號的名稱
	FileAccount string
	// NextTransfer 配發傳輸序號，與上傳共用
	NextTransfer func() int
	// Touch 記一次使用者活動，重置閒置計時
	Touch func()
}

// via 檔案來源；沒有可讀的檔案時為空字串，RDP 除外（畫面要說明為什麼沒有）。
func (c LiveConfig) via() string {
	if c.Source != nil {
		return c.Source.Via()
	}
	if c.SharedDrive != "" {
		return ViaRDP
	}
	return ""
}

// Live 一條進行中的圖形連線。
type Live struct {
	hub   *Hub
	cfg   LiveConfig
	table *table
	// ctx 連線結束時取消
	ctx    context.Context
	cancel context.CancelFunc
}

// Register 登記一條連線。連線結束時 SHALL 呼叫 Close。
func (h *Hub) Register(cfg LiveConfig) *Live {
	if cfg.Touch == nil {
		cfg.Touch = func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &Live{hub: h, cfg: cfg, table: newTable(cfg.NextTransfer), ctx: ctx, cancel: cancel}
	h.mu.Lock()
	stopping := h.stopping
	if !stopping {
		h.live[cfg.SessionID] = l
	}
	h.mu.Unlock()
	if stopping {
		l.Close()
	}
	return l
}

// Close 連線結束：進行中的下載中止、票證失效。可重複呼叫，不等待收尾。
func (l *Live) Close() {
	if l == nil {
		return
	}
	h := l.hub
	h.mu.Lock()
	if h.live[l.cfg.SessionID] == l {
		delete(h.live, l.cfg.SessionID)
	}
	h.mu.Unlock()
	l.table.close()
	l.cancel()
	h.tickets.drop(func(g *grant) bool { return g.live == l })
}

// Find 找出使用者自己的連線。不是自己的、不存在或已結束都回 false，不分辨。
func (h *Hub) Find(sessionID, userID uint) (*Live, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	l, ok := h.live[sessionID]
	if !ok || l.cfg.UserID != userID || userID == 0 {
		return nil, false
	}
	return l, true
}

// AssetID 連線的資產。
func (l *Live) AssetID() uint { return l.cfg.AssetID }

// UserID 連線的建立者。
func (l *Live) UserID() uint { return l.cfg.UserID }

// SharedDrive 共用磁碟的狀態；VNC 為空字串。
func (l *Live) SharedDrive() string { return l.cfg.SharedDrive }

// note 投遞一筆不需要同步確認的紀錄；失敗只記日誌，不影響操作的結果。
func (h *Hub) note(ev Event) {
	if h.notes == nil {
		return
	}
	if err := h.notes.Submit(context.Background(), gatewayapi.AuditEvent{
		Actor:  gatewayapi.Actor{UserID: ev.UserID, Username: ev.Username},
		Action: string(ev.Action), Resource: string(model.ResourceFile), ResourceID: ev.AssetID, AssetID: ev.AssetID,
		Status:  string(ev.Status),
		Request: gatewayapi.RequestMeta{Path: ev.Path, ClientIP: ev.ClientIP},
		Details: ev.Details,
	}); err != nil {
		log.Printf("[SessionFiles] 稽核紀錄投遞失敗: action=%s err=%v", ev.Action, err)
	}
}

// NoteDenied 登記下載之前被拒的留痕：清單、要求與兌換。平台自己判斷不出來的不算被拒，不留。
func (l *Live) NoteDenied(clientIP, rel string, listing bool, den *Denial) {
	if !den.recorded() {
		return
	}
	action := model.ActionFileDownload
	if listing {
		action = model.ActionFileList
	}
	l.hub.note(subject{live: l, clientIP: clientIP, path: rel}.event(action, model.StatusDenied,
		Details{Reason: string(den.Reason), Cause: den.Cause}))
}

// noteTicketDenied 票證無效的留痕。票證不存在時不知道是誰，只留網址上的連線編號與來源位址。
func (h *Hub) noteTicketDenied(g *grant, in Redemption, why TicketDenial) {
	det := Details{SessionID: in.SessionID, Reason: string(why)}
	if g != nil {
		h.note(subject{live: g.live, clientIP: in.ClientIP, path: g.download.Snapshot().Path}.event(
			model.ActionFileDownload, model.StatusDenied, det))
		return
	}
	h.note(Event{Action: model.ActionFileDownload, Status: model.StatusDenied, ClientIP: in.ClientIP, Details: det.json()})
}
