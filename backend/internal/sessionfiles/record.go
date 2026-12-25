package sessionfiles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/custodexa/backend/internal/model"
)

// Phase 下載紀錄的階段，寫在 details.phase。
type Phase string

const (
	PhaseStarted    Phase = "started"
	PhaseCompleted  Phase = "completed"
	PhaseIncomplete Phase = "incomplete"
	PhaseDenied     Phase = "denied"
	PhaseUnknown    Phase = "unknown"
)

// 紀錄的鍵：會話、傳輸序號，以及開始或結果。各種結果共用一把鍵，所以每次傳輸至多一筆結果。
const (
	keyPrefix       = "session-download:"
	keySuffixStart  = ":start"
	keySuffixResult = ":result"
)

func startKey(sessionID uint, transfer int) string {
	return fmt.Sprintf("%s%d:%d%s", keyPrefix, sessionID, transfer, keySuffixStart)
}

func resultKey(sessionID uint, transfer int) string {
	return fmt.Sprintf("%s%d:%d%s", keyPrefix, sessionID, transfer, keySuffixResult)
}

// Event 一筆紀錄的內容。動作的對象都是檔案；不知道是誰、哪一台資產時，那幾欄是空的。
type Event struct {
	UserID   uint
	Username string
	AssetID  *uint
	Action   model.AuditAction
	Status   model.AuditStatus
	Path     string
	ClientIP string
	Details  string
}

// KeyedStore 帶固定鍵的同步寫入；同一把鍵至多一列。
type KeyedStore interface {
	Write(ctx context.Context, ev Event, key string) error
	Has(ctx context.Context, key string) (bool, error)
}

// Details 操作日誌的細節欄位。
type Details struct {
	SessionID uint   `json:"session_id"`
	AssetName string `json:"asset_name,omitempty"`
	Via       string `json:"via,omitempty"`
	Phase     Phase  `json:"phase,omitempty"`
	Stream    string `json:"stream,omitempty"`
	// Size 開始與完成為檔案大小，未完成為已送出的大小；結果不確定時不寫
	Size     *int64 `json:"size,omitempty"`
	FileSize *int64 `json:"file_size,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Grew     bool   `json:"grew,omitempty"`
	RealPath string `json:"real_path,omitempty"`
	// FullPath 完整的路徑，只在紀錄的路徑欄放不下而縮短時才寫
	FullPath string `json:"full_path,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Cause    string `json:"cause,omitempty"`
}

func (d Details) json() string {
	b, _ := json.Marshal(d) // 只有字串與數字，不會失敗
	return string(b)
}

// subject 紀錄的主體：誰、從哪裡、對哪一個檔案。
type subject struct {
	live     *Live
	clientIP string
	path     string
	realPath string
}

func (s subject) event(action model.AuditAction, status model.AuditStatus, d Details) Event {
	c := s.live.cfg
	assetID := c.AssetID
	d.SessionID, d.AssetName, d.Via, d.RealPath = c.SessionID, c.AssetName, c.via(), s.realPath
	path, full := AuditPath("/" + s.path)
	d.FullPath = full
	return Event{UserID: c.UserID, Username: c.Username, AssetID: &assetID, Action: action, Status: status,
		Path: path, ClientIP: s.clientIP, Details: d.json()}
}

// errStartNotWritten 開始紀錄沒有確認寫入；呼叫端不得送出內容。
var errStartNotWritten = errors.New("start record not confirmed")

// Recorder 下載的開始與結果紀錄。同步寫入；結果寫不進去時留在記憶體重試，直到成功或服務結束。
type Recorder struct {
	store KeyedStore
	// onFailure 寫入失敗的通報；nil 時只記日誌
	onFailure func(error)

	attempt time.Duration // 單次寫入或查詢的期限
	retry   time.Duration // 重試的間隔

	mu sync.Mutex
	// open 已嘗試寫入開始、而結果還沒有確認寫入的傳輸；對帳時略過
	open map[string]bool
	// pending 還沒寫成的結果，依結果的鍵
	pending map[string]*pendingResult
}

type pendingResult struct {
	mu   sync.Mutex // 請求收尾與重試迴圈可能同時處理同一筆
	done bool

	startKey string
	ev       Event
	// startUnknown 開始紀錄有沒有寫進去還不確定：確認寫入才補結果，確認沒有就不留紀錄
	startUnknown bool
	// absent 連續查到「沒有開始紀錄」的次數；逾時的寫入可能稍後才生效，所以要查兩次
	absent int
}

const absentConfirmations = 2

func newRecorder(store KeyedStore, tm Timing, onFailure func(error)) *Recorder {
	return &Recorder{store: store, onFailure: onFailure, attempt: tm.RecordAttempt, retry: tm.RecordRetry,
		open: make(map[string]bool), pending: make(map[string]*pendingResult)}
}

// start 寫入開始紀錄，確認寫成才回 nil。ctx 帶整段期限；結果不明時以同一把鍵重寫。
func (r *Recorder) start(ctx context.Context, key string, ev Event) error {
	r.mu.Lock()
	r.open[key] = true
	r.mu.Unlock()
	for {
		if r.put(ctx, ev, key) {
			return nil
		}
		select {
		case <-ctx.Done():
			return errStartNotWritten
		case <-time.After(min(r.retry, 200*time.Millisecond)):
		}
	}
}

// put 寫入一次；寫入回錯而紀錄其實已存在時也算成功。
func (r *Recorder) put(ctx context.Context, ev Event, key string) bool {
	wctx, cancel := context.WithTimeout(ctx, r.attempt)
	err := r.store.Write(wctx, ev, key)
	cancel()
	if err == nil {
		return true
	}
	if ok, herr := r.has(ctx, key); herr == nil && ok {
		return true
	}
	if ctx.Err() == nil {
		log.Printf("[SessionFiles] 稽核紀錄寫入失敗，稍後重試: key=%s err=%v", key, err)
	}
	return false
}

func (r *Recorder) has(ctx context.Context, key string) (bool, error) {
	qctx, cancel := context.WithTimeout(ctx, r.attempt)
	defer cancel()
	return r.store.Has(qctx, key)
}

// result 寫入結果。startUnknown 為 true 時，先確認開始紀錄有沒有寫進去。
// 這次沒寫成就留待重試；回傳時不保證已寫入。
func (r *Recorder) result(ctx context.Context, sessionID uint, transfer int, ev Event, startUnknown bool) {
	key := resultKey(sessionID, transfer)
	p := &pendingResult{startKey: startKey(sessionID, transfer), ev: ev, startUnknown: startUnknown}
	r.mu.Lock()
	r.pending[key] = p
	r.mu.Unlock()
	if !r.settle(ctx, key, p) && !startUnknown {
		r.report(fmt.Errorf("download result not written: %s", key))
	}
}

func (r *Recorder) report(err error) {
	if r.onFailure != nil {
		r.onFailure(err)
	}
}

// settle 嘗試了結一筆；回傳是否已了結。
func (r *Recorder) settle(ctx context.Context, key string, p *pendingResult) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done {
		return true
	}
	if p.startUnknown {
		ok, err := r.has(ctx, p.startKey)
		switch {
		case err != nil:
			return false
		case !ok:
			if p.absent++; p.absent < absentConfirmations {
				return false
			}
			r.forget(key, p)
			return true
		}
		p.startUnknown = false
	}
	if !r.put(ctx, p.ev, key) {
		return false
	}
	r.forget(key, p)
	return true
}

func (r *Recorder) forget(key string, p *pendingResult) {
	p.done = true
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pending, key)
	delete(r.open, p.startKey)
}

// flush 依序重試全部還沒寫成的結果，回傳剩下的筆數。由重試迴圈與關機呼叫。
func (r *Recorder) flush(ctx context.Context) int {
	r.mu.Lock()
	todo := make(map[string]*pendingResult, len(r.pending))
	for k, p := range r.pending {
		todo[k] = p
	}
	r.mu.Unlock()
	left := 0
	for k, p := range todo {
		if ctx.Err() != nil || !r.settle(ctx, k, p) {
			left++
		}
	}
	return left
}

// isOpen 這次傳輸是否由本行程負責寫入結果。
func (r *Recorder) isOpen(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.open[key]
}

// sessionOfKey 從鍵取回會話編號；格式不符時回 0。
func sessionOfKey(key string) (id uint) {
	rest, ok := strings.CutPrefix(key, keyPrefix)
	if !ok {
		return 0
	}
	var transfer int
	if _, err := fmt.Sscanf(rest, "%d:%d", &id, &transfer); err != nil {
		return 0
	}
	return id
}
