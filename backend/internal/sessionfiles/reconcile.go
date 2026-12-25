package sessionfiles

import (
	"context"
	"encoding/json"
	"log"

	"github.com/custodexa/backend/internal/model"
)

// OpenStart 只有開始、查無結果的一次下載。
type OpenStart struct {
	Key   string
	Event Event
}

// Reconciler 把確定已結束而沒有結果的下載補記為「結果不確定」。
//
// 只在 Exclusive 成立時執行：別的實例正在傳的檔案，從資料庫看起來一樣是只有開始、沒有結果。
// 條件不成立時停止，恢復後從頭再查一次。
type Reconciler struct {
	// Exclusive 只有本實例連著這個資料庫時才為 true；否則附上原因
	Exclusive func(ctx context.Context) (bool, string)
	// Open 列出只有開始、沒有結果的下載
	Open func(ctx context.Context, prefix, startSuffix, resultSuffix string) ([]OpenStart, error)
	// SessionEnded 會話是否確定已經結束
	SessionEnded func(ctx context.Context, sessionID uint) (bool, error)

	recorder *Recorder
	// done 條件成立以來已經全部處理完；失去條件時重設
	done    bool
	blocked string
}

func (c *Reconciler) tick(ctx context.Context) {
	ok, reason := c.Exclusive(ctx)
	if !ok {
		c.done = false
		if reason != c.blocked {
			c.blocked = reason
			log.Printf("[SessionFiles] 暫不補記未結束的下載，條件恢復後再查: reason=%s", reason)
		}
		return
	}
	c.blocked = ""
	if c.done {
		return
	}
	open, err := c.Open(ctx, keyPrefix, keySuffixStart, keySuffixResult)
	if err != nil {
		log.Printf("[SessionFiles] 查詢未結束的下載失敗，稍後重試: %v", err)
		return
	}
	left := 0
	for _, o := range open {
		if !c.settle(ctx, o) {
			left++
		}
	}
	c.done = left == 0
}

// settle 補記一筆；回傳是否已處理完。
func (c *Reconciler) settle(ctx context.Context, o OpenStart) bool {
	id := sessionOfKey(o.Key)
	if id == 0 {
		log.Printf("[SessionFiles] 略過鍵格式不符的紀錄: key=%s", o.Key)
		return true
	}
	// 本行程自己開始的下載由送出端寫結果
	if c.recorder.isOpen(o.Key) {
		return false
	}
	if ended, err := c.SessionEnded(ctx, id); err != nil || !ended {
		return false
	}
	var d Details
	if err := json.Unmarshal([]byte(o.Event.Details), &d); err != nil {
		log.Printf("[SessionFiles] 開始紀錄的細節無法解讀，仍補記結果: key=%s", o.Key)
	}
	d.Phase, d.Size, d.Reason = PhaseUnknown, nil, string(ReasonInterrupted)
	if d.SessionID == 0 {
		d.SessionID = id
	}
	ev := o.Event
	ev.Status, ev.Details = model.StatusUnknown, d.json()
	key := o.Key[:len(o.Key)-len(keySuffixStart)] + keySuffixResult
	return c.recorder.put(ctx, ev, key)
}
