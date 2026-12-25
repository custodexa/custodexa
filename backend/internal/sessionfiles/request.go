package sessionfiles

import (
	"context"
	"time"

	"github.com/custodexa/backend/internal/model"
)

// bound 把請求的 context 加上時限，並在連線結束時一併取消。
func (l *Live) bound(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	stop := context.AfterFunc(l.ctx, cancel)
	return ctx, func() { stop(); cancel() }
}

// closedOr 連線已結束時一律回 KindClosed，不讓呼叫端看到因中止而起的讀取錯誤。
func (l *Live) closedOr(err error) error {
	if err != nil && l.ctx.Err() != nil {
		return fail(KindClosed, "session ended")
	}
	return err
}

// List 列出一個資料夾，成功時留一筆紀錄。
func (l *Live) List(ctx context.Context, clientIP, rel string) (*Listing, error) {
	if err := CheckPath(rel); err != nil {
		return nil, err
	}
	if l.cfg.Source == nil {
		return nil, fail(KindUnavailable, "no source")
	}
	l.cfg.Touch()
	ctx, cancel := l.bound(ctx, l.hub.timing.ReadLimit)
	defer cancel()
	out, err := l.cfg.Source.List(ctx, rel)
	if err != nil {
		return nil, l.closedOr(err)
	}
	l.hub.note(subject{live: l, clientIP: clientIP, path: rel}.event(model.ActionFileList, model.StatusSuccess, Details{}))
	return out, nil
}

// Issued 一次要求下載的結果。
type Issued struct {
	Snapshot
	// Ticket 放進表單本文；Browser 放進 cookie。兩者的值都不得寫進日誌
	Ticket  string
	Browser string
	TTL     time.Duration
}

// Request 檢查檔案並簽發票證。同一次連線同時只有一個下載；檢查沒有通過時不配發序號。
func (l *Live) Request(ctx context.Context, rel string) (*Issued, error) {
	if rel == "" {
		return nil, fail(KindInvalidPath, "empty")
	}
	if err := CheckPath(rel); err != nil {
		return nil, err
	}
	if l.cfg.Source == nil {
		return nil, fail(KindUnavailable, "no source")
	}
	slot, err := l.table.reserve()
	if err != nil {
		return nil, err
	}
	defer slot.release()
	l.cfg.Touch()
	ctx, cancel := l.bound(ctx, l.hub.timing.ReadLimit)
	defer cancel()
	base, err := l.settledStamp(ctx, rel)
	if err != nil {
		return nil, l.closedOr(err)
	}
	// 請求已經被放棄時不簽票：沒有人會來兌換
	if err := ctx.Err(); err != nil {
		return nil, l.closedOr(err)
	}
	d, ticket, browser, err := l.hub.tickets.issue(l, base, func() (*Download, error) { return slot.add(rel, base.Size) })
	if err != nil {
		return nil, err
	}
	ttl := l.hub.timing.TicketTTL
	d.expireAfter(ttl)
	return &Issued{Snapshot: d.Snapshot(), Ticket: ticket, Browser: browser, TTL: ttl}, nil
}

// settledStamp 隔一段時間查兩次，狀態相同（或來源允許的只有變大）才回傳。
func (l *Live) settledStamp(ctx context.Context, rel string) (Stamp, error) {
	src := l.cfg.Source
	f, err := src.Open(ctx, rel)
	if err != nil {
		return Stamp{}, err
	}
	defer f.Close()
	first := f.Stamp()
	if first.Writing {
		return Stamp{}, fail(KindBusy, "open for writing")
	}
	select {
	case <-ctx.Done():
		return Stamp{}, ctx.Err()
	case <-time.After(src.CheckGap()):
	}
	second, err := src.Recheck(ctx, rel, f)
	if err != nil {
		if KindOf(err) == KindNotFound {
			return Stamp{}, fail(KindChanged, "gone")
		}
		return Stamp{}, err
	}
	switch src.Compare(first, second) {
	case Busy:
		return Stamp{}, fail(KindBusy, "open for writing")
	case Changed:
		if first.Inode != second.Inode || first.Device != second.Device {
			return Stamp{}, fail(KindChanged, "replaced")
		}
		return Stamp{}, fail(KindBusy, "still changing")
	}
	return second, nil
}

// Downloads 這次連線的全部下載，依序號由小到大。
func (l *Live) Downloads() []Snapshot { return l.table.list() }

// Via 檔案來源；沒有可讀的檔案而且不是 RDP 時為空字串。
func (l *Live) Via() string { return l.cfg.via() }

// FileAccount VNC 檔案傳輸帳號的名稱；其他情形為空字串。
func (l *Live) FileAccount() string { return l.cfg.FileAccount }

// Cancel 取消一次下載並等送出端停下（有上限），回傳最後的狀態。
// 已經結束的不改變結果；沒有這次傳輸時回 false。
func (l *Live) Cancel(ctx context.Context, transfer int) (Snapshot, bool) {
	d := l.table.find(transfer)
	if d == nil {
		return Snapshot{}, false
	}
	d.end(ReasonCancelled)
	l.hub.tickets.drop(func(g *grant) bool { return g.download == d })
	select {
	case <-d.settled:
	case <-ctx.Done():
	case <-time.After(l.hub.timing.CancelSettle):
	}
	return d.Snapshot(), true
}
