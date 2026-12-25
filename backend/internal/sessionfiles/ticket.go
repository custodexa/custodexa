package sessionfiles

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// 未兌換票證的數量上限：單一使用者與全部。
const (
	ticketsPerUser = 32
	ticketsTotal   = 4096
)

// ErrTicketLimit 未兌換的票證已達上限。
var ErrTicketLimit = errors.New("too many outstanding download tickets")

// TicketDenial 兌換被拒的原因。只寫進操作日誌；對外的回應不分辨。
type TicketDenial string

const (
	TicketOK      TicketDenial = ""
	TicketMissing TicketDenial = "ticket_missing"
	// TicketInvalid 不存在、已用過，或已隨取消與連線結束失效
	TicketInvalid TicketDenial = "ticket_invalid"
	TicketExpired TicketDenial = "ticket_expired"
	// TicketPurpose 票證屬於另一個連線或另一次傳輸
	TicketPurpose TicketDenial = "ticket_purpose_mismatch"
	// TicketBrowser 沒有帶簽票時設定的 cookie，或值不符
	TicketBrowser TicketDenial = "ticket_browser_mismatch"
)

// grant 一張票證綁定的內容。
type grant struct {
	live     *Live
	download *Download
	// base 簽票時檢查過的檔案
	base    Stamp
	browser [sha256.Size]byte
	expires time.Time
}

// tickets 一次性票證。只存票證與 cookie 的雜湊；型別與連線票、觀看票不同，不能互換。
type tickets struct {
	mu     sync.Mutex
	ttl    time.Duration
	now    func() time.Time
	grants map[[sha256.Size]byte]*grant
}

func newTickets(ttl time.Duration) *tickets {
	return &tickets{ttl: ttl, now: time.Now, grants: make(map[[sha256.Size]byte]*grant)}
}

// issue 簽發一張票證，回傳票證與要放進 cookie 的值。
// 確定發得出來之後才以 add 配發傳輸序號，所以達上限時不會留下一次用不了的下載。
func (t *tickets) issue(live *Live, base Stamp, add func() (*Download, error)) (d *Download, ticket, browser string, err error) {
	ticket, err = randomToken()
	if err != nil {
		return nil, "", "", err
	}
	browser, err = randomToken()
	if err != nil {
		return nil, "", "", err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now, mine := t.now(), 0
	for k, g := range t.grants {
		// 過期後再留一個時限，兌換時才分得出「過期」與「不存在」
		if now.After(g.expires.Add(t.ttl)) {
			delete(t.grants, k)
			continue
		}
		if g.live.cfg.UserID == live.cfg.UserID && !now.After(g.expires) {
			mine++
		}
	}
	if mine >= ticketsPerUser || len(t.grants) >= ticketsTotal {
		return nil, "", "", ErrTicketLimit
	}
	if d, err = add(); err != nil {
		return nil, "", "", err
	}
	t.grants[sha256.Sum256([]byte(ticket))] = &grant{live: live, download: d, base: base,
		browser: sha256.Sum256([]byte(browser)), expires: now.Add(t.ttl)}
	return d, ticket, browser, nil
}

// redeem 兌換即失效，不論結果。grant 非 nil 代表票證是真的，只是這次不能用時一併回傳原因。
func (t *tickets) redeem(ticket, browser string, sessionID uint, transfer int) (*grant, TicketDenial) {
	if ticket == "" {
		return nil, TicketMissing
	}
	key := sha256.Sum256([]byte(ticket))
	t.mu.Lock()
	g, ok := t.grants[key]
	delete(t.grants, key)
	now := t.now()
	t.mu.Unlock()
	if !ok {
		return nil, TicketInvalid
	}
	got := sha256.Sum256([]byte(browser))
	switch {
	case g.live.cfg.SessionID != sessionID || g.download.Snapshot().Transfer != transfer:
		return g, TicketPurpose
	case now.After(g.expires):
		return g, TicketExpired
	case browser == "" || subtle.ConstantTimeCompare(got[:], g.browser[:]) != 1:
		return g, TicketBrowser
	}
	return g, TicketOK
}

// drop 移除一次下載的票證（取消、連線結束）。
func (t *tickets) drop(match func(*grant) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, g := range t.grants {
		if match(g) {
			delete(t.grants, k)
		}
	}
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
