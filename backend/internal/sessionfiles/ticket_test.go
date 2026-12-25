package sessionfiles

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// 票證被拒的每一種情形：都沒有內容、沒有開始紀錄，稽核各自寫下正確的原因。
func TestTicketRefusals(t *testing.T) {
	cases := []struct {
		name string
		// alter 改動兌換時帶的資料
		alter  func(r *rig, in *Issued)
		reason TicketDenial
		// ended 票證是真的：這次下載隨之結束
		ended bool
	}{
		{"沒有票證", func(_ *rig, in *Issued) { in.Ticket = "" }, TicketMissing, false},
		{"不存在的票證", func(_ *rig, in *Issued) { in.Ticket = "someone-elses-watch-ticket" }, TicketInvalid, false},
		{"錯的序號", func(_ *rig, in *Issued) { in.Transfer = 99 }, TicketPurpose, true},
		{"沒有 cookie", func(_ *rig, in *Issued) { in.Browser = "" }, TicketBrowser, true},
		{"cookie 不符", func(_ *rig, in *Issued) { in.Browser = in.Ticket }, TicketBrowser, true},
		{"過期", func(r *rig, _ *Issued) {
			r.hub.tickets.now = func() time.Time { return time.Now().Add(never + time.Minute) }
		}, TicketExpired, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 10, nil)
			is := r.request("a.txt")
			sent := *is
			c.alter(r, &sent)
			resp, _, err := r.download(&sent)
			require.NoError(t, err)
			require.Equal(t, http.StatusTeapot, resp.StatusCode, "由呼叫端回應")
			require.Empty(t, resp.Header.Get("Content-Disposition"), "被拒的回應沒有附件標頭")
			require.Equal(t, c.reason, r.lastRefusal().Ticket)
			require.Empty(t, r.store.rowsOf(t), "沒有開始")
			notes := r.notes.rowsOf(t)
			require.Len(t, notes, 1)
			require.Equal(t, string(c.reason), notes[0].Reason)
			require.Equal(t, "denied", notes[0].Status)
			require.EqualValues(t, 1001, notes[0].SessionID)
			require.Zero(t, r.src.opened.Load()-1, "沒有再開檔案")

			s := r.snapshot(is.Transfer)
			if c.ended {
				require.Equal(t, "op5", notes[0].Actor)
				require.Equal(t, StateEnded, s.State)
				require.Equal(t, ReasonTicketExpired, s.Reason)
				return
			}
			require.Empty(t, notes[0].Actor, "不知道是誰就不寫")
			require.Equal(t, StateWaiting, s.State, "拿錯的票證影響不到別人的下載")
			resp, body, err := r.download(is)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Len(t, body, 10)
		})
	}

	t.Run("用過的不能再用", func(t *testing.T) {
		r := newRig(t, 10, nil)
		is := r.request("a.txt")
		_, body, err := r.download(is)
		require.NoError(t, err)
		require.Len(t, body, 10)
		resp, _, _ := r.download(is)
		require.Equal(t, http.StatusTeapot, resp.StatusCode)
		require.Equal(t, TicketInvalid, r.lastRefusal().Ticket)
		require.Len(t, r.store.rowsOf(t), 2, "重複兌換不多出紀錄")
	})
	t.Run("別條連線的票證", func(t *testing.T) {
		r := newRig(t, 10, nil)
		is := r.request("a.txt")
		g, why := r.hub.tickets.redeem(is.Ticket, is.Browser, 1002, is.Transfer)
		require.Equal(t, TicketPurpose, why)
		require.Same(t, r.live, g.live)
		_, why = r.hub.tickets.redeem(is.Ticket, is.Browser, 1001, is.Transfer)
		require.Equal(t, TicketInvalid, why, "不論結果，兌換一次即失效")
	})
}

// 同時兌換兩次只有一次得到內容。
func TestTicketRedeemedTwiceAtOnce(t *testing.T) {
	r := newRig(t, 10, nil)
	is := r.request("a.txt")
	codes := make(chan int, 2)
	for range 2 {
		go func() {
			resp, err := r.fetch(context.Background(), is)
			if err != nil {
				codes <- 0
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			codes <- resp.StatusCode
		}()
	}
	got := []int{<-codes, <-codes}
	require.ElementsMatch(t, []int{http.StatusOK, http.StatusTeapot}, got)
	waitFor(t, "返回", r.served)
	waitFor(t, "返回", r.served)
	r.onePair()
}

// 簽票到兌換之間的取消、連線結束、到期與停止服務：一律沒有內容、沒有開始，
// 而每一次兌換被拒都留一筆，包括下載已結束、票證還沒移除的那一刻。
func TestTicketDiesWithTheDownload(t *testing.T) {
	cases := []struct {
		name  string
		end   func(*rig, *Download)
		ended Reason
		why   TicketDenial
		// actor 票證還查得到時知道是誰
		actor string
	}{
		{"取消", func(r *rig, d *Download) { r.live.Cancel(context.Background(), d.Snapshot().Transfer) },
			ReasonCancelled, TicketInvalid, ""},
		{"連線結束", func(r *rig, _ *Download) { r.live.Close() }, ReasonConnectionClosed, TicketInvalid, ""},
		{"取消而票證還沒移除", func(_ *rig, d *Download) { d.end(ReasonCancelled) }, ReasonCancelled, TicketInvalid, "op5"},
		{"連線結束而票證還沒移除", func(r *rig, _ *Download) { r.live.table.close() }, ReasonConnectionClosed, TicketInvalid, "op5"},
		{"到期而票證還沒移除", func(r *rig, d *Download) { require.True(r.t, d.expire()) }, ReasonTicketExpired, TicketExpired, "op5"},
		{"停止服務而連線還沒關閉", func(r *rig, _ *Download) {
			r.hub.mu.Lock()
			defer r.hub.mu.Unlock()
			r.hub.stopping = true
		}, ReasonConnectionClosed, TicketInvalid, "op5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 10, nil)
			is := r.request("a.txt")
			c.end(r, r.live.table.find(is.Transfer))
			require.Empty(t, r.notes.rowsOf(t), "沒有人來兌換就沒有紀錄")
			resp, _, err := r.download(is)
			require.NoError(t, err)
			require.Equal(t, http.StatusTeapot, resp.StatusCode)
			require.Equal(t, c.ended, r.snapshot(is.Transfer).Reason)
			require.Equal(t, c.why, r.lastRefusal().Ticket)
			require.Empty(t, r.store.rowsOf(t), "沒有開始")
			notes := r.notes.rowsOf(t)
			require.Len(t, notes, 1)
			require.Equal(t, "denied", notes[0].Status)
			require.Equal(t, string(c.why), notes[0].Reason)
			require.Equal(t, c.actor, notes[0].Actor)
			require.EqualValues(t, 1001, notes[0].SessionID)
		})
	}
}

func TestTicketLimitsLeaveNoDownload(t *testing.T) {
	r := newRig(t, 10, nil)
	for i := range ticketsPerUser {
		l := r.register(uint(2000+i), 5, newFakeSource(1))
		_, err := l.Request(context.Background(), "a")
		require.NoError(t, err)
	}
	_, err := r.live.Request(context.Background(), "a.txt")
	require.ErrorIs(t, err, ErrTicketLimit)
	require.Empty(t, r.live.Downloads(), "發不出票證時不佔用序號")

	other := r.register(3000, 6, newFakeSource(1))
	_, err = other.Request(context.Background(), "a")
	require.NoError(t, err, "上限依使用者計算")
}
