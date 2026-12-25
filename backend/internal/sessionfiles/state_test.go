package sessionfiles

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newDownload(t *testing.T, size int64) (*table, *Download) {
	t.Helper()
	var n int
	tb := newTable(func() int { n++; return n })
	slot, err := tb.reserve()
	require.NoError(t, err)
	d, err := slot.add("a.txt", size)
	require.NoError(t, err)
	return tb, d
}

// 狀態轉移：每一種結束的方式與「放行」的兩種先後，都只有一個成立。
func TestDownloadTransitions(t *testing.T) {
	ends := map[Reason]func(*table, *Download) bool{
		ReasonCancelled:        func(_ *table, d *Download) bool { return d.end(ReasonCancelled) },
		ReasonGlobalPolicy:     func(_ *table, d *Download) bool { return d.end(ReasonGlobalPolicy) },
		ReasonConnectionClosed: func(tb *table, d *Download) bool { tb.close(); return d.Snapshot().Reason == ReasonConnectionClosed },
	}
	for reason, end := range ends {
		t.Run(string(reason)+"/先結束再放行", func(t *testing.T) {
			tb, d := newDownload(t, 3)
			require.True(t, d.redeem())
			require.True(t, end(tb, d))
			require.False(t, d.release(), "已結束的不得放行")
			require.False(t, d.complete())
			s := d.Snapshot()
			require.Equal(t, StateEnded, s.State)
			require.False(t, s.Released)
			require.False(t, s.Completed)
			require.Equal(t, reason, s.Reason)
			require.Error(t, d.ctx.Err(), "結束時要中止讀檔與等待")
		})
		t.Run(string(reason)+"/先放行再結束", func(t *testing.T) {
			tb, d := newDownload(t, 3)
			require.True(t, d.redeem())
			require.True(t, d.release())
			require.True(t, end(tb, d))
			require.False(t, d.complete(), "已中止的不得再記為完成")
			s := d.Snapshot()
			require.True(t, s.Released)
			require.False(t, s.Completed)
			require.Equal(t, reason, s.Reason)
		})
		t.Run(string(reason)+"/先完成再結束", func(t *testing.T) {
			tb, d := newDownload(t, 3)
			require.True(t, d.redeem())
			require.True(t, d.release())
			d.addSent(3)
			require.True(t, d.complete())
			end(tb, d)
			s := d.Snapshot()
			require.True(t, s.Completed)
			require.Empty(t, s.Reason, "完成之後的取消與結束不改變結果")
		})
	}
	t.Run("到期與兌換", func(t *testing.T) {
		_, d := newDownload(t, 3)
		require.True(t, d.expire())
		require.False(t, d.redeem())
		require.Equal(t, ReasonTicketExpired, d.Snapshot().Reason)

		_, d = newDownload(t, 3)
		require.True(t, d.redeem())
		require.False(t, d.expire(), "已兌換的不因票證到期而結束")
		require.Equal(t, StatePreparing, d.Snapshot().State)
	})
	t.Run("沒有兌換或還沒放行不能送出", func(t *testing.T) {
		_, d := newDownload(t, 3)
		require.False(t, d.release())
		require.False(t, d.sending())
		require.True(t, d.redeem())
		require.False(t, d.redeem(), "只能兌換一次")
		require.False(t, d.sending())
	})
	t.Run("送出的量不足不是完成", func(t *testing.T) {
		_, d := newDownload(t, 3)
		require.True(t, d.redeem())
		require.True(t, d.release())
		d.addSent(2)
		require.False(t, d.complete())
	})
	t.Run("時限到了自行結束", func(t *testing.T) {
		_, d := newDownload(t, 3)
		d.expireAfter(time.Millisecond)
		waitFor(t, "結束", d.settled)
		require.Equal(t, ReasonTicketExpired, d.Snapshot().Reason)
	})
}

// 每一輪讓兌換、取消、到期、連線結束與放行同時發生：不論先後，兌換至多一次、結束恰一次。
func TestDownloadRaces(t *testing.T) {
	for range 300 {
		tb, d := newDownload(t, 0)
		var redeemed, ended atomic.Int64
		var wg sync.WaitGroup
		start := make(chan struct{})
		run := func(fn func()) {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; fn() }()
		}
		for range 2 {
			run(func() {
				if d.redeem() {
					redeemed.Add(1)
					if d.release() && d.complete() {
						ended.Add(1)
					}
				}
			})
		}
		run(func() {
			if d.end(ReasonCancelled) {
				ended.Add(1)
			}
		})
		run(func() {
			if d.expire() {
				ended.Add(1)
			}
		})
		run(func() {
			before := d.end(ReasonConnectionClosed)
			if before {
				ended.Add(1)
			}
			tb.close()
		})
		close(start)
		wg.Wait()
		require.LessOrEqual(t, redeemed.Load(), int64(1))
		require.EqualValues(t, 1, ended.Load(), "恰好結束一次")
		s := d.Snapshot()
		require.Equal(t, StateEnded, s.State)
		require.Equal(t, s.Completed, s.Reason == "")
		require.Len(t, tb.list(), 1)
	}
}

func TestOneActiveDownloadAndHistory(t *testing.T) {
	var n int
	tb := newTable(func() int { n++; return n })
	slot, err := tb.reserve()
	require.NoError(t, err)
	_, err = tb.reserve()
	require.ErrorIs(t, err, ErrActive, "檢查檔案期間也只能有一個")
	first, err := slot.add("same.txt", 1)
	require.NoError(t, err)
	slot.release() // 已用掉的位置，釋放沒有作用
	_, err = tb.reserve()
	require.ErrorIs(t, err, ErrActive)
	require.True(t, first.end(ReasonCancelled))

	// 晚到的釋放不會放掉後來的要求
	again, err := tb.reserve()
	require.NoError(t, err)
	slot.release()
	_, err = tb.reserve()
	require.ErrorIs(t, err, ErrActive)
	second, err := again.add("same.txt", 1)
	require.NoError(t, err)
	require.Equal(t, 2, second.Snapshot().Transfer, "重試是新的序號")
	require.True(t, second.end(ReasonCancelled))

	for range keepEnded + 5 {
		slot, err := tb.reserve()
		require.NoError(t, err)
		d, err := slot.add("x", 1)
		require.NoError(t, err)
		require.True(t, d.end(ReasonCancelled))
	}
	all := tb.list()
	require.Len(t, all, keepEnded)
	require.Equal(t, keepEnded+7, all[len(all)-1].Transfer)
	require.Equal(t, 8, all[0].Transfer, "保留最近的")
	require.Nil(t, tb.find(7))

	slot, err = tb.reserve()
	require.NoError(t, err)
	tb.close()
	_, err = slot.add("late", 1)
	require.ErrorIs(t, err, ErrSessionClosed, "檢查期間連線已結束的不簽票")
	_, err = tb.reserve()
	require.ErrorIs(t, err, ErrSessionClosed)
}
