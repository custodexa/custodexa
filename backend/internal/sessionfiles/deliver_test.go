package sessionfiles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestDeliverWholeFile(t *testing.T) {
	const size = 2*chunkSize + 123
	r := newRig(t, size, nil)
	r.src.real = "/srv/real.txt"
	is := r.request("報表/a \"1\"\n.txt")
	resp, body, err := r.download(is)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, contentOf(size), body)
	require.EqualValues(t, size, resp.ContentLength)
	require.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.Equal(t, "no", resp.Header.Get("X-Accel-Buffering"))
	require.Equal(t, `attachment; filename="a _1__.txt"; filename*=UTF-8''a%20%221%22_.txt`, resp.Header.Get("Content-Disposition"))

	s := r.snapshot(is.Transfer)
	require.True(t, s.Completed)
	require.EqualValues(t, size, s.Sent)
	got := r.onePair()
	require.Equal(t, PhaseCompleted, got.Phase)
	require.Equal(t, "success", got.Status)
	require.EqualValues(t, size, *got.Size)
	require.Equal(t, sum(body), got.SHA256)
	require.Equal(t, "/srv/real.txt", got.RealPath)
	require.Equal(t, "download:1", got.Stream)
	require.Equal(t, "desk", got.AssetName)
	require.Equal(t, "/報表/a \"1\"\n.txt", got.Path)
	require.Equal(t, r.src.opened.Load(), r.src.closed.Load(), "開過的都要關")
}

func TestDeliverEmptyFile(t *testing.T) {
	t.Run("完成", func(t *testing.T) {
		r := newRig(t, 0, nil)
		is := r.request("empty")
		var before int
		r.src.onInspect = func(context.Context) error { before = len(r.store.rowsOf(t)); return nil }
		resp, body, err := r.download(is)
		require.NoError(t, err)
		require.Empty(t, body)
		require.Equal(t, "0", resp.Header.Get("Content-Length"))
		require.Equal(t, 1, before, "先寫開始紀錄")
		got := r.onePair()
		require.Equal(t, PhaseCompleted, got.Phase)
		require.EqualValues(t, 0, *got.Size)
		require.Equal(t, sum(nil), got.SHA256)
	})
	t.Run("送出標頭之前有變動", func(t *testing.T) {
		r := newRig(t, 0, nil)
		is := r.request("empty")
		r.src.onInspect = func(context.Context) error { r.src.set(func(s *Stamp) { s.Size = 4 }); return nil }
		resp, _, err := r.download(is)
		require.NoError(t, err)
		require.Equal(t, http.StatusTeapot, resp.StatusCode, "標頭還沒送出，能回應錯誤")
		require.Equal(t, KindChanged, KindOf(r.lastRefusal().Err))
		got := r.onePair()
		require.Equal(t, PhaseIncomplete, got.Phase)
		require.Equal(t, string(ReasonSourceChanged), got.Reason)
	})
}

// 寫出的時限不留在連線上：同一條連線接著的下載不受前一次影響。
func TestWriteLimitDoesNotOutliveTheDownload(t *testing.T) {
	for _, size := range []int64{0, 10} {
		r := newRig(t, size, func(tm *Timing) { tm.WriteStall = 80 * time.Millisecond })
		for range 2 {
			_, body, err := r.download(r.request("a"))
			require.NoError(t, err, "size=%d", size)
			require.Len(t, body, int(size))
			time.Sleep(120 * time.Millisecond)
		}
	}
}

// 觀察期間：客戶端已收到標頭而沒有內容；這時切斷不留任何紀錄。
func TestObservationWindow(t *testing.T) {
	r := newRig(t, 10, func(tm *Timing) { tm.Observe = never })
	is := r.request("a.txt")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resp, err := r.fetch(ctx, is)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.EqualValues(t, 10, resp.ContentLength, "標頭先到")
	require.Equal(t, StatePreparing, r.snapshot(is.Transfer).State)
	require.Zero(t, r.snapshot(is.Transfer).Sent)
	cancel()
	waitFor(t, "請求返回", r.served)
	s := r.snapshot(is.Transfer)
	require.Equal(t, ReasonClientAborted, s.Reason)
	require.False(t, s.Released)
	require.Empty(t, r.store.rowsOf(t))
	require.Empty(t, r.notes.rowsOf(t))
}

// 兌換之後、寫開始紀錄之前取消：沒有內容離開，不記為下載，也不記為被拒。
func TestCancelBetweenRedeemAndRecord(t *testing.T) {
	t.Run("核對政策與檔案時", func(t *testing.T) {
		r := newRig(t, 10, nil)
		is := r.request("a.txt")
		r.gate = func(int) *Denial {
			r.live.table.find(is.Transfer).end(ReasonCancelled)
			return nil
		}
		resp, _, err := r.download(is)
		require.NoError(t, err)
		require.Equal(t, http.StatusTeapot, resp.StatusCode)
		require.Empty(t, resp.Header.Get("Content-Disposition"), "錯誤回應不帶附件標頭與檔案的長度")
		require.True(t, r.lastRefusal().Ended)
		require.Equal(t, ReasonCancelled, r.snapshot(is.Transfer).Reason)
		require.Empty(t, r.store.rowsOf(t))
		require.Empty(t, r.notes.rowsOf(t))
	})
	t.Run("觀察期間", func(t *testing.T) {
		r := newRig(t, 10, func(tm *Timing) { tm.Observe = never })
		is := r.request("a.txt")
		resp, err := r.fetch(context.Background(), is)
		require.NoError(t, err)
		defer resp.Body.Close()
		s, ok := r.live.Cancel(context.Background(), is.Transfer)
		require.True(t, ok)
		require.Equal(t, ReasonCancelled, s.Reason)
		body, err := io.ReadAll(resp.Body)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.Empty(t, body)
		waitFor(t, "請求返回", r.served)
		require.Empty(t, r.store.rowsOf(t))
		require.Empty(t, r.notes.rowsOf(t))
	})
}

// 放行之後的中止：每一種原因在首塊之前、中途與最後一塊之前各一次。
// 客戶端一律得到讀取錯誤，紀錄恰一筆未完成，大小是已送出的量。
func TestAbortsAfterRelease(t *testing.T) {
	const size = 3 * chunkSize
	at := []struct {
		name string
		off  int64
	}{{"首塊之前", 0}, {"中途", chunkSize}, {"最後一塊之前", 2 * chunkSize}}
	causes := []struct {
		reason Reason
		do     func(r *rig, transfer int) error
	}{
		{ReasonCancelled, func(r *rig, n int) error { r.live.table.find(n).end(ReasonCancelled); return nil }},
		{ReasonConnectionClosed, func(r *rig, _ int) error { r.live.Close(); return nil }},
		{ReasonReadError, func(*rig, int) error { return fail(KindRead, "broken") }},
		{ReasonStalled, func(*rig, int) error { return fail(KindTimeout, "no answer") }},
		{ReasonSourceChanged, func(*rig, int) error { return io.ErrUnexpectedEOF }},
	}
	for _, p := range at {
		for _, c := range causes {
			t.Run(p.name+"/"+string(c.reason), func(t *testing.T) {
				r := newRig(t, size, nil)
				is := r.request("a.txt")
				r.src.onRead = func(_ context.Context, off int64) error {
					if off == p.off {
						return c.do(r, is.Transfer)
					}
					return nil
				}
				resp, body, err := r.download(is)
				require.Equal(t, http.StatusOK, resp.StatusCode, "標頭已送出")
				require.ErrorIs(t, err, io.ErrUnexpectedEOF, "不得看成完整的檔案")
				require.Len(t, body, int(p.off))
				s := r.snapshot(is.Transfer)
				require.False(t, s.Completed)
				require.True(t, s.Released)
				require.Equal(t, c.reason, s.Reason)
				got := r.onePair()
				require.Equal(t, PhaseIncomplete, got.Phase)
				require.Equal(t, "failure", got.Status)
				require.Equal(t, string(c.reason), got.Reason)
				require.EqualValues(t, p.off, *got.Size)
				require.EqualValues(t, size, *got.FileSize)
				require.Empty(t, got.SHA256, "沒有完成就沒有摘要")
			})
		}
	}
}

// 讀取停住由時限中止，不會一直等下去。
func TestReadStall(t *testing.T) {
	r := newRig(t, 10, func(tm *Timing) { tm.ReadStall = 5 * time.Millisecond })
	is := r.request("a.txt")
	r.src.onRead = func(ctx context.Context, _ int64) error { <-ctx.Done(); return ctx.Err() }
	_, body, err := r.download(is)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Empty(t, body)
	require.Equal(t, string(ReasonStalled), r.onePair().Reason)
}

// 內容送出期間客戶端離開。
func TestClientLeavesWhileSending(t *testing.T) {
	r := newRig(t, 3*chunkSize, nil)
	is := r.request("a.txt")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.src.onRead = func(rctx context.Context, off int64) error {
		if off == chunkSize {
			cancel()
			<-rctx.Done()
			return rctx.Err()
		}
		return nil
	}
	resp, err := r.fetch(ctx, is)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	require.Error(t, err)
	waitFor(t, "請求返回", r.served)
	got := r.onePair()
	require.Equal(t, string(ReasonClientAborted), got.Reason)
	require.EqualValues(t, chunkSize, *got.Size)
}

// 請求已經因客戶端離開而取消，結果仍在第一次就寫進去：寫入用的 ctx 不能跟著請求取消。
// 背景重試設成不會發生，否則會補寫而看不出差別。
func TestResultIsWrittenAfterClientLeaves(t *testing.T) {
	r := newRig(t, 3*chunkSize, func(tm *Timing) { tm.RecordRetry = never })
	is := r.request("a.txt")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.src.onRead = func(rctx context.Context, off int64) error {
		if off == chunkSize {
			cancel()
			<-rctx.Done() // 讀取的 ctx 出自請求，等到它取消才往下
			return rctx.Err()
		}
		return nil
	}
	r.store.failing(func(ctx context.Context, _ string) (bool, error) { return ctx.Err() == nil, ctx.Err() }, nil)
	resp, err := r.fetch(ctx, is)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	waitFor(t, "請求返回", r.served)
	require.Equal(t, string(ReasonClientAborted), r.onePair().Reason)
	require.Zero(t, r.reports.Load(), "沒有寫入失敗")
}

// 開始停止服務之後，新登記的連線直接是結束的狀態：找不到，也不能要求下載；不再接受兌換。
func TestNothingStartsAfterInterrupt(t *testing.T) {
	r := newRig(t, 10, nil)
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()
	require.NoError(t, r.hub.Interrupt(ctx))
	late := r.register(1002, 5, newFakeSource(10))
	_, found := r.hub.Find(1002, 5)
	require.False(t, found)
	_, err := late.Request(context.Background(), "a.txt")
	require.ErrorIs(t, err, ErrSessionClosed)
	require.False(t, r.hub.beginServe())
}

// 登記之後、放行之前離開：未完成，大小 0。
func TestClientLeavesBetweenRecordAndRelease(t *testing.T) {
	r := newRig(t, 10, nil)
	is := r.request("a.txt")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gone := make(chan struct{})
	r.gate = func(n int) *Denial {
		if n == 2 { // 放行前的那一次
			cancel()
			<-gone
		}
		return nil
	}
	r.hub.recorder.onFailure = nil
	d := r.live.table.find(is.Transfer)
	resp, err := r.fetch(ctx, is)
	require.NoError(t, err)
	defer resp.Body.Close()
	eventually(t, "寫入開始紀錄", func() bool { return len(r.store.rowsOf(t)) == 1 })
	<-ctx.Done()
	time.AfterFunc(50*time.Millisecond, func() { close(gone) }) // 讓伺服器得知連線已關閉
	waitFor(t, "請求返回", r.served)
	s := d.Snapshot()
	require.False(t, s.Released)
	got := r.onePair()
	require.Equal(t, PhaseIncomplete, got.Phase)
	require.Equal(t, string(ReasonClientAborted), got.Reason)
	require.Zero(t, *got.Size)
}

// 收緊與放行的兩種先後，加上帳號與來源的拒絕：兌換時被拒的沒有開始，放行前被拒的有開始與拒絕。
func TestGateDenials(t *testing.T) {
	for _, den := range []*Denial{
		{Reason: ReasonGlobalPolicy}, {Reason: ReasonUserInactive}, {Reason: ReasonAccountLocked},
		{Reason: ReasonSourceNotAllowed, Cause: "outside"},
	} {
		t.Run(string(den.Reason)+"/兌換時", func(t *testing.T) {
			r := newRig(t, 10, nil)
			is := r.request("a.txt")
			r.gate = func(int) *Denial { return den }
			resp, _, err := r.download(is)
			require.NoError(t, err)
			require.Equal(t, http.StatusTeapot, resp.StatusCode)
			require.Empty(t, resp.Header.Get("Content-Disposition"))
			require.Same(t, den, r.lastRefusal().Denial)
			require.Empty(t, r.store.rowsOf(t))
			notes := r.notes.rowsOf(t)
			require.Len(t, notes, 1)
			require.Equal(t, string(den.Reason), notes[0].Reason)
			require.Equal(t, den.Cause, notes[0].Cause)
			require.Empty(t, notes[0].Phase, "沒有開始，不帶階段")
			require.Equal(t, den.Reason, r.snapshot(is.Transfer).Reason)
		})
		t.Run(string(den.Reason)+"/放行前", func(t *testing.T) {
			r := newRig(t, 10, nil)
			is := r.request("a.txt")
			r.gate = func(n int) *Denial {
				if n == 1 {
					return nil
				}
				return den
			}
			_, body, err := r.download(is)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			require.Empty(t, body, "放行前收緊的內容為 0 位元組")
			require.Empty(t, r.notes.rowsOf(t))
			got := r.onePair()
			require.Equal(t, PhaseDenied, got.Phase)
			require.Equal(t, "denied", got.Status)
			require.Equal(t, string(den.Reason), got.Reason)
			require.Zero(t, *got.Size)
			require.False(t, r.snapshot(is.Transfer).Released)
		})
	}
	t.Run("放行之後才收緊的不受影響", func(t *testing.T) {
		r := newRig(t, 10, nil)
		is := r.request("a.txt")
		r.src.onRead = func(context.Context, int64) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.gate = func(int) *Denial { return &Denial{Reason: ReasonGlobalPolicy} }
			return nil
		}
		_, body, err := r.download(is)
		require.NoError(t, err)
		require.Len(t, body, 10)
		require.Equal(t, PhaseCompleted, r.onePair().Phase)
	})
	t.Run("判斷不出來的不算被拒", func(t *testing.T) {
		r := newRig(t, 10, nil)
		is := r.request("a.txt")
		r.gate = func(int) *Denial { return &Denial{Reason: ReasonServerError} }
		_, _, _ = r.download(is)
		require.Empty(t, r.notes.rowsOf(t))
		require.Empty(t, r.store.rowsOf(t))
	})
}

// 最後核對期間的取消與連線結束：核對雖然通過，仍不送出。
func TestEndDuringFinalCheck(t *testing.T) {
	for reason, end := range map[Reason]func(*rig, int){
		ReasonCancelled:        func(r *rig, n int) { r.live.table.find(n).end(ReasonCancelled) },
		ReasonConnectionClosed: func(r *rig, _ int) { r.live.Close() },
	} {
		t.Run(string(reason), func(t *testing.T) {
			r := newRig(t, 10, nil)
			is := r.request("a.txt")
			r.gate = func(n int) *Denial {
				if n == 2 {
					end(r, is.Transfer)
				}
				return nil
			}
			_, body, err := r.download(is)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			require.Empty(t, body)
			got := r.onePair()
			require.Equal(t, PhaseIncomplete, got.Phase)
			require.Equal(t, string(reason), got.Reason)
			require.Zero(t, *got.Size)
		})
	}
}

// 送出期間的變動：變大、變短、同大小改寫與被開啟寫入都不是完成，最後一塊不送出。
func TestSourceChangesWhileSending(t *testing.T) {
	const size = chunkSize + 50
	for name, change := range map[string]func(*Stamp){
		"變大":     func(s *Stamp) { s.Size += 9 },
		"同大小改寫":  func(s *Stamp) { s.ModTimeNano++ },
		"被開啟寫入":  func(s *Stamp) { s.Writing = true },
		"換成別的檔案": func(s *Stamp) { s.Inode++ },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, size, nil)
			is := r.request("a.txt")
			r.src.onInspect = func(context.Context) error { r.src.set(change); return nil }
			_, body, err := r.download(is)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			require.Len(t, body, chunkSize, "最後一塊留住不送")
			require.Equal(t, string(ReasonSourceChanged), r.onePair().Reason)
		})
	}
	t.Run("變短", func(t *testing.T) {
		r := newRig(t, size, nil)
		is := r.request("a.txt")
		r.src.onRead = func(_ context.Context, off int64) error {
			if off == chunkSize {
				r.src.set(func(s *Stamp) { s.Size = chunkSize })
			}
			return nil
		}
		_, body, err := r.download(is)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.Len(t, body, chunkSize)
		require.Equal(t, string(ReasonSourceChanged), r.onePair().Reason)
	})
	t.Run("小於一塊的檔案沒有內容離開", func(t *testing.T) {
		r := newRig(t, 100, nil)
		is := r.request("a.txt")
		r.src.onInspect = func(context.Context) error { r.src.set(func(s *Stamp) { s.ModTimeNano++ }); return nil }
		_, body, err := r.download(is)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.Empty(t, body)
		require.Zero(t, *r.onePair().Size)
	})
}

// 允許變大的來源：依開始時的大小送完，另記變大；變短與同大小改寫仍不是完成。
func TestGrowingSource(t *testing.T) {
	const size = chunkSize + 50
	run := func(t *testing.T, change func(*Stamp)) (*rig, *Issued, []byte, error) {
		r := newRig(t, size, nil)
		r.src.compare, r.src.via = (&vncSource{}).Compare, ViaVNC
		is := r.request("app.log")
		r.src.onInspect = func(context.Context) error { r.src.set(change); return nil }
		_, body, err := r.download(is)
		return r, is, body, err
	}
	t.Run("只有變大", func(t *testing.T) {
		r, is, body, err := run(t, func(s *Stamp) { s.Size += 999; s.ModTimeNano++ })
		require.NoError(t, err)
		require.Equal(t, contentOf(size), body)
		got := r.onePair()
		require.Equal(t, PhaseCompleted, got.Phase)
		require.True(t, got.Grew)
		require.EqualValues(t, size, *got.Size)
		require.Equal(t, sum(body), got.SHA256)
		require.True(t, r.snapshot(is.Transfer).Grew)
	})
	for name, change := range map[string]func(*Stamp){
		"變短":    func(s *Stamp) { s.Size -= 9 },
		"同大小改寫": func(s *Stamp) { s.ModTimeNano++ },
	} {
		t.Run(name, func(t *testing.T) {
			r, _, body, err := run(t, change)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			require.Len(t, body, chunkSize)
			require.Equal(t, string(ReasonSourceChanged), r.onePair().Reason)
		})
	}
}

// 要求時與兌換時的檢查：還在寫入、已換過的都不開始，也不留紀錄。
func TestUnsettledFilesDoNotStart(t *testing.T) {
	t.Run("要求時開著寫入", func(t *testing.T) {
		r := newRig(t, 10, nil)
		r.src.set(func(s *Stamp) { s.Writing = true })
		_, err := r.live.Request(context.Background(), "a")
		require.Equal(t, KindBusy, KindOf(err))
		require.Empty(t, r.live.Downloads())
	})
	for name, c := range map[string]struct {
		change func(*Stamp)
		want   Kind
	}{
		"兩次之間變大":     {func(s *Stamp) { s.Size++ }, KindBusy},
		"兩次之間改寫":     {func(s *Stamp) { s.ModTimeNano++ }, KindBusy},
		"兩次之間被開啟寫入":  {func(s *Stamp) { s.Writing = true }, KindBusy},
		"兩次之間換成別的檔案": {func(s *Stamp) { s.Inode++ }, KindChanged},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, 10, nil)
			r.src.onRecheck = func() { r.src.set(c.change) }
			_, err := r.live.Request(context.Background(), "a")
			require.Equal(t, c.want, KindOf(err))
			require.Empty(t, r.live.Downloads())
			require.Equal(t, r.src.opened.Load(), r.src.closed.Load())
			r.src.onRecheck = nil
			r.src.set(func(s *Stamp) { s.Writing = false })
			r.request("a") // 位置已經放掉，可以再要求
		})
	}
	for name, change := range map[string]func(*Stamp){
		"簽票後換了檔案": func(s *Stamp) { s.Inode++ },
		"簽票後改寫":   func(s *Stamp) { s.ModTimeNano++ },
		"簽票後開著寫入": func(s *Stamp) { s.Writing = true },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, 10, nil)
			is := r.request("a")
			r.src.set(change)
			resp, _, err := r.download(is)
			require.NoError(t, err)
			require.Equal(t, http.StatusTeapot, resp.StatusCode)
			require.Empty(t, r.store.rowsOf(t))
			require.Empty(t, r.notes.rowsOf(t))
			require.Contains(t, []Reason{ReasonFileChanged, ReasonFileBusy}, r.snapshot(is.Transfer).Reason)
			require.Equal(t, r.src.opened.Load(), r.src.closed.Load())
		})
	}
}

// 停讀：在時限之內恢復的做得完，超過時限的中止。應用層留住的內容不超過一塊。
func TestSlowReader(t *testing.T) {
	const size = 24 << 20 // 超過兩端作業系統的緩衝，寫出才會停住
	hold := func(t *testing.T, stall time.Duration) (*rig, *Issued, *http.Response) {
		r := newRig(t, size, func(tm *Timing) { tm.WriteStall = stall })
		is := r.request("big")
		d := r.live.table.find(is.Transfer)
		r.src.onRead = func(_ context.Context, off int64) error {
			if held := off - d.Snapshot().Sent; held > chunkSize {
				t.Errorf("留住 %d 位元組", held)
			}
			return nil
		}
		resp, err := r.fetch(context.Background(), is)
		require.NoError(t, err)
		t.Cleanup(func() { resp.Body.Close() })
		return r, is, resp
	}
	stopped := func(t *testing.T, r *rig, is *Issued) {
		// 連續半秒沒有進展才算停住：負載高時寫入的一方會暫時排不到執行
		last, same := int64(-1), 0
		require.Eventually(t, func() bool {
			s := r.snapshot(is.Transfer).Sent
			if s == 0 || s != last {
				last, same = s, 0
				return false
			}
			same++
			return same >= 5
		}, waitLimit, 100*time.Millisecond, "寫出應停住")
	}
	t.Run("恢復後做得完", func(t *testing.T) {
		r, is, resp := hold(t, never)
		stopped(t, r, is)
		before := r.touches.Load()
		time.Sleep(20 * time.Millisecond)
		require.Equal(t, before, r.touches.Load(), "停住的不算使用中")
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, sum(contentOf(size)), sum(body))
		waitFor(t, "請求返回", r.served)
		require.Greater(t, r.touches.Load(), before, "持續收下內容算使用中")
		require.Equal(t, PhaseCompleted, r.onePair().Phase)
	})
	t.Run("一直不讀就中止", func(t *testing.T) {
		r, _, resp := hold(t, 200*time.Millisecond)
		waitFor(t, "請求返回", r.served)
		got := r.onePair()
		require.Equal(t, PhaseIncomplete, got.Phase)
		require.Equal(t, string(ReasonClientAborted), got.Reason)
		require.Less(t, *got.Size, int64(size))
		_, err := io.ReadAll(resp.Body)
		require.Error(t, err)
	})
	t.Run("停住時取消立即返回", func(t *testing.T) {
		r, is, _ := hold(t, never)
		stopped(t, r, is)
		s, ok := r.live.Cancel(context.Background(), is.Transfer)
		require.True(t, ok)
		require.Equal(t, StateEnded, s.State)
		require.Equal(t, ReasonCancelled, s.Reason)
		waitFor(t, "請求返回", r.served)
		require.Equal(t, s.Sent, *r.onePair().Size, "回應的量與紀錄相同")
	})
	t.Run("關機先中止再等", func(t *testing.T) {
		r, is, _ := hold(t, never)
		stopped(t, r, is)
		ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
		defer cancel()
		require.NoError(t, r.hub.Interrupt(ctx))
		require.Equal(t, string(ReasonConnectionClosed), r.onePair().Reason, "返回時結果已寫入")
		late := r.register(1001, 5, newFakeSource(1))
		_, err := late.Request(context.Background(), "a")
		require.ErrorIs(t, err, ErrSessionClosed)
	})
}

// 全部寫完之後才切斷或取消的仍是完成。
func TestLeavingAfterLastByte(t *testing.T) {
	r := newRig(t, 10, nil)
	is := r.request("a.txt")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.store.failing(func(_ context.Context, key string) (bool, error) {
		if key == resultKey(1001, is.Transfer) {
			cancel()
			r.live.Cancel(context.Background(), is.Transfer)
		}
		return true, nil
	}, nil)
	resp, err := r.fetch(ctx, is)
	require.NoError(t, err)
	defer resp.Body.Close()
	waitFor(t, "請求返回", r.served)
	require.Equal(t, PhaseCompleted, r.onePair().Phase)
}

// 取消與連線結束同時發生，恰一筆結果。
func TestCancelAndCloseTogether(t *testing.T) {
	for range 20 {
		r := newRig(t, 2*chunkSize, nil)
		is := r.request("a.txt")
		r.src.onRead = func(_ context.Context, off int64) error {
			if off == chunkSize {
				done := make(chan struct{})
				go func() { r.live.Close(); close(done) }()
				r.live.table.find(is.Transfer).end(ReasonCancelled)
				<-done
			}
			return nil
		}
		_, _, err := r.download(is)
		require.Error(t, err)
		got := r.onePair()
		require.Equal(t, PhaseIncomplete, got.Phase)
		require.Contains(t, []string{string(ReasonCancelled), string(ReasonConnectionClosed)}, got.Reason)
	}
}

// 同一個檔案取消後再下載，兩組紀錄各自成對。
func TestSameFileTwice(t *testing.T) {
	r := newRig(t, 2*chunkSize, nil)
	first := r.request("a.txt")
	r.src.onRead = func(context.Context, int64) error { return fail(KindRead, "once") }
	_, _, err := r.download(first)
	require.Error(t, err)
	r.src.onRead = nil
	_, body, err := r.download(r.request("a.txt"))
	require.NoError(t, err)
	require.Len(t, body, 2*chunkSize)
	rows := r.store.rowsOf(t)
	require.Len(t, rows, 4)
	require.Equal(t, []string{"download:1", "download:1", "download:2", "download:2"},
		[]string{rows[0].Stream, rows[1].Stream, rows[2].Stream, rows[3].Stream})
	require.Equal(t, []Phase{PhaseStarted, PhaseIncomplete, PhaseStarted, PhaseCompleted},
		[]Phase{rows[0].Phase, rows[1].Phase, rows[2].Phase, rows[3].Phase})
}

// 查進度不算使用中；清單、要求與兌換算。
func TestWhatCountsAsActivity(t *testing.T) {
	r := newRig(t, 10, nil)
	r.src.list = &Listing{Entries: []Entry{}}
	r.live.Downloads()
	require.Zero(t, r.touches.Load())
	_, err := r.live.List(context.Background(), "198.51.100.7", "")
	require.NoError(t, err)
	require.EqualValues(t, 1, r.touches.Load())
	is := r.request("a.txt")
	require.EqualValues(t, 2, r.touches.Load())
	r.live.Downloads()
	require.EqualValues(t, 2, r.touches.Load())
	_, _, err = r.download(is)
	require.NoError(t, err)
	require.Greater(t, r.touches.Load(), int64(3))
}

func TestListingRecords(t *testing.T) {
	r := newRig(t, 10, nil)
	r.src.list = &Listing{}
	_, err := r.live.List(context.Background(), "198.51.100.7", "資料")
	require.NoError(t, err)
	notes := r.notes.rowsOf(t)
	require.Len(t, notes, 1)
	require.Equal(t, "file_list", r.notes.evs[0].Action)
	require.Equal(t, "/資料", notes[0].Path)

	r.src.openErr = fail(KindRead, "x")
	_, err = r.live.List(context.Background(), "198.51.100.7", "資料")
	require.Equal(t, KindRead, KindOf(err))
	require.Len(t, r.notes.rowsOf(t), 1, "讀取失敗不記成列目錄")

	r.live.NoteDenied("198.51.100.7", "資料", true, &Denial{Reason: ReasonGlobalPolicy})
	notes = r.notes.rowsOf(t)
	require.Len(t, notes, 2)
	require.Equal(t, "denied", notes[1].Status)
}

func TestFindOnlyOwnLiveSessions(t *testing.T) {
	r := newRig(t, 1, nil)
	_, ok := r.hub.Find(1001, 5)
	require.True(t, ok)
	for _, c := range [][2]uint{{1001, 6}, {1002, 5}, {1001, 0}} {
		_, ok = r.hub.Find(c[0], c[1])
		require.False(t, ok)
	}
	r.live.Close()
	_, ok = r.hub.Find(1001, 5)
	require.False(t, ok, "結束後即找不到")
}

func TestCheckPath(t *testing.T) {
	for _, ok := range []string{"", "a", "a/b.txt", " 前後空白 ", "a\nb", "\u202e文字", `x"\y`, "…"} {
		require.NoError(t, CheckPath(ok), "%q", ok)
	}
	for bad, want := range map[string]Kind{
		"/a": KindInvalidPath, "a/": KindInvalidPath, "a//b": KindInvalidPath, "..": KindInvalidPath, "a/../b": KindInvalidPath,
		"./a": KindInvalidPath, "a\x00b": KindInvalidPath, "a\xffb": KindInvalidPath, "a\ufffdb": KindNotFound,
	} {
		require.Equal(t, want, KindOf(CheckPath(bad)), "%q", bad)
	}
	require.Equal(t, KindInvalidPath, KindOf(CheckPath(string(make([]byte, maxPathBytes+1)))))
}
