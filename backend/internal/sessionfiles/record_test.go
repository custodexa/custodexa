package sessionfiles

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

var errStore = errors.New("store down")

// 開始紀錄寫不進去：內容 0 位元組、沒有任何紀錄，恢復後可以重試。
func TestStartNotWritten(t *testing.T) {
	r := newRig(t, 10, func(tm *Timing) { tm.StartLimit = 30 * time.Millisecond })
	r.store.failing(func(context.Context, string) (bool, error) { return false, errStore }, nil)
	is := r.request("a.txt")
	_, body, err := r.download(is)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Empty(t, body)
	require.Equal(t, ReasonServerError, r.snapshot(is.Transfer).Reason)
	require.EqualValues(t, 1, r.reports.Load(), "要通報")

	r.store.failing(nil, nil)
	eventually(t, "確認開始沒有寫入後不再保留", func() bool { return r.hub.recorder.flush(context.Background()) == 0 })
	require.Empty(t, r.store.rowsOf(t))
	require.False(t, r.hub.recorder.isOpen(startKey(1001, is.Transfer)))
	_, body, err = r.download(r.request("a.txt"))
	require.NoError(t, err)
	require.Len(t, body, 10)
	r.onePair()
}

// 開始其實寫進去了卻回錯：查得到就照常送出；一直查不到的，事後補一筆未完成。
func TestStartWrittenButReportedAsFailed(t *testing.T) {
	writtenButFails := func(_ context.Context, key string) (bool, error) {
		if strings.HasSuffix(key, keySuffixStart) {
			return true, errStore
		}
		return true, nil
	}
	t.Run("查得到", func(t *testing.T) {
		r := newRig(t, 10, nil)
		r.store.failing(writtenButFails, nil)
		_, body, err := r.download(r.request("a.txt"))
		require.NoError(t, err)
		require.Len(t, body, 10)
		require.Equal(t, PhaseCompleted, r.onePair().Phase)
	})
	for name, end := range map[string]func(r *rig, transfer int){
		"時限到了":   func(*rig, int) {},
		"期間取消":   func(r *rig, n int) { r.live.table.find(n).end(ReasonCancelled) },
		"期間連線結束": func(r *rig, _ int) { r.live.Close() },
	} {
		t.Run("查不到/"+name, func(t *testing.T) {
			r := newRig(t, 10, func(tm *Timing) { tm.StartLimit = 50 * time.Millisecond })
			is := r.request("a.txt")
			ended := false
			r.store.failing(func(ctx context.Context, key string) (bool, error) {
				if !ended {
					ended = true
					end(r, is.Transfer)
				}
				return writtenButFails(ctx, key)
			}, errStore)
			_, body, err := r.download(is)
			require.Error(t, err)
			require.Empty(t, body)
			r.store.failing(nil, nil)
			eventually(t, "補上結果", func() bool { return r.hub.recorder.flush(context.Background()) == 0 })
			got := r.onePair()
			require.Equal(t, PhaseIncomplete, got.Phase)
			require.Zero(t, *got.Size)
			require.Equal(t, string(r.snapshot(is.Transfer).Reason), got.Reason)
		})
	}
}

// 開始還查不到的時候只查一次不算數：逾時的寫入可能稍後才生效。
func TestLateStartIsStillPaired(t *testing.T) {
	r := newRig(t, 10, func(tm *Timing) { tm.StartLimit = 30 * time.Millisecond })
	var late Event
	r.store.failing(func(context.Context, string) (bool, error) { return false, errStore }, nil)
	is := r.request("a.txt")
	_, _, err := r.download(is)
	require.Error(t, err)
	r.store.failing(nil, nil)
	late.Status, late.Details = "success", `{"session_id":1001,"phase":"started","stream":"download:1"}`
	require.NoError(t, r.store.Write(context.Background(), late, startKey(1001, is.Transfer)))
	require.Zero(t, r.hub.recorder.flush(context.Background()))
	require.Equal(t, PhaseIncomplete, r.onePair().Phase)
}

// 結果寫入失敗兩次後恢復，恰一筆；由背景重試完成。
func TestResultRetriedUntilWritten(t *testing.T) {
	r := newRig(t, 10, nil)
	failures := 0
	r.store.failing(func(_ context.Context, key string) (bool, error) {
		if strings.HasSuffix(key, keySuffixResult) && failures < 2 {
			failures++
			return false, errStore
		}
		return true, nil
	}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, body, err := r.download(r.request("a.txt"))
	require.NoError(t, err)
	require.Len(t, body, 10)
	require.EqualValues(t, 1, r.reports.Load())
	require.True(t, r.hub.recorder.isOpen(startKey(1001, 1)), "寫成之前仍由本行程負責")
	r.hub.Start(ctx, nil)
	eventually(t, "重試寫成", func() bool { return len(r.store.rowsOf(t)) == 2 })
	require.Equal(t, PhaseCompleted, r.onePair().Phase)
	sctx, scancel := context.WithTimeout(context.Background(), waitLimit)
	defer scancel()
	require.NoError(t, r.hub.Shutdown(sctx))
	require.False(t, r.hub.recorder.isOpen(startKey(1001, 1)))
}

// 關機時最後再試一次還沒寫成的結果。
func TestShutdownFlushesResults(t *testing.T) {
	r := newRig(t, 10, func(tm *Timing) { tm.RecordRetry = never; tm.StartLimit = 20 * time.Millisecond })
	r.hub.Start(context.Background(), nil)
	r.store.failing(func(_ context.Context, key string) (bool, error) {
		return !strings.HasSuffix(key, keySuffixResult), map[bool]error{true: errStore}[strings.HasSuffix(key, keySuffixResult)]
	}, nil)
	_, _, err := r.download(r.request("a.txt"))
	require.NoError(t, err)
	require.Len(t, r.store.rowsOf(t), 1)
	r.store.failing(nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()
	require.NoError(t, r.hub.Shutdown(ctx))
	require.Equal(t, PhaseCompleted, r.onePair().Phase)
}

// 路徑欄放得下時照寫；放不下時留開頭與檔名，完整的路徑另寫。
func TestAuditPath(t *testing.T) {
	for _, rel := range []string{"", "a/b.txt", strings.Repeat("長", 499)} {
		got, full := AuditPath("/" + rel)
		require.Equal(t, "/"+rel, got)
		require.Empty(t, full, "沒有縮短就不寫")
	}
	dir := strings.Repeat("資料夾/", 200)
	for name, c := range map[string]struct{ rel, tail string }{
		"檔名完整":     {dir + "月結報表.xlsx", "…/月結報表.xlsx"},
		"檔名剛好放得下":  {dir + strings.Repeat("名", 295) + ".txt", "…/" + strings.Repeat("名", 295) + ".txt"},
		"檔名過長只留尾端": {dir + strings.Repeat("名", 296) + ".txt", "…" + strings.Repeat("名", 296) + ".txt"},
		"只有一段而過長":  {strings.Repeat("名", 700) + ".txt", "…" + strings.Repeat("名", 296) + ".txt"},
		"剛好多一個字":   {strings.Repeat("長", 496) + ".txt", "…" + strings.Repeat("長", 296) + ".txt"},
	} {
		t.Run(name, func(t *testing.T) {
			got, full := AuditPath("/" + c.rel)
			require.Equal(t, "/"+c.rel, full)
			require.Equal(t, auditPathLimit, utf8.RuneCountInString(got), "用滿路徑欄")
			require.True(t, utf8.ValidString(got), "不切斷多位元組字元")
			require.True(t, strings.HasSuffix(got, c.tail), got)
			require.True(t, strings.HasPrefix(full, strings.TrimSuffix(got, c.tail)), "開頭照原樣")
		})
	}
}

// 只有中間的資料夾不同的兩個檔案，被拒、開始與結果的紀錄都分得開，也都看得到檔名。
func TestLongPathsStayDistinct(t *testing.T) {
	deep := strings.Repeat("d", 200) + "/" + strings.Repeat("e", 200) + "/" + strings.Repeat("f", 200)
	seen := map[string]bool{}
	for _, dir := range []string{"/north/", "/south/"} {
		r := newRig(t, 10, nil)
		rel := deep + dir + "report.txt"
		is := r.request(rel)
		bad := *is
		bad.Browser = ""
		_, _, _ = r.download(&bad)
		_, _, err := r.download(r.request(rel))
		require.NoError(t, err)
		rows := append(r.notes.rowsOf(t), r.store.rowsOf(t)...)
		require.Len(t, rows, 3, "被拒、開始、完成各一筆")
		for _, row := range rows {
			require.Equal(t, "/"+rel, row.FullPath)
			require.True(t, strings.HasSuffix(row.Path, "…/report.txt"), row.Path)
			require.LessOrEqual(t, utf8.RuneCountInString(row.Path), auditPathLimit)
			seen[row.FullPath] = true
		}
	}
	require.Len(t, seen, 2)

	r := newRig(t, 10, nil)
	_, _, err := r.download(r.request("a.txt"))
	require.NoError(t, err)
	require.Empty(t, r.onePair().FullPath, "放得下就不寫")
}

func TestRecordKeys(t *testing.T) {
	require.EqualValues(t, 42, sessionOfKey(startKey(42, 7)))
	require.Zero(t, sessionOfKey("other:42:7:start"))
	require.LessOrEqual(t, len(resultKey(1<<32-1, 1<<31-1)), 64)
}

type recRig struct {
	*rig
	exclusive bool
	ended     bool
	err       error
	c         *Reconciler
	probes    int
}

// newReconcileRig 一筆前一個行程留下的開始紀錄。
func newReconcileRig(t *testing.T) *recRig {
	r := &recRig{rig: newRig(t, 10, nil), exclusive: true, ended: true}
	ev := subject{live: r.live, clientIP: "198.51.100.7", path: "a.txt"}
	size := int64(10)
	require.NoError(t, r.store.Write(context.Background(),
		ev.event("file_download", "success", Details{Phase: PhaseStarted, Stream: "download:3", Size: &size}), startKey(900, 3)))
	r.c = &Reconciler{recorder: r.hub.recorder,
		Exclusive: func(context.Context) (bool, string) { return r.exclusive, "guard" },
		Open: func(_ context.Context, prefix, start, result string) ([]OpenStart, error) {
			r.probes++
			if r.err != nil {
				return nil, r.err
			}
			var out []OpenStart
			r.store.mu.Lock()
			defer r.store.mu.Unlock()
			for _, k := range r.store.keys {
				base, ok := strings.CutSuffix(k, start)
				if _, has := r.store.rows[base+result]; ok && !has && strings.HasPrefix(k, prefix) {
					out = append(out, OpenStart{Key: k, Event: r.store.rows[k]})
				}
			}
			return out, nil
		},
		SessionEnded: func(context.Context, uint) (bool, error) { return r.ended, nil },
	}
	return r
}

func TestReconcile(t *testing.T) {
	ctx := context.Background()
	t.Run("補一筆不確定，再重啟不多出", func(t *testing.T) {
		r := newReconcileRig(t)
		for range 3 {
			r.c.done = false // 重新啟動
			r.c.tick(ctx)
		}
		got := r.onePair()
		require.Equal(t, PhaseUnknown, got.Phase)
		require.Equal(t, "unknown", got.Status)
		require.Nil(t, got.Size, "不宣稱送出多少")
		require.Equal(t, string(ReasonInterrupted), got.Reason)
	})
	t.Run("不能確定只有自己時不做，恢復後補做", func(t *testing.T) {
		r := newReconcileRig(t)
		r.exclusive = false
		r.c.tick(ctx)
		require.Zero(t, r.probes)
		require.Len(t, r.store.rowsOf(t), 1)
		r.exclusive = true
		r.c.tick(ctx)
		require.Len(t, r.store.rowsOf(t), 2)

		// 做完之後不再查；失去條件再恢復則重查
		n := r.probes
		r.c.tick(ctx)
		require.Equal(t, n, r.probes)
		r.exclusive = false
		r.c.tick(ctx)
		r.exclusive = true
		r.c.tick(ctx)
		require.Equal(t, n+1, r.probes)
	})
	t.Run("會話還沒結束的先不補", func(t *testing.T) {
		r := newReconcileRig(t)
		r.ended = false
		r.c.tick(ctx)
		require.Len(t, r.store.rowsOf(t), 1)
		r.ended = true
		r.c.tick(ctx)
		require.Len(t, r.store.rowsOf(t), 2)
	})
	t.Run("本行程正在傳的不補", func(t *testing.T) {
		r := newReconcileRig(t)
		r.hub.recorder.open[startKey(900, 3)] = true
		r.c.tick(ctx)
		require.Len(t, r.store.rowsOf(t), 1)
	})
	t.Run("查詢失敗下次再查", func(t *testing.T) {
		r := newReconcileRig(t)
		r.err = errStore
		r.c.tick(ctx)
		r.err = nil
		r.c.tick(ctx)
		require.Len(t, r.store.rowsOf(t), 2)
	})
}
