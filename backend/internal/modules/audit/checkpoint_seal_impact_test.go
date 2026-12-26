package audit

import (
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/testgate"
	"gorm.io/gorm"
)

// 封章是否拖慢稽核寫入的量測。
//
// 整輪吞吐互比分不出封章與機器負載的起伏：兩輪都不封章，也常差超過 10%。
// 這裡改在同一段連續負載裡比較：封章那幾十毫秒，對比緊接著、同一秒內沒有封章的
// 空窗，再換算成對整體寫入量的影響。負載起伏對兩段作用相同，會互相抵銷。
//
// 只看得到封章期間與結束後 sealTail 內的影響；若封章讓寫入從此一直變慢，
// 空窗也會一起變慢，這個量法看不到。

const (
	sealWriters  = 8
	sealInterval = time.Second // 正式環境最快每分鐘一次，這裡約 60 倍
	// sealTail 封章結束後仍算在封章時段內的時間：被擋住的寫入在這段補上
	sealTail = 100 * time.Millisecond

	sealImpactLimit = 0.10
	sealBatchCycles = 15
	sealMaxBatches  = 4

	// envSealNullRuns 不封章時重複判定的次數，用來量誤報率；平常一次
	envSealNullRuns = "SEAL_IMPACT_NULL_RUNS"
)

// sealCycle 一次封章時段與其後的空窗。
type sealCycle struct {
	sealWrites, idleWrites int
	sealTime, idleTime     time.Duration
}

// sealImpact 封章時段少掉的寫入，占「一直沒有封章」時應有寫入的比例。負值代表沒有變慢。
func sealImpact(cycles []sealCycle) float64 {
	var lost, expected float64
	for _, c := range cycles {
		rate := float64(c.idleWrites) / c.idleTime.Seconds()
		want := rate * c.sealTime.Seconds()
		lost += want - float64(c.sealWrites)
		expected += want + float64(c.idleWrites)
	}
	if expected == 0 {
		return 1 // 空窗一筆都沒寫進去，不能當成沒有影響
	}
	return lost / expected
}

// sealImpactInterval 以週期為單位重抽的 95% 信賴區間；種子固定，同一份資料得到同一個區間。
func sealImpactInterval(cycles []sealCycle) (low, high float64) {
	const draws = 2000
	rng := rand.New(rand.NewSource(1))
	got, sample := make([]float64, draws), make([]sealCycle, len(cycles))
	for i := range got {
		for j := range sample {
			sample[j] = cycles[rng.Intn(len(cycles))]
		}
		got[i] = sealImpact(sample)
	}
	sort.Float64s(got)
	return got[draws*25/1000], got[draws*975/1000-1]
}

type sealVerdict string

const (
	sealUnaffected sealVerdict = "沒有超過門檻"
	sealSlowed     sealVerdict = "超過門檻"
	sealUndecided  sealVerdict = "無法判定"
)

// judgeSealImpact 區間整段在門檻同一側才下結論。
func judgeSealImpact(low, high float64) sealVerdict {
	switch {
	case low > sealImpactLimit:
		return sealSlowed
	case high < sealImpactLimit:
		return sealUnaffected
	}
	return sealUndecided
}

type sealMeasurement struct {
	verdict           sealVerdict
	impact, low, high float64
	cycles            []sealCycle
	sealP95, idleP95  time.Duration // 只記錄，不當判準
}

func (m sealMeasurement) String() string {
	var sealed, total time.Duration
	writes := 0
	for _, c := range m.cycles {
		sealed, total = sealed+c.sealTime-sealTail, total+c.sealTime+c.idleTime
		writes += c.sealWrites + c.idleWrites
	}
	n := len(m.cycles)
	return fmt.Sprintf("%s：整體影響 %.2f%%（95%% 區間 %.2f 到 %.2f），%d 個週期、每次 %v、%.0f 列/秒，寫入 p95 封章時段 %v／空窗 %v",
		m.verdict, m.impact*100, m.low*100, m.high*100, n, (sealed / time.Duration(n)).Round(time.Millisecond),
		float64(writes)/total.Seconds(), m.sealP95.Round(time.Microsecond), m.idleP95.Round(time.Microsecond))
}

// auditWrite 一筆寫入：完成時間（相對負載開始）與耗時。
type auditWrite struct{ end, took time.Duration }

// auditLoad 持續寫入 audit_logs，直到 stop。
type auditLoad struct {
	start  time.Time
	done   atomic.Bool
	wg     sync.WaitGroup
	mu     sync.Mutex
	writes []auditWrite
	err    error
}

func startAuditLoad(db *gorm.DB) *auditLoad {
	l := &auditLoad{start: time.Now()}
	for w := 0; w < sealWriters; w++ {
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			var local []auditWrite
			var err error
			for i := 0; err == nil && !l.done.Load(); i++ {
				t0 := time.Now()
				err = db.Create(&model.AuditLog{
					Action: model.ActionRead, Resource: model.ResourceAuditLog,
					Status: model.StatusSuccess, UserID: 1, Username: "hotpath",
					Method: "GET", Path: fmt.Sprintf("/w%d/%d", w, i),
					ClientIP: "127.0.0.1", StatusCode: 200, Duration: 3,
				}).Error
				local = append(local, auditWrite{time.Since(l.start), time.Since(t0)})
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			l.writes = append(l.writes, local...)
			if err != nil {
				l.err = err
			}
		}()
	}
	return l
}

func (l *auditLoad) stop(t *testing.T) []auditWrite {
	t.Helper()
	l.done.Store(true)
	l.wg.Wait()
	if l.err != nil {
		t.Fatalf("寫入失敗: %v", l.err)
	}
	sort.Slice(l.writes, func(i, j int) bool { return l.writes[i].end < l.writes[j].end })
	return l.writes
}

// runSealBatch 連續負載下每隔 sealInterval 執行一次 seal，回傳各週期與兩種時段的寫入耗時。
func runSealBatch(t *testing.T, db *gorm.DB, seal func() error) (cycles []sealCycle, inSeal, inIdle []time.Duration) {
	t.Helper()
	load := startAuditLoad(db)
	time.Sleep(sealInterval) // 暖機，不計入
	type span struct{ from, to time.Duration }
	var seals []span
	var sealErr error
	for i := 0; i < sealBatchCycles && sealErr == nil; i++ {
		from := time.Since(load.start)
		sealErr = seal()
		seals = append(seals, span{from, time.Since(load.start) + sealTail})
		time.Sleep(sealInterval)
	}
	end := time.Since(load.start)
	writes := load.stop(t)
	if sealErr != nil {
		t.Fatalf("封章失敗: %v", sealErr)
	}
	at := func(d time.Duration) int {
		return sort.Search(len(writes), func(i int) bool { return writes[i].end >= d })
	}
	for i, s := range seals {
		next := end
		if i+1 < len(seals) {
			next = seals[i+1].from
		}
		a, b, c := at(s.from), at(s.to), at(next)
		cycles = append(cycles, sealCycle{b - a, c - b, s.to - s.from, next - s.to})
		for _, w := range writes[a:b] {
			inSeal = append(inSeal, w.took)
		}
		for _, w := range writes[b:c] {
			inIdle = append(inIdle, w.took)
		}
	}
	return cycles, inSeal, inIdle
}

// measureSealImpact 量到能下結論為止；區間跨在門檻上就加量，到上限仍不明就是無法判定。
func measureSealImpact(t *testing.T, db *gorm.DB, seal func() error) sealMeasurement {
	t.Helper()
	var m sealMeasurement
	var inSeal, inIdle []time.Duration
	for batch := 0; batch < sealMaxBatches; batch++ {
		cycles, s, i := runSealBatch(t, db, seal)
		m.cycles, inSeal, inIdle = append(m.cycles, cycles...), append(inSeal, s...), append(inIdle, i...)
		m.impact = sealImpact(m.cycles)
		m.low, m.high = sealImpactInterval(m.cycles)
		if m.verdict = judgeSealImpact(m.low, m.high); m.verdict != sealUndecided {
			break
		}
	}
	m.sealP95, m.idleP95 = p95Of(inSeal), p95Of(inIdle)
	return m
}

func p95Of(v []time.Duration) time.Duration {
	if len(v) == 0 {
		return 0
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	return v[len(v)*95/100]
}

// TestCheckpointSealDoesNotSlowWritesPostgres 每秒封章一次，對整體寫入量的影響不得超過 10%。
//
// 先證明量法可信：不封章時不得報超過門檻，封章時刻意鎖住寫入則一定要報。
// 任一項不成立都直接失敗，避免量法失靈還顯示通過。
func TestCheckpointSealDoesNotSlowWritesPostgres(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN)
	db := checkpointSchemaDB(t, "cpchain_hotpath_measure")

	svc := &AuditIntegrityService{
		activeFn: func() (int, []byte) { return 1, []byte("baseline-stamp-key-32-bytes-long") },
		keyFn:    func(int) []byte { return []byte("baseline-stamp-key-32-bytes-long") },
	}
	model.SetAuditCreateHooks(svc.StampOne, nil)
	t.Cleanup(func() { model.SetAuditCreateHooks(nil, nil) })

	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("取 sql.DB: %v", err)
	}
	sqlDB.SetMaxOpenConns(40)

	cpSvc := NewCheckpointService(db, newTestSigner(t), nil, nil)
	if err := cpSvc.EnsureGenesis(); err != nil {
		t.Fatalf("EnsureGenesis: %v", err)
	}
	seal := func() error {
		cp, err := cpSvc.SealNow()
		if err == nil && cp.RowCount == 0 {
			err = fmt.Errorf("第 %d 個檢查點沒有涵蓋任何列：負載沒有寫入，量測是空跑", cp.Seq)
		}
		return err
	}

	nullRuns := 1
	if v := os.Getenv(envSealNullRuns); v != "" {
		if nullRuns, err = strconv.Atoi(v); err != nil || nullRuns < 1 {
			t.Fatalf("%s=%q 不是正整數", envSealNullRuns, v)
		}
	}
	falseAlarms := 0
	for i := 0; i < nullRuns; i++ {
		m := measureSealImpact(t, db, func() error { time.Sleep(30 * time.Millisecond); return nil })
		t.Logf("不封章：%s", m)
		if m.verdict != sealUnaffected {
			falseAlarms++
		}
	}
	t.Logf("不封章時誤報 %d/%d", falseAlarms, nullRuns)
	if falseAlarms > 0 {
		t.Errorf("不封章也沒有判為「%s」（%d/%d 次）：量法受環境干擾，本次結果不可採信", sealUnaffected, falseAlarms, nullRuns)
	}

	// 封章後再鎖住寫入 250 毫秒，影響約兩成。SHARE ROW EXCLUSIVE 擋寫入、不擋讀取
	locked := measureSealImpact(t, db, func() error {
		if err := seal(); err != nil {
			return err
		}
		return db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec("LOCK TABLE audit_logs IN SHARE ROW EXCLUSIVE MODE").Error; err != nil {
				return err
			}
			time.Sleep(250 * time.Millisecond)
			return nil
		})
	})
	t.Logf("封章並鎖住寫入：%s", locked)
	if locked.verdict != sealSlowed {
		t.Fatalf("刻意鎖住寫入卻判為「%s」：量法偵測不到退步，封章的結果不可採信", locked.verdict)
	}

	got := measureSealImpact(t, db, seal)
	t.Logf("每秒封章：%s", got)
	switch got.verdict {
	case sealSlowed:
		t.Errorf("每秒封章使整體寫入量減少 %.1f%%（95%% 區間下緣 %.1f%%，門檻 %.0f%%）：封章已進入熱路徑",
			got.impact*100, got.low*100, sealImpactLimit*100)
	case sealUndecided:
		t.Errorf("量了 %d 個週期仍無法判定（95%% 區間 %.1f%% 到 %.1f%%，門檻 %.0f%%）：不當成通過，請在沒有其他負載時重跑",
			len(got.cycles), got.low*100, got.high*100, sealImpactLimit*100)
	}
}

// TestSealImpactJudgement 判定的算法：不需要資料庫，平常就會跑。
func TestSealImpactJudgement(t *testing.T) {
	// 每個週期封章時段 130 毫秒、空窗 900 毫秒；空窗速率逐週期大幅起伏，模擬負載不穩
	build := func(kept float64) (out []sealCycle) {
		for i := 0; i < sealBatchCycles; i++ {
			rate := 3000 + float64(i%5)*1500
			out = append(out, sealCycle{int(rate * 0.13 * kept), int(rate * 0.9), 130 * time.Millisecond, 900 * time.Millisecond})
		}
		return out
	}
	for _, c := range []struct {
		name   string
		cycles []sealCycle
		impact float64
		want   sealVerdict
	}{
		{"沒有影響", build(1), 0, sealUnaffected},
		{"封章時段少四分之一", build(0.75), 0.0316, sealUnaffected},
		{"封章時段完全停住", build(0), 0.1262, sealSlowed},
		{"空窗沒有寫入", []sealCycle{{0, 0, time.Second, time.Second}}, 1, sealSlowed},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := sealImpact(c.cycles)
			if diff := got - c.impact; diff > 0.005 || diff < -0.005 {
				t.Errorf("影響 %.4f，預期 %.4f", got, c.impact)
			}
			low, high := sealImpactInterval(c.cycles)
			if v := judgeSealImpact(low, high); v != c.want {
				t.Errorf("判為 %s（%.3f 到 %.3f），預期 %s", v, low, high, c.want)
			}
		})
	}
	if v := judgeSealImpact(0.09, 0.11); v != sealUndecided {
		t.Errorf("區間跨過門檻時判為 %s", v)
	}
}
