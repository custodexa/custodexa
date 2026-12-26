package audit

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/testgate"
	"gorm.io/gorm"
)

// audit-checkpoint-chain 第 4 組的 postgres 實測腳本。
//
// **為何非測不可**：grace 預設 30 秒是**估計值**——「自增 id 的取號順序
// 不等於 commit 順序」是事實，但「在途窗口有多長」從來沒被量過。太短會讓遲到
// 列變成已封區間的多出列（誤報），太長則拖慢每次封章。驗收條件明文要求實測
// 後定案，本檔即該量測的單一落點。
//
// 走 TEST_PG_DSN gating 與獨立 schema，不觸碰 dev 現況資料。
// 跑法：
//
//	docker compose exec -T backend sh -c 'TEST_PG_DSN="host=postgres user=postgres \
//	  password=postgres dbname=custodexa port=5432 sslmode=disable" \
//	  go test ./internal/modules/audit -run "TestCheckpointGraceMeasurementPostgres|TestCheckpointSealDoesNotSlowWritesPostgres" -v -count=1 -timeout 20m'

// checkpointSchemaDB 於獨立 schema 建立封章量測所需的最小 schema。
func checkpointSchemaDB(t *testing.T, schema string) *gorm.DB {
	t.Helper()
	db := baselineSchemaDB(t, schema)
	if err := db.AutoMigrate(&model.AgentToolCall{}, &model.AuditCheckpoint{}, &model.IntegrityBaseline{}); err != nil {
		t.Fatalf("AutoMigrate 檢查點表: %v", err)
	}
	if err := db.Create(&model.IntegrityBaseline{
		ID: 1, BaselineAt: time.Now().UTC(), MaxLogID: 0,
	}).Error; err != nil {
		t.Fatalf("seed baseline: %v", err)
	}
	return db
}

// TestCheckpointGraceMeasurementPostgres 在途上界與封章掃描耗時。
//
// 量測方法（三輪）：
//  1. 起 N 條並發寫入者持續灌 audit_logs；
//  2. 於負載中途以獨立查詢取 `idHi = MAX(id)`（＝觸發瞬間的上界觀測）；
//  3. **立刻**數 `id <= idHi` 的列數（＝grace=0 時會封進去的列數）；
//  4. 於數個延遲點重複計數，最後停下負載並靜置，取最終值；
//  5. `最終值 − 立刻值` ＝ 觸發瞬間的**在途列數**；各延遲點的落地率即 grace 曲線。
func TestCheckpointGraceMeasurementPostgres(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN) // 未設即 skip
	db := checkpointSchemaDB(t, "cpchain_grace_measure")

	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("取 sql.DB: %v", err)
	}
	sqlDB.SetMaxOpenConns(40)

	countUpTo := func(idHi uint) int64 {
		var n int64
		if err := db.Raw("SELECT count(*) FROM audit_logs WHERE id <= ?", idHi).Scan(&n).Error; err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	maxID := func() uint {
		var v uint
		if err := db.Raw("SELECT COALESCE(MAX(id),0) FROM audit_logs").Scan(&v).Error; err != nil {
			t.Fatalf("max id: %v", err)
		}
		return v
	}

	// 取樣點：涵蓋「毫秒級」到「遠低於預設 30 秒」的區間
	samples := []time.Duration{0, 50 * time.Millisecond, 200 * time.Millisecond,
		time.Second, 3 * time.Second}

	for round := 1; round <= 3; round++ {
		var stop atomic.Bool
		var wg sync.WaitGroup
		const writers = 24
		for w := 0; w < writers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; !stop.Load(); i++ {
					row := &model.AuditLog{
						Action: model.ActionRead, Resource: model.ResourceAuditLog,
						Status: model.StatusSuccess, UserID: 1, Username: "grace",
						Method: "GET", Path: fmt.Sprintf("/r%d/w%d/%d", round, w, i),
						IntegrityHMAC: "x", KeyVersion: 1,
					}
					if err := db.Create(row).Error; err != nil {
						return
					}
				}
			}(w)
		}
		// 讓負載先跑起來再觀測（避免量到暖機期）
		time.Sleep(1500 * time.Millisecond)

		idHi := maxID()
		counts := make([]int64, len(samples))
		t0 := time.Now()
		for i, d := range samples {
			if wait := d - time.Since(t0); wait > 0 {
				time.Sleep(wait)
			}
			counts[i] = countUpTo(idHi)
		}
		stop.Store(true)
		wg.Wait()
		time.Sleep(2 * time.Second) // 靜置：確保全部在途交易皆已落地或回滾
		final := countUpTo(idHi)

		inFlight := final - counts[0]
		t.Logf("[4.7] 第 %d 輪：idHi=%d、觸發瞬間已 commit %d 列、最終 %d 列 ⇒ **在途 %d 列**",
			round, idHi, counts[0], final, inFlight)
		for i, d := range samples {
			landed := counts[i] - counts[0]
			pct := 100.0
			if inFlight > 0 {
				pct = float64(landed) / float64(inFlight) * 100
			}
			t.Logf("[4.7]   grace=%-6v → 已落地 %d/%d（%.1f%%）", d, landed, inFlight, pct)
		}
		if final < counts[0] {
			t.Errorf("最終列數少於觸發瞬間列數：id 區間非 append-closed，前提不成立")
		}
	}

	// ── 量測器的偵測力自證（否則「在途 0 列」是零觸發的假綠）──────────────
	//
	// 上面三輪都量到 0，必須先證明本量測器**有能力**量到非 0，否則
	// 「grace 0 秒就夠」的結論是儀器壞掉而非事實。
	// 注入一筆**刻意長交易**：它先取得 id（INSERT）但延遲 commit，
	// 期間其他寫入者繼續推進 MAX(id)——這正是在途窗口的形態。
	{
		var held sync.WaitGroup
		release := make(chan struct{})
		committed := make(chan struct{})
		held.Add(1)
		go func() {
			defer held.Done()
			err := db.Transaction(func(tx *gorm.DB) error {
				row := &model.AuditLog{
					Action: model.ActionRead, Resource: model.ResourceAuditLog,
					Status: model.StatusSuccess, Username: "long-tx",
					IntegrityHMAC: "x", KeyVersion: 1,
				}
				if err := tx.Create(row).Error; err != nil {
					return err
				}
				<-release // 已取號、尚未 commit
				return nil
			})
			if err != nil {
				t.Errorf("長交易失敗: %v", err)
			}
			close(committed)
		}()
		time.Sleep(300 * time.Millisecond) // 確保長交易已取號

		// 其他寫入者推進 MAX(id) 越過長交易那一列
		for i := 0; i < 20; i++ {
			row := &model.AuditLog{
				Action: model.ActionRead, Resource: model.ResourceAuditLog,
				Status: model.StatusSuccess, Username: "after-long",
				Method: "GET", Path: fmt.Sprintf("/after/%d", i),
				IntegrityHMAC: "x", KeyVersion: 1,
			}
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("後續寫入: %v", err)
			}
		}
		idHi := maxID()
		before := countUpTo(idHi)
		close(release)
		<-committed
		time.Sleep(200 * time.Millisecond)
		after := countUpTo(idHi)

		t.Logf("[4.7] **偵測力自證**（注入長交易）：idHi=%d、封章瞬間 %d 列、長交易 commit 後 %d 列 "+
			"⇒ 在途 %d 列", idHi, before, after, after-before)
		if after-before != 1 {
			t.Fatalf("量測器未偵測到刻意注入的在途列（差 %d，want 1）："+
				"前述三輪的「在途 0 列」因此不可採信——是儀器沒有偵測力，不是現象不存在",
				after-before)
		}
	}

	// 封章掃描耗時（10 萬列級）
	if err := db.Exec("TRUNCATE audit_logs RESTART IDENTITY").Error; err != nil {
		t.Fatalf("truncate: %v", err)
	}
	seedExpiredAuditLogs(t, db, 100000, time.Hour)
	svc := NewCheckpointService(db, newTestSigner(t), nil, nil)
	for _, n := range []uint{10000, 100000} {
		start := time.Now()
		hash, rows, _, _, err := svc.Aggregate(1, n)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Aggregate: %v", err)
		}
		t.Logf("[4.7] 封章掃描 [1,%d]：%d 列、耗時 %v、agg=%s…",
			n, rows, elapsed.Round(time.Millisecond), hash[:16])
	}
}
