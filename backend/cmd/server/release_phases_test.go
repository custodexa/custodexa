package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/seal"
)

// 背景工作停止時金鑰仍可用；卡住不返回的一項不影響其他項目收到停止通知，也不拖延稽核的寫出與金鑰的收回。
func TestReleaseStopsWorkersBeforeKeysAndBoundsStalledOne(t *testing.T) {
	env := newSealIntegrationEnvWith(t, func(s1 *stage1) { s1.cfg.Features.AsyncAuditEnabled = true })
	g := startReleaseGraph(t, env)
	var usable, told atomic.Bool
	g.bag.AddFunc("earlierWorker", func(context.Context) error {
		told.Store(true)
		_, err := g.keyManager.EncryptFor(context.Background(), lifecycleProbeRef, "x")
		usable.Store(err == nil)
		// 停止時才入列的列也要寫得出來
		g.auditService.Log(&audit.AuditLogEntry{Username: "worker", Action: model.ActionUpdate, Resource: model.ResourceAuth,
			Status: model.StatusSuccess, Path: "/release-phase-probe"})
		return err
	})
	stalled := make(chan struct{})
	defer close(stalled)
	g.bag.AddFunc("stalledWorker", func(context.Context) error { <-stalled; return nil })

	ctx, cancel := context.WithTimeout(context.Background(), resourceShutdownFloor)
	defer cancel()
	began := time.Now()
	err := g.Release(ctx)
	elapsed := time.Since(began)
	t.Logf("收束耗時 %v，結果 %v", elapsed, err)
	require.ErrorContains(t, err, `seal: 釋放 "stalledWorker" 失敗`)
	require.True(t, strings.HasPrefix(err.Error(), `seal: 釋放 "`), "停止檢查依這個開頭判讀")
	require.NoError(t, ctx.Err(), "在期限內返回")
	require.True(t, told.Load())
	require.True(t, usable.Load(), "背景工作停止時金鑰仍可用")
	_, kerr := g.keyManager.EncryptFor(context.Background(), lifecycleProbeRef, "x")
	require.ErrorIs(t, kerr, seal.ErrMaterialSealed)

	var row model.AuditLog
	require.NoError(t, database.DB.Where("path = ?", "/release-phase-probe").First(&row).Error)
	require.NotEmpty(t, row.IntegrityHMAC)
}

// 同時與重複的呼叫都等到同一個結果，停止函式只執行一次。
func TestReleaseConcurrentCallersShareOutcome(t *testing.T) {
	var calls atomic.Int32
	entered, leave := make(chan struct{}), make(chan struct{})
	bag := &seal.ResourceBag{}
	bag.AddFunc("worker", func(context.Context) error {
		calls.Add(1)
		close(entered)
		<-leave
		return errors.New("stop failed")
	})
	g := &appGraph{bag: bag}
	results := make(chan error, 2)
	go func() { results <- g.Release(context.Background()) }()
	<-entered
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, g.Release(expired), context.Canceled, "等待者受自己的期限約束")
	go func() { results <- g.Release(context.Background()) }()
	close(leave)
	for range 2 {
		require.ErrorContains(t, <-results, "stop failed")
	}
	require.EqualValues(t, 1, calls.Load())
}

// 留到收回金鑰之後才釋放的清單：名稱都真的存在，而且不含任何會寫稽核的背景工作。
func TestReleaseAfterKeysListMatchesRegistration(t *testing.T) {
	late := releasedAfterKeys()
	for name := range late {
		if !slices.Contains(expectedReleaseRegistration, name) && name != "localKEK" && name != "vaultClient" {
			t.Errorf("清單上的 %q 不在釋放登記中", name)
		}
	}
	require.ElementsMatch(t, []string{"localKEK", "vaultClient", "keyManager", "auditFailureService", "syslogForwarder",
		"auditIntegrity", "sharedDrive", "alertMatcher", "alertNotifier", "exportSigning", "checkpointSigning"}, keysOf(late))
}

// 有先後約定的項目仍依約定停止：前一項結束才輪到下一項；其餘不互相等待。
func TestReleaseKeepsAgreedStopOrder(t *testing.T) {
	var mu sync.Mutex
	var order []string
	bag := &seal.ResourceBag{}
	for _, name := range expectedReleaseRegistration {
		bag.AddFunc(name, func(context.Context) error {
			// 先停的比較慢，順序若沒有守住就會顛倒
			if name == "rotationReportScheduler" || name == "sessionFiles" {
				time.Sleep(50 * time.Millisecond)
			}
			mu.Lock()
			defer mu.Unlock()
			order = append(order, name)
			return nil
		})
	}
	require.NoError(t, (&appGraph{bag: bag}).Release(context.Background()))
	require.ElementsMatch(t, expectedReleaseRegistration, order, "每一項恰好釋放一次")
	at := func(name string) int { return slices.Index(order, name) }
	for _, pair := range [][2]string{
		{"rotationReportScheduler", "auditExportJobWorker"}, {"auditExportJobWorker", "offsiteUploader"},
		{"sessionFiles", "connectionRegistry"}, {"connectionRegistry", "auditService"}, {"connectionRegistry", "sharedDrive"},
		{"executorHostJobWorkers", "auditService"}, {"sealJournalReplay", "auditService"},
		{"changeSecretScheduler", "alertNotifier"}, {"changeSecretRetryScheduler", "alertNotifier"}, {"accessRequestScheduler", "alertNotifier"},
		{"auditService", "exportSigning"}, {"auditService", "checkpointSigning"}, {"auditIntegrity", "syslogForwarder"},
		{"auditService", "auditIntegrity"}, {"auditIntegrity", "keyManager"}, {"keyManager", "localKEK"},
	} {
		if at(pair[0]) >= at(pair[1]) {
			t.Errorf("%s 應在 %s 之前停止，實際順序 %v", pair[0], pair[1], order)
		}
	}
}

// 關閉連線之後，等連線的處理程序返回才往下走：它們收尾時還會寫稽核。
func TestReleaseWaitsForSocketHandlers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after time.Duration
		done  bool
	}{{"很快收完", 150 * time.Millisecond, true}, {"遲遲不收", 10 * time.Second, false}} {
		t.Run(tc.name, func(t *testing.T) {
			disconnect, entered := make(chan struct{}), make(chan struct{})
			var finished atomic.Bool
			quit := make(chan struct{})
			bag := &seal.ResourceBag{}
			bag.AddFunc("connectionRegistry", func(context.Context) error { close(disconnect); return nil })
			g := &appGraph{bag: bag}
			srv := httptest.NewServer(g.sockets.count(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				close(entered)
				<-disconnect
				select {
				case <-time.After(tc.after):
				case <-quit:
				}
				finished.Store(true)
			})))
			defer srv.Close()
			defer close(quit)
			go func() {
				req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
				if resp, err := http.DefaultClient.Do(req); err == nil {
					_ = resp.Body.Close()
				}
			}()
			<-entered
			ctx, cancel := context.WithTimeout(context.Background(), resourceShutdownFloor)
			defer cancel()
			began := time.Now()
			require.NoError(t, g.Release(ctx))
			require.Equal(t, tc.done, finished.Load())
			require.Less(t, time.Since(began), 1500*time.Millisecond)
		})
	}
}

// 收回金鑰之後釋放的資源也受期限約束：卡住的一項回報未完成，其餘照常釋放。
// 期限已過時每一項仍有短暫時間做完，金鑰的清除不會因此略過。
func TestReleaseBoundsResourcesReleasedAfterKeys(t *testing.T) {
	stalled := make(chan struct{})
	defer close(stalled)
	var wiped atomic.Bool
	var calls atomic.Int32
	bag := &seal.ResourceBag{}
	bag.AddFunc("keyManager", func(context.Context) error {
		time.Sleep(20 * time.Millisecond)
		wiped.Store(true)
		return nil
	})
	bag.AddFunc("syslogForwarder", func(context.Context) error { calls.Add(1); <-stalled; return nil })
	g := &appGraph{bag: bag}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	results := make(chan error, 2)
	began := time.Now()
	for range 2 {
		go func() { results <- g.Release(ctx) }()
	}
	for range 2 {
		select {
		case err := <-results:
			if err == nil || (!strings.HasPrefix(err.Error(), `seal: 釋放 "syslogForwarder" 失敗: `) && !errors.Is(err, context.DeadlineExceeded)) {
				t.Errorf("結果 %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("沒有在期限內返回")
		}
	}
	require.Less(t, time.Since(began), time.Second)
	require.Eventually(t, wiped.Load, time.Second, 5*time.Millisecond, "其餘資源照常釋放")
	require.EqualValues(t, 1, calls.Load())
	require.ErrorContains(t, g.Release(context.Background()), `seal: 釋放 "syslogForwarder" 失敗: `, "之後再呼叫得到同一個結果")
	require.True(t, bag.Released())
}
