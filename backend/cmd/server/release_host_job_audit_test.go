package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/authz"
)

// stalledHost 接受連線但不回應的主機：主機動作停在連線中，直到 finish 斷開連線。
type stalledHost struct {
	port    int
	entered chan struct{}
	finish  func()
}

func newStalledHost(t *testing.T) *stalledHost {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	h := &stalledHost{port: ln.Addr().(*net.TCPAddr).Port, entered: make(chan struct{}, 8)}
	closed := false
	h.finish = func() {
		if !closed {
			closed = true
			_ = ln.Close()
			close(done)
		}
	}
	t.Cleanup(h.finish)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			h.entered <- struct{}{}
			go func() { <-done; _ = conn.Close() }()
		}
	}()
	return h
}

// newReleaseEnv 主機工作的交易裡會另外讀資料庫，共用環境的單一連線會等到自己；這裡改用可以同時讀取的連線。
func newReleaseEnv(t *testing.T) *sealIntegrationEnv {
	t.Helper()
	env := newSealIntegrationEnv(t)
	var file string
	require.NoError(t, database.DB.Raw("SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&file).Error)
	db, err := gorm.Open(sqlite.Open(file+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_txlock=immediate"),
		database.NewGormConfig(logger.Discard))
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	pool.SetMaxOpenConns(8)
	prev := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = prev; _ = pool.Close() })
	return env
}

func startReleaseGraph(t *testing.T, env *sealIntegrationEnv) *appGraph {
	t.Helper()
	kek, err := buildUIKEKProvider([]byte(testInitialKEK))
	require.NoError(t, err)
	g, err := runStage2(context.Background(), env.s1, kek, nil, nil)
	if err != nil && g != nil {
		_ = g.Release(context.Background())
	}
	require.NoError(t, err)
	return g
}

// runningHostJob 送出一台的主機工作，等到它真的連上主機才回傳項目。
func runningHostJob(t *testing.T, g *appGraph, h *stalledHost) model.ExecutorHostJobItem {
	t.Helper()
	// 這些表與部分唯一索引只由 migration 建立
	require.NoError(t, database.DB.AutoMigrate(&model.ExecutorHostJob{}, &model.ExecutorHostJobItem{}, &model.ExecutorHostProvision{},
		&model.CredentialJobAuthorization{}, &model.AssetHostKey{}, &model.ExecutorLoginCheck{}, &model.HostAccountScan{}))
	require.NoError(t, database.DB.Exec("CREATE UNIQUE INDEX IF NOT EXISTS uniq_executor_host_job_items_active ON executor_host_job_items (asset_id) WHERE status IN ('queued','running')").Error)
	ctx := context.WithValue(context.Background(), "userID", uint(1)) //nolint:staticcheck // 沿用既有的 context 鍵
	ctx = context.WithValue(ctx, "username", "admin")                 //nolint:staticcheck
	principal, err := authz.NewResolver(database.DB).ResolveUser(1, authz.TokenFacts{})
	require.NoError(t, err)
	ctx = authz.ContextWithPrincipal(ctx, principal)
	assets, err := asset.NewAssetService(g.keyManager, "localhost", 4822, audit.NewTxSink())
	require.NoError(t, err)
	assets.SetTopologyPermissionPort(authz.TopologyPermissionAdapter{})
	target, err := assets.Create(asset.WithSystemCaller(ctx), &asset.CreateAssetRequest{
		Name: "release-host", Protocol: model.ProtocolSSH, Host: "127.0.0.1", Port: h.port,
		Username: "seed", Password: "seed-pw", CreatedBy: 1,
	})
	require.NoError(t, err)
	out, err := g.deps.executorHostJobs.SubmitJob(ctx, &asset.ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision,
		AssetIDs: []uint{target.ID}, AccountName: "cx-exec", KeySource: model.ExecutorHostKeySourceGenerate,
		SourceMode: model.ExecutorHostSourceNone})
	require.NoError(t, err)
	select {
	case <-h.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("主機項目沒有開始連線")
	}
	var item model.ExecutorHostJobItem
	require.NoError(t, database.DB.Where("job_id = ?", out.ID).First(&item).Error)
	require.Equal(t, model.ExecutorHostItemRunning, item.Status)
	return item
}

// requireAuditIntact 每一列都有簽章，且重新計算相符。完整性服務取自再次啟動的服務圖。
func requireAuditIntact(t *testing.T) {
	t.Helper()
	var unsigned []model.AuditLog
	require.NoError(t, database.DB.Where("integrity_hmac = '' OR integrity_hmac IS NULL").Order("id").Find(&unsigned).Error)
	for _, r := range unsigned {
		t.Errorf("稽核列 %d 沒有簽章（action=%s resource=%s details=%s）", r.ID, r.Action, r.Resource, r.Details)
	}
	report, err := audit.GetAuditIntegrity().Verify(database.DB, time.Time{}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	t.Logf("完整性驗證：checked=%d passed=%d mismatched=%d %v", report.Checked, report.Passed, report.Mismatched, report.MismatchedIDs)
	require.Positive(t, report.Checked)
	require.Zero(t, report.Mismatched)
}

// 停止服務時有主機工作在進行中：等它收完才收回金鑰，收尾寫下的每一列都通得過完整性驗證。
func TestReleaseSignsHostJobClosingAudit(t *testing.T) {
	env := newReleaseEnv(t)
	host := newStalledHost(t)
	g := startReleaseGraph(t, env)
	item := runningHostJob(t, g, host)

	ctx, cancel := context.WithTimeout(context.Background(), resourceShutdownFloor)
	defer cancel()
	// 停止開始之後才有結果：收尾的稽核一定是在收束期間寫下的
	time.AfterFunc(500*time.Millisecond, host.finish)
	began := time.Now()
	require.NoError(t, g.Release(ctx))
	t.Logf("收束耗時 %v", time.Since(began))

	require.NoError(t, database.DB.First(&item, item.ID).Error)
	require.Equal(t, model.ExecutorHostItemFailed, item.Status, "項目在停止之前收完")
	var closing int64
	require.NoError(t, database.DB.Model(&model.AuditLog{}).Where("created_at >= ?", began).Count(&closing).Error)
	require.Positive(t, closing, "收束期間有寫下稽核")

	next := startReleaseGraph(t, env)
	defer func() { _ = next.Release(context.Background()) }()
	requireAuditIntact(t)
}

// 到期仍沒收完：期限內返回，項目維持執行中；之後才有結果的收尾整筆回滾，不留下沒有簽章的列。
// 下次啟動收為中斷，並補一筆有簽章的結束稽核。
func TestReleaseLeavesOverrunHostJobForNextStart(t *testing.T) {
	env := newReleaseEnv(t)
	host := newStalledHost(t)
	g := startReleaseGraph(t, env)
	item := runningHostJob(t, g, host)

	ctx, cancel := context.WithTimeout(context.Background(), resourceShutdownFloor)
	defer cancel()
	began := time.Now()
	err := g.Release(ctx)
	elapsed := time.Since(began)
	t.Logf("收束耗時 %v，結果 %v", elapsed, err)
	require.Greater(t, elapsed, time.Second, "有等過進行中的項目")
	require.NoError(t, ctx.Err(), "在資源收束的期限內返回")
	require.ErrorIs(t, g.keyManager.DrainMaterial(context.Background()), nil)
	_, kerr := g.keyManager.EncryptFor(context.Background(), lifecycleProbeRef, "x")
	require.Error(t, kerr, "到期也要收回金鑰")

	// 金鑰收回之後才有結果
	host.finish()
	require.Never(t, func() bool {
		var n int64
		require.NoError(t, database.DB.Model(&model.AuditLog{}).Where("integrity_hmac = '' OR integrity_hmac IS NULL").Count(&n).Error)
		return n != 0
	}, 1500*time.Millisecond, 50*time.Millisecond, "沒有留下沒有簽章的列")
	require.NoError(t, database.DB.First(&item, item.ID).Error)
	require.Equal(t, model.ExecutorHostItemRunning, item.Status)

	next := startReleaseGraph(t, env)
	defer func() { _ = next.Release(context.Background()) }()
	require.Eventually(t, func() bool {
		require.NoError(t, database.DB.First(&item, item.ID).Error)
		return item.Status == model.ExecutorHostItemInterrupted
	}, 10*time.Second, 50*time.Millisecond, "下次啟動收為中斷")
	var end model.AuditLog
	require.NoError(t, database.DB.Where("details LIKE ? AND status = ?", "%"+item.CorrelationID+"%", model.StatusUnknown).First(&end).Error)
	require.NotEmpty(t, end.IntegrityHMAC)
	requireAuditIntact(t)
}
