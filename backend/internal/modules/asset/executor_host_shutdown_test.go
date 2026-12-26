package asset

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/config"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
)

func TestHostStopLeavesTimeForAudit(t *testing.T) {
	db := setupCredentialDB(t)
	e := newJobEnv(t, db)
	entered, release := make(chan struct{}), make(chan struct{})
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		close(entered)
		<-release
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.submit(provisionReq(e.hosts("shutdown", 1)...))
	e.start()
	defer func() { close(release); e.jobs.Stop(); e.jobs.workers.wg.Wait() }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("主機項目未開始")
	}

	// 監聽已耗盡五秒，資源收尾只剩保底四秒。
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	e.jobs.StopContext(ctx)
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline)

	// 暫時占住唯一的連線，確保關機時還有待寫的列。
	pool, err := db.DB()
	require.NoError(t, err)
	conn, err := pool.Conn(context.Background())
	require.NoError(t, err)
	logs := audit.NewAuditLogService(&config.FeatureFlags{AuditLogEnabled: true, AsyncAuditEnabled: true})
	for range 100 {
		logs.Log(&audit.AuditLogEntry{Username: "shutdown", Action: model.ActionLogin, Resource: model.ResourceAuth, Status: model.StatusFailure, Method: "GET", Path: "/shutdown"})
	}
	depth := logs.QueueDepth()
	require.NoError(t, conn.Close())
	err = logs.Shutdown(ctx)
	var rows int64
	require.NoError(t, db.Model(&model.AuditLog{}).Where("path = ?", "/shutdown").Count(&rows).Error)
	t.Logf("remaining=%v rows=%d err=%v", remaining, rows, err)
	require.Positive(t, depth)
	require.GreaterOrEqual(t, remaining, 2*time.Second)
	require.NoError(t, err)
	require.EqualValues(t, 100, rows)
}
