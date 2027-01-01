package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/middleware"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/seal"
)

// 發布服務圖之後，經由對外的處理程序進來的 WebSocket 會計入，收束時等它返回。
func TestPublishedGraphWaitsForSockets(t *testing.T) {
	env := newSealIntegrationEnv(t)
	disconnect, entered := make(chan struct{}), make(chan struct{})
	var finished atomic.Bool
	engine := gin.New()
	engine.GET("/ws", func(*gin.Context) {
		close(entered)
		<-disconnect
		time.Sleep(150 * time.Millisecond)
		finished.Store(true)
	})
	bag := &seal.ResourceBag{}
	bag.AddFunc(releaseConnections, func(context.Context) error { close(disconnect); return nil })
	g := &appGraph{bag: bag, engine: engine}
	publishStage2(g, env.machine, env.swap, nil, &bootstrapPendingState{})

	srv := httptest.NewServer(env.swap)
	defer srv.Close()
	go func() {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ws", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("請求沒有進到處理程序")
	}
	require.NoError(t, g.Release(context.Background()))
	require.True(t, finished.Load(), "處理程序返回之前就收束完了")
}

// 一項還在等時，其他項目已經收到停止通知：兩項互相等對方收到，任何先後順序的排隊都會卡住。
func TestReleaseTellsEveryWorkerWithoutWaiting(t *testing.T) {
	bag := &seal.ResourceBag{}
	told := map[string]chan struct{}{"workerA": make(chan struct{}), "workerB": make(chan struct{})}
	for name, peer := range map[string]string{"workerA": "workerB", "workerB": "workerA"} {
		bag.AddFunc(name, func(ctx context.Context) error {
			close(told[name])
			select {
			case <-told[peer]:
				return nil
			case <-time.After(2 * time.Second):
				t.Errorf("%s 還在等時，%s 沒有收到停止通知", name, peer)
				return nil
			}
		})
	}
	require.NoError(t, (&appGraph{bag: bag}).Release(context.Background()))
}

// 還有人在用金鑰時，收束提早返回，其餘資源不釋放；歸還之後再呼叫才釋放。
func TestReleaseKeepsRestWhileKeysInUse(t *testing.T) {
	g := startReleaseGraph(t, newSealIntegrationEnv(t))
	t.Cleanup(func() { _ = g.Release(context.Background()) })
	var released, stopped atomic.Int32
	bag := &seal.ResourceBag{}
	bag.AddFunc("keyManager", func(context.Context) error { released.Add(1); return nil })
	bag.AddFunc("worker", func(context.Context) error { stopped.Add(1); return nil })
	partial := &appGraph{bag: bag, keyManager: g.keyManager}

	lease, err := g.keyManager.MaterialGate().Borrow()
	require.NoError(t, err)
	giveBack := sync.OnceFunc(func() { lease.Finish(func(bool) {}) })
	defer giveBack()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	require.ErrorIs(t, partial.Release(ctx), context.Canceled)
	require.Zero(t, released.Load(), "金鑰還在用，不能釋放")
	require.False(t, bag.Released())

	giveBack()
	require.NoError(t, partial.Release(context.Background()))
	require.EqualValues(t, 1, released.Load())
	require.EqualValues(t, 1, stopped.Load(), "已停止的不重複停")
}

// 稽核服務的期限比整體早半秒，留給收回金鑰與其餘資源；期限本來就短時各分一半。
func TestReleaseReservesTimeAfterAudit(t *testing.T) {
	for _, tc := range []struct{ budget, reserve time.Duration }{
		{4 * time.Second, 500 * time.Millisecond},
		{400 * time.Millisecond, 200 * time.Millisecond},
	} {
		t.Run(tc.budget.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), tc.budget)
			defer cancel()
			whole, _ := ctx.Deadline()
			var got time.Duration
			bag := &seal.ResourceBag{}
			bag.AddFunc(releaseAuditService, func(actx context.Context) error {
				deadline, ok := actx.Deadline()
				require.True(t, ok)
				got = whole.Sub(deadline)
				return nil
			})
			require.NoError(t, (&appGraph{bag: bag}).Release(ctx))
			require.InDelta(t, tc.reserve, got, float64(50*time.Millisecond))
		})
	}
}

// 組裝後的任務回報在金鑰收回之後回錯並整筆回滾，不留下沒有簽章的稽核列。
func TestAgentTaskReportRollsBackAfterKeysClosed(t *testing.T) {
	g := startReleaseGraph(t, newSealIntegrationEnv(t))
	t.Cleanup(func() { _ = g.Release(context.Background()) })
	require.NoError(t, database.DB.AutoMigrate(&model.AccessRequest{}, &model.AccessRequestItem{}, &model.AgentTaskReport{}))
	owner, agent := uint(1), uint(9001)
	require.NoError(t, database.DB.Create(&model.User{ID: agent, Username: "agent", Kind: model.KindAgent, OwnerUserID: &owner}).Error)
	task := model.AccessRequest{RequesterID: owner, ExecutorUserID: &agent, AssetID: 1, Reason: "task", RequestedDurationMinutes: 30,
		Status: model.AccessRequestPending, PendingExpiresAt: time.Now().Add(time.Hour)}
	require.NoError(t, database.DB.Create(&task).Error)

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("userID", agent)
		c.Set("username", "agent")
		middleware.SetPrincipal(c, authz.NewPrincipal(agent, authz.TokenFacts{}, nil))
	})
	r.POST("/reports/:id", g.deps.accessRequest.SubmitReport)
	submit := func() int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/reports/"+strconv.FormatUint(uint64(task.ID), 10), strings.NewReader(`{"body":"done"}`)))
		return w.Code
	}
	count := func() (reports, audits int64) {
		require.NoError(t, database.DB.Model(&model.AgentTaskReport{}).Count(&reports).Error)
		require.NoError(t, database.DB.Model(&model.AuditLog{}).Where("resource = ? AND user_id = ?", model.ResourceAccessRequest, agent).Count(&audits).Error)
		return reports, audits
	}
	require.Equal(t, http.StatusCreated, submit())
	reports, audits := count()
	require.EqualValues(t, 1, reports)
	require.EqualValues(t, 1, audits)

	require.NoError(t, g.keyManager.DrainMaterial(context.Background()))
	// 第一份之後要結案才能再交；這裡只看寫入結果
	require.NoError(t, database.DB.Model(&task).Update("closed_at", time.Now().Add(-time.Minute)).Error)
	require.NotEqual(t, http.StatusCreated, submit())
	reports, audits = count()
	require.EqualValues(t, 1, reports, "回報與稽核一起回滾")
	require.EqualValues(t, 1, audits)
}
