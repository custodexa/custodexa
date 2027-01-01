package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/custodexa/backend/internal/seal"
	"github.com/custodexa/backend/internal/shutdown"
)

// 服務圖的收束順序。
//
// 稽核列在寫入當下才簽章，所以會寫稽核或需要金鑰的工作，都要在收回金鑰之前收完：
//
//  1. 停止背景工作與連線，等它們收完（同時進行，有先後約定的除外）。
//  2. 關閉稽核服務，寫出佇列。
//  3. 收回金鑰。
//  4. 釋放其餘資源，每一項同樣受期限約束。
//
// 各階段共用呼叫端給的期限：前面的階段提早到期，為後面留時間，不另外延長。

const (
	// auditCloseReserve 稽核佇列寫出之後，留給收回金鑰與其餘資源的時間。
	auditCloseReserve = 500 * time.Millisecond
	// stopReturnGrace 背景工作的期限到時，再等這麼久，讓遵守期限的停止函式回報自己的結果。
	stopReturnGrace = 100 * time.Millisecond
	// socketReturnWait 關閉連線之後，等處理程序返回的上限。
	socketReturnWait = time.Second

	releaseSessionFiles = "sessionFiles"
	releaseConnections  = "connectionRegistry"
	releaseAuditService = "auditService"
)

// releasedAfterKeys 留到收回金鑰之後才釋放的資源：金鑰與衍生的簽章鑰，以及收尾期間仍要用到的告警與轉發。
//
// 不在這張清單上的都在金鑰仍可用時停止，新增的背景工作不必另外登記。
func releasedAfterKeys() map[string]bool {
	return map[string]bool{
		"localKEK": true, "vaultClient": true, "keyManager": true,
		"auditFailureService": true, "syslogForwarder": true, "auditIntegrity": true,
		"sharedDrive": true, "alertMatcher": true, "alertNotifier": true,
		"exportSigning": true, "checkpointSigning": true,
	}
}

// Release 收束段 2 建構的全部資源。單項失敗不中斷後續；重複呼叫不會重複釋放。
func (g *appGraph) Release(ctx context.Context) error {
	if g == nil || g.bag == nil {
		return nil
	}
	settled := g.settled.do(ctx, func() error {
		return errors.Join(g.stopWorkers(ctx), g.closeAudit(ctx))
	})
	if g.keyManager != nil {
		if err := g.keyManager.DrainMaterial(ctx); err != nil {
			// 還有借用者沒有歸還：金鑰與其餘資源留待下一次呼叫
			return errors.Join(err, settled)
		}
	}
	return errors.Join(settled, g.rested.do(ctx, func() error { return g.releaseRest(ctx) }))
}

// releaseRest 以登記的反序釋放其餘資源，每一項最多等到期限為止。
//
// 期限已過時每一項仍有 stopReturnGrace 可以做完：金鑰與衍生鑰的清除排在最後，不能因為前面用完時間就略過。
func (g *appGraph) releaseRest(ctx context.Context) error {
	var errs []error
	for _, it := range g.bag.Take(func(string) bool { return true }) {
		limit, cancel := context.WithCancel(context.WithoutCancel(ctx))
		if deadline, ok := ctx.Deadline(); ok {
			if floor := time.Now().Add(stopReturnGrace); deadline.Before(floor) {
				deadline = floor
			}
			limit, cancel = context.WithDeadline(context.WithoutCancel(ctx), deadline)
		}
		errs = append(errs, stopWithin(ctx, limit, it))
		cancel()
	}
	return errors.Join(append(errs, g.bag.Release(ctx))...)
}

// releaseLane 有先後約定的項目排在同一列，依登記的反序一個接一個停；其餘各自一列。
func releaseLane(name string) string {
	switch name {
	case releaseSessionFiles, releaseConnections:
		// 先中止下載並寫完結果，才關閉連線
		return releaseConnections
	case "rotationReportScheduler", "auditExportJobWorker", "offsiteUploader":
		// 先停建立工作單的，再停打包的，最後停上傳產物的
		return "exports"
	}
	return name
}

// stopWorkers 停止全部背景工作與連線，在共用的期限內等它們收完。
//
// 各列同時進行，不是全部一個接一個：一項卡住時，其他的仍然立刻停止接新工作，等待的時間也不會被用掉。
// 停止函式不一定自帶期限，所以等待的上限由這裡控制；到期的那一項回報錯誤，不擋住後面的階段。
func (g *appGraph) stopWorkers(ctx context.Context) error {
	late := releasedAfterKeys()
	items := g.bag.Take(func(name string) bool { return name != releaseAuditService && !late[name] })
	wctx, cancel := shutdown.Before(ctx, shutdown.WorkerReserve)
	defer cancel()
	limit, cancelLimit := shutdown.Before(ctx, shutdown.WorkerReserve-stopReturnGrace)
	defer cancelLimit()

	lanes := map[string][]int{}
	for i, it := range items {
		lane := releaseLane(it.Name())
		lanes[lane] = append(lanes[lane], i)
	}
	errs := make([]error, len(items))
	var wg sync.WaitGroup
	for lane, order := range lanes {
		// 背景工作拿到完整的期限，自行以 shutdown.WorkerWait 預留時間的才不會重複預留
		sctx := ctx
		if lane == releaseConnections {
			sctx = wctx
		}
		wg.Go(func() {
			for _, i := range order {
				errs[i] = stopWithin(sctx, limit, items[i])
				if items[i].Name() == releaseConnections {
					// 連線的處理程序返回之前還會寫稽核
					g.sockets.wait(wctx)
				}
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// stopWithin 以 ctx 呼叫停止函式，等到它返回或 limit 到期。
func stopWithin(ctx, limit context.Context, it seal.BagItem) error {
	done := make(chan error, 1)
	go func() { done <- it.Release(ctx) }()
	select {
	case err := <-done:
		return err
	case <-limit.Done():
		return fmt.Errorf("seal: 釋放 %q 失敗: 沒有在期限內停止: %w", it.Name(), limit.Err())
	}
}

// closeAudit 關閉稽核服務並寫出佇列，為收回金鑰留下時間。
func (g *appGraph) closeAudit(ctx context.Context) error {
	reserve := auditCloseReserve
	if deadline, ok := ctx.Deadline(); ok {
		// 期限本來就短時各分一半，不讓佇列完全沒有時間寫出
		reserve = min(reserve, time.Until(deadline)/2)
	}
	actx, cancel := shutdown.Before(ctx, reserve)
	defer cancel()
	var errs []error
	for _, it := range g.bag.Take(func(name string) bool { return name == releaseAuditService }) {
		errs = append(errs, it.Release(actx))
	}
	return errors.Join(errs...)
}

// runOnce 只執行一次並保存結果；重複或同時的呼叫等同一個結果，等待受各自的 ctx 約束。
type runOnce struct {
	mu   sync.Mutex
	done chan struct{}
	err  error
}

func (o *runOnce) do(ctx context.Context, run func() error) error {
	o.mu.Lock()
	if done := o.done; done != nil {
		o.mu.Unlock()
		select {
		case <-done:
			return o.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	o.done = make(chan struct{})
	o.mu.Unlock()
	o.err = run()
	close(o.done)
	return o.err
}

// socketCount 進行中的 WebSocket 請求數。HTTP 監聽收束時不等這些請求，收束服務圖時自己等。
type socketCount struct{ active atomic.Int64 }

// count 包住 next，計入升級為 WebSocket 的請求。
func (c *socketCount) count(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			c.active.Add(1)
			defer c.active.Add(-1)
		}
		next.ServeHTTP(w, r)
	})
}

// wait 等處理程序全部返回，最多 socketReturnWait。
func (c *socketCount) wait(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, socketReturnWait)
	defer cancel()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for c.active.Load() > 0 {
		select {
		case <-poll.C:
		case <-ctx.Done():
			log.Printf("警告: 關閉連線之後仍有 %d 條沒有收完", c.active.Load())
			return
		}
	}
}
