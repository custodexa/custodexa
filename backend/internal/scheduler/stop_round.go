package scheduler

import (
	"context"
	"log"
	"time"

	"github.com/custodexa/backend/internal/shutdown"
	"github.com/robfig/cron/v3"
)

// roundStopGrace 停止時等進行中一輪結束的時間，與主機工作相同。
const roundStopGrace = 5 * time.Second

// stopRound 停止排程，並等進行中的一輪結束。
//
// 一輪要等多久取決於對方主機與資料庫，所以到期不算收束失敗，只記日誌：封存與停止服務照常完成。
// 沒結束的那一輪拿不到金鑰，交易會回滾；候選憑證留在資料庫，下次啟動後由重試排程接手。
func stopRound(ctx context.Context, c *cron.Cron, tag string) {
	ctx, cancel := shutdown.WorkerWait(ctx, roundStopGrace)
	defer cancel()
	select {
	case <-c.Stop().Done():
	case <-ctx.Done():
		log.Printf("[%s] 停止時進行中的一輪還沒結束，不再等待", tag)
	}
}
