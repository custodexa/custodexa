package scheduler

import (
	"bytes"
	"context"
	"log"
	"testing"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/shutdown"
)

type stoppable struct {
	cron *cron.Cron
	stop func(context.Context)
}

func stoppables() map[string]stoppable {
	credentials := NewChangeSecretScheduler(nil, nil)
	retries := NewChangeSecretRetryScheduler(nil)
	reports := NewRotationReportScheduler(nil)
	return map[string]stoppable{
		"改密":   {credentials.cron, credentials.StopContext},
		"改密重試": {retries.cron, retries.StopContext},
		"定期報告": {reports.cron, reports.StopContext},
	}
}

// startRound 觸發一輪，停在執行中直到 leave 關閉。
func startRound(s stoppable) (leave chan struct{}) {
	entered, leave := make(chan struct{}, 8), make(chan struct{})
	s.cron.Schedule(cron.Every(time.Second), cron.FuncJob(func() { entered <- struct{}{}; <-leave }))
	s.cron.Start()
	<-entered
	return leave
}

// 停止時等進行中的一輪結束：它還會寫稽核、用到金鑰。
func TestStopWaitsForRunningRound(t *testing.T) {
	for name, s := range stoppables() {
		t.Run(name, func(t *testing.T) {
			leave := startRound(s)
			stopped := make(chan struct{})
			go func() { s.stop(context.Background()); close(stopped) }()
			select {
			case <-stopped:
				t.Error("進行中的一輪還沒結束就返回")
			case <-time.After(200 * time.Millisecond):
			}
			close(leave)
			select {
			case <-stopped:
			case <-time.After(3 * time.Second):
				t.Fatal("結束之後沒有返回")
			}
		})
	}
}

// 到期仍沒結束：在保留給後續收束的時間之前返回，並留下日誌。
func TestStopGivesUpOnStalledRound(t *testing.T) {
	for name, s := range stoppables() {
		t.Run(name, func(t *testing.T) {
			leave := startRound(s)
			defer close(leave)
			var out bytes.Buffer
			prev := log.Writer()
			log.SetOutput(&out)
			defer log.SetOutput(prev)
			ctx, cancel := context.WithTimeout(context.Background(), shutdown.WorkerReserve+200*time.Millisecond)
			defer cancel()
			stopped := make(chan struct{})
			go func() { s.stop(ctx); close(stopped) }()
			select {
			case <-stopped:
			case <-time.After(1500 * time.Millisecond):
				t.Fatal("到期後沒有返回")
			}
			require.NoError(t, ctx.Err(), "後面的收束還有時間")
			require.Contains(t, out.String(), "進行中的一輪還沒結束")
		})
	}
}
