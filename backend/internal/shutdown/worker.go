// Package shutdown 分配背景工作和後續資源共用的關機期限。
package shutdown

import (
	"context"
	"time"
)

// WorkerReserve 背景工作停止等待時，留給檔案、稽核與金鑰收尾的時間。
const WorkerReserve = 2250 * time.Millisecond

// WorkerWait 以同一個絕對期限限制各工作者的等待，保留檔案及稽核收尾時間。
// 只停止等待，不取消已送到主機或通知端的動作。
func WorkerWait(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline.Add(-WorkerReserve)))
	}
	return context.WithTimeout(ctx, limit)
}

// Before 比 ctx 的期限提早 reserve 到期。ctx 沒有期限時不另外設限。
func Before(ctx context.Context, reserve time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok {
		return context.WithDeadline(ctx, deadline.Add(-reserve))
	}
	return context.WithCancel(ctx)
}
