// Package shutdown 分配背景工作和後續資源共用的關機期限。
package shutdown

import (
	"context"
	"time"
)

// WorkerWait 以同一個絕對期限限制各工作者的等待，保留檔案及稽核收尾時間。
// 只停止等待，不取消已送到主機或通知端的動作。
func WorkerWait(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	const reserve = 2250 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline.Add(-reserve)))
	}
	return context.WithTimeout(ctx, limit)
}
