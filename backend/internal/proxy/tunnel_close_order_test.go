package proxy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// 強制結束與逾時都先執行收線的第一步（中止下載），再通知客戶端。
// 佔住寫鎖代表客戶端不收資料：通知會停住，第一步仍要已經做完，而且只做一次。
func TestCloseActionRunsBeforeNotifyingClient(t *testing.T) {
	for name, end := range map[string]func(*Tunnel){
		"強制結束": func(x *Tunnel) { _ = x.Disconnect() },
		"最長時限": func(x *Tunnel) { x.SetTimeouts(0, time.Nanosecond); x.pumpTimeout() },
		"閒置時限": func(x *Tunnel) { x.SetTimeouts(time.Nanosecond, 0); x.pumpTimeout() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // 逾時每 15 秒才檢查一次，一起等
			ws, _ := wsPair(t)
			x := NewTunnel(ws, nil, nil, nil, nil)
			ran := make(chan struct{}, 4)
			x.SetOnClose(func() { ran <- struct{}{} })
			x.mu.Lock()
			done := make(chan struct{})
			go func() { defer close(done); end(x) }()
			early := false
			select {
			case <-ran:
				early = true
			case <-time.After(tunnelTimeoutCheckInterval + 10*time.Second):
			}
			returned := false
			select {
			case <-done:
				returned = true
			default:
			}
			x.mu.Unlock()
			<-done
			require.True(t, early, "通知停住時，收線的第一步還沒執行")
			require.False(t, returned, "寫鎖還佔著，不該已經返回")
			require.Empty(t, ran, "只執行一次")
		})
	}
}
