package audit

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 目的地接受連線之後就不再回應時，停止不必等到連線或寫入逾時，也不把停止當成轉發失效回報。
func TestSyslogStopDoesNotWaitForUnresponsiveCollector(t *testing.T) {
	for _, tc := range []struct{ name, protocol string }{
		{"握手中", model.SyslogProtocolTCPTLS},
		{"寫入中", model.SyslogProtocolTCP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()
			accepted := make(chan net.Conn, 4)
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					accepted <- conn
				}
			}()
			db := setupSyslogDB(t)
			require.NoError(t, db.Create(&model.SyslogSetting{ID: 1, Enabled: true, Host: "127.0.0.1",
				Port: ln.Addr().(*net.TCPAddr).Port, Protocol: tc.protocol}).Error)
			f := NewSyslogForwarder(db)
			var failures atomic.Int32
			f.SetFailureReporter(func(string, string, map[string]string, bool) { failures.Add(1) })
			f.Start()
			// 大到塞不進傳送緩衝，對方不讀就會停在寫入
			require.True(t, f.enqueue(syslogEvent{msgID: "audit", payload: make([]byte, 32<<20)}))
			select {
			case conn := <-accepted:
				defer conn.Close()
			case <-time.After(3 * time.Second):
				t.Fatal("沒有連上收集端")
			}
			began := time.Now()
			f.Stop()
			elapsed := time.Since(began)
			t.Logf("停止耗時 %v", elapsed)
			require.Less(t, elapsed, 1500*time.Millisecond)
			select {
			case <-f.doneCh:
			case <-time.After(time.Second):
				t.Fatal("送信迴圈沒有結束")
			}
			require.Zero(t, failures.Load())
		})
	}
}
