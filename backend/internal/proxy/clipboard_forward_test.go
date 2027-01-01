package proxy

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/pkg/guacamole"
)

// 剪貼簿轉送紀錄：比對完整的日誌行，並確認整份服務日誌沒有測試用的內容。

const clipSecret = "clip-secret-剪貼簿內容"

// serviceLog 攔下測試期間的整份服務日誌，不只看紀錄自己那一行
type serviceLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *serviceLog) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *serviceLog) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func captureServiceLog(t *testing.T) *serviceLog {
	t.Helper()
	s := &serviceLog{}
	out, flags := log.Writer(), log.Flags()
	log.SetOutput(s)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(out); log.SetFlags(flags) })
	return s
}

// clipLines 依序取出轉送紀錄的行
func (s *serviceLog) clipLines() []string {
	lines := []string{}
	for _, l := range strings.Split(s.String(), "\n") {
		if strings.HasPrefix(l, "[Clipboard]") {
			lines = append(lines, l)
		}
	}
	return lines
}

// requireClip 等到行數足夠後比對全部的紀錄行，並檢查整份日誌不含內容與用戶端給的文字
func (s *serviceLog) requireClip(t *testing.T, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	require.Eventually(t, func() bool { return len(s.clipLines()) >= len(want) }, 3*time.Second, 5*time.Millisecond, "紀錄行數不足：%v", s.clipLines())
	time.Sleep(20 * time.Millisecond) // 多記的行也要看得到
	require.Equal(t, want, s.clipLines())
	for _, leak := range []string{clipSecret, b64(clipSecret), "text/", "secret-mime", "secret-name"} {
		require.NotContains(t, s.String(), leak)
	}
}

func clipLine(session uint, direction string, size int, forwarded bool) string {
	return fmt.Sprintf("[Clipboard] session=%d direction=%s bytes=%d forwarded=%t", session, direction, size, forwarded)
}

func clipStream(idx string) []*guacamole.Instruction {
	return []*guacamole.Instruction{gi("clipboard", idx, "text/plain"), gi("blob", idx, b64(clipSecret)), gi("end", idx)}
}

// 兩個方向各一筆成功；經過真正的隧道
func TestClipboardForwardSuccess(t *testing.T) {
	logs := captureServiceLog(t)
	r := newChannelRig(t, nil, 21)
	r.clientSends(clipStream("1")...)
	r.received()
	logs.requireClip(t, clipLine(21, "send", len(clipSecret), true))
	r.guacdSends(clipStream("1")...)
	r.received()
	logs.requireClip(t, clipLine(21, "send", len(clipSecret), true), clipLine(21, "recv", len(clipSecret), true))
}

// 開啟串流的指令就寫入失敗：兩個方向都只記一行未成功
func TestClipboardForwardOpenWriteFails(t *testing.T) {
	t.Run("send", func(t *testing.T) {
		logs := captureServiceLog(t)
		srv, cli := wsPair(t)
		tunnel := NewTunnel(srv, &Connection{}, nil, nil, nil) // 對圖形閘道的連線不存在，寫入必失敗
		tunnel.SetSessionID(22)
		require.NoError(t, cli.WriteMessage(websocket.TextMessage, []byte(clipStream("1")[0].Encode())))
		require.ErrorContains(t, tunnel.pumpWebSocketToGuacamole(), "寫入 Guacamole 失敗")
		logs.requireClip(t, clipLine(22, "send", 0, false))
	})
	t.Run("recv", func(t *testing.T) {
		logs := captureServiceLog(t)
		g := newFakeGuacd(t)
		conn := g.dial(t)
		srv, _ := wsPair(t)
		tunnel := NewTunnel(srv, conn, nil, nil, nil)
		tunnel.SetSessionID(22)
		require.NoError(t, srv.Close())
		_, err := g.accepted(t).Write([]byte(clipStream("1")[0].Encode()))
		require.NoError(t, err)
		require.ErrorContains(t, tunnel.pumpGuacamoleToWebSocket(), "寫入 WebSocket 失敗")
		logs.requireClip(t, clipLine(22, "recv", 0, false))
	})
}

// 中途寫入失敗：大小是失敗之前已轉送的部分
func TestClipboardForwardWriteFailsMidway(t *testing.T) {
	logs := captureServiceLog(t)
	g := newFakeGuacd(t)
	conn := g.dial(t)
	srv, cli := wsPair(t)
	tunnel := NewTunnel(srv, conn, nil, nil, nil)
	tunnel.SetSessionID(23)
	done := make(chan error, 1)
	go func() { done <- tunnel.pumpWebSocketToGuacamole() }()
	send := func(in *guacamole.Instruction) {
		require.NoError(t, cli.WriteMessage(websocket.TextMessage, []byte(in.Encode())))
	}
	in := clipStream("1")
	send(in[0])
	send(in[1])
	require.Eventually(t, func() bool {
		tunnel.sendForward.mu.Lock()
		defer tunnel.sendForward.mu.Unlock()
		return tunnel.sendForward.streams["1"] == len(clipSecret)
	}, 3*time.Second, 5*time.Millisecond, "第一段內容應已轉送")
	require.NoError(t, conn.Close())
	send(in[1])
	require.ErrorContains(t, <-done, "寫入 Guacamole 失敗")
	logs.requireClip(t, clipLine(23, "send", len(clipSecret), false))
}

// 取回方向的結束指令寫不到瀏覽器：內容都送出了，仍是未成功
func TestClipboardForwardEndWriteFailsToClient(t *testing.T) {
	logs := captureServiceLog(t)
	g := newFakeGuacd(t)
	conn := g.dial(t)
	guacd := g.accepted(t)
	srv, cli := wsPair(t)
	tunnel := NewTunnel(srv, conn, nil, nil, nil)
	tunnel.SetSessionID(33)
	done := make(chan error, 1)
	go func() { done <- tunnel.pumpGuacamoleToWebSocket() }()
	in := clipStream("1")
	for _, op := range in[:2] {
		_, err := guacd.Write([]byte(op.Encode()))
		require.NoError(t, err)
		_, _, err = cli.ReadMessage()
		require.NoError(t, err)
	}
	require.NoError(t, srv.Close())
	_, err := guacd.Write([]byte(in[2].Encode()))
	require.NoError(t, err)
	require.ErrorContains(t, <-done, "寫入 WebSocket 失敗")
	logs.requireClip(t, clipLine(33, "recv", len(clipSecret), false))
}

// 結束指令寫入失敗也是未成功
func TestClipboardForwardEndWriteFails(t *testing.T) {
	logs := captureServiceLog(t)
	l := newClipboardForwardLog(24, "send")
	in := clipStream("1")
	l.Observe(in[0], true)
	l.Observe(in[1], true)
	l.Observe(in[2], false)
	l.FinishOpen()
	logs.requireClip(t, clipLine(24, "send", len(clipSecret), false))
}

// 還沒結束就斷線：記一行未成功，重複收線不重複記
func TestClipboardForwardDisconnectMidway(t *testing.T) {
	logs := captureServiceLog(t)
	var tunnel *Tunnel
	r := newChannelRigWith(t, nil, 25, func(tn *Tunnel) { tunnel = tn })
	r.clientSends(clipStream("1")[:2]...)
	r.received()
	logs.requireClip(t)
	require.NoError(t, r.client.Close())
	logs.requireClip(t, clipLine(25, "send", len(clipSecret), false))
	require.NoError(t, tunnel.Close())
	logs.requireClip(t, clipLine(25, "send", len(clipSecret), false))
}

// 超過內容留存上限時仍記完整大小，分段累加
func TestClipboardForwardBeyondRetentionLimit(t *testing.T) {
	logs := captureServiceLog(t)
	r := newChannelRig(t, nil, 26)
	const chunk, n = 6000, 20
	require.Greater(t, chunk*n, clipboardMaxBytes)
	body := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), chunk))
	r.clientSends(gi("clipboard", "1", "text/plain"))
	for range n {
		r.clientSends(gi("blob", "1", body))
	}
	r.clientSends(gi("end", "1"))
	r.received()
	logs.requireClip(t, clipLine(26, "send", chunk*n, true))
	require.NotContains(t, logs.String(), "xxxx")
}

// 非文字與空的內容也記；用戶端給的類型文字不進日誌
func TestClipboardForwardNonText(t *testing.T) {
	logs := captureServiceLog(t)
	r := newChannelRig(t, nil, 27)
	r.clientSends(gi("clipboard", "1", "image/secret-mime"), gi("blob", "1", b64("12345")), gi("end", "1"),
		gi("clipboard", "1", "text/plain"), gi("end", "1"))
	r.received()
	logs.requireClip(t, clipLine(27, "send", 5, true), clipLine(27, "send", 0, true))
}

// 同一個編號先後兩筆：大小各自計算。前一筆沒有結束就開下一筆時，前一筆是未成功
func TestClipboardForwardSameIndexTwice(t *testing.T) {
	logs := captureServiceLog(t)
	r := newChannelRig(t, nil, 28)
	r.clientSends(clipStream("1")...)
	r.clientSends(gi("clipboard", "1", "text/plain"), gi("blob", "1", b64("abc")))
	r.clientSends(gi("clipboard", "1", "text/plain"), gi("blob", "1", b64("defg")), gi("end", "1"))
	r.received()
	logs.requireClip(t, clipLine(28, "send", len(clipSecret), true), clipLine(28, "send", 3, false), clipLine(28, "send", 4, true))
}

// 編號在結束前被其他種類的串流重用：剪貼簿以未成功結束，之後的內容與結束指令不算它的
func TestClipboardForwardIndexReused(t *testing.T) {
	later := []*guacamole.Instruction{gi("blob", "5", b64("other-stream-content")), gi("end", "5")}
	for name, open := range map[string]*guacamole.Instruction{
		"file": gi("file", "5", "x/y", "secret-name"), "put": gi("put", "0", "5", "x/y", "/secret-name"),
		"pipe": gi("pipe", "5", "x/y", "secret-name"), "argv": gi("argv", "5", "x/y", "secret-name"),
		"audio": gi("audio", "5", "audio/wav"),
	} {
		t.Run("send/"+name, func(t *testing.T) {
			logs := captureServiceLog(t)
			r := newChannelRig(t, nil, 29)
			r.clientSends(clipStream("5")[:2]...)
			r.clientSends(append([]*guacamole.Instruction{open}, later...)...)
			r.received()
			logs.requireClip(t, clipLine(29, "send", len(clipSecret), false))
		})
	}
	// 往客戶端的 file、body 一律不轉送，但仍佔用編號
	for name, open := range map[string]*guacamole.Instruction{
		"file": gi("file", "5", "x/y", "secret-name"), "body": gi("body", "0", "5", "x/y", "/secret-name"),
		"img": gi("img", "5", "14", "0", "image/png", "0", "0"), "video": gi("video", "5", "0", "video/mp4"),
	} {
		t.Run("recv/"+name, func(t *testing.T) {
			logs := captureServiceLog(t)
			r := newChannelRig(t, nil, 29)
			r.guacdSends(clipStream("5")[:2]...)
			r.guacdSends(append([]*guacamole.Instruction{open}, later...)...)
			r.received()
			logs.requireClip(t, clipLine(29, "recv", len(clipSecret), false))
		})
	}
	// 物件編號與剪貼簿編號相同時不算重用
	t.Run("put 的物件編號", func(t *testing.T) {
		logs := captureServiceLog(t)
		r := newChannelRig(t, nil, 29)
		in := clipStream("5")
		r.clientSends(in[0], gi("put", "5", "6", "x/y", "/secret-name"), in[1], in[2])
		r.received()
		logs.requireClip(t, clipLine(29, "send", len(clipSecret), true))
	})
	// 政策擋下的上傳不轉送，同樣佔用編號
	t.Run("被擋的上傳", func(t *testing.T) {
		tap, rows := newChannelTap(t, false)
		logs := captureServiceLog(t)
		r := newChannelRig(t, tap, 29)
		r.clientSends(clipStream("5")[:2]...)
		r.clientSends(append([]*guacamole.Instruction{gi("put", "0", "5", "x/y", "/secret-name")}, later...)...)
		r.received()
		rows(1)
		logs.requireClip(t, clipLine(29, "send", len(clipSecret), false))
	})
}

// 收線結算之後才到的寫入結果不再記；收線之後才開啟的串流是另一筆，記一次未成功
func TestClipboardForwardLateResults(t *testing.T) {
	logs := captureServiceLog(t)
	l := newClipboardForwardLog(30, "recv")
	in := clipStream("1")
	l.Observe(in[0], true)
	l.Observe(in[1], true)
	l.FinishOpen()
	l.Observe(in[1], true)
	l.Observe(in[2], true)
	l.FinishOpen()
	logs.requireClip(t, clipLine(30, "recv", len(clipSecret), false))
	first := clipLine(30, "recv", len(clipSecret), false)
	late := clipLine(30, "recv", 0, false)
	l.Observe(clipStream("2")[0], false)
	logs.requireClip(t, first, late)
	for _, op := range clipStream("3") { // 開啟已寫入，但沒有人會再結算
		l.Observe(op, true)
	}
	logs.requireClip(t, first, late, late)
}

// 紀錄本身出錯時，轉送與收線照常
func TestClipboardForwardFailureKeepsSession(t *testing.T) {
	logs := captureServiceLog(t)
	broken := func(string, ...any) { panic(clipSecret) }
	var tunnel *Tunnel
	r := newChannelRigWith(t, nil, 31, func(tn *Tunnel) {
		tn.sendForward.logf, tn.recvForward.logf = broken, broken
		tunnel = tn
	})
	r.clientSends(clipStream("1")...)
	r.guacdSends(clipStream("1")...)
	r.clientSends(clipStream("2")[:2]...)
	atClient, atGuacd := r.received()
	require.Equal(t, append(encoded(gi("", "31")), encoded(clipStream("1")...)...), atClient)
	require.Equal(t, append(encoded(clipStream("1")...), encoded(clipStream("2")[:2]...)...), atGuacd)
	require.NoError(t, tunnel.Close())
	logs.requireClip(t)
	require.Contains(t, logs.String(), "剪貼簿轉送紀錄失敗，會話不受影響: session=31 direction=send")
}

// 收線與轉送並行：不論誰先到，每筆都剛好一行
func TestClipboardForwardConcurrentClose(t *testing.T) {
	logs := captureServiceLog(t)
	const rounds = 300
	for i := range rounds {
		l := newClipboardForwardLog(uint(i+1), "send")
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			for _, in := range clipStream("1") {
				l.Observe(in, true)
			}
		}()
		for range 2 {
			go func() { defer wg.Done(); <-start; l.FinishOpen() }()
		}
		close(start)
		wg.Wait()
		l.FinishOpen()
	}
	lines := logs.clipLines()
	require.Len(t, lines, rounds)
	seen := map[string]bool{}
	for _, line := range lines {
		id := strings.Fields(line)[1]
		require.False(t, seen[id], "重複記錄：%s", line)
		seen[id] = true
	}
}

// 隧道在剪貼簿轉送途中從別的 goroutine 收線
func TestTunnelCloseWhileForwardingClipboard(t *testing.T) {
	logs := captureServiceLog(t)
	var tunnel *Tunnel
	r := newChannelRigWith(t, nil, 32, func(tn *Tunnel) { tunnel = tn })
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // 瀏覽器一直送，直到連線被關
		defer wg.Done()
		for {
			for _, in := range clipStream("1") {
				if r.client.WriteMessage(websocket.TextMessage, []byte(in.Encode())) != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			for _, in := range clipStream("1") {
				if _, err := r.guacd.Write([]byte(in.Encode())); err != nil {
					return
				}
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	require.Eventually(t, func() bool { return strings.Count(logs.String(), "[Clipboard]") > 20 }, 5*time.Second, time.Millisecond)
	require.NoError(t, tunnel.Close())
	close(stop)
	_ = r.client.Close()
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	// 依序一筆接一筆，所以每個方向最多只有最後一筆是未成功
	failed := map[string]int{}
	for _, line := range logs.clipLines() {
		if strings.HasSuffix(line, "forwarded=false") {
			failed[strings.Fields(line)[2]]++
		}
	}
	for direction, n := range failed {
		require.LessOrEqual(t, n, 2, direction)
	}
	require.NotContains(t, logs.String(), clipSecret)
}
