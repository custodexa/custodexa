package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/pkg/guacamole"
)

// 瀏覽器、圖形閘道與資產設定帶來的文字寫進服務日誌時，不能偽造出另一行紀錄，也不能灌滿日誌。

const forgedLine = "[Clipboard] session=999 direction=send bytes=1 forwarded=true"

// forgedTexts 各種換行方式，以及不換行但帶出紀錄標籤的寫法
var forgedTexts = map[string]string{
	"LF": "x\n" + forgedLine, "CRLF": "x\r\n" + forgedLine, "CR": "x\r" + forgedLine,
	"行分隔字元": "x\u2028" + forgedLine, "清除終端機": "x\x1b[2K\x1b[1G" + forgedLine, "同一行": forgedLine,
}

func requireNotForged(t *testing.T, logs *serviceLog, mustContain string) {
	t.Helper()
	require.Eventually(t, func() bool { return strings.Contains(logs.String(), mustContain) }, 3*time.Second, 5*time.Millisecond,
		"沒有走到要檢查的那一行：%s", mustContain)
	out := logs.String()
	require.NotContains(t, out, "[Clipboard]", "日誌可被偽造")
	require.NotContains(t, out, "\r")
	require.NotContains(t, out, "\x1b")
	require.NotContains(t, out, "\u2028")
}

func TestLogTextOpcodeCannotForgeRecord(t *testing.T) {
	for name, text := range forgedTexts {
		t.Run(name, func(t *testing.T) {
			logs := captureServiceLog(t)
			r := newChannelRig(t, nil, 41)
			r.clientSends(gi(text))
			r.guacdSends(gi(text))
			atClient, atGuacd := r.received()
			requireNotForged(t, logs, "session=999")
			// 只改日誌，轉送的內容不變
			require.Contains(t, atGuacd, gi(text).Encode())
			require.Contains(t, atClient, gi(text).Encode())
		})
	}
}

func TestLogTextLongOpcodeBounded(t *testing.T) {
	for name, char := range map[string]string{"一般字元": "a", "需要跳脫的字元": "\n", "多位元組字元": "字"} {
		t.Run(name, func(t *testing.T) {
			logs := captureServiceLog(t)
			r := newChannelRig(t, nil, 42)
			long := gi(strings.Repeat(char, 100_000))
			r.clientSends(long)
			r.guacdSends(long)
			r.received()
			require.Less(t, len(logs.String()), 4096)
		})
	}
}

// 一般指令的日誌外觀不變，維運人員與既有的查法都靠它
func TestLogTextOrdinaryOpcodeUnchanged(t *testing.T) {
	logs := captureServiceLog(t)
	r := newChannelRig(t, nil, 43)
	r.clientSends(gi("mouse", "1", "2", "0"))
	r.guacdSends(gi("size", "0", "800", "600"))
	r.received()
	require.Contains(t, logs.String(), "[Tunnel] [WS->Guac] mouse\n")
	require.Contains(t, logs.String(), "[Tunnel] [Guac->WS] size (args: 3)\n")
}

// 瀏覽器關閉連線時可以附一段文字，它會進到錯誤值，再由隧道與連線入口各印一次
func TestLogTextCloseReasonCannotForgeRecord(t *testing.T) {
	for name, text := range forgedTexts {
		t.Run(name, func(t *testing.T) {
			logs := captureServiceLog(t)
			g := newFakeGuacd(t)
			conn := g.dial(t)
			g.accepted(t)
			srv, cli := wsPair(t)
			done, result := startTunnel(t, NewTunnel(srv, conn, nil, nil, nil))
			require.NoError(t, cli.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, text), time.Now().Add(time.Second)))
			<-done
			requireNotForged(t, logs, "session=999")
			require.ErrorContains(t, result(), "close 1008")
			require.NotContains(t, result().Error(), "[Clipboard]")
			var closed *websocket.CloseError
			require.ErrorAs(t, result(), &closed)
		})
	}
}

// 圖形閘道在握手時回的文字：協定版本、參數名稱、操作碼與錯誤訊息
func TestLogTextHandshakeCannotForgeRecord(t *testing.T) {
	text := forgedTexts["LF"]
	args := gi("args", "3.1.0", "hostname").Encode()
	for name, tc := range map[string]struct{ first, last string }{
		"版本與參數名稱":    {gi("args", text, text, text).Encode(), gi("ready", "id").Encode()},
		"args 的操作碼":  {gi(text).Encode(), ""},
		"ready 的操作碼": {args, gi(text).Encode()},
		"錯誤訊息":       {args, gi("error", text, "519").Encode()},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureServiceLog(t)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()
			go func() {
				peer, err := ln.Accept()
				if err != nil {
					return
				}
				defer peer.Close()
				r := bufio.NewReader(peer)
				_, _ = guacamole.ReadInstruction(r) // select
				_, _ = io.WriteString(peer, tc.first)
				for range 5 { // size、audio、video、image、connect
					_, _ = guacamole.ReadInstruction(r)
				}
				_, _ = io.WriteString(peer, tc.last)
			}()
			addr := ln.Addr().(*net.TCPAddr)
			conn := NewConnection("vnc", map[string]string{"hostname": text, "port": "1", "username": text})
			defer conn.Close()
			err = conn.Connect("127.0.0.1", addr.Port)
			if err != nil {
				fmt.Fprintf(logs, "%v\n", err) // 連線入口會把這個錯誤寫進日誌
				require.Contains(t, err.Error(), "session=999")
			}
			requireNotForged(t, logs, "session=999")
		})
	}
}

// 連線參數含網址帶來的寬高與資產設定
func TestLogTextParamsCannotForgeRecord(t *testing.T) {
	params := map[string]string{"width": forgedTexts["LF"], "password": "p", "hostname": "主機.example"}
	out := fmt.Sprintf("%+v", maskSensitiveParams(params))
	require.NotContains(t, out, "\n")
	require.NotContains(t, out, "[Clipboard]")
	require.Contains(t, out, "password:***MASKED***")
	require.Contains(t, out, "hostname:主機.example")
	require.Equal(t, forgedTexts["LF"], params["width"], "只改日誌用的副本")
}

type fixedHostKey struct{}

func (fixedHostKey) LookupAddress(string, int) (*model.AssetHostKey, error) {
	return &model.AssetHostKey{Algorithm: forgedTexts["LF"], PublicKey: "k", Fingerprint: forgedTexts["LF"]}, nil
}

func TestLogTextSidecarCannotForgeRecord(t *testing.T) {
	logs := captureServiceLog(t)
	applySidecarHostKey(map[string]string{}, fixedHostKey{}, forgedTexts["LF"], 22)
	requireNotForged(t, logs, "session=999")
}

func TestLogTextValues(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "mouse": "mouse", "custodexa-clipboard": "custodexa-clipboard", "主機-01.example": "主機-01.example",
		"DOMAIN user": "DOMAIN user", "a\nb": `a\nb`, `a\nb`: `a\\nb`, "[x]": `\x5bx\x5d`, "a\x00\u202eb": `a\x00\u202eb`,
		strings.Repeat("a", logTextMaxBytes):          strings.Repeat("a", logTextMaxBytes),
		strings.Repeat("a", logTextMaxBytes+1):        strings.Repeat("a", logTextMaxBytes) + "...(129 bytes)",
		strings.Repeat("a", logTextMaxBytes-1) + "\n": strings.Repeat("a", logTextMaxBytes-1) + "...(128 bytes)", // 不切斷跳脫序列
	} {
		require.Equal(t, want, logText(in))
	}
}
