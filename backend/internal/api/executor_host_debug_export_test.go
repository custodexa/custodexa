package api

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/modules/asset"
)

type exportStub struct {
	ExecutorHostJobServiceInterface
	body []byte
	err  error
	sent chan struct{}
}

func (s exportStub) ExportDebug(_ context.Context, _ uint, send func(*asset.ExecutorHostDebugExport, []byte)) error {
	if s.err != nil {
		return s.err
	}
	send(nil, s.body)
	close(s.sent)
	return nil
}

func exportServer(t *testing.T, s exportStub) (*ExecutorHostJobHandler, *httptest.Server) {
	h := &ExecutorHostJobHandler{svc: s, exportSend: hostDebugExportSend}
	r := gin.New()
	r.GET("/:id", h.ExportDebug)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return h, srv
}

// 收得很慢的一方到時限就中斷，不會一直占著這個人的匯出；收到的是不完整的回應，不會被當成完整的檔案。
func TestExecutorHostDebugExportSlowReader(t *testing.T) {
	s := exportStub{body: make([]byte, 64<<20), sent: make(chan struct{})}
	h, srv := exportServer(t, s)
	h.exportSend = 300 * time.Millisecond
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = io.WriteString(conn, "GET /7 HTTP/1.1\r\nHost: test\r\n\r\n")
	require.NoError(t, err)
	select {
	case <-s.sent:
	case <-time.After(10 * time.Second):
		t.Fatal("沒有讀取的一方一直占著匯出")
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	n, err := io.Copy(io.Discard, resp.Body)
	assert.Error(t, err, "中斷的回應讀得出不完整")
	assert.Less(t, n, int64(len(s.body)))
}

// 時限只作用在這一個回應：送完就結束連線，不留給同一條連線的下一個請求。
func TestExecutorHostDebugExportDeadlineStaysLocal(t *testing.T) {
	s := exportStub{body: []byte("{}\n"), sent: make(chan struct{})}
	_, srv := exportServer(t, s)
	resp, err := srv.Client().Get(srv.URL + "/7")
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "{}\n", string(body))
	assert.True(t, resp.Close, "連線不再沿用")
	assert.Zero(t, srv.Config.WriteTimeout)
}

// 同一個人已有一個，或等不到名額：稍後再試，不是伺服器錯誤，也不是附件。
func TestExecutorHostDebugExportBusy(t *testing.T) {
	_, srv := exportServer(t, exportStub{err: asset.ErrExecutorHostExportBusy})
	resp, err := srv.Client().Get(srv.URL + "/7")
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Contains(t, string(body), `"code":"RULE_SESSION_DOWNLOAD_LIMIT"`)
	assert.Empty(t, resp.Header.Get("Content-Disposition"))
}
