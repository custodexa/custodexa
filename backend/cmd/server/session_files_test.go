package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/seal"
	"github.com/custodexa/backend/internal/sessionfiles"
)

// stuckFile 一直讀得到內容、而客戶端不收的下載。
type stuckFile struct{}

func (stuckFile) stamp() sessionfiles.Stamp                                 { return sessionfiles.Stamp{Size: 1 << 30} }
func (stuckFile) Via() string                                               { return sessionfiles.ViaRDP }
func (stuckFile) CheckGap() time.Duration                                   { return 0 }
func (f stuckFile) Open(context.Context, string) (sessionfiles.File, error) { return f, nil }
func (f stuckFile) List(context.Context, string) (*sessionfiles.Listing, error) {
	return nil, errors.New("unused")
}
func (f stuckFile) Recheck(context.Context, string, sessionfiles.File) (sessionfiles.Stamp, error) {
	return f.stamp(), nil
}
func (stuckFile) Compare(a, b sessionfiles.Stamp) sessionfiles.Change { return sessionfiles.Unchanged }
func (stuckFile) RealPath() string                                    { return "" }
func (f stuckFile) Stamp() sessionfiles.Stamp                         { return f.stamp() }
func (f stuckFile) Inspect(context.Context) (sessionfiles.Stamp, error) {
	return f.stamp(), nil
}
func (stuckFile) Read(_ context.Context, p []byte) (int, error) { return len(p), nil }
func (stuckFile) Close() error                                  { return nil }

type memoryRecords struct{ rows sync.Map }

func (m *memoryRecords) Write(_ context.Context, ev sessionfiles.Event, key string) error {
	m.rows.Store(key, ev.Details)
	return nil
}
func (m *memoryRecords) Has(_ context.Context, key string) (bool, error) {
	_, ok := m.rows.Load(key)
	return ok, nil
}

// 停止服務時先中止下載再等請求：一個停住的下載不會用完期限，離開時已有未完成的紀錄。
func TestShutdownInterruptsDownloadsFirst(t *testing.T) {
	store := &memoryRecords{}
	hub := sessionfiles.NewHub(sessionfiles.Config{Store: store, Timing: sessionfiles.Timing{Observe: time.Millisecond}})
	live := hub.Register(sessionfiles.LiveConfig{SessionID: 1, UserID: 5, Source: stuckFile{}, NextTransfer: func() int { return 1 }})
	is, err := live.Request(context.Background(), "big")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.Deliver(w, r, sessionfiles.Redemption{SessionID: 1, Transfer: 1, Ticket: r.PostFormValue("ticket"), Browser: is.Browser},
			func(context.Context, *sessionfiles.Live) *sessionfiles.Denial { return nil })
	}))
	defer srv.Close()
	resp, err := srv.Client().Post(srv.URL, "application/x-www-form-urlencoded", strings.NewReader(url.Values{"ticket": {is.Ticket}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadFull(resp.Body, make([]byte, 1024)); err != nil { // 收到內容之後就停讀
		t.Fatal(err)
	}

	machine := seal.NewUnsealed(&appGraph{sessionFiles: hub})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if code := runShutdown(ctx, []shutdownStep{{"進行中的下載", interruptDownloads(machine)}, {"主監聽", srv.Config.Shutdown}}); code != 0 {
		t.Fatalf("離開碼 = %d", code)
	}
	got, _ := store.rows.Load("session-download:1:1:result")
	if s, _ := got.(string); !strings.Contains(s, `"phase":"incomplete"`) || !strings.Contains(s, `"reason":"connection_closed"`) {
		t.Errorf("結果 = %v", got)
	}
}

// 還沒解封時沒有下載可以中止。
func TestInterruptDownloadsWhileSealed(t *testing.T) {
	if err := interruptDownloads(seal.NewUnsealed(nil))(context.Background()); err != nil {
		t.Error(err)
	}
	if err := interruptDownloads(seal.NewUnsealed(&appGraph{}))(context.Background()); err != nil {
		t.Error(err)
	}
}
