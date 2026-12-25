package sessionfiles

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/pkg/gatewayapi"
)

// waitLimit 等待一件應該發生的事的上限；正常情形遠短於此，只有出錯時才會等滿。
const waitLimit = 20 * time.Second

// never 不該在測試期間發生的時限。
const never = time.Hour

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	require.Eventually(t, ok, waitLimit, 2*time.Millisecond, what)
}

func waitFor(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(waitLimit):
		t.Fatalf("等不到：%s", what)
	}
}

// fakeSource 內容依位置產生、每一步都能插入動作的檔案來源。
type fakeSource struct {
	compare func(base, now Stamp) Change
	via     string

	mu    sync.Mutex
	stamp Stamp
	list  *Listing
	// openErr 開檔與列目錄時回的錯誤
	openErr error
	real    string

	onRecheck func()
	// onRead 在讀取 off 之前呼叫；回錯即為讀取的結果
	onRead    func(ctx context.Context, off int64) error
	onInspect func(ctx context.Context) error
	opened    atomic.Int64
	closed    atomic.Int64
}

func newFakeSource(size int64) *fakeSource {
	return &fakeSource{compare: (&rdpSource{}).Compare, via: ViaRDP, stamp: Stamp{Size: size, ModTimeNano: 1000, Inode: 7, Device: 1}}
}

func (s *fakeSource) set(fn func(*Stamp)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.stamp)
}

func (s *fakeSource) now() Stamp {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stamp
}

func (s *fakeSource) Via() string                    { return s.via }
func (s *fakeSource) CheckGap() time.Duration        { return time.Millisecond }
func (s *fakeSource) Compare(base, now Stamp) Change { return s.compare(base, now) }
func (s *fakeSource) List(context.Context, string) (*Listing, error) {
	if s.openErr != nil {
		return nil, s.openErr
	}
	return s.list, nil
}

func (s *fakeSource) Open(context.Context, string) (File, error) {
	if s.openErr != nil {
		return nil, s.openErr
	}
	s.opened.Add(1)
	return &fakeFile{s: s, at: s.now()}, nil
}

func (s *fakeSource) Recheck(context.Context, string, File) (Stamp, error) {
	if s.onRecheck != nil {
		s.onRecheck()
	}
	return s.now(), s.openErr
}

type fakeFile struct {
	s    *fakeSource
	at   Stamp
	off  int64
	once sync.Once
}

func contentAt(off int64) byte { return byte(off*31 + off>>8) }

func contentOf(size int64) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = contentAt(int64(i))
	}
	return b
}

func (f *fakeFile) RealPath() string { return f.s.real }
func (f *fakeFile) Stamp() Stamp     { return f.at }
func (f *fakeFile) Close() error     { f.once.Do(func() { f.s.closed.Add(1) }); return nil }
func (f *fakeFile) Inspect(ctx context.Context) (Stamp, error) {
	if f.s.onInspect != nil {
		if err := f.s.onInspect(ctx); err != nil {
			return Stamp{}, err
		}
	}
	return f.s.now(), nil
}

func (f *fakeFile) Read(ctx context.Context, p []byte) (int, error) {
	if f.s.onRead != nil {
		if err := f.s.onRead(ctx, f.off); err != nil {
			return 0, err
		}
	}
	n := 0
	for ; n < len(p) && f.off < f.s.now().Size; n++ {
		p[n] = contentAt(f.off)
		f.off++
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

// memStore 記憶體裡的紀錄；同一把鍵只能寫一次，與資料庫的唯一索引相同。
type memStore struct {
	mu   sync.Mutex
	rows map[string]Event
	keys []string
	// before 每次寫入前呼叫；apply 為 false 時不寫入，err 非 nil 時回錯
	before func(ctx context.Context, key string) (apply bool, err error)
	hasErr error
}

func (m *memStore) Write(ctx context.Context, ev Event, key string) error {
	apply, err := true, error(nil)
	m.mu.Lock()
	before := m.before
	m.mu.Unlock()
	if before != nil {
		apply, err = before(ctx, key)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if apply {
		if _, dup := m.rows[key]; dup {
			return errors.New("duplicate key")
		}
		m.rows[key] = ev
		m.keys = append(m.keys, key)
	}
	return err
}

func (m *memStore) Has(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.rows[key]
	return ok, m.hasErr
}

func (m *memStore) failing(before func(ctx context.Context, key string) (bool, error), hasErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.before, m.hasErr = before, hasErr
}

type row struct {
	Status string
	Path   string
	Actor  string
	Details
}

func rowOf(t *testing.T, status, path, actor, details string) row {
	t.Helper()
	r := row{Status: status, Path: path, Actor: actor}
	require.NoError(t, json.Unmarshal([]byte(details), &r.Details))
	return r
}

// rowsOf 依寫入次序回傳全部開始與結果。
func (m *memStore) rowsOf(t *testing.T) []row {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []row{}
	for _, k := range m.keys {
		ev := m.rows[k]
		out = append(out, rowOf(t, string(ev.Status), ev.Path, ev.Username, ev.Details))
	}
	return out
}

type memNotes struct {
	mu  sync.Mutex
	evs []gatewayapi.AuditEvent
}

func (n *memNotes) Submit(_ context.Context, ev gatewayapi.AuditEvent) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.evs = append(n.evs, ev)
	return nil
}

func (n *memNotes) rowsOf(t *testing.T) []row {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []row{}
	for _, ev := range n.evs {
		out = append(out, rowOf(t, ev.Status, ev.Request.Path, ev.Actor.Username, ev.Details))
	}
	return out
}

// rig 一條進行中的連線，加上一個真正的 HTTP 伺服器。
type rig struct {
	t       *testing.T
	hub     *Hub
	live    *Live
	src     *fakeSource
	store   *memStore
	notes   *memNotes
	srv     *httptest.Server
	touches atomic.Int64
	reports atomic.Int64

	mu sync.Mutex
	// gate 第 n 次判定（從 1 起）的結果
	gate  func(n int) *Denial
	gates int
	// refusals 沒有送出內容的兌換結果
	refusals []*Refusal
	served   chan struct{}
}

func newRig(t *testing.T, size int64, tune func(*Timing)) *rig {
	t.Helper()
	tm := Timing{TicketTTL: never, Observe: time.Millisecond, RecordRetry: 5 * time.Millisecond, StartLimit: 2 * time.Second}
	if tune != nil {
		tune(&tm)
	}
	r := &rig{t: t, src: newFakeSource(size), store: &memStore{rows: map[string]Event{}}, notes: &memNotes{},
		served: make(chan struct{}, 64)}
	r.hub = NewHub(Config{Store: r.store, Notes: r.notes, Timing: tm, OnRecordFailure: func(error) { r.reports.Add(1) }})
	r.live = r.register(1001, 5, r.src)
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(func() {
		r.live.Close()
		r.srv.CloseClientConnections()
		r.srv.Close()
	})
	return r
}

func (r *rig) register(sessionID, userID uint, src Source) *Live {
	var n atomic.Int64
	return r.hub.Register(LiveConfig{SessionID: sessionID, UserID: userID, Username: "op" + strconv.Itoa(int(userID)), AssetID: 9,
		AssetName: "desk", Source: src, SharedDrive: "available", NextTransfer: func() int { return int(n.Add(1)) },
		Touch: func() { r.touches.Add(1) }})
}

func (r *rig) serve(w http.ResponseWriter, req *http.Request) {
	defer func() { r.served <- struct{}{} }()
	parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	sid, _ := strconv.Atoi(parts[0])
	n, _ := strconv.Atoi(parts[1])
	in := Redemption{SessionID: uint(sid), Transfer: n, Ticket: req.PostFormValue("ticket"), Browser: req.Header.Get("X-Browser"), ClientIP: "198.51.100.7"}
	ref := r.hub.Deliver(w, req, in, func(context.Context, *Live) *Denial {
		r.mu.Lock()
		r.gates++
		n, fn := r.gates, r.gate
		r.mu.Unlock()
		if fn == nil {
			return nil
		}
		return fn(n)
	})
	if ref != nil {
		r.mu.Lock()
		r.refusals = append(r.refusals, ref)
		r.mu.Unlock()
		w.WriteHeader(http.StatusTeapot)
	}
}

func (r *rig) lastRefusal() *Refusal {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.refusals) == 0 {
		return nil
	}
	return r.refusals[len(r.refusals)-1]
}

func (r *rig) request(path string) *Issued {
	r.t.Helper()
	is, err := r.live.Request(context.Background(), path)
	require.NoError(r.t, err)
	return is
}

// fetch 兌換並回傳回應；標頭到達就返回，不等內容。
func (r *rig) fetch(ctx context.Context, is *Issued) (*http.Response, error) {
	r.t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.srv.URL+"/1001/"+strconv.Itoa(is.Transfer),
		strings.NewReader(url.Values{"ticket": {is.Ticket}}.Encode()))
	require.NoError(r.t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Browser", is.Browser)
	return r.srv.Client().Do(req)
}

// download 兌換並讀完；err 是讀取內容的結果。
func (r *rig) download(is *Issued) (resp *http.Response, body []byte, err error) {
	r.t.Helper()
	resp, err = r.fetch(context.Background(), is)
	require.NoError(r.t, err)
	defer resp.Body.Close()
	body, err = io.ReadAll(resp.Body)
	waitFor(r.t, "兌換的請求返回", r.served)
	return resp, body, err
}

func (r *rig) snapshot(transfer int) Snapshot {
	r.t.Helper()
	d := r.live.table.find(transfer)
	require.NotNil(r.t, d)
	return d.Snapshot()
}

// onePair 恰好一筆開始與一筆結果，回傳結果。
func (r *rig) onePair() row {
	r.t.Helper()
	rows := r.store.rowsOf(r.t)
	require.Len(r.t, rows, 2, "應恰有一筆開始與一筆結果：%+v", rows)
	require.Equal(r.t, PhaseStarted, rows[0].Phase)
	require.Equal(r.t, "success", rows[0].Status)
	require.NotEqual(r.t, PhaseStarted, rows[1].Phase)
	require.Equal(r.t, rows[0].Stream, rows[1].Stream)
	return rows[1]
}
