package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/config"
	"github.com/custodexa/backend/internal/middleware"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/custodexa/backend/internal/sessionfiles"
	"github.com/custodexa/backend/pkg/crypto"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

// 一條連線的檔案內容固定；測試的是端點的界線，不是讀取。
type sfSource struct{ err error }

const sfContent = "file content"

func (s *sfSource) Via() string             { return sessionfiles.ViaVNC }
func (s *sfSource) CheckGap() time.Duration { return 0 }
func (s *sfSource) List(context.Context, string) (*sessionfiles.Listing, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &sessionfiles.Listing{Entries: []sessionfiles.Entry{{Name: "d", Dir: true, ModTime: time.Unix(100, 0)},
		{Name: "a.txt", Size: 12, ModTime: time.Unix(200, 0)}}, Total: 7, Truncated: true, Skipped: 3}, nil
}
func (s *sfSource) Open(context.Context, string) (sessionfiles.File, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &sfFile{r: strings.NewReader(sfContent)}, nil
}
func (s *sfSource) Recheck(ctx context.Context, _ string, f sessionfiles.File) (sessionfiles.Stamp, error) {
	return f.Inspect(ctx)
}
func (s *sfSource) Compare(a, b sessionfiles.Stamp) sessionfiles.Change {
	if a != b {
		return sessionfiles.Changed
	}
	return sessionfiles.Unchanged
}

type sfFile struct{ r *strings.Reader }

func (f *sfFile) RealPath() string                              { return "" }
func (f *sfFile) Stamp() sessionfiles.Stamp                     { return sessionfiles.Stamp{Size: int64(len(sfContent))} }
func (f *sfFile) Close() error                                  { return nil }
func (f *sfFile) Read(_ context.Context, p []byte) (int, error) { return f.r.Read(p) }
func (f *sfFile) Inspect(context.Context) (sessionfiles.Stamp, error) {
	return f.Stamp(), nil
}

type sfStore struct {
	mu   sync.Mutex
	rows map[string]sessionfiles.Event
}

func (s *sfStore) Write(_ context.Context, ev sessionfiles.Event, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.rows[key]; dup {
		return errors.New("duplicate")
	}
	s.rows[key] = ev
	return nil
}
func (s *sfStore) Has(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.rows[key]
	return ok, nil
}
func (s *sfStore) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.rows) }

type sfNotes struct {
	mu  sync.Mutex
	evs []gatewayapi.AuditEvent
}

func (n *sfNotes) Submit(_ context.Context, ev gatewayapi.AuditEvent) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.evs = append(n.evs, ev)
	return nil
}
func (n *sfNotes) take() []gatewayapi.AuditEvent {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := n.evs
	n.evs = nil
	return out
}

type sfEnv struct {
	t       *testing.T
	srv     *httptest.Server
	hub     *sessionfiles.Hub
	live    *sessionfiles.Live
	source  *sfSource
	store   *sfStore
	notes   *sfNotes
	jwt     *crypto.JWTManager
	logs    func() string
	generic func() int64
	touches atomic.Int64

	// 帳號與政策的現況
	accountErr error
	cidrs      string
	allowed    bool
	policyErr  error
}

func (e *sfEnv) CurrentConnectPrincipalAndSourcePolicy(uint) (*authz.Principal, string, error) {
	return &authz.Principal{}, e.cidrs, e.accountErr
}
func (e *sfEnv) AllowsAction(_ context.Context, _, _ uint, channel, action string) (bool, error) {
	if channel != "web" || action != "file_download" {
		return false, errors.New("wrong action")
	}
	return e.allowed, e.policyErr
}

func newSFEnv(t *testing.T) *sfEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var mu sync.Mutex
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(sfWriter(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return buf.Write(p) }))
	t.Cleanup(func() { log.SetOutput(old) })

	db := installEpochGateDB(t, 1, 5, 6)
	pool, err := db.DB()
	require.NoError(t, err)
	pool.SetMaxOpenConns(1) // 記憶體資料庫每條連線各是一個，伺服器的請求要看到同一個
	require.NoError(t, db.AutoMigrate(&model.AuditLog{}))
	grantLegacyRole(t, db, 1, model.RoleAdmin)
	const secret = "session-files-test"
	auth := identity.NewAuthService(secret, time.Hour)

	e := &sfEnv{t: t, source: &sfSource{}, store: &sfStore{rows: map[string]sessionfiles.Event{}}, notes: &sfNotes{},
		jwt: crypto.NewJWTManager(secret, time.Hour), allowed: true,
		logs: func() string { mu.Lock(); defer mu.Unlock(); return buf.String() }}
	e.generic = func() (n int64) { db.Model(&model.AuditLog{}).Count(&n); return n }
	e.hub = sessionfiles.NewHub(sessionfiles.Config{Store: e.store, Notes: e.notes, Timing: sessionfiles.Timing{Observe: time.Millisecond}})
	n := 0
	e.live = e.hub.Register(sessionfiles.LiveConfig{SessionID: 1001, UserID: 5, Username: "u5", AssetID: 9, AssetName: "desk",
		Source: e.source, FileAccount: "files", NextTransfer: func() int { n++; return n }, Touch: func() { e.touches.Add(1) }})
	r := gin.New()
	require.NoError(t, r.SetTrustedProxies(nil))
	r.Use(middleware.AuditLogMiddleware(audit.NewAuditLogService(&config.FeatureFlags{AuditLogEnabled: true})))
	NewSessionFilesHandler(e.hub, e, e, defaultRefreshCookieWriter()).RegisterRoutes(r.Group("/api/v1"), auth)
	e.srv = httptest.NewServer(r)
	e.srv.Client().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(e.srv.Close)
	return e
}

type sfWriter func([]byte) (int, error)

func (f sfWriter) Write(p []byte) (int, error) { return f(p) }

type sfReply struct {
	status  int
	body    string
	header  http.Header
	cookies []*http.Cookie
}

func (r sfReply) code() string {
	var v struct {
		Code   string `json:"code"`
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal([]byte(r.body), &v)
	return v.Code
}

// do 送出一次請求；每一個回應都要有不留快取、不外帶來源的標頭，而且不轉址。
func (e *sfEnv) do(method, path string, userID uint, contentType, body string, cookies ...*http.Cookie) sfReply {
	e.t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+"/api/v1/sessions/"+path, strings.NewReader(body))
	require.NoError(e.t, err)
	if userID != 0 {
		tok, err := e.jwt.GenerateToken(userID, "u", "", "user", crypto.AuthContext{})
		require.NoError(e.t, err)
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, c := range cookies {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	resp, err := e.srv.Client().Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	require.Equal(e.t, "no-store", resp.Header.Get("Cache-Control"), "%s %s %d", method, path, resp.StatusCode)
	require.Equal(e.t, "no-referrer", resp.Header.Get("Referrer-Policy"))
	require.Empty(e.t, resp.Header.Get("Location"))
	return sfReply{resp.StatusCode, string(b), resp.Header, resp.Cookies()}
}

const sfForm = "application/x-www-form-urlencoded"

func (e *sfEnv) issue() (ticket string, cookie *http.Cookie) {
	e.t.Helper()
	got := e.do("POST", "1001/downloads", 5, "application/json", `{"path":"reports/a.txt"}`)
	require.Equal(e.t, http.StatusCreated, got.status, got.body)
	var v struct {
		Ticket string `json:"ticket"`
	}
	require.NoError(e.t, json.Unmarshal([]byte(got.body), &v))
	require.Len(e.t, got.cookies, 1)
	return v.Ticket, got.cookies[0]
}

func (e *sfEnv) redeem(path, ticket string, cookies ...*http.Cookie) sfReply {
	return e.do("POST", path, 0, sfForm, url.Values{"ticket": {ticket}}.Encode(), cookies...)
}

func TestSessionFilesHappyPath(t *testing.T) {
	e := newSFEnv(t)
	got := e.do("GET", "1001/files?path=docs", 5, "", "")
	require.Equal(t, http.StatusOK, got.status)
	require.JSONEq(t, `{"path":"docs","total":7,"truncated":true,"skipped":3,"entries":[
		{"name":"d","is_dir":true,"size":0,"mod_time":100,"invalid_name":false},
		{"name":"a.txt","is_dir":false,"size":12,"mod_time":200,"invalid_name":false}]}`, got.body)

	got = e.do("POST", "1001/downloads", 5, "application/json", `{"path":"reports/a.txt"}`)
	require.Equal(t, http.StatusCreated, got.status)
	var issued map[string]any
	require.NoError(t, json.Unmarshal([]byte(got.body), &issued))
	ticket := issued["ticket"].(string)
	delete(issued, "ticket")
	require.Equal(t, map[string]any{"transfer": 1.0, "expires_in": 60.0, "name": "a.txt", "size": 12.0}, issued)
	require.Len(t, got.cookies, 1)
	c := got.cookies[0]
	require.Equal(t, "/api/v1/sessions/1001/downloads/1", c.Path)
	require.True(t, c.HttpOnly)
	require.True(t, c.Secure)
	require.Equal(t, http.SameSiteStrictMode, c.SameSite)
	require.Equal(t, 60, c.MaxAge)
	require.NotContains(t, got.body, c.Value, "cookie 的值不進回應本文")

	require.Equal(t, "RULE_SESSION_DOWNLOAD_ACTIVE", e.do("POST", "1001/downloads", 5, "application/json", `{"path":"b"}`).code())

	file := e.redeem("1001/downloads/1", ticket, c)
	require.Equal(t, http.StatusOK, file.status)
	require.Equal(t, sfContent, file.body)
	require.Contains(t, file.header.Get("Content-Disposition"), "attachment;")

	// 瀏覽器收齊內容時，伺服器還沒記完最後一塊的使用與結果。結果紀錄是送出端的最後一步，
	// 等到它寫入，之後的計數才只反映查進度。
	require.Eventually(t, func() bool { return e.store.count() == 2 }, 10*time.Second, time.Millisecond, "開始與結果各一筆")
	touched := e.touches.Load()
	require.EqualValues(t, 4, touched, "列目錄、要求下載、兌換票證、送出一塊各一次")
	got = e.do("GET", "1001/downloads", 5, "", "")
	require.JSONEq(t, `{"via":"vnc-sftp","shared_drive":"","file_account":"files","downloads":[{"transfer":1,"path":"reports/a.txt",
		"name":"a.txt","state":"ended","size":12,"sent":12,"released":true,"completed":true,"grew":false,"reason":""}]}`, got.body)
	require.Equal(t, touched, e.touches.Load(), "查進度不算使用中")
	require.Equal(t, 2, e.store.count())
	require.Zero(t, e.generic(), "每個動作只有專屬的紀錄")
	require.Len(t, e.notes.take(), 1, "列目錄一筆")
	for _, secret := range []string{ticket, c.Value} {
		require.NotContains(t, e.logs(), secret, "日誌不含票證")
	}
}

// 票證被拒的每一種情形，對外完全相同，而且各留一筆被拒的紀錄。
func TestSessionFilesTicketRefusalsLookAlike(t *testing.T) {
	e := newSFEnv(t)
	bodies := map[string]bool{}
	for name, try := range map[string]func() sfReply{
		"沒有票證": func() sfReply { return e.redeem("1001/downloads/1", "") },
		"不存在":  func() sfReply { return e.redeem("1001/downloads/1", "made-up") },
		"放在網址上": func() sfReply {
			ticket, c := e.issue()
			defer e.live.Cancel(context.Background(), len(e.live.Downloads()))
			return e.do("POST", "1001/downloads/1?ticket="+ticket, 0, sfForm, "", c)
		},
		"少 cookie": func() sfReply { ticket, _ := e.issue(); return e.redeem(strings.TrimPrefix(lastPath(e), "/"), ticket) },
		"cookie 不符": func() sfReply {
			ticket, c := e.issue()
			c.Value = "other"
			return e.redeem(lastPath(e), ticket, c)
		},
		"只有 cookie": func() sfReply {
			_, c := e.issue()
			defer e.live.Cancel(context.Background(), len(e.live.Downloads()))
			return e.redeem(lastPath(e), "", c)
		},
		"錯的連線": func() sfReply { ticket, c := e.issue(); return e.redeem("1002/downloads/1", ticket, c) },
		"錯的序號": func() sfReply { ticket, c := e.issue(); return e.redeem("1001/downloads/999", ticket, c) },
		"不是數字": func() sfReply { ticket, c := e.issue(); return e.redeem("x/downloads/y", ticket, c) },
		"用過的": func() sfReply {
			ticket, c := e.issue()
			require.Equal(t, http.StatusOK, e.redeem(lastPath(e), ticket, c).status)
			return e.redeem(lastPath(e), ticket, c)
		},
		"已取消": func() sfReply {
			ticket, c := e.issue()
			require.Equal(t, http.StatusOK, e.do("DELETE", lastPath(e), 5, "", "").status)
			return e.redeem(lastPath(e), ticket, c)
		},
	} {
		e.notes.take()
		got := try()
		require.Equal(t, http.StatusUnauthorized, got.status, name)
		notes := e.notes.take()
		require.Len(t, notes, 1, name)
		require.Equal(t, "denied", notes[0].Status, name)
		require.Equal(t, "file_download", notes[0].Action, name)
		require.Equal(t, "AUTH_DOWNLOAD_TICKET_INVALID", got.code(), name)
		require.Empty(t, got.header.Get("Content-Disposition"), name)
		require.Empty(t, got.cookies, name)
		bodies[got.body] = true
	}
	require.Len(t, bodies, 1, "回應的內容相同：%v", bodies)
}

func lastPath(e *sfEnv) string {
	d := e.live.Downloads()
	b, _ := json.Marshal(d[len(d)-1].Transfer)
	return "1001/downloads/" + string(b)
}

// 別人的（含管理員）、不存在的與已結束的連線都一樣找不到；沒有登入的不行。
func TestSessionFilesOwnerOnly(t *testing.T) {
	e := newSFEnv(t)
	calls := []struct{ method, path, body string }{{"GET", "/files", ""}, {"POST", "/downloads", `{"path":"a"}`},
		{"GET", "/downloads", ""}, {"DELETE", "/downloads/1", ""}}
	e.issue()
	for _, c := range calls {
		for _, who := range []struct {
			user uint
			id   string
		}{{1, "1001"}, {6, "1001"}, {5, "1002"}, {5, "abc"}} {
			got := e.do(c.method, who.id+c.path, who.user, "application/json", c.body)
			require.Equal(t, http.StatusNotFound, got.status, "%s %v", c.path, who)
			require.Equal(t, "NOTFOUND_SESSION", got.code())
		}
		require.Equal(t, http.StatusUnauthorized, e.do(c.method, "1001"+c.path, 0, "", "").status)
	}
	require.Equal(t, "waiting", string(e.live.Downloads()[0].State), "別人的取消沒有作用")
	require.Positive(t, e.generic(), "找不到連線的嘗試由通用的操作日誌留痕")
	require.Empty(t, e.notes.take())
	e.live.Close()
	for _, c := range calls {
		require.Equal(t, http.StatusNotFound, e.do(c.method, "1001"+c.path, 5, "application/json", c.body).status, "已結束")
	}
}

// 政策、帳號與來源：列目錄與要求時各留一筆拒絕，原因分得開；查進度與取消不看傳輸政策。
func TestSessionFilesDenials(t *testing.T) {
	cases := []struct {
		name   string
		set    func(*sfEnv)
		status int
		code   string
		reason string
	}{
		{"政策關閉", func(e *sfEnv) { e.allowed = false }, 403, "RULE_TRANSFER_DENIED", "global_policy"},
		{"政策查不出來", func(e *sfEnv) { e.policyErr = errors.New("db") }, 403, "RULE_TRANSFER_DENIED", "global_policy"},
		{"停用", func(e *sfEnv) { e.accountErr = identity.ErrUserInactive }, 403, "", "user_inactive"},
		{"鎖定", func(e *sfEnv) { e.accountErr = identity.ErrAccountLocked }, 423, "", "account_locked"},
		{"來源不在範圍內", func(e *sfEnv) { e.cidrs = "203.0.113.0/24" }, 403, "", "source_not_allowed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newSFEnv(t)
			ticket, ck := e.issue()
			c.set(e)
			for _, call := range []struct{ method, path, body, action string }{
				{"GET", "1001/files", "", "file_list"}, {"POST", "1001/downloads", `{"path":"a"}`, "file_download"}} {
				got := e.do(call.method, call.path, 5, "application/json", call.body)
				require.Equal(t, c.status, got.status, got.body)
				if c.code != "" {
					require.Equal(t, c.code, got.code())
				}
				require.NotContains(t, got.body, "entries")
				notes := e.notes.take()
				require.Len(t, notes, 1)
				require.Equal(t, call.action, notes[0].Action)
				require.Equal(t, "denied", notes[0].Status)
				require.Contains(t, notes[0].Details, `"reason":"`+c.reason+`"`)
			}
			want := http.StatusOK
			if c.reason != "global_policy" {
				want = c.status
			}
			require.Equal(t, want, e.do("GET", "1001/downloads", 5, "", "").status, "查進度不看傳輸政策")
			got := e.redeem("1001/downloads/1", ticket, ck)
			require.Equal(t, c.status, got.status)
			require.NotContains(t, got.body, sfContent)
			require.Zero(t, e.store.count())
			require.Len(t, e.notes.take(), 1)
			require.Equal(t, want, e.do("DELETE", "1001/downloads/1", 5, "", "").status)
		})
	}
	t.Run("平台查不出帳號現況不算被拒", func(t *testing.T) {
		e := newSFEnv(t)
		e.accountErr = errors.New("db down")
		got := e.do("GET", "1001/files", 5, "", "")
		require.Equal(t, http.StatusBadGateway, got.status)
		require.Empty(t, e.notes.take())
		require.Equal(t, http.StatusInternalServerError, e.do("POST", "1001/downloads", 5, "application/json", `{"path":"a"}`).status)
	})
}

// 每一種檔案錯誤有自己的錯誤碼，不回空清單。
func TestSessionFilesErrors(t *testing.T) {
	e := newSFEnv(t)
	seen := map[string]sessionfiles.Kind{}
	for kind, want := range fileErrorResponses {
		e.source.err = &sessionfiles.Error{Kind: kind, Detail: "x"}
		got := e.do("GET", "1001/files", 5, "", "")
		require.Equal(t, want.status, got.status, kind)
		require.Equal(t, string(want.code), got.code())
		require.NotContains(t, got.body, "entries")
		if other, dup := seen[got.code()]; dup {
			t.Errorf("%s 與 %s 用同一個錯誤碼", kind, other)
		}
		seen[got.code()] = kind
	}
	e.source.err = errors.New("unexpected")
	require.Equal(t, http.StatusBadGateway, e.do("GET", "1001/files", 5, "", "").status)
	require.Empty(t, e.notes.take(), "讀取失敗不記成列目錄")
	e.source.err = nil
	for _, bad := range []string{"%2Fetc", "..", "a%2F..%2Fb", "a%00"} {
		require.Equal(t, http.StatusBadRequest, e.do("GET", "1001/files?path="+bad, 5, "", "").status, bad)
	}
	for _, body := range []string{"", "{", `{"path":""}`, `{"path":"../a"}`} {
		require.Equal(t, http.StatusBadRequest, e.do("POST", "1001/downloads", 5, "application/json", body).status, body)
	}
}
