package middleware

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/custodexa/backend/internal/sourceip"
)

// 只差來源位址的 API token：回 403 與平台看到的位址，稽核記下是哪一把；其餘失敗維持同一個 401 與匿名留痕。

const outsideCIDR = "10.0.0.0/8" // bearerRequest 的來源是 192.0.2.8

type sourceRejectionFixture struct {
	*apiTokenGateFixture
	r     *gin.Engine
	clock *anonTestClock
	// leaked 被拒絕的請求在脈絡裡留下的身分
	leaked []string
}

func newSourceRejectionFixture(t *testing.T, params anonRejectionParams) *sourceRejectionFixture {
	f := &sourceRejectionFixture{apiTokenGateFixture: newAPITokenGateFixture(t), clock: newAnonTestClock()}
	require.NoError(t, f.db.AutoMigrate(&model.AuditLog{}))
	// 夾具建立帳號時已寫過稽核，只留這個測試的
	require.NoError(t, f.db.Exec("DELETE FROM audit_logs").Error)
	old := database.DB
	database.DB = f.db
	t.Cleanup(func() { database.DB = old })
	f.r = gin.New()
	f.r.Use(func(c *gin.Context) {
		c.Next()
		if c.Writer.Status() == http.StatusOK {
			return
		}
		for _, k := range []string{"userID", "username", "email", "authContext", "principal_kind", apiTokenIDContextKey, apiTokenNameContextKey} {
			if _, ok := c.Get(k); ok {
				f.leaked = append(f.leaked, k)
			}
		}
		if _, ok := model.APITokenRefFrom(c.Request.Context()); ok || authz.PrincipalFromContext(c.Request.Context()) != nil {
			f.leaked = append(f.leaked, "request context")
		}
	}, AuditLogMiddleware(newAnonAuditService(), withAnonRejectionParams(params), withAnonRejectionClock(f.clock.Now)),
		AgentRouteAllowlist(f.auth), (&apiTokenGate{auth: f.auth, decide: allowAllAPITokenRoutes}).Handle)
	f.r.GET("/api/v1/assets", AuthMiddleware(f.auth), func(c *gin.Context) { c.Status(http.StatusOK) })
	return f
}

func (f *sourceRejectionFixture) setOwner(t *testing.T, col string, v any) {
	t.Helper()
	require.NoError(t, f.db.Model(&model.User{}).Where("id = ?", f.owner.ID).Update(col, v).Error)
}

func (f *sourceRejectionFixture) call(token string) *httptest.ResponseRecorder {
	return bearerRequest(f.r, http.MethodGet, "/api/v1/assets", token)
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder) (code string, params map[string]any) {
	t.Helper()
	var body struct {
		Code   string         `json:"code"`
		Params map[string]any `json:"params"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
	return body.Code, body.Params
}

// 每種失敗原因各配來源相符與不符：只有全部有效而來源不符回 403，其他失敗的回應逐位元組相同、與來源無關。
func TestAPITokenSourceRejectedTable(t *testing.T) {
	setToken := func(col string, v any) func(*testing.T, *sourceRejectionFixture) {
		return func(t *testing.T, f *sourceRejectionFixture) {
			require.NoError(t, f.db.Model(&model.APIToken{}).Where("id = ?", f.tokenID).Update(col, v).Error)
		}
	}
	setOwner := func(col string, v any) func(*testing.T, *sourceRejectionFixture) {
		return func(t *testing.T, f *sourceRejectionFixture) { f.setOwner(t, col, v) }
	}
	setGeneration := func(gen string, err error) func(*testing.T, *sourceRejectionFixture) {
		return func(_ *testing.T, f *sourceRejectionFixture) {
			f.auth.SetRestoreGenerationSource(func(*gorm.DB) (string, error) { return gen, err })
		}
	}
	unauthenticated := ""
	for _, tc := range []struct {
		name, reason string
		broken       func(*testing.T, *sourceRejectionFixture)
	}{
		{"全部有效", "", func(*testing.T, *sourceRejectionFixture) {}},
		{"查無", identity.APITokenReasonNotFound, setToken("token_hash", "someone-else")},
		{"已撤銷", identity.APITokenReasonRevoked, setToken("revoked_at", time.Now())},
		{"已到期", identity.APITokenReasonExpired, setToken("expires_at", time.Now().Add(-time.Second))},
		{"還原世代不同", identity.APITokenReasonRestoreInvalidated, setGeneration("restored", nil)},
		{"還原世代讀不出來", identity.APITokenReasonRestoreInvalidated, setGeneration("", errors.New("gone"))},
		{"帳號刪除", identity.APITokenReasonAccountDeleted, setOwner("deleted_at", time.Now())},
		{"帳號停用", identity.APITokenReasonAccountDisabled, setOwner("active", false)},
		{"帳號不是人類", identity.APITokenReasonAccountNotHuman, setOwner("kind", model.KindAgent)},
		{"授權角色讀不出來", identity.APITokenReasonRolesUnreadable, func(t *testing.T, f *sourceRejectionFixture) {
			require.NoError(t, f.db.Migrator().RenameTable("api_token_roles", "api_token_roles_gone"))
		}},
	} {
		for source, cidrs := range map[string]string{"來源相符": "192.0.2.0/24", "來源不符": outsideCIDR, "清單讀不出來": "not-a-list"} {
			t.Run(tc.name+"，"+source, func(t *testing.T) {
				f := newSourceRejectionFixture(t, anonRejectionParams{})
				f.setOwner(t, "allowed_cidrs", cidrs)
				tc.broken(t, f)
				w := f.call(f.plain)
				assert.Empty(t, f.leaked, "被拒絕的請求不留下身分")
				rows := anonRows(t, f.db)
				if tc.reason == "" && source == "來源相符" {
					assert.Equal(t, http.StatusOK, w.Code)
					return
				}
				require.Len(t, rows, 1)
				code, params := errorCode(t, w)
				if tc.reason == "" && source == "來源不符" {
					assert.Equal(t, http.StatusForbidden, w.Code)
					assert.Equal(t, string(apierror.CodeAuthAPITokenSourceNotAllowed), code)
					return
				}
				want := tc.reason
				if want == "" {
					want = sourceip.ReasonPolicyUnreadable
				}
				assert.Equal(t, want, anonDetailsOf(t, rows[0])["reason"])
				assert.Equal(t, http.StatusUnauthorized, w.Code)
				assert.Empty(t, params)
				if unauthenticated == "" {
					unauthenticated = w.Body.String()
				}
				assert.Equal(t, unauthenticated, w.Body.String(), "其餘失敗在回應上不可區分")
				assert.Zero(t, rows[0].UserID)
				assert.Nil(t, rows[0].APITokenID)
				assert.Equal(t, model.StatusFailure, rows[0].Status)
			})
		}
	}
}

func TestAPITokenSourceRejectedResponse(t *testing.T) {
	for name, tc := range map[string]struct{ proxies, basis, ip string }{
		"沒有設定可信代理，不看轉送標頭": {"", "direct_connection", "192.0.2.8"},
		"對端是可信代理":         {"192.0.2.8", "trusted_proxy", "203.0.113.9"},
		"對端不是可信代理":        {"198.51.100.1", "trusted_proxy", "192.0.2.8"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("TRUSTED_PROXIES", tc.proxies)
			f := newSourceRejectionFixture(t, anonRejectionParams{})
			if tc.proxies != "" {
				require.NoError(t, f.r.SetTrustedProxies([]string{tc.proxies}))
			}
			f.setOwner(t, "allowed_cidrs", outsideCIDR)
			q := httptest.NewRequest(http.MethodGet, "/api/v1/assets", nil)
			q.RemoteAddr = "192.0.2.8:8000"
			q.Header.Set("Authorization", "Bearer "+f.plain)
			q.Header.Set("X-Forwarded-For", "203.0.113.9")
			w := httptest.NewRecorder()
			f.r.ServeHTTP(w, q)
			require.Equal(t, http.StatusForbidden, w.Code)
			_, params := errorCode(t, w)
			assert.Equal(t, map[string]any{"source_ip": tc.ip, "source_ip_basis": tc.basis}, params)
			assert.Contains(t, w.Body.String(), "API token 有效，但來源位址 "+tc.ip+" 不在所屬帳號的允許來源網段內")
			assert.NotContains(t, w.Body.String(), "10.0.0.0", "不帶允許的網段")
			if tc.basis == "direct_connection" {
				assert.NotContains(t, w.Body.String(), "203.0.113.9")
			}
			assert.Equal(t, tc.ip, anonRows(t, f.db)[0].ClientIP, "回應與稽核是同一個位址")
		})
	}
}

// 來源被擋的列記下是哪一把 token、屬於誰；大量重複時每把各成一列。
func TestAPITokenSourceRejectedAudit(t *testing.T) {
	const shots = 40
	params := anonRejectionParams{PerKeyBurst: 5, PerKeyRefill: 6 * time.Second, GlobalBurst: 50, GlobalRefill: time.Second, AggregateWindow: time.Minute}
	setup := func(t *testing.T, params anonRejectionParams, extra int) (*sourceRejectionFixture, map[uint]string, []string) {
		f := newSourceRejectionFixture(t, params)
		names, plains := map[uint]string{f.tokenID: "terraform"}, []string{f.plain}
		op := identity.Operator{UserID: f.owner.ID, Username: f.owner.Username,
			Principal: authz.NewPrincipal(f.owner.ID, authz.TokenFacts{SubjectKind: model.KindHuman}, nil)}
		for i := 0; i < extra; i++ {
			name := fmt.Sprintf("ci-%d", i)
			created, err := f.tokens.Create(op, identity.CreateAPITokenInput{Name: name, RoleIDs: []uint{f.ida.ID}, NeverExpires: true})
			require.NoError(t, err)
			names[created.View.ID], plains = name, append(plains, created.Token)
		}
		f.setOwner(t, "allowed_cidrs", outsideCIDR)
		return f, names, plains
	}
	aggregates := func(t *testing.T, f *sourceRejectionFixture) (out []model.AuditLog) {
		f.clock.advance(2 * time.Minute)
		f.call("not-an-api-token") // 之後的拒絕把到期的時間窗落地
		for _, row := range anonRows(t, f.db) {
			if anonDetailsOf(t, row)["event"] == anonEventRejectedAggregate {
				out = append(out, row)
			}
		}
		return out
	}

	t.Run("兩把 token 各自的逐筆列與聚合列", func(t *testing.T) {
		f, names, plains := setup(t, params, 1)
		for _, p := range plains {
			for i := 0; i < shots; i++ {
				require.Equal(t, http.StatusForbidden, f.call(p).Code)
			}
		}
		single := map[uint]int{}
		for _, row := range anonRows(t, f.db) {
			require.NotNil(t, row.APITokenID)
			single[*row.APITokenID]++
			assert.Equal(t, map[string]any{"event": anonEventRejected, "reason": sourceip.ReasonSourceNotAllowed}, anonDetailsOf(t, row))
			assert.Equal(t, []string{http.MethodGet, "/api/v1/assets", "192.0.2.8"}, []string{row.Method, row.Path, row.ClientIP})
		}
		merged := map[uint]float64{}
		for _, row := range aggregates(t, f) {
			require.NotNil(t, row.APITokenID)
			d := anonDetailsOf(t, row)
			merged[*row.APITokenID], _ = d["count"].(float64)
			assert.Equal(t, "192.0.2.8", d["client_ip"])
		}
		require.Len(t, merged, 2)
		for id := range names {
			assert.Equal(t, int(params.PerKeyBurst), single[id])
			assert.EqualValues(t, shots-int(params.PerKeyBurst), merged[id])
		}
		for _, row := range anonRows(t, f.db) {
			if row.APITokenID == nil {
				continue
			}
			require.NotNil(t, row.APITokenName)
			assert.Equal(t, names[*row.APITokenID], *row.APITokenName)
			assert.Equal(t, f.owner.ID, row.UserID)
			assert.Equal(t, f.owner.Username, row.Username)
			assert.Equal(t, model.StatusDenied, row.Status)
			assert.Equal(t, http.StatusForbidden, row.StatusCode)
			assert.Equal(t, []any{model.ActionLogin, model.ResourceAuth}, []any{row.Action, row.Resource})
			for _, p := range plains {
				assert.False(t, strings.Contains(row.Details, p), "留痕不含 token 明文")
			}
		}
	})
	t.Run("保留給 token 的容量也用完後，共用列不帶任何 token", func(t *testing.T) {
		small := params
		small.PerKeyBurst, small.PerKeyRefill, small.MaxAggregates, small.MaxBlockedTokens = 1, time.Hour, 1, 1
		f, _, plains := setup(t, small, 2)
		for _, p := range plains {
			for i := 0; i < 4; i++ {
				f.call(p)
			}
		}
		rows := aggregates(t, f)
		require.Len(t, rows, 3)
		total, unnamed := 0.0, 0
		for _, row := range rows {
			d := anonDetailsOf(t, row)
			n, _ := d["count"].(float64)
			total += n
			assert.Equal(t, model.StatusDenied, row.Status)
			assert.Equal(t, http.StatusForbidden, row.StatusCode)
			assert.EqualValues(t, 3, n)
			if row.APITokenID == nil {
				unnamed++
				assert.Equal(t, anonAggOverflowIP, d["client_ip"])
				assert.Zero(t, row.UserID)
				assert.Empty(t, row.Username)
			}
		}
		assert.Equal(t, 1, unnamed, "前兩把各有自己的一列，第三把才併入共用列")
		assert.EqualValues(t, 9, total)
	})
}

// from 以指定來源與路徑送出帶 token 的請求。
func (f *sourceRejectionFixture) from(ip, path, token string) int {
	q := httptest.NewRequest(http.MethodGet, path, nil)
	q.RemoteAddr = "[" + ip + "]:4000"
	q.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, q)
	return w.Code
}

// blockedRows 結清到期的時間窗之後，來源被擋的列依 token 分開計；鍵 0 是沒有標示 token 的列。
func (f *sourceRejectionFixture) blockedRows(t *testing.T) (rows map[uint]int, events float64) {
	t.Helper()
	f.clock.advance(2 * time.Minute)
	f.from("2001:db8::fffe", "/api/v1/assets", "ot_pat_not-a-token")
	rows = map[uint]int{}
	for _, row := range anonRows(t, f.db) {
		if row.StatusCode != http.StatusForbidden {
			continue
		}
		id := uint(0)
		if row.APITokenID != nil {
			id = *row.APITokenID
			assert.Equal(t, f.owner.ID, row.UserID)
			assert.Equal(t, f.owner.Username, row.Username)
		}
		rows[id]++
		if n, ok := anonDetailsOf(t, row)["count"].(float64); ok {
			events += n
		} else {
			events++
		}
	}
	return rows, events
}

// 以產品預設參數：無效的請求再多、來源再多，來源被擋的 token 仍看得出是哪一把，次數也不短少。
func TestAPITokenSourceRejectedNotMaskedByInvalidRequests(t *testing.T) {
	const shots = 20
	for _, sources := range []int{0, 1, 127, 210} {
		t.Run(fmt.Sprintf("無效請求來自 %d 個來源", sources), func(t *testing.T) {
			t.Setenv("TRUSTED_PROXIES", "")
			f := newSourceRejectionFixture(t, anonRejectionParams{})
			f.setOwner(t, "allowed_cidrs", outsideCIDR)
			for i := range sources {
				per := 11
				if sources < 200 { // 來源少時每個來源多送幾次，才用得完全域額度
					per = 2200/sources + 1
				}
				for k := range per {
					require.Equal(t, http.StatusUnauthorized, f.from(fmt.Sprintf("2001:db8::%x", i+1), fmt.Sprintf("/api/v1/assets?x=%d", k), "ot_pat_not-a-token"))
				}
			}
			for range shots {
				require.Equal(t, http.StatusForbidden, f.from("2001:db8::ffff", "/api/v1/assets", f.plain))
			}
			rows, events := f.blockedRows(t)
			assert.Equal(t, map[uint]int{f.tokenID: 11}, rows, "10 筆逐筆加 1 筆聚合，都標示 token")
			assert.EqualValues(t, shots, events)
		})
	}
}

// 一把 token 換再多來源，用完額度也占滿依來源分列的容量，別把 token 仍有自己的一列；它自己多出來的來源併成一列。
func TestAPITokenSourceRejectedNotMaskedByAnotherToken(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "")
	f := newSourceRejectionFixture(t, anonRejectionParams{PerKeyBurst: 1, PerKeyRefill: time.Hour, GlobalBurst: 1, GlobalRefill: time.Hour,
		MaxKeys: 4, MaxAggregates: 3})
	op := identity.Operator{UserID: f.owner.ID, Username: f.owner.Username,
		Principal: authz.NewPrincipal(f.owner.ID, authz.TokenFacts{SubjectKind: model.KindHuman}, nil)}
	other, err := f.tokens.Create(op, identity.CreateAPITokenInput{Name: "ci-other", RoleIDs: []uint{f.ida.ID}, NeverExpires: true})
	require.NoError(t, err)
	f.setOwner(t, "allowed_cidrs", outsideCIDR)
	const sources = 40
	for i := range sources {
		require.Equal(t, http.StatusForbidden, f.from(fmt.Sprintf("2001:db8::%x", i+1), "/api/v1/assets", f.plain))
	}
	require.Equal(t, http.StatusForbidden, f.from("2001:db8::ffff", "/api/v1/assets", other.Token))
	rows, events := f.blockedRows(t)
	assert.Equal(t, map[uint]int{f.tokenID: 1 + 3 + 1, other.View.ID: 1}, rows, "逐筆一列、依來源三列、其餘來源一列；另一把一列")
	assert.EqualValues(t, sources+1, events)
}

// 兩份表都有上限：再多 token 與來源也不會讓條目無界成長，次數不遺失。
func TestAPITokenSourceRejectedTablesBounded(t *testing.T) {
	params := anonRejectionDefaults(anonRejectionParams{MaxKeys: 8, MaxAggregates: 4, MaxBlockedTokens: 6})
	a := newAnonRejectionAuditor(params, false, nil)
	now := time.Unix(1_700_000_000, 0)
	const tokens, sources = 30, 20
	for id := uint(1); id <= tokens; id++ {
		for s := range sources {
			ip := fmt.Sprintf("192.0.2.%d", s)
			a.blocked.allow(params, anonRateKey{ip: ip, tokenID: id}, now)
			a.blocked.aggregate(params, anonAggKey{reason: "r", ip: ip, tokenID: id, statusCode: http.StatusForbidden}, blockedAPIToken{tokenID: id}, now)
		}
	}
	assert.LessOrEqual(t, len(a.blocked.keys), params.MaxKeys)
	assert.Len(t, a.blocked.agg, params.MaxAggregates+params.MaxBlockedTokens+1)
	total, named := 0, map[uint]bool{}
	for k, e := range a.blocked.agg {
		total += e.count
		assert.Equal(t, k.tokenID, e.blocked.tokenID, "列上的 token 與鍵相同；共用列不帶任何一把")
		named[k.tokenID] = true
	}
	assert.Equal(t, tokens*sources, total)
	assert.Len(t, named, params.MaxBlockedTokens+1, "前六把各有標示，其餘在共用列")
	assert.Empty(t, a.anon.keys)
	assert.Empty(t, a.anon.agg)
}
