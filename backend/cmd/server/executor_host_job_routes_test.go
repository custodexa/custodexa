package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/api"
	"github.com/custodexa/backend/internal/middleware"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/custodexa/backend/pkg/crypto"
)

// 主機動作工作的七條路由，照正式組裝註冊：人類登入憑證 → 登錄閘 → 服務層範圍判定。不啟動工作者，不撥號。

const hostJobTestSecret = "executor-host-job-routes"

type hostJobRoutes struct {
	*saEnv
	r   *gin.Engine
	jwt *crypto.JWTManager
}

type hostJobPolicy struct{}

func (hostJobPolicy) Get(string) string { return "192.0.2.10" }

func (p hostJobPolicy) GetStored(_ context.Context, key string) (string, error) {
	return p.Get(key), nil
}

func newHostJobRoutes(t *testing.T, before ...gin.HandlerFunc) *hostJobRoutes {
	t.Helper()
	e := newSAEnv(t)
	require.NoError(t, e.db.AutoMigrate(&model.ExecutorHostProvision{}, &model.ExecutorHostJob{}, &model.ExecutorHostJobItem{},
		&model.AssetHostKey{}, &model.ExecutorLoginCheck{}))
	eval := authz.NewScopeEvaluator(authz.ProductCatalogue(), asset.NewScopeTopologyReader())
	scope := authz.NewAssetWriteScope(eval)
	accounts := asset.NewAssetAccountService(e.assets, e.codec, audit.NewTxSink()).
		WithManagementAuthorizer(newCredentialManagementAdapter(authz.NewResolver(e.db)).withScope(eval, e.db)).
		WithSystemAlertSink(noopAlertSink{}).WithAccountWriteScope(scope)
	executors := asset.NewAssetExecutorService(accounts, scope).WithCredentialVisibility(authz.NewCredentialScopeReader(eval, e.db))
	jobs := asset.NewExecutorHostJobService(e.db, asset.ExecutorHostJobDeps{Executors: executors,
		Items: asset.NewExecutorHostItemService(e.db, executors, nil, nil, nil, nil),
		Scope: authz.NewExecutorHostJobScope(eval, e.db, e.authzSvc), Policies: hostJobPolicy{}, Ownership: authz.NewCredentialOwnershipScope(eval)})
	auth := identity.NewAuthService(hostJobTestSecret, time.Hour)
	auth.SetEpochGateDB(e.db)
	gate := middleware.NewScopeGate(e.db, eval, authz.RouteScopeDeclarations())
	detail := api.NewAssetExecutorHandler(executors, gate)
	src := authz.NewAssetScopeReader(eval, e.db)
	detail.SetAssetManagementVisibility(src)
	detail.SetAccountRowProjector(authz.NewCredentialScopeReader(eval, e.db))
	detail.SetHostStateReader(jobs)
	r := gin.New()
	r.Use(before...)
	v1 := r.Group("/api/v1")
	api.NewExecutorHostJobHandler(jobs, gate).RegisterRoutes(v1, auth)
	detail.RegisterRoutes(v1, auth, e.authzSvc)
	return &hostJobRoutes{saEnv: e, r: r, jwt: crypto.NewJWTManager(hostJobTestSecret, time.Hour)}
}

type hostJobResp struct {
	code int
	body string
	json map[string]any
}

func (h *hostJobRoutes) do(user uint, method, path, body string) hostJobResp {
	h.t.Helper()
	req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
	if user != 0 {
		token, err := h.jwt.GenerateToken(user, fmt.Sprintf("u%d", user), "", model.RoleUser, crypto.AuthContext{})
		require.NoError(h.t, err)
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.r.ServeHTTP(w, req)
	out := hostJobResp{code: w.Code, body: w.Body.String()}
	require.NoError(h.t, json.Unmarshal(w.Body.Bytes(), &out.json), out.body)
	return out
}

func (r hostJobResp) data(key string) any { return r.json["data"].(map[string]any)[key] }

func TestExecutorHostJobRoutes(t *testing.T) {
	h := newHostJobRoutes(t)
	h.node("ehj-in", "")
	h.node("ehj-out", "")
	target := h.seed.assetID
	require.NoError(t, h.db.Create(&model.AssetNode{AssetID: target, NodeID: h.nodes["ehj-in"]}).Error)
	bare, far := h.asset("ehj-bare", "ehj-in"), h.asset("ehj-far", "ehj-out")
	perms := []authz.Permission{authz.PermAssetView, authz.PermAssetExecutorManage, authz.PermCredentialCreate}
	none, scoped, outsider, global := h.user("ehj-none"), h.user("ehj-scoped"), h.user("ehj-outsider"), h.user("ehj-global")
	// wide：全域持有專用帳號管理，另以節點範圍指派取得兩個最上層節點的資產檢視
	wide, loose := h.user("ehj-wide"), h.asset("ehj-loose")
	h.grantGlobal(none, h.role(authz.PermAssetView, authz.PermAssetUpdate, authz.PermCredentialCreate))
	h.grantNodes(scoped, h.role(perms...), "ehj-in")
	h.grantNodes(outsider, h.role(perms...), "ehj-out")
	h.grantGlobal(global, h.role(perms...))
	h.grantGlobal(wide, h.role(perms...))
	h.grantNodes(wide, h.role(authz.PermAssetView), "ehj-in", "ehj-out")
	body := func(ids ...uint) string {
		raw, err := json.Marshal(map[string]any{"action": "provision", "asset_ids": ids, "key_source": "generate", "account_name": "cx-exec", "source_mode": "none"})
		require.NoError(t, err)
		return string(raw)
	}
	const base = "/executor-host-jobs"
	submitted := h.do(scoped, "POST", base, body(target, bare))
	require.Equal(t, http.StatusAccepted, submitted.code, submitted.body)
	id := uint(submitted.data("id").(float64))
	one := fmt.Sprintf("%s/%d", base, id)
	onJob := func(job string) [][3]string {
		return [][3]string{{"GET", job, ""}, {"GET", job + "/items", ""}, {"POST", job + "/cancel", ""}, {"POST", job + "/retry", "{}"}}
	}
	routes := append([][3]string{{"POST", base + "/precheck", body(target)}, {"POST", base, body(target)}, {"GET", base, ""}}, onJob(one)...)

	t.Run("未登入與沒有權限", func(t *testing.T) {
		var forbidden string
		for _, r := range routes {
			assert.Equal(t, http.StatusUnauthorized, h.do(0, r[0], r[1], r[2]).code, "%s %s", r[0], r[1])
			got := h.do(none, r[0], r[1], r[2])
			assert.Equal(t, http.StatusForbidden, got.code, "%s %s", r[0], r[1])
			if forbidden == "" {
				forbidden = got.body
			}
			assert.Equal(t, forbidden, got.body)
		}
	})

	t.Run("節點範圍：範圍外只給台數，沒有交集的工作與不存在相同", func(t *testing.T) {
		pre := h.do(scoped, "POST", base+"/precheck", body(target, bare, far, 999907))
		require.Equal(t, http.StatusOK, pre.code, pre.body)
		// 兩台範圍內的都還在剛送出的工作裡排隊，所以是略過
		assert.Equal(t, []any{4.0, 0.0, 2.0, 2.0}, []any{pre.data("selected_count"), pre.data("run_count"), pre.data("skip_count"), pre.data("unavailable_count")}, pre.body)
		assert.NotContains(t, pre.body, "ehj-far")
		denied := h.do(scoped, "POST", base, body(target, far))
		assert.Equal(t, http.StatusNotFound, denied.code)
		assert.Equal(t, "NOTFOUND_BATCH_ITEMS_UNAVAILABLE", denied.json["code"])

		for _, u := range []uint{scoped, global, wide} {
			list := h.do(u, "GET", base, "")
			assert.Equal(t, 1.0, list.json["total"], list.body)
			assert.Equal(t, 2.0, h.do(u, "GET", one+"/items", "").json["total"])
		}
		assert.Equal(t, 0.0, h.do(outsider, "GET", base, "").json["total"])
		missing := onJob(base + "/999907")
		for n, r := range onJob(one) {
			got, want := h.do(outsider, r[0], r[1], r[2]), h.do(outsider, missing[n][0], missing[n][1], missing[n][2])
			assert.Equal(t, http.StatusNotFound, got.code, r[1])
			assert.Equal(t, want.body, got.body, r[1])
			assert.Equal(t, "NOTFOUND_EXECUTOR_HOST_JOB", got.json["code"])
		}
	})

	t.Run("移除的台數與確認時不同", func(t *testing.T) {
		pre := h.do(scoped, "POST", base+"/precheck", fmt.Sprintf(`{"action":"remove","asset_ids":[%d]}`, bare))
		seen, _ := pre.data("remove").(map[string]any)
		assert.Equal(t, []any{0.0, 0.0, 64}, []any{seen["created"], seen["adopted"], len(fmt.Sprint(seen["confirmation"]))}, pre.body)
		got := h.do(scoped, "POST", base, fmt.Sprintf(`{"action":"remove","asset_ids":[%d],"confirmed_remove":{"created":1,"adopted":0,"confirmations":["x"]}}`, bare))
		assert.Equal(t, http.StatusConflict, got.code, got.body)
		assert.Equal(t, "RULE_EXECUTOR_HOST_REMOVE_COUNT", got.json["code"])
		assert.Equal(t, map[string]any{"created": 0.0, "adopted": 0.0}, got.json["params"])
	})

	t.Run("全域指派的資產檢視不構成看得到", func(t *testing.T) {
		jobs := func() (n int64) {
			require.NoError(t, h.db.Model(&model.ExecutorHostJob{}).Count(&n).Error)
			return n
		}
		before := jobs()
		for _, c := range []struct {
			user        uint
			ids         []uint
			unavailable float64
		}{{global, []uint{target, far}, 2}, {wide, []uint{far, loose}, 1}} {
			pre := h.do(c.user, "POST", base+"/precheck", body(c.ids...))
			require.Equal(t, http.StatusOK, pre.code, pre.body)
			assert.Equal(t, c.unavailable, pre.data("unavailable_count"), pre.body)
			got := h.do(c.user, "POST", base, body(c.ids...))
			assert.Equal(t, http.StatusNotFound, got.code, got.body)
			assert.Equal(t, "NOTFOUND_BATCH_ITEMS_UNAVAILABLE", got.json["code"])
			assert.Equal(t, map[string]any{"count": c.unavailable}, got.json["params"])
		}
		assert.Equal(t, before, jobs(), "被拒的送出不建立工作")
	})

	t.Run("以資產查項目", func(t *testing.T) {
		mixed := h.do(wide, "POST", base, body(far, bare))
		require.Equal(t, http.StatusAccepted, mixed.code, mixed.body)
		items := fmt.Sprintf("%s/%v/items?asset_id=", base, mixed.data("id"))
		found := h.do(scoped, "GET", items+fmt.Sprint(bare), "")
		assert.Equal(t, 1.0, found.json["total"], found.body)
		hidden, missing := h.do(scoped, "GET", items+fmt.Sprint(far), ""), h.do(scoped, "GET", items+"999907", "")
		assert.Equal(t, 0.0, hidden.json["total"])
		assert.Equal(t, missing.body, hidden.body, "範圍外與不存在分不出來")
	})

	t.Run("請求不合法", func(t *testing.T) {
		for _, tc := range []struct {
			method, path, body, code string
			params                   map[string]any
		}{
			{"POST", base, `{"action":"provision","extra":1}`, "VALIDATION_BAD_REQUEST", nil},
			{"POST", base + "/precheck", `{`, "VALIDATION_BAD_REQUEST", nil},
			{"POST", base, strings.Replace(body(target), "cx-exec", "Bad Name", 1), "VALIDATION_EXECUTOR_HOST_JOB_FIELD", map[string]any{"field": "account_name"}},
			{"POST", base, body(), "VALIDATION_EXECUTOR_HOST_JOB_SIZE", map[string]any{"max": 500.0, "count": 0.0}},
			{"GET", base + "/x", "", "VALIDATION_INVALID_ID", map[string]any{"resource": "executor_host_job"}},
			{"GET", one + "/items?status=done", "", "VALIDATION_BAD_PARAMS", nil},
			{"GET", one + "/items?asset_id=0", "", "VALIDATION_BAD_PARAMS", nil},
			{"GET", one + "/items?asset_id=x", "", "VALIDATION_BAD_PARAMS", nil},
			{"GET", one + "/items?first_trust=x", "", "VALIDATION_BAD_PARAMS", nil},
			{"POST", base, fmt.Sprintf(`{"action":"remove","asset_ids":[%d]}`, bare), "VALIDATION_EXECUTOR_HOST_JOB_FIELD", map[string]any{"field": "confirmed_remove"}},
			{"POST", base, fmt.Sprintf(`{"action":"remove","asset_ids":[%d],"confirmed_remove":{"created":0,"adopted":0}}`, bare), "VALIDATION_EXECUTOR_HOST_JOB_FIELD", map[string]any{"field": "confirmed_remove"}},
			{"POST", one + "/retry", `{"group":[]}`, "VALIDATION_BAD_REQUEST", nil},
		} {
			got := h.do(scoped, tc.method, tc.path, tc.body)
			assert.Equal(t, http.StatusBadRequest, got.code, got.body)
			assert.Equal(t, tc.code, got.json["code"], tc.path)
			if tc.params != nil {
				assert.Equal(t, tc.params, got.json["params"])
			}
		}
		got := h.do(scoped, "GET", one+"/items?page=0&page_size=900&status=queued&status=failed", "")
		assert.Equal(t, []any{1.0, 1.0, 100.0}, []any{got.json["total"], got.json["page"], got.json["page_size"]}, got.body)
		assert.Equal(t, 0.0, h.do(scoped, "GET", one+"/items?first_trust=true", "").json["total"], "還沒有連過任何一台")
		assert.Equal(t, h.do(scoped, "GET", one+"/items", "").json["total"], h.do(scoped, "GET", one+"/items?first_trust=false", "").json["total"])
	})

	t.Run("資產詳情上的佈署摘要", func(t *testing.T) {
		detail := h.do(scoped, "GET", fmt.Sprintf("/assets/%d/executor", target), "")
		require.Equal(t, http.StatusOK, detail.code, detail.body)
		assert.Equal(t, false, detail.json["configured"])
		assert.NotContains(t, detail.json, "deployment")
		assert.Equal(t, "queued", detail.json["latest_host_item"].(map[string]any)["status"])
		untouched := h.do(outsider, "GET", fmt.Sprintf("/assets/%d/executor", far), "")
		assert.Contains(t, untouched.body, `"latest_host_item":null`)
	})

	t.Run("取消與重試", func(t *testing.T) {
		conflict := func(path, body, code string) {
			got := h.do(scoped, "POST", path, body)
			assert.Equal(t, http.StatusConflict, got.code, got.body)
			assert.Equal(t, code, got.json["code"])
		}
		conflict(one+"/retry", "{}", "RULE_EXECUTOR_HOST_JOB_NOT_ENDED")
		cancelled := h.do(scoped, "POST", one+"/cancel", "")
		require.Equal(t, http.StatusOK, cancelled.code, cancelled.body)
		assert.Equal(t, map[string]any{"id": float64(id), "status": "cancelled", "cancelled_count": 1.0, "running_count": 0.0}, cancelled.json["data"])
		conflict(one+"/cancel", "", "RULE_EXECUTOR_HOST_JOB_NOTHING_QUEUED")
		conflict(one+"/retry", "{}", "RULE_EXECUTOR_HOST_RETRY_EMPTY")
		bad := h.do(scoped, "POST", one+"/retry", `{"groups":[]}`)
		assert.Equal(t, http.StatusBadRequest, bad.code)
		assert.Equal(t, map[string]any{"field": "groups"}, bad.json["params"])

		sum := h.do(scoped, "GET", one, "")
		groups := sum.data("retry_groups").([]any)
		require.Len(t, groups, 1, sum.body)
		g := groups[0].(map[string]any)
		assert.Equal(t, []any{"not_started", false, true}, []any{g["category"], g["default_selected"], sum.data("can_retry")})
		retry := fmt.Sprintf(`{"groups":[{"category":"not_started","reason_code":%q}]}`, g["reason_code"])
		// 全域持有專用帳號管理者讀得到工作，但看不到其中的資產，重試整個拒絕
		unseen := h.do(global, "POST", one+"/retry", retry)
		assert.Equal(t, http.StatusNotFound, unseen.code, unseen.body)
		assert.Equal(t, "NOTFOUND_BATCH_ITEMS_UNAVAILABLE", unseen.json["code"])
		again := h.do(wide, "POST", one+"/retry", retry)
		require.Equal(t, http.StatusAccepted, again.code, again.body)
		assert.Equal(t, []any{float64(id), 1.0, "running"}, []any{again.data("retry_of_job_id"), again.data("item_count"), again.data("status")})

		var audited []string
		require.NoError(t, h.db.Model(&model.AuditLog{}).Where("details LIKE ?", `%"operation":"executor_host_job_%`).Order("id").Pluck("client_ip", &audited).Error)
		assert.Equal(t, []string{"192.0.2.1", "192.0.2.1", "192.0.2.1", "192.0.2.1"}, audited, "兩次送出、取消與重試的稽核都帶來源位址")

		mate := h.user("ehj-mate")
		h.grantNodes(mate, h.role(perms...), "ehj-in")
		for _, path := range []string{"/cancel", "/retry"} {
			got := h.do(mate, "POST", fmt.Sprintf("%s/%v%s", base, again.data("id"), path), "{}")
			assert.Equal(t, http.StatusForbidden, got.code, "看得到但不是發起者：%s", got.body)
		}
	})
}
