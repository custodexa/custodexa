package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/middleware"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/custodexa/backend/internal/sourceip"
)

// ExecutorLoginCheckServiceInterface 測試登入服務（用於測試注入）。
type ExecutorLoginCheckServiceInterface interface {
	Run(ctx context.Context, assetID uint, actor asset.InventoryActor) (*asset.ExecutorLoginCheckResult, error)
	State(assetID uint) (*asset.ExecutorLoginCheckState, error)
}

// ExecutorLoginCheckHandler 堡壘機專用帳號的測試登入：POST 發起一次，GET 讀最近一次結果。
//
// 路由登錄閘判 asset:executor-manage 對該資產的範圍，逐資產可視守門再判這個主體看不看得到該資產
// （連線可視或管理可視，與資產詳情相同）；任一不成立都與不存在同形，不到達服務、不撥號。
// 429 與其他錯誤都不附 Retry-After 與任何數值。
type ExecutorLoginCheckHandler struct {
	svc       ExecutorLoginCheckServiceInterface
	auth      AssetAuthorizationServiceInterface
	scope     AssetScopeSource
	scopeGate *middleware.ScopeGate
}

// NewExecutorLoginCheckHandler 建立 handler。auth 為連線可視的判定來源，scope 為管理可視的判定來源；
// scope 為 nil 時只計連線可視（不放寬）。
func NewExecutorLoginCheckHandler(svc ExecutorLoginCheckServiceInterface, auth AssetAuthorizationServiceInterface, scope AssetScopeSource, scopeGate ...*middleware.ScopeGate) *ExecutorLoginCheckHandler {
	return &ExecutorLoginCheckHandler{svc: svc, auth: auth, scope: scope, scopeGate: firstScopeGate(scopeGate)}
}

// respondExecutorCheckError 測試登入的錯誤出口。等候互斥期間 token 失效或授權被撤回的，與那時才送出的請求得到相同的
// 回應：失效的 token 一律 401、不說明原因，授權不再涵蓋的與路由登錄閘同一個出口。原因只在稽核。
func respondExecutorCheckError(c *gin.Context, err error) {
	if respondTxScopeError(c, err) || respondAssetWriteScopeError(c, err) {
		return
	}
	switch {
	case errors.Is(err, asset.ErrExecutorCheckAPITokenInvalid):
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeTokenInvalid, nil)
	case errors.Is(err, asset.ErrExecutorCheckAssetNotFound):
		apierror.Respond(c, http.StatusNotFound, apierror.CodeAssetExecutorNotFound, nil)
	case errors.Is(err, asset.ErrAssetExecutorNotFound):
		apierror.Respond(c, http.StatusNotFound, apierror.CodeAssetExecutorNotFound, nil)
	case errors.Is(err, asset.ErrExecutorStateChanged):
		apierror.Respond(c, http.StatusConflict, apierror.CodeExecutorStateChanged, nil)
	case errors.Is(err, asset.ErrExecutorCheckBusy):
		apierror.Respond(c, http.StatusConflict, apierror.CodeExecutorCheckBusy, nil)
	case errors.Is(err, asset.ErrExecutorCheckPlatformUnsupported):
		apierror.Respond(c, http.StatusUnprocessableEntity, apierror.CodeExecutorCheckPlatformUnsupported, nil)
	case errors.Is(err, asset.ErrExecutorCheckRateLimited):
		apierror.Respond(c, http.StatusTooManyRequests, apierror.CodeExecutorCheckRateLimited, nil)
	default:
		apierror.Respond(c, http.StatusInternalServerError, apierror.CodeInternalExecutorCheck, nil)
	}
}

func executorCheckAssetID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeInvalidID, map[string]any{"resource": "asset"})
		return 0, false
	}
	return uint(id), true
}

// Run POST /assets/:id/executor/login-check — 發起一次測試登入，同步等結果。
func (h *ExecutorLoginCheckHandler) Run(c *gin.Context) {
	assetID, ok := executorCheckAssetID(c)
	if !ok {
		return
	}
	userID, _ := middleware.GetCurrentUserID(c)
	username, _ := middleware.GetCurrentUsername(c)
	res, err := h.svc.Run(c.Request.Context(), assetID, asset.InventoryActor{UserID: userID, Username: username, ClientIP: sourceip.Of(c), APIToken: middleware.APITokenRefOf(c)})
	if err != nil {
		respondExecutorCheckError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

// Get GET /assets/:id/executor/login-check — 最近一次結果（掛載或憑證已變更時為過期）。
func (h *ExecutorLoginCheckHandler) Get(c *gin.Context) {
	assetID, ok := executorCheckAssetID(c)
	if !ok {
		return
	}
	st, err := h.svc.State(assetID)
	if err != nil {
		respondExecutorCheckError(c, err)
		return
	}
	c.JSON(http.StatusOK, st)
}

// RegisterRoutes 註冊兩條路由（認證之後交 MountRoutes）。
func (h *ExecutorLoginCheckHandler) RegisterRoutes(r *gin.RouterGroup, authService *identity.AuthService) {
	g := r.Group("")
	g.Use(middleware.AuthMiddleware(authService))
	h.MountRoutes(g)
}

// MountRoutes 在已認證的路由群組上掛兩條路由；都掛路由登錄閘（能力加範圍判定）與逐資產可視守門。
func (h *ExecutorLoginCheckHandler) MountRoutes(g gin.IRoutes) {
	gate := middleware.EnforceRegistry(h.scopeGate)
	var mgmt middleware.AssetManagementVisibility
	if h.scope != nil {
		mgmt = h.scope
	}
	visible := middleware.RequireAssetVisibleOrManaged(h.auth, mgmt)
	g.POST("/assets/:id/executor/login-check", gate, visible, h.Run)
	g.GET("/assets/:id/executor/login-check", gate, visible, h.Get)
}
