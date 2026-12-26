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

// ExecutorHostJobServiceInterface 專用帳號主機動作的工作服務（用於測試注入）。
type ExecutorHostJobServiceInterface interface {
	Precheck(ctx context.Context, req *asset.ExecutorHostJobRequest) (*asset.ExecutorHostPrecheck, error)
	SubmitJob(ctx context.Context, req *asset.ExecutorHostJobRequest) (*asset.ExecutorHostSubmission, error)
	List(ctx context.Context, page, pageSize int) ([]asset.ExecutorHostJobRow, int64, error)
	Get(ctx context.Context, id uint) (*asset.ExecutorHostJobSummary, error)
	Items(ctx context.Context, jobID uint, q asset.ExecutorHostItemQuery) ([]asset.ExecutorHostItemView, int64, error)
	Cancel(ctx context.Context, jobID uint) (*asset.ExecutorHostCancellation, error)
	Retry(ctx context.Context, jobID uint, req *asset.ExecutorHostRetryRequest) (*asset.ExecutorHostRetrySubmission, error)
}

// ExecutorHostJobHandler 專用帳號主機動作的工作 API：預檢、送出、清單、摘要、逐台項目、取消與重試。
//
// 範圍、可見性與憑證能力都在服務層判定：範圍外的資產只回台數，看不到的工作與不存在同形。
type ExecutorHostJobHandler struct {
	svc       ExecutorHostJobServiceInterface
	scopeGate *middleware.ScopeGate
}

// NewExecutorHostJobHandler 建立 handler。
func NewExecutorHostJobHandler(svc ExecutorHostJobServiceInterface, scopeGate *middleware.ScopeGate) *ExecutorHostJobHandler {
	return &ExecutorHostJobHandler{svc: svc, scopeGate: scopeGate}
}

// hostJobContext 會寫入稽核的請求：在帳號 context 上另帶來源位址。
func hostJobContext(c *gin.Context) context.Context {
	return asset.ContextWithClientIP(accountContext(c), sourceip.Of(c))
}

// respondExecutorHostJobError 工作端點的統一錯誤出口。
func respondExecutorHostJobError(c *gin.Context, err error) {
	var field *asset.ExecutorHostJobFieldError
	var size *asset.ExecutorHostJobSizeError
	var unavailable *asset.BatchItemsUnavailableError
	var removal *asset.ExecutorHostRemoveCountError
	switch {
	case errors.As(err, &field):
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeExecutorHostJobField, map[string]any{"field": field.Field})
	case errors.As(err, &size):
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeExecutorHostJobSize, map[string]any{"max": size.Max, "count": size.Count})
	case errors.As(err, &unavailable):
		middleware.RespondBatchUnavailable(c, unavailable.Count)
	case errors.As(err, &removal):
		apierror.Respond(c, http.StatusConflict, apierror.CodeExecutorHostRemoveCount, map[string]any{"created": removal.Created, "adopted": removal.Adopted})
	case errors.Is(err, asset.ErrExecutorHostJobFilter):
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadParams, nil)
	case errors.Is(err, asset.ErrExecutorHostJobNotFound):
		apierror.Respond(c, http.StatusNotFound, apierror.CodeExecutorHostJobNotFound, nil)
	case errors.Is(err, asset.ErrExecutorHostNothingQueued):
		apierror.Respond(c, http.StatusConflict, apierror.CodeExecutorHostJobNothingQueued, nil)
	case errors.Is(err, asset.ErrExecutorHostJobNotEnded):
		apierror.Respond(c, http.StatusConflict, apierror.CodeExecutorHostJobNotEnded, nil)
	case errors.Is(err, asset.ErrExecutorHostRetryEmpty):
		apierror.Respond(c, http.StatusConflict, apierror.CodeExecutorHostRetryEmpty, nil)
	case errors.Is(err, asset.ErrExecutorHostSourceListEmpty):
		apierror.Respond(c, http.StatusConflict, apierror.CodeExecutorHostSourceListEmpty, nil)
	case errors.Is(err, asset.ErrCredentialNameExists):
		apierror.Respond(c, http.StatusConflict, apierror.CodeCredentialNameExists, nil)
	case respondCredentialOwnershipError(c, err):
	default:
		respondExecutorError(c, apierror.CodeInternalExecutorHostJob, err)
	}
}

func executorHostJobID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeInvalidID, map[string]any{"resource": "executor_host_job"})
		return 0, false
	}
	return uint(id), true
}

// executorHostPage 頁次與每頁筆數；不合法的值以預設代替，每頁超過 100 時套用 100。
func executorHostPage(c *gin.Context, size int) (int, int) {
	page, err := strconv.Atoi(c.Query("page"))
	if err != nil || page < 1 || page > 1_000_000 {
		page = 1
	}
	if n, err := strconv.Atoi(c.Query("page_size")); err == nil && n >= 1 {
		size = min(n, 100)
	}
	return page, size
}

// Precheck 逐台預先判定；不連主機、不寫入。
func (h *ExecutorHostJobHandler) Precheck(c *gin.Context) {
	var req asset.ExecutorHostJobRequest
	if !decodeStrictBodyAs(c, &req, apierror.CodeBadRequestFormat) {
		return
	}
	out, err := h.svc.Precheck(accountContext(c), &req)
	if err != nil {
		respondExecutorHostJobError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": out})
}

// Submit 送出一個工作，回 202；執行在背景。
func (h *ExecutorHostJobHandler) Submit(c *gin.Context) {
	var req asset.ExecutorHostJobRequest
	if !decodeStrictBodyAs(c, &req, apierror.CodeBadRequestFormat) {
		return
	}
	out, err := h.svc.SubmitJob(hostJobContext(c), &req)
	if err != nil {
		respondExecutorHostJobError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"data": out})
}

// List 看得到的工作，編號新到舊。
func (h *ExecutorHostJobHandler) List(c *gin.Context) {
	page, size := executorHostPage(c, 20)
	rows, total, err := h.svc.List(accountContext(c), page, size)
	if err != nil {
		respondExecutorHostJobError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows, "total": total, "page": page, "page_size": size})
}

// Get 工作摘要。
func (h *ExecutorHostJobHandler) Get(c *gin.Context) {
	id, ok := executorHostJobID(c)
	if !ok {
		return
	}
	out, err := h.svc.Get(accountContext(c), id)
	if err != nil {
		respondExecutorHostJobError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": out})
}

// Items 逐台項目；status 可重複帶。
func (h *ExecutorHostJobHandler) Items(c *gin.Context) {
	id, ok := executorHostJobID(c)
	if !ok {
		return
	}
	page, size := executorHostPage(c, 50)
	var assetID uint64
	if raw, ok := c.GetQuery("asset_id"); ok {
		var err error
		if assetID, err = strconv.ParseUint(raw, 10, 32); err != nil || assetID == 0 {
			apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadParams, nil)
			return
		}
	}
	firstTrust := false
	if raw, ok := c.GetQuery("first_trust"); ok {
		var err error
		if firstTrust, err = strconv.ParseBool(raw); err != nil {
			apierror.Respond(c, http.StatusBadRequest, apierror.CodeBadParams, nil)
			return
		}
	}
	rows, total, err := h.svc.Items(accountContext(c), id, asset.ExecutorHostItemQuery{Page: page, PageSize: size,
		AssetID: uint(assetID), Statuses: c.QueryArray("status"), ReasonCode: c.Query("reason_code"), Category: c.Query("category"), FirstTrust: firstTrust})
	if err != nil {
		respondExecutorHostJobError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows, "total": total, "page": page, "page_size": size})
}

// Cancel 取消排隊中的項目；執行中的照常做完。
func (h *ExecutorHostJobHandler) Cancel(c *gin.Context) {
	id, ok := executorHostJobID(c)
	if !ok {
		return
	}
	out, err := h.svc.Cancel(hostJobContext(c), id)
	if err != nil {
		respondExecutorHostJobError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": out})
}

// Retry 把沒有成功的項目開成新工作，回 202。
func (h *ExecutorHostJobHandler) Retry(c *gin.Context) {
	id, ok := executorHostJobID(c)
	if !ok {
		return
	}
	var req asset.ExecutorHostRetryRequest
	if !decodeStrictBodyAs(c, &req, apierror.CodeBadRequestFormat) {
		return
	}
	out, err := h.svc.Retry(hostJobContext(c), id, &req)
	if err != nil {
		respondExecutorHostJobError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"data": out})
}

// RegisterRoutes 註冊工作路由：認證 → 登錄閘 → 服務層範圍判定。
func (h *ExecutorHostJobHandler) RegisterRoutes(r *gin.RouterGroup, authService *identity.AuthService) {
	g := r.Group("/executor-host-jobs")
	g.Use(middleware.AuthMiddleware(authService))
	gate := middleware.EnforceRegistry(h.scopeGate)
	g.POST("/precheck", gate, h.Precheck)
	g.POST("", gate, h.Submit)
	g.GET("", gate, h.List)
	g.GET("/:id", gate, h.Get)
	g.GET("/:id/items", gate, h.Items)
	g.POST("/:id/cancel", gate, h.Cancel)
	g.POST("/:id/retry", gate, h.Retry)
}
