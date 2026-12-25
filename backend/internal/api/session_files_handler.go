package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/connectgate"
	"github.com/custodexa/backend/internal/middleware"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/custodexa/backend/internal/modules/policy"
	"github.com/custodexa/backend/internal/sessionfiles"
	"github.com/custodexa/backend/internal/shareddrive"
	"github.com/custodexa/backend/internal/sourceip"
	"github.com/gin-gonic/gin"
)

// downloadCookieName 綁定瀏覽器的 cookie；路徑限這一次下載，所以同名不會互相覆蓋。
const downloadCookieName = "custodexa_download"

// downloadFormLimit 兌換表單的本文上限；只有一個票證欄位。
const downloadFormLimit = 4 << 10

// sessionFileAccounts 帳號現況與允許的來源網段（同一次載入）。
type sessionFileAccounts interface {
	CurrentConnectPrincipalAndSourcePolicy(userID uint) (*authz.Principal, string, error)
}

// sessionFilePolicy 資料傳輸政策的單一動作判定。
type sessionFilePolicy interface {
	AllowsAction(ctx context.Context, userID, assetID uint, channel, action string) (bool, error)
}

// SessionFilesHandler 圖形連線的檔案清單與下載。只有連線的建立者、連線在本實例進行中才能用。
//
// 清單、要求、進度與取消以登入憑證認證；換取內容的一支由瀏覽器以表單送出，帶不了登入憑證，
// 以一次性的票證加上簽票時設定的 cookie 認證。
type SessionFilesHandler struct {
	hub      *sessionfiles.Hub
	accounts sessionFileAccounts
	transfer sessionFilePolicy
	// secure cookie 的 Secure 屬性，與登入狀態的 cookie 同一個設定
	secure func() bool
}

// NewSessionFilesHandler 建立處理器。全部依賴都必須提供。
func NewSessionFilesHandler(hub *sessionfiles.Hub, accounts sessionFileAccounts, transfer sessionFilePolicy,
	cookies *RefreshCookieWriter) *SessionFilesHandler {
	return &SessionFilesHandler{hub: hub, accounts: accounts, transfer: transfer, secure: cookies.resolve}
}

// RegisterRoutes 註冊路由。標頭的中介層在認證之前，未登入的回應也不會被保存。
func (h *SessionFilesHandler) RegisterRoutes(r *gin.RouterGroup, authService *identity.AuthService) {
	g := r.Group("/sessions/:id", noStore)
	auth := []gin.HandlerFunc{middleware.AuthMiddleware(authService), middleware.EnforceRegistry()}
	with := func(fn gin.HandlerFunc) []gin.HandlerFunc { return append(auth[:len(auth):len(auth)], fn) }
	g.GET("/files", with(h.List)...)
	g.POST("/downloads", with(h.Request)...)
	g.GET("/downloads", with(h.Progress)...)
	g.DELETE("/downloads/:transfer", with(h.Cancel)...)
	g.POST("/downloads/:transfer", h.Redeem)
}

// noStore 內容與票證都不得留在快取，也不得經由來源標頭帶出去。
func noStore(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
}

type sessionFileEntry struct {
	Name        string `json:"name"`
	IsDir       bool   `json:"is_dir"`
	Size        int64  `json:"size"`
	ModTime     int64  `json:"mod_time"`
	InvalidName bool   `json:"invalid_name"`
}

type sessionDownload struct {
	Transfer  int                 `json:"transfer"`
	Path      string              `json:"path"`
	Name      string              `json:"name"`
	State     sessionfiles.State  `json:"state"`
	Size      int64               `json:"size"`
	Sent      int64               `json:"sent"`
	Released  bool                `json:"released"`
	Completed bool                `json:"completed"`
	Grew      bool                `json:"grew"`
	Reason    sessionfiles.Reason `json:"reason"`
}

func downloadView(s sessionfiles.Snapshot) sessionDownload {
	return sessionDownload{Transfer: s.Transfer, Path: s.Path, Name: s.Name(), State: s.State, Size: s.Size,
		Sent: s.Sent, Released: s.Released, Completed: s.Completed, Grew: s.Grew, Reason: s.Reason}
}

// own 找出使用者自己的連線。別人的、不存在、已結束與不是圖形連線的都回同一個 404，由通用的操作日誌留痕。
func (h *SessionFilesHandler) own(c *gin.Context) (*sessionfiles.Live, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err == nil {
		if l, ok := h.hub.Find(uint(id), c.GetUint("userID")); ok {
			return l, true
		}
	}
	apierror.Respond(c, http.StatusNotFound, apierror.CodeSessionNotFound, nil)
	return nil, false
}

// account 帳號現況與來源網段；nil 代表通過。
func (h *SessionFilesHandler) account(l *sessionfiles.Live, clientIP string) *sessionfiles.Denial {
	_, cidrs, err := h.accounts.CurrentConnectPrincipalAndSourcePolicy(l.UserID())
	switch {
	case err == nil:
	case errors.Is(err, identity.ErrAccountLocked):
		return &sessionfiles.Denial{Reason: sessionfiles.ReasonAccountLocked}
	case errors.Is(err, identity.ErrUserInactive), errors.Is(err, identity.ErrUserNotFound):
		return &sessionfiles.Denial{Reason: sessionfiles.ReasonUserInactive}
	default:
		log.Printf("[SessionFiles] 帳號現況查詢失敗，不放行: err=%v", err)
		return &sessionfiles.Denial{Reason: sessionfiles.ReasonServerError}
	}
	if out, cause := connectgate.SourceOutcome(cidrs, clientIP); out != nil {
		return &sessionfiles.Denial{Reason: sessionfiles.ReasonSourceNotAllowed, Cause: cause}
	}
	return nil
}

// gate 帳號、來源網段與傳輸政策。政策查不出結果時視為不允許。
func (h *SessionFilesHandler) gate(clientIP string) sessionfiles.Gate {
	return func(ctx context.Context, l *sessionfiles.Live) *sessionfiles.Denial {
		if den := h.account(l, clientIP); den != nil {
			return den
		}
		ok, err := h.transfer.AllowsAction(ctx, l.UserID(), l.AssetID(), policy.TransferChannelWeb, policy.TransferActionFileDownload)
		if err != nil {
			log.Printf("[SessionFiles] 傳輸政策查詢失敗，不放行: err=%v", err)
			ok = false
		}
		if !ok {
			return &sessionfiles.Denial{Reason: sessionfiles.ReasonGlobalPolicy}
		}
		return nil
	}
}

// List GET /sessions/:id/files?path=
func (h *SessionFilesHandler) List(c *gin.Context) {
	l, ok := h.own(c)
	if !ok {
		return
	}
	middleware.SkipRequestAudit(c) // 成功與被拒各有專屬的紀錄
	rel, ip := c.Query("path"), sourceip.Of(c)
	if den := h.gate(ip)(c.Request.Context(), l); den != nil {
		l.NoteDenied(ip, rel, true, den)
		respondDenial(c, den, apierror.CodeSessionFileRead, http.StatusBadGateway)
		return
	}
	out, err := l.List(c.Request.Context(), ip, rel)
	if err != nil {
		respondFileError(c, l, err)
		return
	}
	entries := make([]sessionFileEntry, 0, len(out.Entries))
	for _, e := range out.Entries {
		entries = append(entries, sessionFileEntry{Name: e.Name, IsDir: e.Dir, Size: e.Size,
			ModTime: e.ModTime.Unix(), InvalidName: e.InvalidName})
	}
	c.JSON(http.StatusOK, gin.H{"path": rel, "entries": entries, "total": out.Total,
		"truncated": out.Truncated, "skipped": out.Skipped})
}

// Request POST /sessions/:id/downloads
func (h *SessionFilesHandler) Request(c *gin.Context) {
	l, ok := h.own(c)
	if !ok {
		return
	}
	middleware.SkipRequestAudit(c) // 下載開始時才有紀錄；沒有開始又沒有被拒的不留
	var in struct {
		Path string `json:"path"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		apierror.Respond(c, http.StatusBadRequest, apierror.CodeSessionFilePath, nil)
		return
	}
	ip := sourceip.Of(c)
	if den := h.gate(ip)(c.Request.Context(), l); den != nil {
		l.NoteDenied(ip, in.Path, false, den)
		respondDenial(c, den, apierror.CodeSessionDownloadFailed, http.StatusInternalServerError)
		return
	}
	out, err := l.Request(c.Request.Context(), in.Path)
	if err != nil {
		respondFileError(c, l, err)
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: downloadCookieName, Value: out.Browser,
		Path:   fmt.Sprintf("/api/v1/sessions/%s/downloads/%d", c.Param("id"), out.Transfer),
		MaxAge: int(out.TTL.Seconds()), HttpOnly: true, Secure: h.secure(), SameSite: http.SameSiteStrictMode,
	})
	c.JSON(http.StatusCreated, gin.H{"transfer": out.Transfer, "ticket": out.Ticket,
		"expires_in": int(out.TTL.Seconds()), "name": out.Name(), "size": out.Size})
}

// Progress GET /sessions/:id/downloads：不寫操作日誌，也不算使用中。傳輸政策關閉時照常可查。
func (h *SessionFilesHandler) Progress(c *gin.Context) {
	l, ok := h.own(c)
	if !ok {
		return
	}
	middleware.SkipRequestAudit(c)
	if den := h.account(l, sourceip.Of(c)); den != nil {
		respondDenial(c, den, apierror.CodeSessionFileRead, http.StatusBadGateway)
		return
	}
	downloads := []sessionDownload{}
	for _, s := range l.Downloads() {
		downloads = append(downloads, downloadView(s))
	}
	c.JSON(http.StatusOK, gin.H{"via": l.Via(), "shared_drive": l.SharedDrive(),
		"file_account": l.FileAccount(), "downloads": downloads})
}

// Cancel DELETE /sessions/:id/downloads/:transfer：可重複呼叫；傳輸政策關閉時照常可用。
func (h *SessionFilesHandler) Cancel(c *gin.Context) {
	l, ok := h.own(c)
	if !ok {
		return
	}
	if den := h.account(l, sourceip.Of(c)); den != nil {
		respondDenial(c, den, apierror.CodeSessionFileRead, http.StatusBadGateway)
		return
	}
	s, found := sessionfiles.Snapshot{}, false
	if n, err := strconv.Atoi(c.Param("transfer")); err == nil {
		s, found = l.Cancel(c.Request.Context(), n)
	}
	if !found {
		apierror.Respond(c, http.StatusNotFound, apierror.CodeSessionNotFound, nil)
		return
	}
	middleware.SkipRequestAudit(c) // 已開始的由下載的結果紀錄承載
	c.JSON(http.StatusOK, downloadView(s))
}

// Redeem POST /sessions/:id/downloads/:transfer：以票證換內容。不看登入憑證，網址上的查詢字串也不看。
func (h *SessionFilesHandler) Redeem(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, downloadFormLimit)
	in := sessionfiles.Redemption{ClientIP: sourceip.Of(c)}
	if err := c.Request.ParseForm(); err == nil {
		in.Ticket = c.Request.PostForm.Get("ticket")
	}
	if id, err := strconv.ParseUint(c.Param("id"), 10, 32); err == nil {
		in.SessionID = uint(id)
	}
	in.Transfer, _ = strconv.Atoi(c.Param("transfer")) // 不是數字時為 0，不會對上任何一次傳輸
	if ck, err := c.Request.Cookie(downloadCookieName); err == nil {
		in.Browser = ck.Value
	}
	ref := h.hub.Deliver(c.Writer, c.Request, in, h.gate(in.ClientIP))
	switch {
	case ref == nil:
	case ref.Denial != nil:
		respondDenial(c, ref.Denial, apierror.CodeSessionDownloadFailed, http.StatusInternalServerError)
	case ref.Err != nil:
		respondFileError(c, ref.Live, ref.Err)
	default:
		apierror.Respond(c, http.StatusUnauthorized, apierror.CodeDownloadTicketInvalid, nil)
	}
}

// respondDenial 帳號、來源與政策沒有通過。fallback 是平台自己判斷不出來時的錯誤。
func respondDenial(c *gin.Context, den *sessionfiles.Denial, fallback apierror.ErrCode, status int) {
	switch den.Reason {
	case sessionfiles.ReasonGlobalPolicy:
		apierror.Respond(c, http.StatusForbidden, apierror.CodeTransferDenied,
			map[string]any{"action": policy.TransferActionFileDownload, "reason": string(sessionfiles.ReasonGlobalPolicy)})
	case sessionfiles.ReasonUserInactive:
		apierror.Respond(c, http.StatusForbidden, apierror.CodeUserInactive, nil)
	case sessionfiles.ReasonAccountLocked:
		apierror.Respond(c, http.StatusLocked, apierror.CodeAccountLocked, nil)
	case sessionfiles.ReasonSourceNotAllowed:
		apierror.Write(c, http.StatusForbidden, apierror.ErrorResponse{Code: apierror.CodeAuthSourceNotAllowed,
			Meta: map[string]any{"reason": sourceip.ReasonSourceNotAllowed}})
	default:
		apierror.Respond(c, status, fallback, nil)
	}
}

// respondFileError 檔案與下載狀態的錯誤。
func respondFileError(c *gin.Context, l *sessionfiles.Live, err error) {
	switch {
	case errors.Is(err, sessionfiles.ErrActive):
		apierror.Respond(c, http.StatusConflict, apierror.CodeSessionDownloadActive, nil)
		return
	case errors.Is(err, sessionfiles.ErrTicketLimit):
		apierror.Respond(c, http.StatusServiceUnavailable, apierror.CodeSessionDownloadLimit, nil)
		return
	case errors.Is(err, sessionfiles.ErrSessionClosed):
		apierror.Respond(c, http.StatusNotFound, apierror.CodeSessionNotFound, nil)
		return
	}
	kind := sessionfiles.KindOf(err)
	r, ok := fileErrorResponses[kind]
	if !ok {
		r = fileErrorResponses[sessionfiles.KindRead]
	}
	if r.status >= http.StatusInternalServerError {
		log.Printf("[SessionFiles] 檔案操作失敗: kind=%s err=%v", kind, err) // 錯誤只含固定說明，不含檔名與內容
	}
	var params map[string]any
	if kind == sessionfiles.KindUnavailable {
		params = map[string]any{"status": unavailableStatus(l)}
	}
	apierror.Respond(c, r.status, r.code, params)
}

// unavailableStatus 沒有檔案可讀的原因。帳號制的來源沒有啟用時為 not_configured；
// 建立連線時可用而現在讀不到的為 unavailable。
func unavailableStatus(l *sessionfiles.Live) string {
	switch s := shareddrive.Status(l.SharedDrive()); s {
	case "":
		return string(shareddrive.StatusNotConfigured)
	case shareddrive.StatusAvailable:
		return string(shareddrive.StatusUnavailable)
	default:
		return string(s)
	}
}

var fileErrorResponses = map[sessionfiles.Kind]struct {
	status int
	code   apierror.ErrCode
}{
	sessionfiles.KindInvalidPath:       {http.StatusBadRequest, apierror.CodeSessionFilePath},
	sessionfiles.KindNotFound:          {http.StatusNotFound, apierror.CodeSessionFileNotFound},
	sessionfiles.KindUnavailable:       {http.StatusConflict, apierror.CodeSessionFileUnavailable},
	sessionfiles.KindRead:              {http.StatusBadGateway, apierror.CodeSessionFileRead},
	sessionfiles.KindTimeout:           {http.StatusGatewayTimeout, apierror.CodeSessionFileTimeout},
	sessionfiles.KindClosed:            {http.StatusNotFound, apierror.CodeSessionNotFound},
	sessionfiles.KindBusy:              {http.StatusConflict, apierror.CodeSessionFileBusy},
	sessionfiles.KindChanged:           {http.StatusConflict, apierror.CodeSessionFileChanged},
	sessionfiles.KindTargetUnreachable: {http.StatusBadGateway, apierror.CodeSessionFileTargetUnreachable},
	sessionfiles.KindHostKeyMismatch:   {http.StatusConflict, apierror.CodeSSHHostKeyMismatchRefused},
	sessionfiles.KindAssetChanged:      {http.StatusConflict, apierror.CodeSessionFileAssetChanged},
}
