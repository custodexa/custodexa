package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/custodexa/backend/internal/agentmcp"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/custodexa/backend/internal/modules/policy"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"

	"github.com/custodexa/backend/internal/api"
	"github.com/custodexa/backend/internal/branding"
	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/middleware"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/observability"
	"github.com/custodexa/backend/internal/prochardening"
	"github.com/custodexa/backend/internal/proxy"
	"github.com/custodexa/backend/internal/seal"
	"github.com/custodexa/backend/internal/shareddrive"
	"github.com/custodexa/backend/internal/sshproxy"
)

// Version 產品版本號，**由建置時注入**：正式版於 docker/backend/Dockerfile 以
// `-ldflags -X main.Version=...` 帶入，值取自專案根 VERSION 檔（單一事實源，
// 與 CHANGELOG.md 的一致性由 TestVersionFileMatchesChangelog 釘住）；開發版由
// Air 於容器內建置時帶入（backend/.air.toml 讀 CUSTODEXA_VERSION）。
//
// **預設值刻意不是任何版本字面值**：本變數經 /health 對外揭露，手寫常數必然漂移
// ——它曾停在一個開發初期的握手版字面值而產品已發布 1.0.1，打健康檢查的人看到的
// 版本與 CHANGELOG／Release 不符。未注入的建置（go run、go test）自稱 dev，
// 不冒充任何已發布版本；該預設由 TestServerVersionIsBuildInjected 把關。
//
// **只揭露版號、不揭露 commit hash 或建置時間**（docs/security/
// vulnerability-response-process.md）：BuildTime 僅供啟動日誌，不進 /health。
var (
	Version   = "dev"
	BuildTime = time.Now().Format("2006-01-02 15:04:05")
)

// oidcIssuerDeclarationDigest 本副本所讀到的 `OIDC_DEDICATED_ISSUERS` 宣告指紋，
// 由段 1 於 config 載入後設定。
//
// 為套件層變數而非 routeDeps 成員：healthHandler SHALL 維持具名的
// func(*gin.Context)（見其註解——route characterization 以函式名比對，改成
// closure 會使鏈指紋隨所在函式漂移），故不能由註冊點以參數帶入。
// 寫入僅發生於啟動期單一位置，其後只讀。
//
// 預設為「空宣告」的指紋而非空字串：/health 的輸出形狀不隨設定有無而改變，
// 監控端才能無條件比對各副本的同一個欄位。
var oidcIssuerDeclarationDigest = identity.DedicatedIssuerDeclarationDigest(nil)

// 兩段啟動的組裝根。
//
//	段 1（stage1.go）  config 判定／DB＋migration＋seed／journal／封印閘／
//	                   健康檢查與 /seal/*／開監聽
//	段 2（stage2.go）  InitKeyManager＋policy／audit／通知／排程器／全部業務
//	                   handler／完整路由樹
//
// A／C 模式：兩段於啟動時連續完成，對外行為與現況相同（恆 unsealed）。
// B 模式：段 2 延後至解封成功後執行，且其失敗**不殺行程**——回機器碼給解封
// 請求並轉 sealed-faulted，管理員可讀狀態與重試。
//
// **同一份段 2 邏輯、兩種失敗處置**：分歧只落在本檔的呼叫端（下方兩個分支），
// runStage2 內不做模式分支。
func main() {
	if err := prochardening.Harden(); err != nil {
		log.Fatalf("process hardening failed: %v", err)
	}
	// 共用磁碟的檔案動作由本執行檔的子程序進行：讀取任何設定之前就分流，不啟動服務。
	if code, handled := shareddrive.RunHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	// 一次性子命令（管理腳本的還原與備份摘要用，restore_oneshot.go）：只連資料庫，不啟動服務。
	if code, handled := runOneShot(os.Args[1:]); handled {
		os.Exit(code)
	}
	s1 := runStage1()
	defer database.Close()
	defer s1.closeStartupVault()

	// http.Server 的 Handler 固定為可換手層：監聽於段 1 即開放，
	// 解封成功後才把段 2 的完整 router 換上。
	swap := &swappableHandler{}
	srv := &http.Server{
		Addr:    ":" + s1.cfg.Server.Port,
		Handler: swap,
	}

	var (
		machine *seal.Machine
		// sealOnlyHandler 為獨立解封監聽的 handler；nil 代表不另開監聽。
		sealOnlyHandler http.Handler
		shutdown        func(context.Context) error
	)

	failStartup := func(format string, args ...any) {
		if shutdown != nil {
			_ = shutdown(context.Background())
		}
		s1.closeStartupVault()
		log.Fatalf(format, args...)
	}

	{
		w, err := newSealMachine(s1, swap)
		if err != nil {
			failStartup("建立封印狀態機失敗（拒絕開放監聽）: %v", err)
		}
		machine = w.machine
		r, err := newEngine(s1, true)
		if err != nil {
			failStartup("建立段 1 router 失敗（拒絕開放監聽）: %v", err)
		}
		registerRoutes(r, sealedStageOneDeps(stageOneRouteConfig{
			corsMiddleware: s1.corsMiddleware,
			metrics:        s1.metrics,
			metricsToken:   s1.cfg.Server.MetricsToken,
		}, w.main))
		swap.Set(r)
		if w.admin != nil {
			sr, err := newEngine(s1, true)
			if err != nil {
				failStartup("建立解封端點獨立監聽的 router 失敗（拒絕開放監聽）: %v", err)
			}
			registerRoutes(sr, sealedStageOneDeps(stageOneRouteConfig{
				corsMiddleware: s1.corsMiddleware,
				metrics:        s1.metrics,
				metricsToken:   s1.cfg.Server.MetricsToken,
				sealOnly:       true,
			}, w.admin))
			sealOnlyHandler = sr
		}
		shutdown = func(ctx context.Context) error {
			// 解封後才有服務圖可收；未解封時只需關 journal。
			var err error
			if snap := machine.Snapshot(); snap.Services != nil {
				err = snap.Services.Release(ctx)
			}
			machine.WaitCleanup()
			s1.closeStartupVault()
			if s1.journal != nil {
				_ = s1.journal.Close()
			}
			return err
		}
		if s1.sealedMode() {
			log.Printf("[Seal] KEK_PROVIDER=%s：已封存啟動，段 2 延後至解封成功後執行", s1.kekDecision.Mode)
		} else {
			result, err := machine.Unseal(context.Background(), seal.UnsealRequest{SourceKey: "startup", SourceDigest: fmt.Sprintf("%x", sha256.Sum256([]byte("startup")))})
			if err != nil {
				failStartup("初始化服務失敗（拒絕開放監聽）: %v", err)
			}
			publishStage2(result.Services, machine, swap, s1.journal, &bootstrapPendingState{})
		}
	}

	// 封印狀態指標的資料源。
	//
	// **接在此處而非各分支內**：兩條路徑（B 模式的狀態機、A／C 模式的
	// NewUnsealed）到這裡都已產生 machine，一處接線即涵蓋全模式——
	// 分頭接線只要漏一邊，該模式的封印指標就會靜默缺席。
	//
	// 態的全集取自 `seal.AllStates()` 而非在此列舉：抄一份清單，日後對方
	// 新增態時這裡不會有任何訊號，採集端就永遠看不到新態。
	//
	// **只濾掉空字串**：那是 `stateBoot` 偽態（其定義即空字串），僅供遷移表窮舉
	// 測試使用、永不出現在 sealNode，曝光成 `state=""` 是一條無意義的序列。
	// 過濾條件精確對應該偽態的定義，不會連帶濾掉未來新增的真態。
	s1.metrics.SetSealStateSource(func() (string, []string) {
		all := seal.AllStates()
		names := make([]string, 0, len(all))
		for _, st := range all {
			if st == "" {
				continue
			}
			names = append(names, string(st))
		}
		return string(machine.Snapshot().State), names
	})

	// 啟動伺服器
	log.Printf("==================================")
	log.Printf("%s 後端服務啟動成功", branding.Name)
	log.Printf("版本: %s", Version)
	log.Printf("構建時間: %s", BuildTime)
	log.Printf("==================================")
	log.Printf("監聽連接埠: %s", s1.cfg.Server.Port)
	log.Printf("==================================")

	// 明文傳輸告警（deployment-hardening）：後端以明文 HTTP 提供服務（設計為置於反向代理之後）。
	// 對外 TLS 由預設 compose 內建的代理終止；停用它而改走自家 ingress 時，那一段是部署方職責。
	// release 模式提醒務必以具 TLS termination 的 ingress/反代承載對外流量
	// （TLS 1.2+、HTTP→HTTPS redirect、HSTS、WSS）。
	// 此為告警非 fail-close（不改變預設綁定），詳見部署指南。
	// 只在對外入口可能是明文時才印：`PUBLIC_BASE_URL` 是 https 就表示對外那一段已終止 TLS
	// （內建代理形態的 quickstart 會把它填成 https），此時後端與代理之間的明文屬單主機內網，不必告警。
	if s1.cfg.IsReleaseMode() && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(s1.cfg.OIDC.PublicBaseURL)), "https://") {
		log.Println("release：後端以明文 HTTP 提供服務，須置於具 TLS termination 的反向代理/ingress 之後；預設 compose 內建的 TLS 代理已停用（外部入口形態，`TLS_MODE=external`）時，請確認前置 ingress 已終止 TLS")
	}

	// refresh cookie 的 Secure 歸因日誌**已移入段 2**：生效值住在安全政策服務裡，
	// 而封印啟動的段 2 要到解封後才跑——
	// 留在這裡只會在封印模式下永遠印不出來。落點見 stage2.go 的政策播種段。

	// 解封端點的獨立監聽（SHALL 支援繫結獨立監聽位址）。
	// **掛 seal-only handler**：只有 seal 端點群與健康檢查，解封後也不會長出
	// 業務樹——網段隔離的意義就在於此。
	var sealSrv *http.Server
	if sealOnlyHandler != nil {
		sealSrv = &http.Server{Addr: s1.cfg.Seal.UnsealBindAddr, Handler: sealOnlyHandler}
	}

	// **兩個監聽位址同步建立，任一失敗即 fail-close**（不在 goroutine 內才發現）。
	// 舊行為是把獨立監聽的 ListenAndServe 丟進 goroutine、失敗只記一行 log：
	// 位址被佔用或無權繫結時，行程照樣以「解封端點已隔離」的姿態提供服務，
	// 而解封實際上只能從主監聽進來——部署方相信的隔離根本沒有發生。
	listeners, err := openListeners(srv, sealSrv)
	if err != nil {
		failStartup("開放監聽失敗（拒絕啟動）: %v", err)
	}
	if sealSrv != nil {
		log.Printf("[Seal] 解封端點另行繫結於 %s（僅 seal 端點與健康檢查；主監聽上的解封一律拒絕）",
			sealSrv.Addr)
	}
	serveAll(listeners)

	// 等待中斷信號（優雅關閉）
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("收到關閉訊號，開始優雅關閉...")

	// 關閉 HTTP Server（含解封端點的獨立監聽）→ 再收束段 2 資源。
	// 順序不可倒：仍在處理中的請求可能還會產生審計列。
	//
	// 兩段各有預算：監聽收束等的是進行中的請求；段 2 資源收束（含審計佇列排空）
	// 另有保底——監聽收束若吃光整段預算，審計佇列一列都排不了。
	ctx, cancel := context.WithTimeout(context.Background(), listenerShutdownTimeout)
	defer cancel()

	// 先中止進行中的下載：還在傳的檔案會讓下面等待請求結束的步驟用完期限
	listenerSteps := []shutdownStep{shutdownStep{"進行中的下載", interruptDownloads(machine)}}
	if sealSrv != nil {
		listenerSteps = append(listenerSteps, shutdownStep{"解封端點獨立監聽", sealSrv.Shutdown})
	}
	listenerSteps = append(listenerSteps, shutdownStep{"主監聽", srv.Shutdown})
	code := runShutdown(ctx, listenerSteps)

	rctx, rcancel := resourceShutdownContext(ctx, time.Now())
	defer rcancel()
	// 型別寫明：生命週期守衛以 shutdownStep 字面量辨識收束步驟，
	// 省略型別的元素字面量不會被計入序列。
	resourceStep := shutdownStep{"段 2 資源", shutdown}
	if c := runShutdown(rctx, []shutdownStep{resourceStep}); c != 0 {
		code = c
	}

	if code != 0 {
		// **離開碼保留**：關閉逾時（仍有連線未收完、審計未 flush 完）是 supervisor
		// 與 CI 需要知道的事實。改用 Fatalf 會跳過後續資源收束，故錯誤只記錄、
		// 收束照跑，非零碼留到全部收束完成的最末端才生效。
		log.Println("伺服器關閉過程有未完成項目，以非零碼結束")
		os.Exit(code)
	}
	log.Println("伺服器已優雅關閉")
}

// openListeners 同步建立全部監聽位址；任一失敗即關閉已建立者並回錯。
//
// 分兩段（先 Listen 再 Serve）而非 ListenAndServe：後者把繫結失敗推遲到
// goroutine 內，呼叫端無從得知，於是「監聽建立失敗」與「服務正常啟動」在
// 行程行為上不可分辨。
func openListeners(servers ...*http.Server) ([]serverListener, error) {
	var out []serverListener
	for _, s := range servers {
		if s == nil {
			continue
		}
		ln, err := net.Listen("tcp", s.Addr)
		if err != nil {
			for _, o := range out {
				_ = o.ln.Close()
			}
			return nil, fmt.Errorf("繫結 %q 失敗: %w", s.Addr, err)
		}
		out = append(out, serverListener{srv: s, ln: ln})
	}
	return out, nil
}

// serverListener 是一組已繫結的監聽與其 server。
type serverListener struct {
	srv *http.Server
	ln  net.Listener
}

// serveAll 於各自的 goroutine 上開始服務。
// 監聽已成功建立，此後的錯誤只有「被 Shutdown 關閉」與真正的服務中斷兩種。
func serveAll(listeners []serverListener) {
	for _, l := range listeners {
		l := l
		go func() {
			if err := l.srv.Serve(l.ln); err != nil && err != http.ErrServerClosed {
				log.Fatalf("服務中斷（%s）: %v", l.srv.Addr, err)
			}
		}()
	}
}

// 收束預算。兩者相加須留在容器編排預設的強制終止期限（10 秒）之內，
// 否則保底只是紙上的數字。
const (
	// listenerShutdownTimeout HTTP 監聽收束的預算：等待進行中的請求完成。
	listenerShutdownTimeout = 5 * time.Second
	// resourceShutdownFloor 段 2 資源收束的保底預算。監聽收束用盡整段預算時，
	// 資源收束（含審計佇列排空）仍至少有這麼多時間；監聽提早收完則沿用原期限，
	// 正常路徑的總時長不變。
	resourceShutdownFloor = 4 * time.Second
)

// resourceShutdownContext 段 2 資源收束的 context：期限取「監聽收束的原期限」與
// 「now＋保底」的較晚者。
//
// **從 Background 派生而非從 listenerCtx**：子 context 活不過父 context，
// 從父派生時保底寫了等於沒寫。
func resourceShutdownContext(listenerCtx context.Context, now time.Time) (context.Context, context.CancelFunc) {
	deadline := now.Add(resourceShutdownFloor)
	if d, ok := listenerCtx.Deadline(); ok && d.After(deadline) {
		deadline = d
	}
	return context.WithDeadline(context.Background(), deadline)
}

// shutdownStep 是一個具名的收束步驟。
type shutdownStep struct {
	name string
	fn   func(context.Context) error
}

// runShutdown 依序執行全部收束步驟，回傳行程離開碼。
//
// **單步失敗不中斷後續**：跳過剩下的收束會讓資源永久洩漏，而那是比離開碼更糟的
// 結果。但失敗也**不得被吞掉**——回傳非零碼使 supervisor 與 CI 看得見。
func runShutdown(ctx context.Context, steps []shutdownStep) int {
	code := 0
	for _, s := range steps {
		if err := s.fn(ctx); err != nil {
			log.Printf("收束步驟 %q 未乾淨完成: %v", s.name, err)
			code = 1
		}
	}
	return code
}

// newEngine 建立一個帶專案全域設定的 gin engine。
//
// **可信代理只在顯式設定時才套用**：未設定時維持 gin 預設，
// 既有部署的 c.ClientIP() 行為零變化；per-source 退避與網段白名單則由解封端點
// 自行降級（前者退為全域退避，後者只採信 socket peer IP）——寧可影響可用性，
// 也不提供可被轉送標頭污染而繞過的假防線。
//
// **設定非法即回錯，SHALL NOT 續跑**：舊行為是記一行警告後保留 gin 預設的
// 「信任全部代理」，同時仍向來源控管回報「可信代理已設定」。那個組合是最壞的
// ——偽造的轉送標頭會同時繞過網段白名單與 per-source 退避，而部署方看到的是
// 一行早已捲走的警告。組態錯誤屬於啟動期問題，啟動期就該擋下。
//
// stageOne 為真時另關閉 gin 的自動 redirect：封印期的 301/307 會洩漏
// 「這條路由存在」（見 stageOneRedirectPolicy 的說明）。
//
// **不用 gin.Default()**（access log 憑證遮蔽）：它掛的是 gin 內建
// logger，會把 `path?rawquery` 原樣印出，於是 `?rtoken=`／`?token=`／
// `?connect_token=`／OIDC `?code=` 等憑證逐字進 access log。改用
// middleware.NewEngineWithAccessLog()：同樣是 New＋Logger＋Recovery、鏈名與
// 順序不變，只是敏感 query 值輸出為 `***`。
func newEngine(s1 *stage1, stageOne bool) (*gin.Engine, error) {
	r := middleware.NewEngineWithAccessLog()
	if stageOne {
		// **尾斜線與路徑修正的自動 redirect 發生在中間件鏈之前**：gin 於
		// 路由樹查無此路徑時，會在進入任何 handler／middleware 之前直接回
		// 301/307 導向修正後的路徑。封印期因此出現一個路由存在性 oracle：
		// `/api/v1/assets/` 回 301 代表 `/api/v1/assets` 真的存在，而不存在的
		// 路徑回 503——正是封印閘刻意要抹平的區別。
		r.RedirectTrailingSlash = false
		r.RedirectFixedPath = false
	}
	if proxies := s1.cfg.Seal.TrustedProxies; len(proxies) > 0 {
		if err := r.SetTrustedProxies(proxies); err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXIES 設定無效: %w", err)
		}
		log.Printf("可信代理：%v", proxies)
	}
	return r, nil
}

// refreshCookieSourceLabel 把政策來源分類轉成運維日誌看得懂的人話。
//
// 三類的差別是**該去哪裡改**：管理端設定過的鍵，改 .env 不會生效；
// 從未設定過的鍵才吃得到組態播種。指錯地方的歸因比不歸因更浪費時間。
func refreshCookieSourceLabel(source string) string {
	switch source {
	case policy.PolicySourceAdmin:
		return "管理端安全政策頁設定"
	case policy.PolicySourceSeed:
		return "首次啟動時自部署組態播種"
	case policy.PolicySourceDefault:
		return "出廠預設"
	default:
		return "來源不明（政策讀取失敗）"
	}
}

// logRefreshCookieSecurity 印出 refresh cookie 的 Secure **政策現值**
// 與其來源歸因。
//
// **本函式只做歸因，不承擔可見性**：沒有人會去讀一個運作正常的系統的啟動日誌。
// 防線在安全預設（決策 1）與登入頁／管理頁的說明（決策 3/4）；這裡是有人去查時
// 的第一條線索，僅此而已。
//
// 預設反轉後兩個狀態的角色互換：現在要留話的是**已關閉**那一側（憑證將經明文
// 傳輸），開啟側則是資訊性歸因＋為純 HTTP 誤入者指路。兩側的復原方向都指政策頁
// ——播種之後改 .env 不生效，把讀者指向 env 是指向一條死路。
func logRefreshCookieSecurity(policies *policy.SecurityPolicyService) {
	secure := policies.GetBool(policy.PolicyRefreshCookieSecure)
	source := refreshCookieSourceLabel(policies.ValueSource(policy.PolicyRefreshCookieSecure))
	if secure {
		log.Printf("refresh cookie：已標記 Secure（來源：%s）。純 HTTP 部署下瀏覽器不會保存"+
			"此 cookie，使用者每 15 分鐘須重新登入；確定走 HTTP 的部署請在管理端「安全政策」"+
			"頁關閉該設定", source)
		return
	}
	log.Printf("refresh cookie：未標記 Secure（來源：%s）——refresh 憑證將經明文 HTTP 傳輸。"+
		"若本站實際以 HTTPS 對外，請在管理端「安全政策」頁開啟「登入狀態僅在 https 連線保存」",
		source)
}

// buildCORSConfig 依 allowlist 與執行模式決定 CORS 設定（PCI 7.3）。
//
// 三種結果：
//   - 有顯式 allowlist：來源受限，故可安全帶憑證
//   - release 且無 allowlist：拒絕所有跨源（僅同源）
//   - dev 且無 allowlist：全開，便於本地前後端分離開發
//
// **release 分支必須顯式表達「拒絕所有跨源」，不能只是留空**：
// gin-contrib/cors 的 Validate（cors.go:132）對「AllowAllOrigins 為 false、
// 無 AllowOriginFunc、且 AllowOrigins 為空」判定為互斥衝突並 panic
// （"conflict settings: all origins disabled"）。留空並不等於「拒絕全部」，
// 該套件不接受兩者皆空。此處以恆回 false 的 AllowOriginFunc 表達拒絕，
// 使 Validate 通過且語義與註解一致。
//
// 選 AllowOriginFunc 而非「release 時不掛載 cors middleware」的理由：
// 後者會改變全域中間件鏈，違反 route-registration spec 的鏈契約
// （Logger → Recovery → SealGate → Metrics → CORS → audit）。
func buildCORSConfig(allowedOrigins []string, isRelease bool) cors.Config {
	c := cors.Config{
		AllowMethods:  []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowHeaders:  []string{"Origin", "Content-Type", "Authorization"},
		ExposeHeaders: []string{"Content-Length"},
		MaxAge:        12 * time.Hour,
	}
	switch {
	case len(allowedOrigins) > 0:
		c.AllowOrigins = allowedOrigins
		c.AllowCredentials = true
	case isRelease:
		// 拒絕所有跨源。不設 AllowCredentials——無跨源可帶憑證。
		c.AllowOriginFunc = func(string) bool { return false }
	default:
		c.AllowAllOrigins = true
		c.AllowCredentials = false // AllowAllOrigins 時必須 false
	}
	return c
}

// routeDeps 聚合 registerRoutes 所需的全部依賴。
//
// 所有成員 SHALL 於呼叫 registerRoutes 之前完成建構與注入——registerRoutes 是純註冊
// 函式，不負責建立任何東西。旗標與預先算好的設定（corsCfg）一併由此傳入，
// 使註冊過程不需存取 config、不需寫 log。
type routeDeps struct {
	mcp *agentmcp.Handler
	// 全域設定與旗標
	//
	// corsMiddleware 為**已建構完成**的 gin.HandlerFunc，非設定物件：
	// cors.New() 內部會 Validate 並在設定非法時 panic，屬「可導致行程終止」的
	// 呼叫，依 route-registration 契約不得出現在 registerRoutes 內。
	corsMiddleware gin.HandlerFunc
	// sealGate 封印閘：註冊為**最外層**
	// 全域中間件。非白名單路由於封印期一律 503＋機器碼。
	sealGate        gin.HandlerFunc
	auditLogEnabled bool
	// metrics 營運指標集合。**段 1 與段 2 共用同一個實例**
	// ——換 router 時若另建一份，封印期累計的計數會在解封當下歸零，
	// 而 counter 回退在採集端會被讀成「行程重啟」。
	metrics *observability.Metrics
	// metricsToken 指標端點的 bearer token；空＝免認證
	metricsToken string
	// sealOnly 為真時，registerRoutes 只註冊健康檢查與 seal 端點群
	// （解封端點的獨立監聽）。業務路由**完全不存在**於該 router，
	// 而不是「存在但被閘擋住」——後者在解封後就會全部活過來。
	sealOnly bool
	// haltOnly 為真時只註冊守衛攔下頁所需的最小面：健康檢查、封印狀態、
	// 攔下狀態與確認送出。與 sealOnly 同一理由——攔下模式下業務路由
	// **不存在**於該 router，而不是存在但被閘擋住。
	haltOnly bool

	// 共用服務
	authService  *identity.AuthService
	auditService *audit.AuditLogService
	// authorizationService 逐資產可視守門（帳號讀取端點用）
	authorizationService *authz.AssetAuthorizationService

	// API handlers（依註冊順序排列，便於與 registerRoutes 對照）
	seal           *api.SealHandler
	auth           *api.AuthHandler
	securityPolicy *api.SecurityPolicyHandler
	// releaseGuidance 版本說明：本人關閉狀態與保留調整告知
	releaseGuidance *api.ReleaseGuidanceHandler
	// dashboardCards 儀表板逐卡資料
	dashboardCards *api.DashboardCardHandler
	// policyGroup 政策組管理（規範條文與安全設定的對照）：讀取 admin 與 auditor，
	// 寫入限 admin，且是全部對照寫入的唯一入口
	policyGroup *api.PolicyGroupHandler
	// compliance 合規對照的唯讀判定（admin 與 auditor）
	compliance *api.ComplianceHandler
	// schedule 排程時刻預覽（admin）：無狀態，把排程字串算成接下來的執行時刻
	schedule              *api.ScheduleHandler
	syslogSetting         *api.SyslogSettingHandler
	auditIntegrity        *api.AuditIntegrityHandler
	auditCheckpoint       *api.AuditCheckpointHandler
	asset                 *api.AssetHandler
	assetAccount          *api.AssetAccountHandler
	assetExecutor         *api.AssetExecutorHandler
	session               *api.SessionHandler
	myConnection          *api.MyConnectionHandler
	sessionCommand        *api.SessionCommandHandler
	alertRule             *api.AlertRuleHandler
	commandAlert          *api.CommandAlertHandler
	dailyReview           *api.DailyReviewHandler
	auditFailure          *api.AuditFailureHandler
	transmissionInventory *api.TransmissionInventoryHandler
	notificationChannel   *api.NotificationChannelHandler
	systemAlert           *api.SystemAlertHandler
	oidc                  *api.OIDCHandler
	ldapDirectory         *api.LDAPDirectoryHandler
	identitySource        *api.IdentitySourceHandler
	// offsiteStorage 離機儲存管理（evidence-offsite-storage）：admin 限定，
	// 設定世代 CRUD＋佇列狀態＋失敗清單＋連線測試＋重試
	offsiteStorage *api.OffsiteStorageHandler
	// instanceGuard 單實例守衛全貌（admin 限定、唯讀；橫幅出現時管理者取一次的細節出口）
	instanceGuard *api.InstanceGuardHandler
	// instanceGuardHalt 守衛攔下頁的兩個未認證端點（狀態查詢與確認送出）。
	// **恆註冊**：只在攔下模式註冊會使路由 golden、審計分類守衛與 API 索引
	// 都看不見它們，而非攔下狀態下兩者在觸碰任何憑證之前即返回。
	instanceGuardHalt     *api.InstanceGuardHaltHandler
	keyManagement         *api.KeyManagementHandler
	snippet               *api.SnippetHandler
	assetGroup            *api.AssetGroupHandler
	userGroup             *api.UserGroupHandler
	roleAssignmentPreview *api.RoleAssignmentPreviewHandler
	roleAssignmentOptions *api.RoleAssignmentOptionsHandler
	permissionOverview    *api.PermissionOverviewHandler
	roleDefinition        *api.RoleDefinitionHandler
	user                  *api.UserHandler
	role                  *api.RoleHandler
	authorization         *api.AuthorizationHandler
	recording             *api.RecordingHandler
	auditLog              *api.AuditLogHandler // 僅 auditLogEnabled 時註冊
	exportSigning         *api.ExportSigningHandler
	auditExport           *api.AuditExportHandler
	accessReview          *api.AccessReviewHandler
	hostKey               *api.HostKeyHandler
	hostInventory         *api.HostInventoryHandler
	executorLoginCheck    *api.ExecutorLoginCheckHandler
	clipboard             *api.ClipboardEventHandler
	keystrokeView         *api.KeystrokeViewHandler
	apiToken              *api.APITokenHandler
	auditTimeline         *api.AuditTimelineHandler
	changeSecret          *api.ChangeSecretHandler
	// credential 帳號憑證庫：憑證 CRUD、掛載／卸載、範圍轉換、改密與脫離共用
	credential *api.CredentialHandler
	// rotationReport 資產帳號輪替證據報告：讀取面 audit:view、排程面 admin
	rotationReport *api.RotationReportHandler
	accessRequest  *api.AccessRequestHandler
	sftp           *api.SFTPHandler
	sessionFiles   *api.SessionFilesHandler

	// executorHostJobs 專用帳號主機動作的工作服務，段 2 由此啟動工作者；executorHostJob 是它的路由
	executorHostJobs *asset.ExecutorHostJobService
	executorHostJob  *api.ExecutorHostJobHandler

	// 連線層 handlers（WebSocket 與 token 簽發）
	conn *proxy.ConnectionHandler
	ssh  *sshproxy.Handler
}

// registerRoutes 是本服務唯一的路由註冊入口。
//
// 契約：只做 Use／Group／HTTP method 註冊與 handler 的 RegisterRoutes 呼叫。
// **不得**於此執行初始化、I/O、資料庫存取、scheduler 啟停，或任何可導致行程
// 終止的呼叫（log.Fatal*／os.Exit）——那些一律屬於 main()。
//
// production 與測試共用本函式，使測試觀察到的路由集合與實際註冊者同源；
// AST 結構守衛禁止在 cmd/server 的其他位置變更路由。
//
// 全域中間件順序為契約：Logger → Recovery（來自 newEngine，前者為
// middleware.AccessLogger()，見該處說明）→ **SealGate**
// → Metrics → CORS → audit → agent 閘門 → API token 閘門。gin 於**註冊當下**由 combineHandlers 定鏈，其後的
// Use 不回溯既有路由——故本函式內不得有先於自訂全域中間件註冊的路由，否則該
// 路由的鏈會僅含 Logger → Recovery。此不變式由鏈比對迴歸保護。
//
// **封印閘必須在最外層**：它要擋的是「服務尚未上線」，若排在 Metrics
// 或 audit 之後，封印期的請求就會先經過那些依賴段 2 服務的中間件。
func registerRoutes(r *gin.Engine, d routeDeps) {
	// 全域中間件（順序為契約，見上方說明）
	r.Use(d.sealGate)
	r.Use(d.metrics.HTTPMiddleware())
	r.Use(d.corsMiddleware)
	if d.auditLogEnabled {
		r.Use(middleware.AuditLogMiddleware(d.auditService))
	}

	r.Use(middleware.AgentRouteAllowlist(d.authService))
	// API token 閘門：緊接 agent 閘門之後、任何路由之前（公開路由與 WebSocket 入口同樣經過）
	r.Use(middleware.APITokenGate(d.authService))

	// Health check endpoint
	// 同時接受 POST：webhook 測試發送（alert-notifications E2E）需要一個
	// 無認證、冪等、可 POST 的收端來驗證投遞鏈路，health 無副作用最合適
	r.GET("/health", healthHandler)
	r.POST("/health", healthHandler)
	// /healthz 是規格指名的存活探針路徑，且在封印閘白名單內。
	// **與 /health 並存而非取代**：既有部署的探針指向 /health，改名等於在
	// 升級當下讓所有探針一起變紅。只收 GET——探針不需要 POST，而白名單每多
	// 一條，封印期的攻擊面就多一條。
	r.GET("/healthz", healthHandler)

	// 解封端點的獨立監聽：只註冊 seal 端點群與健康檢查即返回。
	// 早退出而非旗標分支：業務路由在此 router 上「不存在」是可被路由表直接
	// 觀察的事實，不必倚賴閘的判定是否正確。
	if d.sealOnly {
		sealOnlyV1 := r.Group("/api/v1")
		d.seal.RegisterRoutes(sealOnlyV1)
		return
	}

	// 攔下模式的最小面：段 1 的守衛把本實例攔在任何寫入之前，服務未起。
	// 只註冊「監控要探測到什麼」與「操作者要做的那一件事」，其餘一律由閘回 503。
	// **不註冊 /seal/unseal**：攔下模式下解封無從進行（段 2 未起、鎖未取得），
	// 開著只是多一個未認證的入口。
	if d.haltOnly {
		haltV1 := r.Group("/api/v1")
		haltV1.GET("/seal/status", d.seal.Status)
		d.instanceGuardHalt.RegisterRoutes(haltV1)
		return
	}

	// 指標曝光。**刻意註冊在根層、不在 `/api` 之下**：
	// 正式版 edge 只代理 `/api` 與 `/ws`，故此端點預設自外部不可達——安全性由
	// 拓撲保證，而非由「認證中介層有沒有被掛上」這種每次改路由都可能失手的人為保證。
	// 前身 `/api/v1/internal/metrics` 自稱「內部使用、無需認證」而落在被代理的
	// `/api` 段內，該前提在正式部署下並不成立。
	//
	// **落在 sealOnly 早退之後**：獨立解封監聽的用途是把解封操作收進管理網段，
	// 其路由面愈小愈好。封印期主監聽已提供本端點，監控照樣採得到，
	// 故在獨立監聽上再開一份不增加任何運維能力，只多一個未認證的對外面。
	// 與 /health 的差別在探針是每個監聽各自需要，而指標採集只需一個來源。
	r.GET(observability.MetricsPath, d.metrics.Handler(d.metricsToken))

	v1 := r.Group("/api/v1")
	{
		v1.GET("/ping", pingHandler)

		// 封印狀態與解封：兩條路徑都在封印閘
		// 白名單內，且**不要求 JWT**（要求 JWT 會在 admin 已開 MFA 時死鎖）。
		// 恆註冊而非僅 B 模式註冊：A／C 模式下狀態查詢同樣是有效的運維面，
		// 且解封端點在已解封時一律回 409、不重跑任何初始化。
		d.seal.RegisterRoutes(v1)

		d.auth.RegisterRoutes(v1, d.authService)
		d.securityPolicy.RegisterRoutes(v1, d.authService)
		d.releaseGuidance.RegisterRoutes(v1, d.authService)
		d.dashboardCards.RegisterRoutes(v1, d.authService)
		// 政策組與合規對照：緊鄰安全政策註冊——三者是同一件事的三個面
		//（設定值、用來量它的對照、量出來的結果），角色邊界亦相鄰
		//（設定寫入限 admin，對照寫入限 admin、讀取開放 auditor）
		d.policyGroup.RegisterRoutes(v1, d.authService)
		d.compliance.RegisterRoutes(v1, d.authService)
		// 排程時刻預覽：與排程表單同一版面，但不屬任何單一排程資源
		d.schedule.RegisterRoutes(v1, d.authService)
		d.syslogSetting.RegisterRoutes(v1, d.authService)
		d.auditIntegrity.RegisterRoutes(v1, d.authService)
		// 檢查點鏈（audit-checkpoint-chain）：緊鄰列級完整性驗證註冊——
		// 兩者是同一件事的兩個層次（列的內容真偽／序列的完整性），
		// 角色邊界亦相同（admin 或 auditor，唯讀）
		d.auditCheckpoint.RegisterRoutes(v1, d.authService)
		d.asset.RegisterRoutes(v1, d.authService)
		// 資產帳號：與 /assets 同前綴不同子路徑，
		// 讀取端沿用逐資產可視守門，故需授權服務
		d.assetAccount.RegisterRoutes(v1, d.authService, d.authorizationService)
		// 堡壘機專用帳號：同帳號群組的可視守門，範圍判定在服務層
		d.assetExecutor.RegisterRoutes(v1, d.authService, d.authorizationService)
		// 專用帳號主機動作的工作：可見的工作與範圍在服務層判定
		d.executorHostJob.RegisterRoutes(v1, d.authService)
		d.session.RegisterRoutes(v1, d.authService)
		d.myConnection.RegisterRoutes(v1, d.authService)
		d.sessionCommand.RegisterRoutes(v1, d.authService)
		d.alertRule.RegisterRoutes(v1, d.authService)
		d.commandAlert.RegisterRoutes(v1, d.authService)
		d.dailyReview.RegisterRoutes(v1, d.authService)
		d.auditFailure.RegisterRoutes(v1, d.authService)
		d.transmissionInventory.RegisterRoutes(v1, d.authService)
		d.notificationChannel.RegisterRoutes(v1, d.authService)
		d.systemAlert.RegisterRoutes(v1, d.authService)
		d.oidc.RegisterRoutes(v1, d.authService)
		// LDAP 目錄設定：與 OIDC provider 同屬
		// 身分管理面的 admin-only 設定；singleton 資源（無 :id、無集合式建立）
		d.ldapDirectory.RegisterRoutes(v1, d.authService)
		// 身分來源：目錄與提供者的合併列表，以及以來源為軸的映射規則 CRUD
		d.identitySource.RegisterRoutes(v1, d.authService)
		// 離機儲存：與 LDAP 目錄同屬 admin-only 的基礎設施設定面；
		// **恆註冊**——未設定時各端點回空狀態，管理員才有入口把它設定起來
		d.offsiteStorage.RegisterRoutes(v1, d.authService)
		// 單實例守衛全貌：admin 限定、唯讀、每次呼叫
		// 留一列審計讀取；介面只在橫幅出現時取一次，粗狀態的輪詢走 /seal/status
		d.instanceGuard.RegisterRoutes(v1, d.authService)
		// 守衛攔下頁：未認證（服務未起時 JWT 不存在），受解封端點同一份來源網段限制。
		// 恆註冊的理由見 routeDeps.instanceGuardHalt。
		d.instanceGuardHalt.RegisterRoutes(v1)
		d.keyManagement.RegisterRoutes(v1, d.authService)
		d.snippet.RegisterRoutes(v1, d.authService)
		d.assetGroup.RegisterRoutes(v1, d.authService)
		d.userGroup.RegisterRoutes(v1, d.authService)
		d.roleAssignmentPreview.RegisterRoutes(v1, d.authService)
		d.roleAssignmentOptions.RegisterRoutes(v1, d.authService)
		d.permissionOverview.RegisterRoutes(v1, d.authService)
		d.user.RegisterRoutes(v1, d.authService)
		d.role.RegisterRoutes(v1, d.authService)
		d.roleDefinition.RegisterRoutes(v1, d.authService)
		d.authorization.RegisterRoutes(v1, d.authService)
		d.recording.RegisterRoutes(v1, d.authService)

		// 審計日誌查詢：依 FEATURE_AUDIT_LOG_ENABLED 條件註冊，
		// 關閉時整組 3 條 /audit-logs 不存在
		if d.auditLogEnabled {
			d.auditLog.RegisterRoutes(v1, d.authService)
		}

		d.exportSigning.RegisterRoutes(v1, d.authService)
		d.auditExport.RegisterRoutes(v1, d.authService)
		d.accessReview.RegisterRoutes(v1, d.authService)

		// 連線路由（手動處理認證：WebSocket 一律以一次性票認證）
		v1.GET("/connect", d.conn.HandleConnect)

		d.hostKey.RegisterRoutes(v1, d.authService)
		d.hostInventory.RegisterRoutes(v1, d.authService)
		d.executorLoginCheck.RegisterRoutes(v1, d.authService)
		d.clipboard.RegisterRoutes(v1, d.authService)
		d.keystrokeView.RegisterRoutes(v1, d.authService)
		d.apiToken.RegisterRoutes(v1, d.authService)
		// 稽核調查工作台（auditor-workbench）：唯讀聚合端點兩支。
		// **不掛在 auditLogEnabled 條件內**——它聚合的是六類資料，
		// 關閉操作日誌不代表會話、指令、告警的調查面也該消失
		d.auditTimeline.RegisterRoutes(v1, d.authService)
		d.changeSecret.RegisterRoutes(v1, d.authService)
		d.credential.RegisterRoutes(v1, d.authService)
		// 輪替證據報告：資料集與手動產出（audit:view）＋排程管理（admin）
		d.rotationReport.RegisterRoutes(v1, d.authService)

		// 原生 SSH 終端：只收 token + asset_id，憑證後端注入
		v1.GET("/ssh", d.ssh.HandleSSH)
		// SSH 會話即時監看：限 admin/auditor，唯讀。
		// 觀看票簽發掛認證中介層，WS 端只兌換即焚的票
		v1.POST("/sessions/:id/monitor-token",
			middleware.AuthMiddleware(d.authService), middleware.EnforceRegistry(), d.ssh.HandleCreateMonitorTicket)
		v1.GET("/sessions/:id/monitor", d.ssh.HandleMonitor)
		// 查詢主控台：與 /ssh 同一種一次性票、同一張閘序表，多兩道主控台專屬閘
		v1.GET("/db-console", d.ssh.HandleDBConsole)
		// 查詢主控台的結果匯出（JWT middleware 認證；二進位下載走不了 WS 訊息）
		v1.GET("/db-console/sessions/:id/results/:event_id/export",
			middleware.AuthMiddleware(d.authService), middleware.EnforceRegistry(), d.ssh.HandleDBConsoleExport)
		// session-stats: SSH 會話即時指標（JWT middleware 認證）
		v1.GET("/ssh/sessions/:id/stats", middleware.AuthMiddleware(d.authService), middleware.EnforceRegistry(), d.ssh.HandleStats)
		// session-share: 會話分享（建立/撤銷需登入；加入走一次性觀看票）
		v1.POST("/sessions/:id/share", middleware.AuthMiddleware(d.authService), middleware.EnforceRegistry(), d.ssh.HandleCreateShare)
		v1.DELETE("/sessions/:id/share", middleware.AuthMiddleware(d.authService), middleware.EnforceRegistry(), d.ssh.HandleRevokeShare)
		// 分享碼走請求本體：本端點掛審計中介層，而中介層以原始路徑留痕，
		// 碼放在路徑上會逐字落進長期保存的審計表
		v1.POST("/sessions/share/token",
			middleware.AuthMiddleware(d.authService), middleware.EnforceRegistry(), d.ssh.HandleCreateShareTicket)
		v1.GET("/sessions/share/:code/ws", d.ssh.HandleShareJoin)
		// connect-token: 一次性連線 token（P2，取代 WS query JWT）
		v1.POST("/connect-tokens", middleware.AuthMiddleware(d.authService), middleware.EnforceRegistry(), d.ssh.HandleCreateConnectToken)

		d.accessRequest.RegisterRoutes(v1, d.authService)

		// 連線同意閘
		v1.POST("/transmission-consents", middleware.AuthMiddleware(d.authService), middleware.EnforceRegistry(), d.ssh.HandleCreateTransmissionConsent)

		// SSH 資產檔案管理：資產收口 + 全操作審計
		d.sftp.RegisterRoutes(v1, d.authService)
		// 圖形連線的檔案清單與下載：限連線的建立者。換取內容的一支以票證與 cookie 認證，不掛登入中介層
		d.sessionFiles.RegisterRoutes(v1, d.authService)
		v1.POST("/mcp", middleware.AuthMiddleware(d.authService), middleware.EnforceRegistry(), d.mcp.Handle)
	}
}

// healthHandler 健康檢查端點。
// 同時接受 POST：webhook 測試發送（alert-notifications E2E）需要一個
// 無認證、冪等、可 POST 的收端來驗證投遞鏈路，health 無副作用最合適。
//
// 具名為套件層函式而非 main() 內 closure：route characterization 以 Handler
// 函式名比對，closure 的編譯器生成名（main.main.funcN）會隨所在函式改變，
// 路由註冊搬入 registerRoutes 後將變為 main.registerRoutes.funcN 而造成假紅。
//
// 輸出含 `oidc_dedicated_issuers_digest`（3.10a）：多副本部署下該宣告是部署層
// 設定，副本間分歧會使自動供應時靈時不靈而管理端畫面看不出異常。指紋放在這裡
// 是因為健康檢查是唯一「每個副本都會被外部逐一探測」的端點——分歧因此可被
// 監控直接比對出來，不需登入任一副本。輸出為指紋而非原文，見
// identity.DedicatedIssuerDeclarationDigest 的說明。
func healthHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":                        "ok",
		"service":                       "custodexa-backend",
		"version":                       Version,
		"database":                      "connected",
		"oidc_dedicated_issuers_digest": oidcIssuerDeclarationDigest,
	})
}

// pingHandler 連通性探測端點。具名理由同 healthHandler。
func pingHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status": "ok",
	})
}
