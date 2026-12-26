package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/custodexa/backend/config"
	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
)

// AuditLogEntry 審計日誌條目（從 middleware 傳入）
type AuditLogEntry struct {
	UserID     uint
	Username   string
	Action     model.AuditAction
	Resource   model.AuditResource
	ResourceID *uint
	// AssetID 資產主體鍵：作用於資產的動作**必須**填，
	// 工作台的資產樞紐只認本欄。非資產類動作留 nil
	AssetID     *uint
	Status      model.AuditStatus
	Method      string
	Path        string
	ClientIP    string
	StatusCode  int
	Duration    time.Duration
	RequestBody string // JSON 格式，已脫敏
	ErrorMsg    string
	RequestID   string
	Details     string // 變更/操作詳情（JSON），對應 model.AuditLog.Details
	// APITokenID、APITokenName 這次請求經由的 API token（親自操作的請求留零值）
	APITokenID   *uint
	APITokenName string
}

// AuditLogFilter 審計日誌查詢過濾器
type AuditLogFilter struct {
	UserID *uint
	// AssetID 資產維度（auditor-workbench 補入 audit_logs.asset_id 後才成立）：
	// 只認本欄，不以 (resource, resource_id) 冒充——後者會把改密計畫／授權列的
	// id 當成資產 id，把別的實體的事件掛到這台資產上
	AssetID  *uint
	Action   *model.AuditAction
	Resource *model.AuditResource
	Status   *model.AuditStatus
	ClientIP *string
	// APITokenID 只收經該 API token 進行的操作所寫的列。
	APITokenID *uint
	// RequestID 精確比對 request_id：同一次 HTTP 請求寫下的各列共用它。空字串視為未設。
	RequestID *string
	// PolicyKey 安全政策的設定鍵：只收該鍵的變更列。
	//
	// 變更列沒有專屬欄位存這個鍵，它記在訊息欄的 `policy=<鍵>` 前綴裡
	// （寫入端見安全政策的變更審計）。稽核人員由設定名追到變更記錄時，
	// 少了這個條件就得在整份日誌裡自己找
	PolicyKey *string
	StartTime *time.Time
	EndTime   *time.Time
	// EndBefore 排他的時間尾端（created_at < EndBefore）。與含尾端的 EndTime 並存時
	// 兩者都套用。每日簽核的所屬日是半開區間 [起, 訖)，連到操作日誌查看全部明細時
	// 用它，恰在下一日起點的事件才不會被列進來
	EndBefore *time.Time
	Page      int
	PageSize  int
	// SortBy 排序欄位，取值限 auditSortableColumns，默認 "created_at"；
	// SortOrder 限 "asc"／"desc"，默認 "desc"。兩者由 List 收斂（值進 ORDER BY 原始子句）
	SortBy    string
	SortOrder string
}

// AuditLogListResult 審計日誌列表結果
type AuditLogListResult struct {
	Data  []AuditLogView `json:"data"`
	Total int64          `json:"total"`
	Page  int            `json:"page"`
	Size  int            `json:"page_size"`
}

// AuditLogService 審計日誌服務
type AuditLogService struct {
	cfg         *config.FeatureFlags
	logChan     chan *model.AuditLog
	workerCount int
	batchSize   int
	flushTicker *time.Ticker
	stopChan    chan struct{}
	wg          sync.WaitGroup
	fallbackDir string

	// drainAbort 關機排空的中止訊號：收束期限已到時關閉，正在排空的 worker
	// 不再嘗試寫庫、手上的批次改走降級處置。
	//
	// 與 stopChan 分開：stopChan 是「開始排空」，drainAbort 是「排空時間用盡」，
	// 兩者之間正是佇列殘留得以落地的窗口。
	drainAbort chan struct{}

	// flushReqs 每個 worker 一條的「立即寫出手上批次」請求通道（見 FlushQueued）。
	// 一個 worker 一條而非共用：共用通道的請求只會被其中一個 worker 收走，
	// 其餘 worker 手上的批次仍留在記憶體。
	flushReqs []chan chan struct{}

	// inFlight worker 已自佇列取走、尚未回報處置結果的列數。
	//
	// 期限到時佇列長度只答得出「還有幾列沒人取」，答不出「取走的那些寫進去了沒」；
	// 少了這個數，卡在 sink 內的批次會從關機報告裡消失。
	// 正常路徑的成本是每列兩次原子加減。
	inFlight atomic.Int64

	// 關機先寫出佇列才收回金鑰，最後才停 worker。兩次寫出失敗都計入最終報告。
	draining         atomic.Bool
	abortMu          sync.Mutex
	abandoned, filed int

	// writeBatch 批次落地的 sink；nil 時走 writeToDatabase。
	// 唯一的注入者是測試（模擬 sink 停滯），生產組裝不設定。
	writeBatch func([]*model.AuditLog) error

	// dropObserver 本筆未能直接入庫時的觀測掛勾：佇列滿載，或關機排空逾時後的殘留處置。
	//
	// **以函式注入而非直接呼叫指標包**：本模組不因監控需求而新增依賴，
	// 語義（降級寫檔 vs 直接丟棄）的字串映射留在組裝根。
	//
	// 參數 fellBackToFile 為真表示已降級寫檔（資料仍可事後回收），
	// 為假表示**直接丟棄**（資料永久遺失）——兩者的營運意義不同，
	// 合併計數會使「到底有沒有掉資料」答不出來。
	dropObserverMu sync.RWMutex
	dropObserver   func(fellBackToFile bool)
}

// SetDropObserver 注入未能直接入庫（佇列滿載、關機排空逾時）時的觀測掛勾。未注入時不影響任何行為。
func (s *AuditLogService) SetDropObserver(f func(fellBackToFile bool)) {
	s.dropObserverMu.Lock()
	defer s.dropObserverMu.Unlock()
	s.dropObserver = f
}

// notifyDrop 通知觀測掛勾。best-effort：觀測失敗不得影響審計路徑本身。
func (s *AuditLogService) notifyDrop(fellBackToFile bool) {
	s.dropObserverMu.RLock()
	f := s.dropObserver
	s.dropObserverMu.RUnlock()
	if f != nil {
		f(fellBackToFile)
	}
}

// QueueDepth 回傳非同步寫入佇列的目前深度（供指標曝光）。
//
// 同步模式下恆為 0——該模式不使用 channel，深度沒有意義。
func (s *AuditLogService) QueueDepth() int { return len(s.logChan) }

// resolveFallbackDir 決定審計降級 fallback 檔案的落地目錄。
// AUDIT_LOG_PATH 設定時採用該持久化路徑（compose/生產下對應掛載卷或 DATA_PATH bind mount），
// 未設時退回內建相對路徑保獨立二進位相容。
// 見 deployment-configuration 與 audit-failure-alerting spec（Req 10 降級模式審計持久化）。
func resolveFallbackDir() string {
	if p := os.Getenv("AUDIT_LOG_PATH"); p != "" {
		return p
	}
	return filepath.Join("logs", "audit_fallback")
}

// ResolveAuditDir 回傳審計資料根目錄（與降級 fallback 檔案同一個解析）。
// 鍵盤紀錄根目錄是其下的 keystrokes 子目錄，因此自動落在備份範圍內。
func ResolveAuditDir() string { return resolveFallbackDir() }

// NewAuditLogService 創建審計日誌服務
func NewAuditLogService(cfg *config.FeatureFlags) *AuditLogService {
	service := &AuditLogService{
		cfg:         cfg,
		logChan:     make(chan *model.AuditLog, 1000), // Buffered channel，容量 1000
		workerCount: 3,                                // Worker 數量
		batchSize:   10,                               // 批次寫入大小（降低以便測試）
		flushTicker: time.NewTicker(2 * time.Second),  // 2 秒自動 flush（加快測試）
		stopChan:    make(chan struct{}),
		drainAbort:  make(chan struct{}),
		fallbackDir: resolveFallbackDir(),
	}

	// 確保 fallback 目錄存在
	if cfg.AuditFallbackToFile {
		if err := os.MkdirAll(service.fallbackDir, 0755); err != nil {
			log.Printf("警告: 建立 audit fallback 目錄失敗: %v", err)
		}
	}

	// 啟動 worker pool（僅在啟用異步模式時）
	if cfg.AsyncAuditEnabled {
		service.flushReqs = make([]chan chan struct{}, service.workerCount)
		for i := range service.flushReqs {
			service.flushReqs[i] = make(chan chan struct{})
		}
		for i := 0; i < service.workerCount; i++ {
			service.wg.Add(1)
			go service.worker(i)
		}
		log.Printf("稽核日誌非同步寫入已啟動（%d workers, batch size %d）", service.workerCount, service.batchSize)
	}

	return service
}

// Log 記錄審計日誌（異步，不阻塞）
func (s *AuditLogService) Log(entry *AuditLogEntry) {
	s.logAt(entry, time.Time{})
}

// logAt 是 Log 的實作本體，多收一個「事件時刻」。
//
// **抽出的唯一理由是 AsyncSink.Submit**：gatewayapi.AuditEvent 帶
// OccurredAt 欄，而 Log 的簽名表達不了它。若讓 Submit 直接呼叫 Log，
// 非零的 OccurredAt 會被靜默丟棄——事件時刻被替換成入列時刻，是無聲的失真。
// occurredAt 為零值時行為與收口前逐字相同（time.Now()）。
func (s *AuditLogService) logAt(entry *AuditLogEntry, occurredAt time.Time) {
	if !s.cfg.AuditLogEnabled {
		return
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now()
	}

	auditLog := &model.AuditLog{
		CreatedAt:   occurredAt,
		UserID:      entry.UserID,
		Username:    entry.Username,
		Action:      entry.Action,
		Resource:    entry.Resource,
		ResourceID:  entry.ResourceID,
		AssetID:     entry.AssetID,
		Status:      entry.Status,
		Method:      entry.Method,
		Path:        entry.Path,
		ClientIP:    entry.ClientIP,
		StatusCode:  entry.StatusCode,
		Duration:    int(entry.Duration.Milliseconds()),
		RequestBody: entry.RequestBody,
		ErrorMsg:    entry.ErrorMsg,
		RequestID:   entry.RequestID,
		Details:     entry.Details,
	}
	if ref, ok := model.APITokenRefOf(entry.APITokenID, entry.APITokenName); ok {
		auditLog.AttributeToAPIToken(ref)
	}

	if s.cfg.AsyncAuditEnabled {
		// 異步寫入
		select {
		case s.logChan <- auditLog:
			// 成功加入 channel
			log.Printf("[Audit] 日誌已加入佇列：%s %s %s (Path: %s)",
				auditLog.Username, auditLog.Action, auditLog.Resource, auditLog.Path)
		default:
			// Channel 滿載：僅在啟用檔案降級時寫檔（與 DB 寫失敗分支一致，尊重開關——
			// 關閉時 fallback 目錄本就未建，硬寫必失敗），否則丟棄本筆並告警資料遺失
			//
			// 兩個分支皆通知觀測掛勾：此路徑不記
			// audit_failure_events（該條文的涵蓋範圍明文限定為「fallback 檔案觸發時」
			// 的寫庫失敗），原先唯一的痕跡是下面這行 log——不可查詢、不可告警、
			// 容器重啟即失。指標使「審計曾經掉過資料」成為可查證的持久事實
			if s.cfg.AuditFallbackToFile {
				log.Printf("警告: 稽核日誌 channel 滿載，降級至檔案備份")
				s.writeToFile(auditLog)
				s.notifyDrop(true)
			} else {
				log.Printf("警告: 稽核日誌 channel 滿載且檔案降級已關閉，本筆日誌丟棄")
				s.notifyDrop(false)
			}
		}
	} else {
		// 同步寫入（阻塞）
		if err := s.writeToDatabase([]*model.AuditLog{auditLog}); err != nil {
			log.Printf("錯誤: 稽核日誌寫入失敗: %v", err)
			if s.cfg.AuditFallbackToFile {
				s.writeToFile(auditLog)
			}
		}
	}
}

// worker 處理 channel 中的日誌（批次寫入）
func (s *AuditLogService) worker(id int) {
	defer s.wg.Done()

	batch := make([]*model.AuditLog, 0, s.batchSize)
	flushBatch := func() {
		batch = s.flushBatch(id, batch)
	}

	for {
		select {
		case auditLog := <-s.logChan:
			log.Printf("[Audit] Worker %d 接收日誌：%s %s", id, auditLog.Username, auditLog.Path)
			s.inFlight.Add(1)
			batch = append(batch, auditLog)
			if len(batch) >= s.batchSize {
				flushBatch()
			}

		case <-s.flushTicker.C:
			// 定時 flush（避免小流量時日誌積壓）
			flushBatch()

		case ack := <-s.flushReq(id):
			// 呼叫端要求立即寫出手上的批次（見 FlushQueued）
			flushBatch()
			close(ack)

		case <-s.stopChan:
			// 優雅關閉：先把佇列內尚未被取走的列排空，再 flush 手上的批次
			log.Printf("Worker %d: 收到關閉訊號，排空佇列...", id)
			s.drainOnShutdown(id, batch)
			return
		}
	}
}

// flushReq 回傳指定 worker 的立即寫出請求通道；未配置時回 nil（select 中永不就緒）。
func (s *AuditLogService) flushReq(id int) chan chan struct{} {
	if id < 0 || id >= len(s.flushReqs) {
		return nil
	}
	return s.flushReqs[id]
}

// callerFlushID FlushQueued 在呼叫端直接寫出佇列殘留時，日誌上使用的 worker 編號。
const callerFlushID = -1

// FlushQueued 把呼叫當下已入列的審計列全數寫出後才返回，**不停止 worker**。
//
// 用在「寫入所需的條件即將消失、但服務還沒到關閉順位」的時點：列在寫入時才
// 蓋完整性章，蓋章所需的金鑰材料一旦收回，之後才寫出的列就沒有章，事後的
// 完整性驗證會把它們判為不符——而那些列對應的請求早已正常完成。收回材料前
// 先呼叫本方法，使已入列的列在材料仍可用時落地。
//
// 保證範圍：呼叫當下已在佇列內、或已被 worker 取走尚未寫出的列，返回時都已
// 走完 flushBatch 的處置（入庫、逐列隔離或降級）。呼叫之後才入列的列不在保證內。
//
// ctx 到期即返回錯誤，不無限等待停滯的 sink；服務已進入關閉流程時直接返回，
// 殘留由 Shutdown 的排空接手。
func (s *AuditLogService) FlushQueued(ctx context.Context) error {
	if !s.cfg.AsyncAuditEnabled {
		return nil
	}
	s.draining.Store(true)
	if queued := s.takeQueued(); len(queued) > 0 {
		s.inFlight.Add(int64(len(queued)))
		s.flushBatch(callerFlushID, queued)
	}
	for _, req := range s.flushReqs {
		ack := make(chan struct{})
		select {
		case req <- ack:
		case <-s.stopChan:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("稽核佇列寫出未在期限內完成: %w", ctx.Err())
		}
		select {
		case <-ack:
		case <-ctx.Done():
			return fmt.Errorf("稽核佇列寫出未在期限內完成: %w", ctx.Err())
		}
	}
	return nil
}

// drainOnShutdown 收到關閉訊號後，把佇列內尚未被取走的列全部寫出，
// 直到佇列為空或排空期限已到。
//
// **只在關閉訊號之後執行**；正常路徑的差別僅在每列進出 worker 時多了
// inFlight 的一加一減（見該欄位）。少了這一步，worker 收到關閉訊號只 flush
// 自己手上的批次就返回，佇列裡沒被取走的列（容量 1000）隨行程一起消失——
// 而那些列的請求早已回應完成，呼叫端以為已留痕。
//
// 期限到時不再嘗試寫庫：sink 若已停滯，再送一批只是把 worker 一起困住；
// 手上的批次改走降級處置並計數，由 Shutdown 統一報出。
func (s *AuditLogService) drainOnShutdown(id int, batch []*model.AuditLog) {
	drained := 0
	for {
		select {
		case <-s.drainAbort:
			filed := s.abandonRows(batch)
			s.finishBatch(len(batch), len(batch), filed)
			log.Printf("Worker %d: 排空期限已到，停止取列（本輪已排空 %d 列；手上 %d 列未寫庫，其中 %d 列已降級寫檔）",
				id, drained, len(batch), filed)
			return
		default:
		}
		select {
		case auditLog := <-s.logChan:
			s.inFlight.Add(1)
			batch = append(batch, auditLog)
			drained++
			if len(batch) >= s.batchSize {
				batch = s.flushBatch(id, batch)
			}
		default:
			s.flushBatch(id, batch)
			log.Printf("Worker %d: 佇列已排空（本輪 %d 列），結束", id, drained)
			return
		}
	}
}

// abandonRows 期限到時對尚未落地的列做最後處置：能寫檔就寫檔（可事後回收），
// 否則只能計數。兩者都通知觀測掛勾，使遺失成為可查證的事實而非靜默。
// 回傳其中已寫檔的列數。
//
// 不記 audit_failure_events：失效事件本身要寫庫，而走到這裡多半正是因為
// 資料庫寫不進去；與佇列滿載的丟棄分支同一條界線（見 logAt）。
func (s *AuditLogService) abandonRows(rows []*model.AuditLog) int {
	if len(rows) == 0 {
		return 0
	}
	filed := 0
	if s.cfg.AuditFallbackToFile {
		filed = s.writeRowsToFile(rows)
	}
	for i := range rows {
		s.notifyDrop(i < filed)
	}
	return filed
}

// takeQueued 非阻塞取走佇列內目前全部的列。
func (s *AuditLogService) takeQueued() []*model.AuditLog {
	var rows []*model.AuditLog
	for {
		select {
		case auditLog := <-s.logChan:
			rows = append(rows, auditLog)
		default:
			return rows
		}
	}
}

// finishBatch 關機期間，逐列重試仍未入庫的列和中止時未送出的列都不能漏算。
// 向關機報告移交計數時，同一列不重複列入 worker 持有中。
func (s *AuditLogService) finishBatch(total, failed, filed int) {
	if failed > 0 && s.draining.Load() {
		s.abortMu.Lock()
		defer s.abortMu.Unlock()
		s.abandoned += failed
		s.filed += filed
	}
	s.inFlight.Add(-int64(total))
}

// flushBatch 寫出一批審計列，回傳清空後的 slice（供 worker 續用同一段底層陣列）。
//
// **抽成方法而非留在 worker 的閉包裡**：批次失敗的隔離語義是安全契約
// （見下方），必須能被測試直接驅動；留在閉包內只能靠啟動 worker、塞 channel、
// 等 ticker 這條間接路徑去逼近，而那種測試對時序敏感、驗不準確切筆數。
func (s *AuditLogService) flushBatch(id int, batch []*model.AuditLog) []*model.AuditLog {
	if len(batch) == 0 {
		return batch
	}

	// 無論成敗，這一批的處置到本函式結束即有定論（入庫、逐列隔離、降級寫檔或計入遺失）
	total, filed := len(batch), 0
	dropped := batch
	defer func() { s.finishBatch(total, len(dropped), filed) }()
	err := s.persist(batch)
	if err == nil {
		dropped = nil
	} else {
		// 失敗隔離。
		//
		// 批次是**單一 INSERT 語句**（`CreateInBatches` 在筆數不超過批量時走
		// 一次語句，超過時整組包在交易裡），故任一列違反欄位約束就是整批回滾——
		// 一列壞列可以把同批其他**合法**審計列一起沖掉。實測 9 發 401 中夾
		// 1 發超長路徑 → 入庫 3/9。這條路徑**零憑證即可觸發**，
		// 於是「夾帶一發畸形請求把同批的真實攻擊記錄一併抹掉」成為可行的
		// 清除證據手段。
		//
		// 逐列重試把損害限縮在真正違規的那幾列。重試不會產生重複列：失敗的
		// 批次是原子的，一列都沒進去。
		//
		// 只在**失敗路徑**上多花這幾次往返；正常路徑逐字不變。DB 整體不可用時
		// 全部重試都會失敗，成本上界為 batchSize 次快速失敗的往返。
		dropped = s.retryRowsIndividually(batch)
		log.Printf("Worker %d: 批次寫入失敗（%d 條），逐列隔離後 %d 條入庫、%d 條仍失敗；錯誤: %v",
			id, len(batch), len(batch)-len(dropped), len(dropped), err)
	}

	if len(dropped) > 0 {
		// 失效偵測：每批失敗直接上報，
		// 進行中節流由 AuditFailureService 的 in-memory 狀態機承擔——
		// worker 側自帶 CAS 旗標會與服務端轉換交錯出懸掛事件
		if failure := GetAuditFailure(); failure != nil {
			// 原因碼須反映開關真實行為，避免關閉時誤示「已降級至檔案」而遮蔽資料遺失
			causeCode := model.CauseAuditWriteFallbackFile
			params := map[string]string{model.CauseParamDetail: err.Error()}
			if !s.cfg.AuditFallbackToFile {
				causeCode = model.CauseAuditWriteBatchDropped
				// 計數取**實際未入庫**的列數而非整批筆數：隔離之後兩者不再相等，
				// 報整批筆數會把已入庫的列謊報為遺失
				params["dropped"] = strconv.Itoa(len(dropped))
			}
			failure.Report(model.MechanismAuditWrite, causeCode, params)
		}
		// 降級至檔案（僅在啟用時；與 channel 滿載/同步 DB 失敗分支一致）
		if s.cfg.AuditFallbackToFile {
			for _, l := range dropped {
				filed += s.writeRowsToFile([]*model.AuditLog{l})
			}
		}
	} else {
		log.Printf("Worker %d: 批次寫入完成（%d 條）", id, len(batch))
		// 恢復偵測：每批成功直接呼叫，非失效中為廉價 no-op
		if failure := GetAuditFailure(); failure != nil {
			failure.Resolve(model.MechanismAuditWrite)
		}
	}

	return batch[:0] // 清空 batch
}

// retryRowsIndividually 批次失敗後逐列重試，回傳仍然寫不進去的列。
//
// 回傳的是**指標本身**而非索引：呼叫端要拿它們走降級與遺失計數，
// 兩者都需要列的內容
func (s *AuditLogService) retryRowsIndividually(logs []*model.AuditLog) []*model.AuditLog {
	var failed []*model.AuditLog
	for _, l := range logs {
		if err := s.persist([]*model.AuditLog{l}); err != nil {
			log.Printf("錯誤: 稽核列逐列重試仍失敗（%s %s，status=%d）: %v",
				l.Method, l.Path, l.StatusCode, err)
			failed = append(failed, l)
		}
	}
	return failed
}

// persist 批次落地的唯一入口：測試注入的 sink 優先，否則寫資料庫。
func (s *AuditLogService) persist(logs []*model.AuditLog) error {
	if s.writeBatch != nil {
		return s.writeBatch(logs)
	}
	return s.writeToDatabase(logs)
}

// writeToDatabase 批次寫入資料庫
func (s *AuditLogService) writeToDatabase(logs []*model.AuditLog) error {
	if len(logs) == 0 {
		return nil
	}

	// 完整性 HMAC（10.3.4）與 syslog tee（10.3.3）掛在 model 的
	// BeforeCreate/AfterCreate 註冊 hook（main 注入）——audit_logs 有
	// middleware 批次以外的直寫路徑（asset GORM hook、file_tap、k8s cp），
	// 集中在 model 層才能覆蓋全部（此處顯式蓋章會漏掉其他路徑）

	// 使用 CreateInBatches 批次插入（每次最多 100 條）
	if err := database.DB.CreateInBatches(logs, 100).Error; err != nil {
		return fmt.Errorf("批次寫入稽核日誌失敗: %w", err)
	}

	return nil
}

// writeToFile 降級至檔案備份
func (s *AuditLogService) writeToFile(auditLog *model.AuditLog) {
	s.writeRowsToFile([]*model.AuditLog{auditLog})
}

// writeRowsToFile 把多列降級寫進同一個檔案（開檔一次），回傳成功寫入的列數。
//
// 關機排空逾時可能一次交來上千列，逐列開關檔會把已經超時的收束再拖長；
// 開檔一次使成本與列數成正比而非與開檔次數成正比。
func (s *AuditLogService) writeRowsToFile(rows []*model.AuditLog) int {
	// 按日期分檔
	filename := fmt.Sprintf("audit_%s.log", time.Now().Format("2006-01-02"))
	filepath := filepath.Join(s.fallbackDir, filename)

	file, err := os.OpenFile(filepath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		log.Printf("錯誤: 開啟 fallback 檔案失敗: %v", err)
		return 0
	}
	defer file.Close()

	written := 0
	for _, auditLog := range rows {
		// 序列化為 JSON
		data, err := json.Marshal(auditLog)
		if err != nil {
			log.Printf("錯誤: 序列化稽核日誌失敗: %v", err)
			return written
		}

		// 寫入檔案（每行一條 JSON）
		if _, err := file.Write(append(data, '\n')); err != nil {
			log.Printf("錯誤: 寫入 fallback 檔案失敗: %v", err)
			return written
		}
		written++
	}
	return written
}

// 審計日誌列表的排序預設值。SortBy／SortOrder 收斂失敗時一律退回這組。
const (
	defaultAuditSortBy    = "created_at"
	defaultAuditSortOrder = "desc"
)

// auditSortableColumns 允許排序的欄位白名單。**鍵＝合法輸入，值＝實際拼進
// ORDER BY 的欄名**，兩者恆等（key == value，由守衛測試釘住）；鍵與值都是
// audit_logs 的**實際 DB 欄位名**（非 JSON 欄位名，例如 Duration 的 json tag 是
// duration_ms 而欄位是 duration）。
//
// **為何必須是白名單而非過濾字元**：SortBy 來自 query 參數，最終以 fmt.Sprintf
// 拼進 ORDER BY 子句，而 GORM 的 string 型 `.Order()` 是逐字寫入、不參數化——
// 任何未收斂的值都是注入點，已認證的稽核檢視者即可用布林盲注逐字外洩任意表。
// 黑名單／跳脫字元擋不住這個位置（識別字位置無法參數化），只有列舉可以。
//
// **為何是 map[string]string 而非 map[string]struct{}**：命中時回傳**值**，
// 使流向 sink 的字串其資料流源頭是本檔的字面量而非請求參數，靜態分析
// （CodeQL 的 taint 追蹤）得以自行驗證 sink 不可達，不必依賴人記得這裡有
// 白名單約定。membership 檢查本身不在其 barrier 模型內，回傳輸入變數時
// taint 會穿過驗證流到 `.Order()`。
//
// 擴充時必須確認新增的名字是 model.AuditLog 的真實欄位；不存在的欄位會讓整個
// 查詢失敗，而不是靜默退回預設（守衛測試 TestAuditSortableColumnsAreRealColumns 會擋）。
var auditSortableColumns = map[string]string{
	"created_at":  "created_at",
	"id":          "id",
	"action":      "action",
	"resource":    "resource",
	"status":      "status",
	"user_id":     "user_id",
	"username":    "username",
	"client_ip":   "client_ip",
	"status_code": "status_code",
	"duration":    "duration",
}

// normalizeAuditSortBy 把排序欄位收斂進白名單，其餘（含空字串與注入載荷）退回預設。
//
// **回傳 map 的值而非輸入參數**：兩者恆等（key == value），故行為零差異，
// 但回傳值的來源是本檔字面量，資料流上與請求參數無關（見 auditSortableColumns）。
//
// **靜默退回而非回錯**：排序是次要語義，為它讓整筆稽核查詢失敗代價不對稱；
// 且回錯等於給探測者回饋，讓他能逐欄位試出哪些名字存在。
func normalizeAuditSortBy(sortBy string) string {
	if column, ok := auditSortableColumns[sortBy]; ok {
		return column
	}
	return defaultAuditSortBy
}

// normalizeAuditSortOrder 只接受 asc／desc（不分大小寫，正規化為小寫），其餘退回預設。
//
// 各 case 回傳字面量而非 `strings.ToLower` 的結果：同理於 normalizeAuditSortBy，
// 讓回傳值的資料流源頭是本檔字面量（值與行為不變——比對已是小寫化後的精確相等）。
func normalizeAuditSortOrder(sortOrder string) string {
	switch strings.ToLower(sortOrder) {
	case "asc":
		return "asc"
	case "desc":
		return "desc"
	default:
		return defaultAuditSortOrder
	}
}

// policyKeyMarkerPrefix 安全政策變更列在訊息欄標示設定鍵的前綴。
//
// 格式由寫入端決定（安全政策的變更審計），本處是它的讀取端。兩端是同一件事的
// 兩半：寫入端改格式而這裡沒跟上時，篩選不會報錯，只會安靜地少回幾列——
// 故讀取端的測試一律以寫入端的同一支函式產生待篩的列，讓失準當場轉紅。
const policyKeyMarkerPrefix = "policy="

// escapeLikeLiteral 把字面值轉義成可安全放進 LIKE 樣式的字串（配 ESCAPE '\'）。
//
// **設定鍵幾乎都含底線**，而 LIKE 的 `_` 是「任一字元」：不轉義的話
// `password_min_length` 會比對到 `passwordXminXlength` 這種根本不存在的鍵，
// 篩選看起來有效、結果卻多收了列。
func escapeLikeLiteral(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// List 查詢審計日誌列表（支援過濾、分頁、排序）
func (s *AuditLogService) List(filter *AuditLogFilter) (*AuditLogListResult, error) {
	// 設定默認值
	if filter.Page < 1 {
		filter.Page = 1
	}
	if filter.PageSize < 1 || filter.PageSize > 100 {
		filter.PageSize = 20
	}
	// 排序參數收斂必須在此處（而非 handler）：AuditExportService 也經本方法查詢，
	// 收在唯一的 choke point 才不會漏掉任何呼叫端
	// 收斂結果以區域變數承接後餵給 ORDER BY：兩個函式只回傳本檔字面量，區域變數
	// 讓「值來自白名單」在資料流上可直接看見；同時寫回 filter 供呼叫端讀取正規化後的值
	sortBy := normalizeAuditSortBy(filter.SortBy)
	sortOrder := normalizeAuditSortOrder(filter.SortOrder)
	filter.SortBy, filter.SortOrder = sortBy, sortOrder

	// 構建查詢
	query := database.DB.Model(&model.AuditLog{})

	// 應用過濾條件
	if filter.UserID != nil {
		query = query.Where("user_id = ?", *filter.UserID)
	}
	if filter.AssetID != nil {
		query = query.Where("asset_id = ?", *filter.AssetID)
	}
	if filter.Action != nil {
		query = query.Where("action = ?", *filter.Action)
	}
	if filter.Resource != nil {
		query = query.Where("resource = ?", *filter.Resource)
	}
	if filter.Status != nil {
		query = query.Where("status = ?", *filter.Status)
	}
	if filter.ClientIP != nil {
		query = query.Where("client_ip = ?", *filter.ClientIP)
	}
	if filter.APITokenID != nil {
		query = query.Where("api_token_id = ?", *filter.APITokenID)
	}
	if filter.RequestID != nil && *filter.RequestID != "" {
		query = query.Where("request_id = ?", *filter.RequestID)
	}
	if filter.PolicyKey != nil && *filter.PolicyKey != "" {
		marker := policyKeyMarkerPrefix + *filter.PolicyKey
		// 兩種形態：數值與開關型把舊值與新值接在同一欄（`policy=<鍵> old=… new=…`），
		// 文字型只留鍵名（全文在變更詳情欄）。前綴後面必須是空白才算命中，
		// 否則 `password_min_length` 會把 `password_min_length_extra` 一起收進來
		query = query.Where("(error_msg = ? OR error_msg LIKE ? ESCAPE '\\')",
			marker, escapeLikeLiteral(marker)+" %")
	}
	if filter.StartTime != nil {
		query = query.Where("created_at >= ?", *filter.StartTime)
	}
	if filter.EndTime != nil {
		query = query.Where("created_at <= ?", *filter.EndTime)
	}
	if filter.EndBefore != nil {
		query = query.Where("created_at < ?", *filter.EndBefore)
	}

	// 計算總數
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, fmt.Errorf("查詢稽核日誌總數失敗: %w", err)
	}

	// 應用分頁和排序
	offset := (filter.Page - 1) * filter.PageSize
	orderClause := fmt.Sprintf("%s %s", sortBy, sortOrder)

	var logs []*model.AuditLog
	if err := query.Order(orderClause).Offset(offset).Limit(filter.PageSize).Find(&logs).Error; err != nil {
		return nil, fmt.Errorf("查詢稽核日誌失敗: %w", err)
	}

	views := make([]AuditLogView, len(logs))
	for i, l := range logs {
		views[i] = NewAuditLogView(l)
	}
	return &AuditLogListResult{
		Data:  views,
		Total: total,
		Page:  filter.Page,
		Size:  filter.PageSize,
	}, nil
}

// Get 獲取單條審計日誌
func (s *AuditLogService) Get(id uint) (*model.AuditLog, error) {
	var auditLog model.AuditLog
	if err := database.DB.First(&auditLog, id).Error; err != nil {
		return nil, fmt.Errorf("查詢稽核日誌失敗: %w", err)
	}
	return &auditLog, nil
}

// GetByResourceID 查詢特定資源的審計歷史
func (s *AuditLogService) GetByResourceID(resource model.AuditResource, resourceID uint) ([]*model.AuditLog, error) {
	var logs []*model.AuditLog
	if err := database.DB.Where("resource = ? AND resource_id = ?", resource, resourceID).
		Order("created_at DESC").
		Find(&logs).Error; err != nil {
		return nil, fmt.Errorf("查詢資源稽核歷史失敗: %w", err)
	}
	return logs, nil
}

// drainAbortGrace 期限到、發出中止訊號後，留給尚未停滯的 worker 處置手上批次的窗口。
//
// 沒有這個窗口，正在正常寫庫、只差幾毫秒就回報的 worker 也會被記成「持有中未回報」；
// 有了它，報告裡的「持有中」只剩真正卡在 sink 內的那些。窗口刻意極短：它延長的是
// 已經超時的收束。
const drainAbortGrace = 200 * time.Millisecond

// ShutdownDrainError 關機排空未在期限內完成的結果。
//
// 三個數字各答一個營運問題：Unflushed＝一共有幾列沒確認落地；FallbackFiled＝其中
// 幾列已寫進降級檔（可事後回收）；InFlight＝其中幾列已被 worker 取走卻等不到 sink
// 回報（多半卡在資料庫寫入；行程結束後是否已提交無從得知，不可當作已落地）。
// 其餘即永久遺失。
type ShutdownDrainError struct {
	Unflushed     int
	FallbackFiled int
	InFlight      int
}

// Lost 既未寫檔、也不在任何 worker 手上的列數——確定遺失的部分。
func (e *ShutdownDrainError) Lost() int { return e.Unflushed - e.FallbackFiled - e.InFlight }

func (e *ShutdownDrainError) Error() string {
	return fmt.Sprintf("稽核佇列排空逾時：%d 列未確認落地（已降級寫檔 %d 列、worker 持有中未回報 %d 列、確定遺失 %d 列）",
		e.Unflushed, e.FallbackFiled, e.InFlight, e.Lost())
}

// Shutdown 優雅關閉：排空佇列並 flush 全部批次。
//
// 期限內排完即回 nil。期限到時**不靜默**：發出中止訊號、把佇列殘留做最後處置
// （能寫檔就寫檔）、以 ShutdownDrainError 報出未確認落地的筆數——這個錯誤沿收束
// 步驟一路回到行程離開碼，supervisor 看得見。回傳的時間上界＝ctx 期限＋
// drainAbortGrace＋處置殘留所需（與列數成正比、有容量上界），不依賴 sink 回應。
func (s *AuditLogService) Shutdown(ctx context.Context) error {
	if !s.cfg.AsyncAuditEnabled {
		return nil
	}

	log.Printf("稽核日誌服務正在關閉，排空佇列（目前深度 %d）...", len(s.logChan))

	// 停止 ticker
	s.draining.Store(true)
	s.flushTicker.Stop()

	// 發送關閉信號給所有 workers：各自排空佇列後結束
	close(s.stopChan)

	// 等待所有 workers 完成（帶超時）
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		close(s.drainAbort)
		select {
		case <-done:
		case <-time.After(drainAbortGrace):
			return s.reportDrainTimeout()
		}
	}
	// worker 都已結束，但中止時可能已把手上的列轉寫檔案或記為遺失。
	if len(s.logChan) != 0 || s.abandoned != 0 || s.inFlight.Load() != 0 {
		return s.reportDrainTimeout()
	}
	log.Println("稽核日誌服務已優雅關閉，佇列已排空")
	return nil
}

// reportDrainTimeout 期限到時把佇列殘留做最後處置，並產出可查證的計數。
//
// 佇列殘留由本函式取走處置，不計入 inFlight（那是 worker 手上的數）；
// 另外加上已由 worker 降級處置的列，即「未確認落地」的總數。
func (s *AuditLogService) reportDrainTimeout() error {
	residual := s.takeQueued()
	filed := s.abandonRows(residual)
	s.abortMu.Lock()
	inFlight := int(s.inFlight.Load())
	err := &ShutdownDrainError{
		Unflushed:     len(residual) + inFlight + s.abandoned,
		FallbackFiled: filed + s.filed,
		InFlight:      inFlight,
	}
	s.abortMu.Unlock()
	log.Printf("警告: %v", err)
	return err
}

// safeAuditFieldSet 請求本文的**放行**清單（default-deny：清單外一律遮罩）。
//
// 清單由兩個**角色**組成，union 即放行集合：`safeAuditIdentityFields`（動的是誰／
// 哪一個）與 `safeAuditSubstanceFields`（動成什麼）。角色不是註解而是結構——
// 新增放行鍵時沒有「不選角色」這個選項，故 `internal/guards/auditmask` 的
// G2b（只剩識別欄位可見＝實質內容全被遮）永遠拿得到完整輸入，不靠任何人填表。
//
// **刻意是函式而非包級 var**：這份清單是不可變字面量，沒有初始化順序語義，
// 做成包級全域只會讓它被 lifecycle manifest 當成有時序風險的狀態登記一次
// （徒增噪音）。每次呼叫重建一張 map 的成本與收斂前逐字相同——收斂前它本來
// 就建在 MaskSensitiveFields 函式體內。
//
// # 登記判準（三條同時成立才登記）
//
//  1. **非機密**：值不是憑證、金鑰材料、權杖、密碼，也不是可被貼進機密的自由文字
//     欄（`note`／`reason`／`content`／`description` 一律不登記——長度無上限的
//     自由文字是機密外洩的通道，而 audit_logs 受檢查點鏈保護，寫進去刪不掉）。
//     **本清單（全域集）吃的是鍵名的全域語義**：登記於此即代表「這個鍵名在**任一**
//     端點上都不是機密」。同名鍵只要在某個端點上可能承載憑證，就不得進全域集
//     ——但自端點感知遮罩落地起，它可以改登記於 `endpointAuditFieldSet` 的端點
//     專屬集（`url` 即走這條路）。兩個集合皆維持 default-deny。
//  2. **課責必要**：少了它，這一列就答不出「動了誰／動了什麼／變成什麼」。
//     純粹的顯示偏好、逾時秒數、旗標噪音不因「反正不機密」而登記。
//  3. **純量或識別字列表**：遮罩只走一層 map，登記鍵的值會**整包**原樣入庫。
//     巢狀物件／自由形狀的 map 不得登記（`policies` 即因此不登記，見下方例外說明）。
//
// # 為什麼維持 default-deny
//
// 反過來（default-allow ＋ 黑名單）會讓日後新增的欄位在無人察覺下進入審計記錄，
// 一次疏忽就是機密永久封存在不可篡改的紀錄裡。本清單的維護成本由
// `internal/guards/auditmask` 的機械守衛承擔——清單裡出現沒有任何請求綁定的
// 死鍵、或有端點的審計本文只剩識別欄位可見，測試即紅。
//
// # 已知不登記的課責空白（由他體系承擔或由判準排除）
//
//   - `policies`（PUT /security-policies）：巢狀 map，違反判準 3。該端點在
//     handler 內逐鍵寫 old→new 的專屬審計列（PCI 10.2.2），課責不靠 request_body。
//   - `url`：**已自本清單移出**。端點感知遮罩落地之後，同一個鍵名可以在不同端點
//     有不同判定，故不再需要取嚴的一側：`url` 在目錄服務端點登記為可追蹤
//     （`ldaps://host:636` 是伺服器位址，不是憑證），在通知管道端點**維持遮罩**
//     （Slack／Teams／釘釘形態的 webhook URL 本身即持有型權杖）。登記處見
//     `endpointAuditFieldSet`。目錄服務的伺服器位址變更自此可稽核——那是本產品
//     長期的課責空白，其成因正是「遮罩只看鍵名、分不出端點」。
//   - `tls_ca`／`db_ca_cert`／`k8s_ca_cert`／`rdp_verify_cert`／`risk_keys`／
//     `key_strategy`／`secret_type`／`password_length`／`password_mode` 等：鍵名命中 auditmask G3
//     的機密語義片段（cert／key／secret／password）。**不為個案開名稱例外**——
//     G3 的過度攔截是刻意的安全側，代價由對應端點的其他實質欄位吸收。
func safeAuditFieldSet() map[string]bool {
	set := safeAuditIdentityFields()
	for k := range safeAuditSubstanceFields() {
		set[k] = true
	}
	return set
}

// safeAuditIdentityFields 識別角色：這一列動的是**誰／哪一個**。
//
// 這些欄位單獨存在時只回答得出「動到了哪個物件」，回答不出「動成什麼」。
// 先前的缺陷正是整批端點只剩這一類欄位可見（`{"name":"prod-idp"}` 之於
// 「issuer 被指到攻擊者端點」與「單純改名」完全同形），故守衛把它們與實質
// 欄位分開計數。
func safeAuditIdentityFields() map[string]bool {
	return map[string]bool{
		// ── 目標識別：這一列動的是哪一台／哪一個人 ──────────────────────
		"name":     true,
		"host":     true,
		"port":     true,
		"protocol": true,
		"username": true,
		"email":    true,
		// full_name/local_display_name 非機密，不應被脫敏成 ***MASKED***
		//（user 更新審計需能看到 full_name 實值）
		"full_name":          true,
		"local_display_name": true,
		"asset_id":           true,
		// account_id 為資產帳號 FK（非憑證本體），與 asset_id 同類：連線 token
		// 簽發審計要看得出「這次連線選了哪個帳號」，脫掉即失去帳號維度的可稽核性
		"account_id": true,
		// 任務信封的數字識別，不是持有型憑證；與 asset_id 同屬目標識別。
		"access_request_id": true,
		"parent_id":         true, // 資產群組搬遷的目的地（群組結構牽動授權繼承範圍）

		// ── 身分綁定：綁到哪個 IdP 的哪個 subject ──────────────────────
		// subject 是 IdP 簽發的識別字而非持有型憑證，知道它不能拿來登入
		"provider_id": true,
		"subject":     true,

		// ── 授權關係的主體與客體 ───────────────────────────────────────
		// 少了主體／客體 id 就不知道授給了誰、授的是哪台
		"user_id":         true,
		"user_group_id":   true,
		"asset_group_id":  true,
		"user_ids":        true,
		"user_group_ids":  true,
		"asset_ids":       true,
		"asset_group_ids": true,
		// 批次改密明列的目標帳號 id 清單（與 asset_ids 同類：回答「這一批動到哪幾個帳號」）
		"account_ids": true,

		// ── 核准路由設定：誰有權核准誰的什麼 ───────────────────────────
		"approver_id":       true,
		"approver_group_id": true,
		"subject_user_id":   true,
		"subject_group_id":  true,

		// ── 金鑰營運 ───────────────────────────────────────────────────
		// purpose 是輪替目標的用途枚舉（非金鑰材料本身）
		"purpose": true,

		// ── 證據報告的取樣範圍 ─────────────────────────────────────────
		// scope_kind 是範圍種類枚舉（全系統／資產節點／群組）、scope_id 是該種類下
		// 的目標 id：兩者合起來回答「這份輪替證據涵蓋的是哪一批帳號」。
		// 枚舉字串與自增 id，非憑證、非自由文字
		"scope_kind": true,
		"scope_id":   true,
	}
}

// safeAuditSubstanceFields 實質角色：這一列把它動成**什麼**。
//
// 判準與識別角色的分界線是一句話：**少了它，兩次語義完全不同的變更會寫出無法
// 區分的審計列**。一類是提權（roles／active），另一類是「安全開關」——
// 關掉審計外送、關掉偵測規則、降級傳輸安全、把 IdP issuer 指到攻擊者端點，
// 這些在只剩 `name` 可見的審計列上與改個顯示名稱完全同形。
//
// 三條登記判準（見 safeAuditFieldSet）對本組一體適用，未通過者不因「它是實質
// 欄位」而破例：`url`（判準 1 的全域語義條款）與命中 G3 機密片段的鍵一律不在此。
func safeAuditSubstanceFields() map[string]bool {
	return map[string]bool{
		// ── 提權與帳號狀態：變更**後**的值 ─────────────────────────────
		// 這一組是稽核涵蓋補洞的缺口本體。舊清單有 `role`（單數）
		// 卻沒有任何請求綁定它，真正上線的鍵是 `roles`（PUT /users/:id/roles 與
		// POST /users 皆是），於是「誰把誰升成什麼角色」全庫無處可查。
		// 角色名稱、啟停旗標、豁免旗標都不是機密——它們正是課責的內容本身。
		"roles": true, // 升權後的角色集合
		// `role`（單數）：釘住端點與群組映射規則各以單數鍵送一個角色名。
		// **這一次是真的有請求綁定它**——舊清單的 role 是死鍵（上線的鍵是複數），
		// 兩者不可混為一談。少了它，「把映射來的管理員角色固定成管理者指派」
		// 與「固定成一般使用者角色」在 request_body 面寫出同一列
		"role": true,
		// `match_value`：一條映射規則比對的外部群組值（目錄側為群組的辨識名稱、
		// 提供者側為宣告裡的字面值）。它與 role 合起來才是這條規則的內容本身——
		// 「把哪一個群組映射成管理員」少了任一半都答不出來。群組值不是憑證、
		// 非自由文字（長度受欄位寬度約束、由目錄端的既有命名決定）
		"match_value": true,
		"active":      true, // 帳號（與資產）停用／啟用的方向
		"exempt":      true, // 閒置停用豁免的授予／撤銷方向（PCI 8.2.6 例外文件化）

		// ── 授權的權限級別與帳號範圍 ───────────────────────────────────
		// 少了 permission 就不知道授的是 view 還是 connect。accounts 是資產帳號的
		// **使用者名稱**列表（與 username 同性質，非憑證），它決定被授權者能用
		// root 還是一般帳號
		"permission": true,
		"accounts":   true,

		// ── 臨時授權的時窗與審核結論 ───────────────────────────────────
		// 「核准了多久」與「結論是什麼」是臨時提權唯一的量化課責維度
		"duration_minutes": true,
		"date_start":       true,
		"disposition":      true,

		// ── 安全機制的總開關 ────────────────
		// `enabled` 一鍵橫跨 OIDC provider、LDAP 目錄、syslog 外送、告警規則、
		// 通知通道、改密計畫：每一個的 false 都是「關掉一道安全機制」，而它今天
		// 與改名寫出同一列。全部是布林，不可能承載機密材料
		"enabled": true,

		// ── 身分提供者（OIDC）的信任錨與准入 ───────────────────────────
		// issuer 是**信任的根**：指到攻擊者控制的端點即等於接管全站登入，而該次
		// 變更今天與改名不可區分（頭號缺口）。admission_* 決定「誰准進來」，
		// scopes 決定據以判定的宣告來源，force_shared 是共用身分域的收緊／放寬意圖。
		// client_id 依 OAuth 規格為公開識別字（client_secret 仍遮）
		"issuer":          true,
		"client_id":       true,
		"scopes":          true,
		"admission_mode":  true,
		"admission_rules": true,
		"force_shared":    true,

		// ── 目錄服務（LDAP）的傳輸安全與認證範圍 ───────────────────────
		// skip_tls_verify=true 是明確的傳輸降級；base_dn／user_filter 決定「哪些
		// 目錄項可以登入」，放寬 filter 等同開門。三者皆為純量字串／布林。
		//（伺服器位址 `url` 因判準 1 的全域語義條款不登記，見 safeAuditFieldSet）
		"skip_tls_verify": true,
		"base_dn":         true,
		"user_filter":     true,

		// ── 風險確認聲明 ───────────────────────────────────────────────
		// 走 http 明文 webhook、跳過 TLS 驗證等降級動作要求操作者顯式聲明；
		// 「誰在什麼時候簽了這個風險」本身就是課責內容
		"risk_acknowledged": true,

		// ── 命令偵測規則 ───────────────────────────────────────────────
		// pattern 改成永不匹配、action 由 block 降為 alert、severity 降級、
		// protocols 縮到不涵蓋目標協議——四種都是「關掉偵測」的變體。
		// pattern 是機器解讀的正規式而非自由文字說明欄，與 name 同級的可控性
		"pattern":   true,
		"action":    true,
		"severity":  true,
		"protocols": true,

		// ── 通知通道的推送門檻 ─────────────────────────────────────────
		// 收窄到只有高等級＝該通道從此收不到中、低等級告警，是「關掉通知」的變體；
		// 值域 low／medium／high 的枚舉。前後值另由 service 自寫專屬列（改動前值只有
		// 它知道），本登記讓請求本文至少讀得出設定後的值，而非 ***MASKED***
		"min_severity": true,

		// ── 資產帳號的特權標記與認證類型 ───────────────────────────────
		// privileged 是「這是特權帳號」的標記本身（覆核與報表據以分類）；
		// auth_method 是認證類型枚舉（憑證本體 password／private_key 仍遮）
		"privileged":  true,
		"auth_method": true,

		// ── 憑證庫：範圍、改密模式、新秘密來源與掛載的新憑證 ───────────
		// 四者都是枚舉或自增 id，且都是「動成什麼」——少了它們，
		// 「把一組秘密改成全站共用」與「改個備註」寫出同一列。
		//
		// scope：專用↔共用。共用即代表這組秘密的影響面從一台擴到 N 台，
		// 那是本產品最需要被看見的一種變更。
		// mode：整組同一組秘密，或每台各自隨機並就此解除共用——兩者對
		// 「哪幾台之後還是同一組」的結論相反。
		// source：新秘密由系統隨機產生，或由操作者指定（秘密**本體**仍遮）。
		//
		// **`credential_id` 刻意不在此**：它命中 G3 的機密語義片段（credential），
		// 而 G3 的過度攔截是刻意的安全側，不為個案開名稱例外（同 `key_strategy`
		// 一族的既有裁決）。更換掛載憑證的課責改由憑證服務自寫的專屬審計列承擔。
		//
		// **這三個鍵的射程大於登記理由**：本清單按鍵名全域比對（遮罩看不到請求打的是
		// 哪個端點，見上方 `url` 的同一條款），故其他端點上同名的欄位一併被放行。
		// 已知的同名處是存取覆核的範圍欄、匯出與檔案傳輸的模式欄，以及來源政策、
		// 錄影與資產授權的來源欄——逐一看過都是枚舉或短識別字，不承載機密，
		// 故維持登記。要把射程收到單一端點，前置條件與 `url` 同一個：端點感知遮罩
		"scope":  true,
		"mode":   true,
		"source": true,

		// ── 通知通道類型 ───────────────────────────────────────────────
		// 與 enabled 併用回答「告警還送不送得出去、送去哪一類管道」
		//（webhook 位址 `url` 不登記，理由同 LDAP）
		"type": true,

		// ── 改密計畫的排程 ─────────────────────────────────────────────
		// 停掉輪替不必改 enabled——把 cron 改成永不觸發即可，兩者同屬「關掉輪替」
		"cron": true,

		// ── 批次改密的目標選擇 ─────────────────────────────────────────
		// all=true 是「對持有該帳號名的全部資產改密」，false 則以 account_ids 明列；
		// 少了它，「一次改遍全部」與「只改勾選的幾台」在 request_body 面寫出同一列。
		// 布林，不可能承載機密。密碼模式（每台各自隨機／整批同一組）的鍵名命中
		// G3 的 password 片段，不為個案開例外——該事實由批次列本身持久保存
		"all": true,

		// ── 資產側的傳輸安全與存取策略 ─────────────────────────────────
		// 與 LDAP 的 skip_tls_verify 同型：k8s_insecure_skip_tls／db_tls_mode／
		// rdp_security 決定連線是否驗證對端與加密強度；access_policy 是資產層級的
		// 存取策略枚舉；sftp_enabled 決定該資產是否開啟檔案傳輸通道
		//（`rdp_verify_cert` 同型但鍵名命中 G3 的 cert 片段，不為個案開例外）
		"k8s_insecure_skip_tls": true,
		"db_tls_mode":           true,
		"rdp_security":          true,
		"access_policy":         true,
		"sftp_enabled":          true,
		// 允許資料庫清單同屬存取限制，形態與下方的 allowed_cidrs 逐點相同：
		// 清空＝查詢主控台的執行目標不再受限，換一組＝把原本可用的庫關在外面。
		// 少了它，「把限制拿掉」與「改個顯示名稱」在 request_body 面寫出同一列。
		// 值為資料庫名稱的字串列表——非機密、非自由文字、單層列表
		"allowed_databases": true,

		// ── 帳號的允許來源網段 ─────────────────────────────────────────
		// 清單本身就是一道存取控制：清空＝任何位址都進得來，換一組＝把原本的人
		// 關在門外。少了它，「把來源限制關掉」與「改個顯示名稱」在 request_body
		// 面寫出同一列（更新端點另有欄位級 diff 走 audit_details，但那條路徑只在
		// 更新端點上有，且守衛看的是本文）。值為 CIDR 字串列表——非機密、非自由
		// 文字、單層列表，三條登記判準皆過。
		//
		// **連帶效果（刻意接受）**：遮罩以鍵名為單位、分不出端點，故判定端點
		// POST /users/source-policy/check 的**草稿**清單也隨之可見。該草稿是管理者
		// 自己輸入的網段字面，不是機密；記下它的代價可接受，換到的是所有真正的
		// 清單變更都答得出「變成什麼」
		"allowed_cidrs": true,

		// ── 離機儲存的落點 ─────────────────────────────────────────────
		// 這五個欄位合起來就是「審計副本被送去哪裡」：改掉任一個都等於把後續的
		// 離機副本導向另一個目的地，而該次變更在只剩憑證欄可見（全被遮）的審計列
		// 上與「什麼都沒動」逐字同形。provider 是儲存後端枚舉、path_style 是布林、
		// 其餘三個是位址／容器／路徑前綴的純量字串，皆非憑證、非自由文字。
		//
		// **endpoint 不適用 `url` 的全域語義條款**：該條款針對的是同一個鍵名在通知
		// 通道上承載 webhook 位址（持有型權杖）的情形，而 `endpoint` 全庫僅綁定於
		// 離機儲存，語義單一。憑證欄（access_key_id／secret_access_key／
		// service_account_json）一律不登記——它們是 write-only 的憑證材料本體，
		// 前三者中的兩個另命中 G3 的 key 片段。`clear_credentials` 雖只是布林意圖旗標，
		// 但鍵名命中 G3 的 credential 片段，不為個案開例外
		"provider":   true,
		"endpoint":   true,
		"bucket":     true,
		"prefix":     true,
		"path_style": true,
		// region 兼具落點語義：換區等同把副本搬到另一個法域（資料落地要求）
		"region": true,

		// ── 落點變更的確認回帶 ─────────────────────────────────────────
		// 兩者由「需確認」回應原樣攜回，是確認流程的課責本體：settings_digest 指出
		// 操作者確認的是**哪一份**設定（與最終寫入的內容比對得出來），
		// expected_current_generation_id 指出他當時以為要取代的是哪個現行世代
		//（0＝預期目前無現行世代）。少了它們，審計列答不出「他確認的與寫進去的
		// 是不是同一件事」。前者是內容指紋、後者是自增 id，皆非機密
		"settings_digest":                true,
		"expected_current_generation_id": true,

		// ── 證據報告的涵蓋期間與產出語言 ───────────────────────────────
		// 這三個與 scope_kind／scope_id 合起來完全決定產出的那一份證據檔：
		// 期間換一段，同一個範圍會得出完全不同的合規率；語言決定交到稽核手上的
		// 那份檔案的內容本身（報告以 PDF 落檔留存於下載中心，不是畫面上的顯示偏好）。
		// 少了它們，「調閱上一季」與「調閱本季」在 request_body 面寫出同一列，
		// 且無法從審計列重製當時交出去的那份檔案。時間戳與語言代碼皆為純量
		"period_start": true,
		"period_end":   true,
		"language":     true,

		// ── 守衛攔下模式的風險承擔聲明 ─────────────────────────────────
		// 攔下頁的確認送出（POST /instance-guard/ack）在「另一個實例仍持有單實例鎖」
		// 的前提下讓本實例照常執行 migration 與服務——那是本產品最重的一個人為決定。
		// 這個布林就是操作者顯式簽下的那句「我已確認主實例已停」，與
		// `risk_acknowledged` 同型（誰在什麼時候簽了這個風險，本身就是課責內容）。
		// 布林，不可能承載機密。
		//
		// **持鎖者確認碼 `code` 刻意不登記**：它在本端點確實只是持鎖者指紋碼（非機密），
		// 但遮罩按鍵名全域比對、分不出端點（同 `url` 的全域語義條款），而同一個鍵名
		// 在 MFA 驗證、MFA 啟用與會話分享票上承載的是**一次性憑證**——放行等於把它們
		// 逐字寫進受檢查點鏈保護、刪不掉的 audit_logs。取嚴的一側，代價由本欄吸收。
		"confirmed_primary_down": true,
	}
}

// SafeAuditFieldNames 放行清單的鍵（無序副本）。
//
// 存在的唯一理由是讓 `internal/guards/auditmask` 的守衛能把清單與**實際的請求
// 綁定欄位**對照——死鍵（清單裡有、沒有任何 DTO 綁定）正是這類缺陷的指紋。
// 回傳副本，呼叫端改不動清單本體。
func SafeAuditFieldNames() []string {
	set := safeAuditFieldSet()
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	return names
}

// SafeAuditSubstanceFieldNames 放行清單中**實質角色**的鍵（無序副本）。
//
// 存在的唯一理由是讓 `internal/guards/auditmask` 的 G2b 能判定「這個端點的審計列
// 只剩識別欄位可見」——G2 只在頂層鍵**全部**落在清單外才報，於是一個
// `name` 就能讓「issuer 被改到攻擊者端點」永遠不被報。回傳副本，呼叫端改不動本體。
func SafeAuditSubstanceFieldNames() []string {
	set := safeAuditSubstanceFields()
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	return names
}

// SafeAuditIdentityFieldNames 放行清單中**識別角色**的鍵（無序副本）。
//
// 供守衛驗證兩個角色互斥（同一個鍵不得兼具兩角色，否則 G2b 的判定失去意義）。
func SafeAuditIdentityFieldNames() []string {
	set := safeAuditIdentityFields()
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	return names
}

// MaskSensitiveFields 脫敏敏感欄位（白名單機制，見 safeAuditFieldSet 的登記判準）。
//
// # endpoint 參數
//
// 形態為 `"<METHOD> <路由樣板>"`（例：`"PUT /api/v1/ldap-directory"`）。
// **取自伺服端的路由註冊事實**（gin 的 `FullPath()`），不是請求可控的任何欄位
// ——否則呼叫端只要宣告一個寬鬆端點就能讓自己的憑證原樣入庫。
//
// 放行集合＝**全域集 ∪ 該端點的專屬集**，兩者皆維持 default-deny。端點未知
// （空字串，或沒有登記專屬集）時只套全域集，這是安全側的退化：未知端點不會
// 因此多放行任何鍵。
func MaskSensitiveFields(endpoint string, data map[string]interface{}) map[string]interface{} {
	safe := safeAuditFieldSet()
	for k := range endpointAuditFieldSet(endpoint) {
		safe[k] = true
	}
	masked := make(map[string]interface{})
	for key, value := range data {
		if safe[key] {
			masked[key] = value
		} else {
			// 脫敏處理
			masked[key] = "***MASKED***"
		}
	}

	return masked
}

// endpointAuditFieldSet 端點專屬的放行集。
//
// # 為什麼需要第二個軸
//
// 全域集的登記判準吃的是鍵名的**全域**語義：同一個鍵名只要在某個端點上可能是
// 憑證，就一律不得登記。`url` 即因此長期不登記——目錄服務的 `ldaps://host:636`
// 不是憑證，但通知管道的 webhook URL 本身就是持有型權杖，而遮罩分不出端點時
// 只能取嚴的一側。代價是目錄服務的伺服器位址變更不可稽核。
//
// 端點專屬集解掉的正是這件事：判定改為「這個鍵名**在這個端點上**是不是機密」。
//
// # 登記判準（在全域集三條之外另加兩條）
//
//  4. **端點必須是伺服端註冊的路由樣板**，不是請求宣告的任何值。
//  5. **憑證欄位在任何端點都不登記**：本表是放寬「鍵名全域語義」這一條，
//     不是放寬「值是不是機密」。`password`／`secret`／`token`／`*_enc` 一類
//     一律不得出現在本表——放寬的是判準 1 的全域性，不是判準 1 本身。
//
// # 為什麼不是 `map[endpoint]set` 的包級變數
//
// 同 safeAuditFieldSet：不可變字面量、無初始化順序語義，做成包級全域只會讓它
// 被生命週期清單當成有時序風險的狀態登記一次。
func endpointAuditFieldSet(endpoint string) map[string]bool {
	switch endpoint {
	case "POST /api/v1/access-requests", "POST /api/v1/access-requests/break-glass", "POST /api/v1/users/:id/agent-breaker/release",
		"POST /api/v1/audit-failures/permission-state/accept",
		"POST /api/v1/assets/:id/account-inventory/findings/:findingId/ignore":
		return map[string]bool{"reason": true}
	case "POST /api/v1/access-requests/:id/revoke":
		return map[string]bool{"note": true}
	// 可批次處理的審閱與核決端點：`note` 是處置依據；`batch_id` 是
	// 前端為同一批逐筆送出所產生的關聯碼（UUID 格式由綁定層驗證），讓稽核面辨認同批。
	// 它不構成完整的批次紀錄：未送出的項目不會有任何一列。告警審閱的 `note` 原先
	// 不在任何放行集而被遮罩，稽核列只剩處置分類、答不出依據。
	case "POST /api/v1/access-requests/:id/approve", "POST /api/v1/access-requests/:id/reject", "POST /api/v1/access-requests/:id/review",
		"POST /api/v1/command-alerts/:id/review":
		return map[string]bool{"note": true, "batch_id": true}
	// 批次審閱端點：`note`、`batch_id` 同上；`self_triggered_ack` 是請求明示已確認的本人觸發筆數，
	// 是「審閱者即觸發者」標示的對應明示。`alert_ids` 不放行：逐筆處置的稽核列已以 resource_id
	// 記下每一筆，請求列不必再存一份至多上限筆數的編號
	case "POST /api/v1/command-alerts/batch-review":
		return map[string]bool{"note": true, "batch_id": true, "self_triggered_ack": true}
	case "POST /api/v1/users/:id/agent-tokens":
		// 憑證有效期限屬課責事實，明文與雜湊仍不放行。
		return map[string]bool{"expires_at": true}
	case "POST /api/v1/my/api-tokens":
		// 個人 API token 的建立：授權角色與到期屬課責事實；請求本文本就不含明文或雜湊
		return map[string]bool{"role_ids": true, "expires_at": true, "never_expires": true}
	// 目錄服務設定：`url` 是 LDAP 伺服器位址（`ldaps://host:636`），非憑證。
	// **這條登記是「認證來源被改導到哪裡」的唯一課責欄**——改前只能靠
	// `base_dn`／`user_filter`／`skip_tls_verify`／`enabled` 間接推斷。
	// 同表的 `bind_password_enc` 一類憑證欄不在此，仍受全域 default-deny 遮蔽。
	case "PUT /api/v1/ldap-directory":
		return map[string]bool{"url": true}
	case "PUT /api/v1/user-groups/:id/members":
		return map[string]bool{"manual_user_ids": true}
	// 測試送出：`shape` 只選樣本內容的形狀（命令告警／系統安全告警／系統事件），
	// 不含位址或憑證；它回答「這次測試送出的是哪一種樣本」。
	case "POST /api/v1/notification-channels/:id/test":
		return map[string]bool{"shape": true}

	// 委託拓撲：位址、服務區域與角色識別皆為非秘密，且它們承載的正是
	// 「上鎖的資料金鑰送去哪裡解」——只記「拓撲已變更」不成立。
	//
	// **`transit_key_name` 刻意不登記**：其鍵名命中機密語義片段（key），而該片段
	// 清單的過度攔截是刻意的安全側，不為個案開名稱例外。該欄的課責由拓撲端點
	// **自寫的專屬審計列**承擔（`kek_topology_update` 事件，details 帶完整的前後值
	// 摘要），與安全政策端點逐鍵寫 old→new 的做法同型。
	case "PUT /api/v1/keys/topology":
		return map[string]bool{"address": true, "region": true, "role_id": true}

	// 憑證管理歸屬：`ownership` 是歸屬種類與節點識別（`{kind, node_id}`），不含秘密，
	// 而它正是「這筆憑證改由誰管」的課責內容。批次改歸的 `credential_ids` 命中機密語義
	// 片段（credential）故不登記，逐筆的前後歸屬由憑證服務自寫的專屬審計列承擔。
	case "PUT /api/v1/credentials/:id", "POST /api/v1/credentials/ownership":
		return map[string]bool{"ownership": true}
	// 範圍外影響確認：`operation` 只取受控值域（宣告新秘密或遠端輪替），說明確認的是哪一種動作
	case "POST /api/v1/credentials/:id/impact-confirmations":
		return map[string]bool{"operation": true}
	// 資產批次操作：`asset_ids` 只答得出「動到哪幾台」，動作的實質是搬到哪個節點、
	// 加了哪些標籤。節點識別碼與標籤字串皆非秘密，且拒絕時回應不揭露的範圍資訊
	// 不靠這兩欄（請求本文本來就是呼叫者自己送出的值）。
	case "POST /api/v1/assets/batch/move":
		return map[string]bool{"target_node_id": true}
	case "POST /api/v1/assets/batch/tags":
		return map[string]bool{"tags": true}
	}
	return nil
}

// EndpointAuditFieldNames 端點專屬放行集的鍵（無序副本，供 `internal/guards/auditmask`）。
//
// 守衛以「端點 × 鍵名」為比對軸，故它需要拿得到每個端點各自放行了什麼。
func EndpointAuditFieldNames(endpoint string) []string {
	set := endpointAuditFieldSet(endpoint)
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	return names
}

// AuditMaskEndpoints 有登記專屬集的端點清單（供守衛列舉）。
//
// **與 endpointAuditFieldSet 的 case 標籤逐字對應**：兩處分歧時守衛會漏掉一個
// 端點的登記，而漏掉的那個正是「有人偷偷加了一條放行」最可能的藏身處。
// 由 `TestEndpointAuditSetsAreEnumerated` 比對。
func AuditMaskEndpoints() []string {
	return []string{
		"POST /api/v1/access-requests", "POST /api/v1/access-requests/break-glass", "POST /api/v1/users/:id/agent-breaker/release",
		"POST /api/v1/audit-failures/permission-state/accept",
		"POST /api/v1/assets/:id/account-inventory/findings/:findingId/ignore",
		"POST /api/v1/access-requests/:id/revoke",
		"POST /api/v1/access-requests/:id/approve", "POST /api/v1/access-requests/:id/reject", "POST /api/v1/access-requests/:id/review",
		"POST /api/v1/command-alerts/:id/review", "POST /api/v1/command-alerts/batch-review",
		"POST /api/v1/users/:id/agent-tokens",
		"POST /api/v1/my/api-tokens",
		"PUT /api/v1/ldap-directory",
		"PUT /api/v1/user-groups/:id/members",
		"POST /api/v1/notification-channels/:id/test",
		"PUT /api/v1/keys/topology",
		"PUT /api/v1/credentials/:id", "POST /api/v1/credentials/ownership",
		"POST /api/v1/credentials/:id/impact-confirmations",
		"POST /api/v1/assets/batch/move",
		"POST /api/v1/assets/batch/tags",
	}
}
