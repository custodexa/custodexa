package asset

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

// 偵錯資訊的匯出：工作摘要上的台數與原因，以及整個工作的檔案。
//
// 只依讀取者範圍內的項目計算；範圍外的只知道「有」，不看它們有沒有偵錯資訊，也不給台數。

// ExecutorHostDebugExportFormat 匯出檔的格式版本。
const ExecutorHostDebugExportFormat = 1

// 沒有可匯出的偵錯資訊時的原因。
const (
	ExecutorHostDebugNotEnded      = "not_ended"
	ExecutorHostDebugNoneInScope   = "none_in_scope"
	ExecutorHostDebugExpired       = "expired"
	ExecutorHostDebugBeforeUpgrade = "before_upgrade"
	ExecutorHostDebugAllSucceeded  = "all_succeeded"
	ExecutorHostDebugNone          = "no_debug_info"
)

const (
	// hostDebugExportSlots 同時處理的匯出數；每一個至多讀 500 份、每份至多 4 KiB
	hostDebugExportSlots = 2
	// hostDebugExportWait 等候名額的時限。比處理的時限短：先到的處理到時限時，跟著排隊的已經先被拒
	hostDebugExportWait = 10 * time.Second
	// hostDebugExportTimeout 拿到名額後讀取與編碼的時限。加上等候最長 30 秒，短於介面與代理等待的 60 秒
	hostDebugExportTimeout = 20 * time.Second
)

// ErrExecutorHostExportBusy 同一個人已有一個匯出，或等不到名額。
var ErrExecutorHostExportBusy = errors.New("偵錯資訊的匯出已達上限")

// ExecutorHostDebugEmptyError 沒有可匯出的項目。
type ExecutorHostDebugEmptyError struct{ Reason string }

func (e *ExecutorHostDebugEmptyError) Error() string {
	return "沒有可匯出的偵錯資訊: " + e.Reason
}

// ExecutorHostDebugReason 一種原因碼與它的台數。
type ExecutorHostDebugReason struct {
	ReasonCode string `json:"reason_code"`
	Count      int    `json:"count"`
}

// ExecutorHostDebugSummary 讀取者範圍內可匯出的偵錯資訊。
type ExecutorHostDebugSummary struct {
	ExportableCount   int                       `json:"exportable_count"`
	ByReason          []ExecutorHostDebugReason `json:"by_reason"`
	ExcerptCount      int                       `json:"excerpt_count"`
	WithoutCount      int                       `json:"without_count"`
	UnavailableReason string                    `json:"unavailable_reason"`
}

// ExecutorHostDebugField 工作摘要的偵錯資訊欄；以 API token 讀取時整欄省略。
type ExecutorHostDebugField struct {
	DebugExport *ExecutorHostDebugSummary `json:"debug_export"`
}

// ExecutorHostDebugExport 匯出檔。只以工作與項目編號稱呼主機。
type ExecutorHostDebugExport struct {
	Format          int                           `json:"format"`
	PlatformVersion string                        `json:"platform_version"`
	ExportedAt      time.Time                     `json:"exported_at"`
	JobID           uint                          `json:"job_id"`
	Action          string                        `json:"action"`
	ExportedCount   int                           `json:"exported_count"`
	ExcerptCount    int                           `json:"excerpt_count"`
	ByReason        []ExecutorHostDebugReason     `json:"by_reason"`
	Items           []ExecutorHostDebugExportItem `json:"items"`
}

// ExecutorHostDebugExportItem 匯出檔的一台。
type ExecutorHostDebugExportItem struct {
	ItemID     uint                         `json:"item_id"`
	Status     string                       `json:"status"`
	ReasonCode string                       `json:"reason_code"`
	Cause      string                       `json:"cause"`
	StartedAt  *time.Time                   `json:"started_at"`
	EndedAt    *time.Time                   `json:"ended_at"`
	DebugInfo  *model.ExecutorHostDebugInfo `json:"debug_info"`
}

// hostEscalationReasons 只在登入成功之後、取得 root 之前出現的原因碼。其他碼在腳本送出後也可能出現，不能用來判斷
// 「執行時還不保存偵錯資訊」。
var hostEscalationReasons = []string{model.ExecutorHostEscalationDenied, model.ExecutorHostEscalationNeedsPassword,
	model.ExecutorHostEscalationPasswordRejected, model.ExecutorHostEscalationUnavailable, model.ExecutorHostRootNotReady,
	model.ExecutorHostSudoMissing, model.ExecutorHostSudoRequiresTTY}

// collectsHostDebug 這種動作的工作會不會有偵錯資訊。
func collectsHostDebug(action string) bool {
	return action != model.ExecutorHostActionVerify && action != model.ExecutorHostActionAttach
}

// hostDebugRow 一份還在保存期限內的偵錯資訊；DebugInfo 只在要交出內容時才讀。
type hostDebugRow struct {
	ID        uint
	Excerpt   bool
	DebugInfo string
}

// exportableDebug 範圍內可匯出的項目，以項目識別為鍵；摘要與匯出都由這裡判定。content 為假時不讀內容，
// 有沒有主機原文由資料庫判斷：欄位由平台寫入，空的一定是這個寫法，原文裡的引號會跳脫，不會誤認。
func exportableDebug(db *gorm.DB, v hostJobView, jobID uint, content bool) (map[uint]hostDebugRow, error) {
	columns := `executor_host_job_items.id, debug_info NOT LIKE '%"sudo_message_excerpt":""%' AS excerpt`
	if content {
		columns += ", debug_info"
	}
	var rows []hostDebugRow
	if err := v.items(db).Select(columns).Where("job_id = ? AND debug_info <> '' AND ended_at > ?", jobID, diagnosticCutoff()).
		Limit(ExecutorHostJobMaxAssets).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("查詢可匯出的偵錯資訊失敗: %w", err)
	}
	out := make(map[uint]hostDebugRow, len(rows))
	for _, r := range rows {
		out[r.ID] = r
	}
	return out, nil
}

// debugSummary 可匯出的台數與不能匯出的原因。items 是讀取者範圍內的全部項目，只看得出範圍外有沒有，不看它們的結果。
func debugSummary(job *model.ExecutorHostJob, items []hostJobItem, found map[uint]hostDebugRow) ExecutorHostDebugSummary {
	out := ExecutorHostDebugSummary{ByReason: []ExecutorHostDebugReason{}}
	if job.Status == model.ExecutorHostJobRunning {
		out.UnavailableReason = ExecutorHostDebugNotEnded
		return out
	}
	expired, before, succeeded := false, false, true
	for i := range items {
		it := &items[i]
		if row, ok := found[it.ID]; ok {
			out.ExportableCount++
			if row.Excerpt {
				out.ExcerptCount++
			}
			n := slices.IndexFunc(out.ByReason, func(r ExecutorHostDebugReason) bool { return r.ReasonCode == it.ReasonCode })
			if n < 0 {
				n, out.ByReason = len(out.ByReason), append(out.ByReason, ExecutorHostDebugReason{ReasonCode: it.ReasonCode})
			}
			out.ByReason[n].Count++
			continue
		}
		if it.Status == model.ExecutorHostItemFailed || it.Status == model.ExecutorHostItemInterrupted {
			out.WithoutCount++
		}
		had := slices.ContainsFunc(it.steps, func(r model.ExecutorHostStepResult) bool { return r.HasDebugInfo })
		expired = expired || had
		// 移除接管的帳號時，第二次連線本來就不產生偵錯資訊，分不出是不是舊的
		before = before || !had && job.Action != model.ExecutorHostActionRemove && slices.Contains(hostEscalationReasons, it.ReasonCode)
		succeeded = succeeded && it.Status == model.ExecutorHostItemSucceeded
	}
	slices.SortFunc(out.ByReason, func(a, b ExecutorHostDebugReason) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.ReasonCode, b.ReasonCode))
	})
	switch {
	case out.ExportableCount > 0:
	case len(items) < job.ItemCount:
		out.UnavailableReason = ExecutorHostDebugNoneInScope
	case expired:
		out.UnavailableReason = ExecutorHostDebugExpired
	case before:
		out.UnavailableReason = ExecutorHostDebugBeforeUpgrade
	case succeeded:
		out.UnavailableReason = ExecutorHostDebugAllSucceeded
	default:
		out.UnavailableReason = ExecutorHostDebugNone
	}
	return out
}

// debugField 工作摘要的偵錯資訊欄。以 API token 讀取時為 nil，整欄省略。
func (s *ExecutorHostJobService) debugField(ctx context.Context, v hostJobView, job *model.ExecutorHostJob, items []hostJobItem) (*ExecutorHostDebugField, error) {
	if _, byToken := model.APITokenRefFrom(ctx); byToken {
		return nil, nil
	}
	out := &ExecutorHostDebugField{}
	if !collectsHostDebug(job.Action) {
		return out, nil
	}
	var found map[uint]hostDebugRow
	if job.Status != model.ExecutorHostJobRunning {
		var err error
		if found, err = exportableDebug(s.db, v, job.ID, false); err != nil {
			return nil, err
		}
	}
	sum := debugSummary(job, items, found)
	out.DebugExport = &sum
	return out, nil
}

// ExportDebug 把一個工作的偵錯資訊編碼成檔案，交給 send 送出；只含讀取者範圍內、還在保存期限內的項目。
//
// 同一個人同時只能有一個，到 send 返回為止，已有一個時立即被拒。共用的名額只到內容編碼完成，
// 所以收得慢的一方只擋住自己，不占名額與資料庫連線；send 自己要有時限。
func (s *ExecutorHostJobService) ExportDebug(ctx context.Context, jobID uint, send func(*ExecutorHostDebugExport, []byte)) error {
	userID, _ := model.UserFromContext(ctx)
	if _, busy := s.exporting.LoadOrStore(userID, struct{}{}); busy {
		return ErrExecutorHostExportBusy
	}
	defer s.exporting.Delete(userID)
	file, body, err := s.prepareDebugExport(ctx, jobID)
	if err != nil {
		return err
	}
	send(file, body)
	return nil
}

// prepareDebugExport 取得名額後讀取並編碼。稽核與讀取在同一交易，編碼成功才寫稽核，提交之後才交回內容：
// 寫不進去就沒有檔案。等候與處理各有時限，處理的從拿到名額起算。
func (s *ExecutorHostJobService) prepareDebugExport(ctx context.Context, jobID uint) (*ExecutorHostDebugExport, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("匯出偵錯資訊沒有開始: %w", err)
	}
	wait := time.NewTimer(s.exportWait)
	defer wait.Stop()
	select {
	case s.exports <- struct{}{}:
		defer func() { <-s.exports }()
	case <-wait.C:
		return nil, nil, ErrExecutorHostExportBusy
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("等候匯出偵錯資訊時中斷: %w", ctx.Err())
	}
	ctx, cancel := context.WithTimeout(ctx, s.exportTimeout)
	defer cancel()
	var file *ExecutorHostDebugExport
	var body []byte
	if err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		job, v, err := s.visibleJob(ctx, tx, jobID)
		if err != nil {
			return err
		}
		if job.Status == model.ExecutorHostJobRunning {
			return ErrExecutorHostJobNotEnded
		}
		if !collectsHostDebug(job.Action) {
			return &ExecutorHostDebugEmptyError{Reason: ExecutorHostDebugNone}
		}
		if file, err = s.readDebugExport(tx, v, job); err != nil {
			return err
		}
		if body, err = encodeDebugExport(file); err != nil {
			return err
		}
		return s.writeDebugExportAudit(ctx, tx, job, file.ExportedCount)
	}); err != nil {
		return nil, nil, err
	}
	return file, body, nil
}

func (s *ExecutorHostJobService) readDebugExport(tx *gorm.DB, v hostJobView, job *model.ExecutorHostJob) (*ExecutorHostDebugExport, error) {
	found, err := exportableDebug(tx, v, job.ID, true)
	if err != nil {
		return nil, err
	}
	var rows []model.ExecutorHostJobItem
	if err := v.items(tx).Select("id", "status", "reason_code", "step_results", "started_at", "ended_at").Where("job_id = ?", job.ID).
		Limit(ExecutorHostJobMaxAssets).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("查詢主機動作的項目失敗: %w", err)
	}
	items := make([]hostJobItem, len(rows))
	for i := range rows {
		items[i].ExecutorHostJobItem = rows[i]
		if json.Unmarshal([]byte(rows[i].StepResults), &items[i].steps) != nil {
			items[i].steps = nil
		}
	}
	sum := debugSummary(job, items, found)
	if sum.ExportableCount == 0 {
		return nil, &ExecutorHostDebugEmptyError{Reason: sum.UnavailableReason}
	}
	slices.SortFunc(items, compareHostItems)
	out := &ExecutorHostDebugExport{Format: ExecutorHostDebugExportFormat, PlatformVersion: hostVersion(s.version), ExportedAt: time.Now().UTC(),
		JobID: job.ID, Action: job.Action, ExportedCount: sum.ExportableCount, ExcerptCount: sum.ExcerptCount, ByReason: sum.ByReason, Items: make([]ExecutorHostDebugExportItem, 0, sum.ExportableCount)}
	for i := range items {
		it := &items[i]
		row, ok := found[it.ID]
		if !ok {
			continue
		}
		view := ExecutorHostDebugExportItem{ItemID: it.ID, Status: it.Status, ReasonCode: it.ReasonCode, StartedAt: it.StartedAt, EndedAt: it.EndedAt}
		if v := it.step(model.ExecutorHostStepConnect); v != nil {
			view.Cause = v.Cause
		}
		var info model.ExecutorHostDebugInfo
		if json.Unmarshal([]byte(row.DebugInfo), &info) == nil {
			view.DebugInfo = &info
		}
		out.Items = append(out.Items, view)
	}
	return out, nil
}

// encodeDebugExport 檔案內容。遮蔽的代號寫成 <host>，檔案要給人看，所以不跳脫角括號。
func encodeDebugExport(file *ExecutorHostDebugExport) ([]byte, error) {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(file); err != nil {
		return nil, fmt.Errorf("編碼偵錯資訊的匯出檔失敗: %w", err)
	}
	return body.Bytes(), nil
}

// hostJobDebugExportAudit 匯出的稽核內容，不含檔案裡的任何內容。
type hostJobDebugExportAudit struct {
	Resource      string `json:"resource"`
	Operation     string `json:"operation"`
	JobID         uint   `json:"job_id"`
	Action        string `json:"action"`
	ExportedCount int    `json:"exported_count"`
}

func (s *ExecutorHostJobService) writeDebugExportAudit(ctx context.Context, tx *gorm.DB, job *model.ExecutorHostJob, count int) error {
	details, err := json.Marshal(hostJobDebugExportAudit{Resource: string(model.ResourceExecutorHostJob), Operation: "executor_host_job_debug_export",
		JobID: job.ID, Action: job.Action, ExportedCount: count})
	if err != nil {
		return err
	}
	userID, username := model.UserFromContext(ctx)
	id := job.ID
	return port.WriteInTx(s.executors.accounts.auditTx, tx, port.AuditEvent{
		OccurredAt: time.Now(),
		Actor:      gatewayapi.Actor{UserID: userID, Username: username},
		Request:    gatewayapi.RequestMeta{ClientIP: clientIPFromContext(ctx)},
		Action:     string(model.ActionRead),
		Resource:   string(model.ResourceExecutorHostJob),
		ResourceID: &id,
		Status:     string(model.StatusSuccess),
		Details:    string(details),
	})
}
