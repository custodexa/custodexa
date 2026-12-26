package asset

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

// 主機動作工作在背景寫的稽核：歸因，以及沒有連到主機就結束的項目與整個工作停下。

// hostJobToken 送出這個工作的 API token；由人送出時為零值。
func hostJobToken(job *model.ExecutorHostJob) model.APITokenRef {
	return model.APITokenRefOfColumns(job.APITokenID, job.APITokenName)
}

// hostJobAttribution 這個工作在背景寫稽核時綁在交易上的 context，只帶歸因標示。
func hostJobAttribution(job *model.ExecutorHostJob) context.Context {
	return model.WithAuditAttribution(context.Background(), hostJobToken(job))
}

// markHostItemDialing 第一次撥號之前記下項目已開始連線，之後不再改。itemID 為 0 表示不是工作發起的撥號。
// 不以項目仍在執行為條件：盤點在項目結束之後才撥號。
func markHostItemDialing(db *gorm.DB, itemID uint) error {
	if itemID == 0 {
		return nil
	}
	if err := db.Model(&model.ExecutorHostJobItem{}).Where("id = ? AND dial_started_at IS NULL", itemID).
		Update("dial_started_at", time.Now()).Error; err != nil {
		return fmt.Errorf("記錄項目開始連線失敗: %w", err)
	}
	return nil
}

// hostItemExecutor 項目處理的專用帳號與佈署紀錄的來源。專用帳號之後可能已被清除，照樣要能記下當時是哪一個；
// 還沒登錄過時是空的。
func hostItemExecutor(tx *gorm.DB, item *model.ExecutorHostJobItem) (*model.AssetAccount, string, error) {
	exec := &model.AssetAccount{}
	if item.ExecutorAccountID == nil {
		return exec, "", nil
	}
	if err := tx.Unscoped().Where("id = ?", *item.ExecutorAccountID).Limit(1).Find(exec).Error; err != nil {
		return nil, "", fmt.Errorf("查詢專用帳號失敗: %w", err)
	}
	prov, err := findHostProvision(tx, *item.ExecutorAccountID)
	if err != nil || prov == nil {
		return exec, "", err
	}
	return exec, prov.Origin, nil
}

// auditHostNotConnected 在改項目狀態的同一交易內呼叫。項目以失敗、略過或中斷結束，沒有寫過開始稽核，而且從未開始連線
// 時，寫一筆標明沒有連線的結束稽核；API token 的有效權限不再涵蓋這一台而取消的也寫，狀態記為拒絕。其他情形不寫：
// 整個工作停下另有一筆，由人取消的有取消的那一筆。
//
// 兩個條件都以交易內的資料列為準：只做測試登入與盤點的項目會連到主機而沒有開始稽核，由那次連線自己的稽核記載。
func auditHostNotConnected(sink port.TxSink, tx *gorm.DB, itemID uint) error {
	var item model.ExecutorHostJobItem
	if err := tx.First(&item, itemID).Error; err != nil {
		return fmt.Errorf("讀取結束的項目失敗: %w", err)
	}
	outcome := model.StatusFailure
	switch {
	case item.Status == model.ExecutorHostItemCancelled && item.ReasonCode == model.ExecutorHostTokenScopeLost:
		outcome = model.StatusDenied
	case item.Status == model.ExecutorHostItemFailed, item.Status == model.ExecutorHostItemSkipped, item.Status == model.ExecutorHostItemInterrupted:
	default:
		return nil
	}
	if item.CorrelationID != "" || item.DialStartedAt != nil {
		return nil
	}
	var job model.ExecutorHostJob
	if err := tx.First(&job, item.JobID).Error; err != nil {
		return fmt.Errorf("查詢主機動作的工作失敗: %w", err)
	}
	exec, origin, err := hostItemExecutor(tx, &item)
	if err != nil {
		return err
	}
	if exec.ID == 0 && (job.Action == model.ExecutorHostActionProvision || job.Action == model.ExecutorHostActionAttach) {
		// 還沒登錄：記工作要用的帳號名與共用憑證
		exec.Username = job.AccountName
		if job.SharedCredentialID != nil {
			exec.CredentialID = *job.SharedCredentialID
		}
	}
	a, err := hostActionAudit(tx, &job, &item, exec, origin, exec.ID == 0)
	if err != nil {
		return err
	}
	a.Operation, a.Status = model.AccountOpExecutorHostDone, outcome
	a.HostAction.Step, a.HostAction.ReasonCode = item.FailedStep, item.ReasonCode
	a.HostAction.NotConnected, a.HostAction.ItemStatus = true, item.Status
	// 沒有寫入主機，不記這一台原本要寫的來源清單
	a.HostAction.SourceRestricted, a.HostAction.SourceCount = nil, 0
	return writeAssetAccountAudit(sink, tx.WithContext(hostJobAttribution(&job)), *a, job.InitiatedBy, job.InitiatedByName)
}

// hostJobStopAudit 工作自己停下其餘項目的稽核內容。RunningCount 是停下當時仍在執行的台數，這幾台會做完。
type hostJobStopAudit struct {
	Resource       string `json:"resource"`
	Operation      string `json:"operation"`
	JobID          uint   `json:"job_id"`
	Action         string `json:"action"`
	ReasonCode     string `json:"reason_code"`
	CancelledCount int    `json:"cancelled_count"`
	RunningCount   int    `json:"running_count"`
}

func (s *ExecutorHostJobService) writeStopAudit(tx *gorm.DB, jobID uint, reason string, cancelled int) error {
	var job model.ExecutorHostJob
	if err := tx.First(&job, jobID).Error; err != nil {
		return fmt.Errorf("查詢主機動作的工作失敗: %w", err)
	}
	var running int64
	if err := tx.Model(&model.ExecutorHostJobItem{}).Where("job_id = ? AND status = ?", jobID, model.ExecutorHostItemRunning).
		Count(&running).Error; err != nil {
		return fmt.Errorf("查詢執行中的台數失敗: %w", err)
	}
	details, err := json.Marshal(hostJobStopAudit{Resource: string(model.ResourceExecutorHostJob), Operation: "executor_host_job_stop",
		JobID: job.ID, Action: job.Action, ReasonCode: reason, CancelledCount: cancelled, RunningCount: int(running)})
	if err != nil {
		return err
	}
	return port.WriteInTx(s.executors.accounts.auditTx, tx.WithContext(hostJobAttribution(&job)), port.AuditEvent{
		OccurredAt: time.Now(),
		Actor:      gatewayapi.Actor{UserID: job.InitiatedBy, Username: job.InitiatedByName},
		Action:     string(model.ActionUpdate),
		Resource:   string(model.ResourceExecutorHostJob),
		ResourceID: &job.ID,
		Status:     string(model.StatusSuccess),
		Details:    string(details),
	})
}
