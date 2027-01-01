package asset

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 重啟之後的收束：上次停在執行中的項目改為中斷，已寫開始稽核而沒有結束的補上結束。排隊中的不動，由工作者接著做。

// RecoverInterrupted 早於工作者的第一次認領執行（見 Start）。回傳收為中斷的項目數。重複執行不會多寫。
func (s *ExecutorHostJobService) RecoverInterrupted() (int, error) {
	var ids []uint
	if err := s.db.Model(&model.ExecutorHostJobItem{}).Where("status = ?", model.ExecutorHostItemRunning).
		Order("id").Pluck("id", &ids).Error; err != nil {
		return 0, fmt.Errorf("查詢執行中的主機動作失敗: %w", err)
	}
	for n, id := range ids {
		if err := s.interruptItem(id); err != nil {
			return n, err
		}
	}
	return len(ids), s.settleJobs(0)
}

// interruptItem 把執行中的項目收為中斷。失敗已定案、停在偵錯查詢途中的除外，見 closeSettled。
// 項目的狀態與補記的結束稽核在同一個交易，而且只有從執行中改過來的那一次才寫，
// 所以連續重啟幾次都只有一筆結束。主機上的動作可能做完也可能沒有，結束稽核記結果不確定，不記失敗。
func (s *ExecutorHostJobService) interruptItem(itemID uint) error {
	var item model.ExecutorHostJobItem
	if err := s.db.Where("id = ? AND status = ?", itemID, model.ExecutorHostItemRunning).Limit(1).Find(&item).Error; err != nil {
		return fmt.Errorf("查詢執行中的主機動作失敗: %w", err)
	}
	if item.ID == 0 {
		return nil
	}
	var job model.ExecutorHostJob
	if err := s.db.First(&job, item.JobID).Error; err != nil {
		return fmt.Errorf("查詢主機動作的工作失敗: %w", err)
	}
	var steps []model.ExecutorHostStepResult
	readable := json.Unmarshal([]byte(item.StepResults), &steps) == nil
	if readable && item.CorrelationID != "" && settledStep(steps) != nil {
		return s.closeSettled(&job, &item, steps)
	}
	ended := false
	err := s.db.WithContext(hostJobAttribution(&job)).Transaction(func(tx *gorm.DB) error {
		fields := map[string]any{"status": model.ExecutorHostItemInterrupted, "reason_code": model.ExecutorHostInterrupted,
			"failed_step": item.CurrentStep, "current_step": "", "ended_at": time.Now()}
		// 盤點受理之後、整台收尾之前停下的：那一步已完成，保留它的成功，重試才不會再發起一次
		accepted := item.CurrentStep == model.ExecutorHostStepInventory && item.InventoryScanID != nil && hostStepDone(steps, item.CurrentStep)
		if readable && item.CurrentStep != "" && !accepted {
			r := hostItemRun{steps: steps}
			r.note(model.ExecutorHostStepResult{Step: item.CurrentStep, Result: model.ExecutorHostStepResultFailed, Reason: model.ExecutorHostInterrupted})
			raw, err := json.Marshal(r.steps)
			if err != nil {
				return err
			}
			fields["step_results"] = string(raw)
		}
		res := tx.Model(&model.ExecutorHostJobItem{}).Where("id = ? AND status = ?", item.ID, model.ExecutorHostItemRunning).Updates(fields)
		if res.Error != nil {
			return fmt.Errorf("收束中斷的主機動作失敗: %w", res.Error)
		}
		if res.RowsAffected == 0 {
			return nil
		}
		if item.CorrelationID == "" {
			return auditHostNotConnected(s.executors.accounts.auditTx, tx, item.ID)
		}
		// 開始稽核與關聯識別同一交易寫入；佈署紀錄更新完成（record）時已寫過結束
		if hostStepDone(steps, model.ExecutorHostStepRecord) {
			return nil
		}
		ended = true
		return s.writeInterruptedAudit(tx, &job, &item)
	})
	if err == nil && ended {
		// 提交之後才記：回滾時結束稽核並沒有寫入
		log.Printf("[ExecutorHostJob] item=%d interrupted, end audit written", item.ID)
	}
	return err
}

// writeInterruptedAudit 補一筆結束稽核，內容與開始那一筆相同。
func (s *ExecutorHostJobService) writeInterruptedAudit(tx *gorm.DB, job *model.ExecutorHostJob, item *model.ExecutorHostJobItem) error {
	exec, origin, err := hostItemExecutor(tx, item)
	if err != nil {
		return err
	}
	registered := item.ClaimedAt != nil && !exec.CreatedAt.Before(*item.ClaimedAt)
	a, err := hostActionAudit(tx, job, item, exec, origin, registered)
	if err != nil {
		return err
	}
	a.Operation, a.Status, a.CorrelationID = model.AccountOpExecutorHostDone, model.StatusUnknown, item.CorrelationID
	a.HostAction.Step, a.HostAction.ReasonCode = item.CurrentStep, model.ExecutorHostInterrupted
	return writeAssetAccountAudit(s.executors.accounts.auditTx, tx, *a, job.InitiatedBy, job.InitiatedByName)
}
