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

// interruptItem 把執行中的項目收為中斷。項目的狀態與補記的結束稽核在同一個交易，而且只有從執行中改過來的那一次才寫，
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
	initiator := backgroundInitiatorContext(job.InitiatedBy, job.InitiatedByName)
	return s.db.WithContext(model.AuditAttributionContext(initiator)).Transaction(func(tx *gorm.DB) error {
		var steps []model.ExecutorHostStepResult
		fields := map[string]any{"status": model.ExecutorHostItemInterrupted, "reason_code": model.ExecutorHostInterrupted,
			"failed_step": item.CurrentStep, "current_step": "", "ended_at": time.Now()}
		readable := json.Unmarshal([]byte(item.StepResults), &steps) == nil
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
		// 開始稽核與關聯識別同一交易寫入；佈署紀錄更新完成（record）時已寫過結束
		if res.RowsAffected == 0 || item.CorrelationID == "" || hostStepDone(steps, model.ExecutorHostStepRecord) {
			return nil
		}
		return s.writeInterruptedAudit(tx, &job, &item)
	})
}

// writeInterruptedAudit 補一筆結束稽核，內容與開始那一筆相同。
func (s *ExecutorHostJobService) writeInterruptedAudit(tx *gorm.DB, job *model.ExecutorHostJob, item *model.ExecutorHostJobItem) error {
	exec := &model.AssetAccount{}
	origin := ""
	if item.ExecutorAccountID != nil {
		// 專用帳號可能在這之後被清除，照樣要能記下當時是哪一個
		if err := tx.Unscoped().Where("id = ?", *item.ExecutorAccountID).Limit(1).Find(exec).Error; err != nil {
			return fmt.Errorf("查詢專用帳號失敗: %w", err)
		}
		prov, err := findHostProvision(tx, *item.ExecutorAccountID)
		if err != nil {
			return err
		}
		if prov != nil {
			origin = prov.Origin
		}
	}
	registered := item.ClaimedAt != nil && !exec.CreatedAt.Before(*item.ClaimedAt)
	a, err := hostActionAudit(tx, job, item, exec, origin, registered)
	if err != nil {
		return err
	}
	a.Operation, a.Status, a.CorrelationID = model.AccountOpExecutorHostDone, model.StatusUnknown, item.CorrelationID
	a.HostAction.Step, a.HostAction.ReasonCode = item.CurrentStep, model.ExecutorHostInterrupted
	log.Printf("[ExecutorHostJob] item=%d interrupted, end audit written", item.ID)
	return writeAssetAccountAudit(s.executors.accounts.auditTx, tx, *a, job.InitiatedBy, job.InitiatedByName)
}
