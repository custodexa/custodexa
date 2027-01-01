package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
)

// 取得 root 失敗時，項目這一側的偵錯資訊：查詢之前先定案、占用名額，以及服務在查詢途中停止之後的收尾。

// hostJobProbeLimit 一個工作至多查這麼多台。同一批通常是同一個原因，多查只會在主機上多留紀錄。
const hostJobProbeLimit = 20

// errHostProbesUsedUp 這個工作的查詢名額已用完。
var errHostProbesUsedUp = errors.New("這個工作的偵錯查詢已達上限")

// hostProbeEnabled 安全政策允不允許偵錯查詢。讀不到或存的值不合法時回錯，呼叫端不查：不能確定管理者沒有關閉。
func hostProbeEnabled(ctx context.Context, r hostPolicyReader) (bool, error) {
	if r == nil {
		return false, errors.New("沒有安全政策服務")
	}
	v, err := r.GetStored(ctx, policy.PolicyExecutorFailureProbe)
	return v == "true", err
}

// allowDebug 讓這一次連線在取得 root 失敗時產生偵錯資訊。要查的時候才讀設定，已經在查的會查完。
func (r *hostItemRun) allowDebug(q *hostRequest) {
	q.names = hostNames{accounts: []string{r.exec.Username}, hosts: []string{r.asset.Name, r.asset.Host}}
	q.settle = func(res hostRunResult) (bool, string) {
		ctx, cancel := context.WithTimeout(r.ctx, r.s.stepWait)
		defer cancel()
		enabled, err := hostProbeEnabled(ctx, r.s.policies)
		if err != nil {
			// 不記為管理者關閉；沒有查也沒有結果，記為沒有做完
			log.Printf("[ExecutorHostItem] item=%d debug query not started, setting unreadable: %v", r.item.ID, err)
			return false, ""
		}
		if !enabled {
			return false, model.ExecutorHostProbeSkipDisabled
		}
		if end, ok := r.ctx.Deadline(); ok && time.Until(end) < hostProbeMinLeft {
			return false, model.ExecutorHostProbeSkipNoTime
		}
		switch err := r.settleHost(ctx, res); {
		case err == nil:
			return true, ""
		case errors.Is(err, errHostProbesUsedUp):
			return false, model.ExecutorHostProbeSkipJobLimit
		default:
			log.Printf("[ExecutorHostItem] item=%d debug query not started: %v", r.item.ID, err)
			return false, ""
		}
	}
}

// settleHost 查詢之前保存已定案的失敗：原因、停下的步驟、退回的依據，並占用一個名額。服務在查詢途中停止時，
// 重新啟動後據此收尾（見 closeSettled），不會變成結果不確定。
func (r *hostItemRun) settleHost(ctx context.Context, res hostRunResult) error {
	connect := hostConnectFailed(res)
	connect.Settled = &model.ExecutorHostSettled{Registered: r.registered, NewRecord: r.newRecord, MarkedUncertain: r.markedUncertain,
		Username: r.exec.Username, Origin: r.prov.Origin}
	return r.tentative(connect, func() error {
		err := r.s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := takeHostProbe(tx, r.job.ID); err != nil {
				return err
			}
			return r.update(tx, map[string]any{"debug_info": r.debugText(res.Debug)})
		})
		if err == nil {
			r.settled = &res
		}
		return err
	})
}

// takeHostProbe 鎖住工作那一列再數已占用的名額，同時失敗的幾台才不會一起超過。名額由同一交易寫入的偵錯資訊占用：
// 查過的是「完成」，正在查或沒有查完的是「沒有做完」。
func takeHostProbe(tx *gorm.DB, jobID uint) error {
	q := tx.Model(&model.ExecutorHostJob{})
	if tx.Dialector.Name() == "postgres" {
		q = q.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	var locked []uint
	if err := q.Where("id = ?", jobID).Pluck("id", &locked).Error; err != nil {
		return fmt.Errorf("鎖定主機動作的工作失敗: %w", err)
	}
	var used int64
	if err := tx.Model(&model.ExecutorHostJobItem{}).Where("job_id = ? AND (debug_info LIKE ? OR debug_info LIKE ?)", jobID,
		`%"probe":"`+model.ExecutorHostProbeDone+`"%`, `%"probe":"`+model.ExecutorHostProbeIncomplete+`"%`).Count(&used).Error; err != nil {
		return fmt.Errorf("計算偵錯查詢的台數失敗: %w", err)
	}
	if used >= hostJobProbeLimit {
		return errHostProbesUsedUp
	}
	return nil
}

// debugText 存入資料庫的文字。動作與平台版本由這裡補上；超過上限時捨棄片段。
func (r *hostItemRun) debugText(d *model.ExecutorHostDebugInfo) string {
	v := *d
	v.Action, v.PlatformVersion = r.job.Action, hostVersion(r.s.version)
	raw, err := json.Marshal(v)
	if err == nil && len(raw) > model.ExecutorHostDebugMax {
		v.SudoMessageExcerpt = ""
		raw, err = json.Marshal(v)
	}
	if err != nil {
		return ""
	}
	return string(raw)
}

// hostConnectFailed 沒有取得 root 時「連線」一步的結果。
func hostConnectFailed(res hostRunResult) model.ExecutorHostStepResult {
	return model.ExecutorHostStepResult{Step: model.ExecutorHostStepConnect, Result: model.ExecutorHostStepResultFailed, Reason: res.Reason,
		Secret: res.Secret, Cause: res.Cause, HasDebugInfo: res.Debug != nil}
}

// settledStep 已定案而還沒收尾的那一步；沒有為 nil。
func settledStep(steps []model.ExecutorHostStepResult) *model.ExecutorHostStepResult {
	for i := range steps {
		if steps[i].Settled != nil {
			return &steps[i]
		}
	}
	return nil
}

// closeSettled 服務在偵錯查詢途中停止的項目：失敗早已定案，照原因收尾，並做與沒有查詢時相同的退回。
// 已存的偵錯資訊維持「沒有做完」。重複執行時，已收尾的不再動。
func (s *ExecutorHostJobService) closeSettled(job *model.ExecutorHostJob, item *model.ExecutorHostJobItem, steps []model.ExecutorHostStepResult) error {
	step := settledStep(steps)
	exec, _, err := hostItemExecutor(s.db, item)
	if err != nil {
		return err
	}
	// 用開始時的帳號名：撤回時據此認出查詢期間改過名的，不撤回；稽核也與開始那一筆相同
	exec.Username = step.Settled.Username
	prov, err := findHostProvision(s.db, exec.ID)
	if err != nil {
		return err
	}
	r := &hostItemRun{s: &ExecutorHostItemService{db: s.db, executors: s.executors}, ctx: context.Background(), initiator: hostJobAttribution(job),
		actor: InventoryActor{UserID: job.InitiatedBy, Username: job.InitiatedByName, APIToken: hostJobToken(job), HostJobID: job.ID, HostItemID: item.ID},
		job:   *job, item: *item, steps: steps, exec: exec, prov: prov,
		registered: step.Settled.Registered, newRecord: step.Settled.NewRecord, markedUncertain: step.Settled.MarkedUncertain}
	r.asset.ID = item.AssetID
	if r.open, err = hostActionAudit(s.db, job, item, exec, step.Settled.Origin, r.registered || r.newRecord); err != nil {
		return err
	}
	r.open.CorrelationID = item.CorrelationID
	err = r.closeHost(hostRunResult{Reason: step.Reason, Cause: step.Cause, Secret: step.Secret,
		Debug: &model.ExecutorHostDebugInfo{Probe: model.ExecutorHostProbeIncomplete}, stored: true})
	if errors.Is(err, ErrExecutorHostItemNotRunning) {
		return nil
	}
	if err == nil {
		log.Printf("[ExecutorHostJob] item=%d closed after restart reason=%s probe=%s", item.ID, step.Reason, model.ExecutorHostProbeIncomplete)
	}
	return err
}
