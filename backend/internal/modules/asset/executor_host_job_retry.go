package asset

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

const whereJobIDAndStatus = "job_id = ? AND status = ?"

// 工作的取消與重試。
//
// 重試開一個新工作，走與送出相同的交易與全部判定。哪些步驟已完成看原項目記下的步驟結果，不看資產現在的佈署狀態：
// 先前已佈署的資產，這一次的重新佈署可能沒有套用。分組上「會重寫主機幾台」與實際執行用同一份判定（resume）。

// 可以重試的項目依處理方式分成的類別，次序即畫面的次序。
const (
	// ExecutorHostRetryReady 建議直接重試
	ExecutorHostRetryReady = "ready"
	// ExecutorHostRetryCredentialCheck 驗證被拒：再送一次會再記一次密碼錯誤，先確認帳號與密碼
	ExecutorHostRetryCredentialCheck = "credential_check"
	// ExecutorHostRetryHostCheck 主機上的規則檔沒有還原：先到主機上看過
	ExecutorHostRetryHostCheck = "host_check"
	// ExecutorHostRetryNotStarted 沒有開始就被取消
	ExecutorHostRetryNotStarted = "not_started"
)

var retryCategories = []string{ExecutorHostRetryReady, ExecutorHostRetryCredentialCheck, ExecutorHostRetryHostCheck, ExecutorHostRetryNotStarted}

// retryCategory 已結束的項目重試時屬於哪一類；成功與略過的不能重試，回空字串。
func retryCategory(i *hostJobItem) string {
	switch i.Status {
	case model.ExecutorHostItemCancelled:
		return ExecutorHostRetryNotStarted
	case model.ExecutorHostItemFailed, model.ExecutorHostItemInterrupted:
	default:
		return ""
	}
	switch {
	case slices.Contains(i.flags(), model.ExecutorHostFlagRuleRestoreFailed):
		return ExecutorHostRetryHostCheck
	case authFailure(&i.ExecutorHostJobItem):
		return ExecutorHostRetryCredentialCheck
	}
	return ExecutorHostRetryReady
}

// retrySource 將分組或送出時的掛載現況套在原項目的副本上。已清除的帳號不能沿用登錄或後續步驟。
// 仍有帳號時保留原識別，執行時核對，避免操作後來換上的帳號。
func (i *hostJobItem) retrySource(action string) (model.ExecutorHostJobItem, []model.ExecutorHostStepResult) {
	row := i.ExecutorHostJobItem
	if action == model.ExecutorHostActionAttach && i.now.exec == nil {
		row.ExecutorAccountID, row.ProvisionRef = nil, ""
		row.StepResults, row.InventoryScanID = "[]", nil
		return row, nil
	}
	return row, i.steps
}

// newRetryItem 重試時由原項目帶過去的內容。
func newRetryItem(it *model.ExecutorHostJobItem, steps []model.ExecutorHostStepResult) hostRetryItem {
	r := hostRetryItem{itemID: it.ID, executorRef: it.ProvisionRef, inventoryScanID: it.InventoryScanID, steps: steps}
	if it.SourceAccountOrigin == model.ExecutorHostAccountOriginSpecified && it.SourceAccountID != nil {
		r.loginAccountID = *it.SourceAccountID
	}
	if it.ExecutorAccountID != nil {
		r.executorAccountID = *it.ExecutorAccountID
	}
	return r
}

// resume 重試這一台時沿用哪些已完成的步驟；kept 為空就是從頭做起。now 是這台資產平台上現在的狀態。
//
// 沿用的條件是主機那一步已經做完，而且平台上還是同一個專用帳號、沒有改過名；移除另外要求之後沒有再動過主機。rewrite 表示主機
// 那一步做完了、仍要重寫：測試登入被拒，而原工作套用來源清單，清單沒有列到平台的位址正是被拒的原因之一，所以以當下的
// 清單重寫。此時只沿用平台登錄。
func (r hostRetryItem) resume(action, sourceMode string, assetID uint, now hostAssetState) (kept []model.ExecutorHostStepResult, rewrite bool) {
	var completed bool
	switch action {
	case model.ExecutorHostActionAttach:
		completed = r.resumed(action)
	case model.ExecutorHostActionRemove:
		completed = hostStepDone(r.steps, model.ExecutorHostStepHost)
	case model.ExecutorHostActionVerify:
		completed = hostStepDone(r.steps, model.ExecutorHostStepLoginCheck)
	default:
		completed = hostStepDone(r.steps, model.ExecutorHostStepRecord)
	}
	if !completed || now.exec == nil || now.exec.ID != r.executorAccountID {
		return nil, false
	}
	if action == model.ExecutorHostActionRemove {
		if !now.removed {
			return nil, false
		}
	} else if r.executorRef != executorRef(assetID, now.exec) {
		return nil, false
	}
	rewrite = sourceMode == model.ExecutorHostSourceApply && slices.ContainsFunc(r.steps, func(v model.ExecutorHostStepResult) bool {
		return v.Step == model.ExecutorHostStepLoginCheck && v.LoginCheck != nil && v.LoginCheck.Code == model.ExecCheckLoginFailed
	})
	for _, v := range r.steps {
		if v.Result == model.ExecutorHostStepResultOK && (!rewrite || v.Step == model.ExecutorHostStepRegister) {
			kept = append(kept, v)
		}
	}
	return kept, rewrite
}

// removedExecutor 主機上已移除的是哪一個：掛載識別，與當時確認過的佈署紀錄的摘要。
type removedExecutor struct {
	accountID uint
	ref       string
}

// is 平台上現在的這一個是不是主機上已移除的那一個。改過名或換過佈署紀錄的不是。
func (h removedExecutor) is(assetID uint, exec *model.AssetAccount, prov *model.ExecutorHostProvision) bool {
	return exec != nil && prov != nil && h.accountID == exec.ID && h.ref == provisionRef(assetID, exec, prov)
}

// removedOnHosts 主機上已完成移除、之後沒有再動過的專用帳號，以資產識別為鍵。except 是不算進去的項目。
//
// 看的是各台最近一次動到主機的項目。同一資產同時只有一個未結束的項目，項目識別的先後就是執行的先後；開始稽核與
// 關聯識別在撥號之前同一交易寫入，所以有關聯識別的才可能動過主機，中途斷掉的重新佈署也算在內。
func removedOnHosts(db *gorm.DB, assetIDs []uint, except uint) (map[uint]removedExecutor, error) {
	out := map[uint]removedExecutor{}
	if len(assetIDs) == 0 {
		return out, nil
	}
	latest := db.Model(&model.ExecutorHostJobItem{}).Select("MAX(id)").
		Where("asset_id IN ? AND id <> ? AND correlation_id <> ''", assetIDs, except).Group("asset_id")
	var rows []model.ExecutorHostJobItem
	if err := db.Select("executor_host_job_items.asset_id", "executor_host_job_items.executor_account_id", "executor_host_job_items.provision_ref", "executor_host_job_items.step_results").
		Joins("JOIN executor_host_jobs ON executor_host_jobs.id = executor_host_job_items.job_id").
		Where("executor_host_job_items.id IN (?) AND executor_host_jobs.action = ?", latest, model.ExecutorHostActionRemove).
		Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("查詢先前的主機動作失敗: %w", err)
	}
	for _, i := range rows {
		var steps []model.ExecutorHostStepResult
		if i.ExecutorAccountID != nil && json.Unmarshal([]byte(i.StepResults), &steps) == nil && hostStepDone(steps, model.ExecutorHostStepHost) {
			out[i.AssetID] = removedExecutor{accountID: *i.ExecutorAccountID, ref: i.ProvisionRef}
		}
	}
	return out, nil
}

// ExecutorHostRetryGroup 可以重試的一組：同一類別、同一原因碼。各動作的重試方式台數相加等於 Count。
type ExecutorHostRetryGroup struct {
	AttachCount               int    `json:"attach_count"`
	InventoryOnlyCount        int    `json:"inventory_only_count"`
	AlreadyAcceptedCount      int    `json:"already_accepted_count"`
	Category                  string `json:"category"`
	ReasonCode                string `json:"reason_code"`
	Count                     int    `json:"count"`
	DefaultSelected           bool   `json:"default_selected"`
	HostWriteCount            int    `json:"host_write_count"`
	LoginRejectedRewriteCount int    `json:"login_rejected_rewrite_count"`
	CheckOnlyCount            int    `json:"check_only_count"`
	ClearOnlyCount            int    `json:"clear_only_count"`
	NotReadyCount             int    `json:"not_ready_count"`
	// Remove 只在移除的工作有值：這一組在主機上要移除的對象，重試時要確認的就是它
	Remove *ExecutorHostRemoveSummary `json:"remove"`
}

func retryGroups(job *model.ExecutorHostJob, items []hostJobItem) []ExecutorHostRetryGroup {
	out, removals := []ExecutorHostRetryGroup{}, []hostRemoval{}
	for idx := range items {
		i := &items[idx]
		if i.retry == "" {
			continue
		}
		n := slices.IndexFunc(out, func(g ExecutorHostRetryGroup) bool { return g.Category == i.retry && g.ReasonCode == i.ReasonCode })
		if n < 0 {
			n, out = len(out), append(out, ExecutorHostRetryGroup{Category: i.retry, ReasonCode: i.ReasonCode, DefaultSelected: i.retry == ExecutorHostRetryReady})
			removals = append(removals, hostRemoval{})
		}
		g := &out[n]
		g.Count++
		if i.notReady() {
			g.NotReadyCount++
		}
		row, steps := i.retrySource(job.Action)
		retry := newRetryItem(&row, steps)
		kept, rewrite := retry.resume(job.Action, job.SourceMode, i.AssetID, i.now)
		if kept == nil && i.now.prov != nil {
			removals[n].add(i.AssetID, i.now.exec, i.now.prov)
		}
		switch {
		case job.Action == model.ExecutorHostActionAttach:
			switch {
			case !retry.resumed(job.Action):
				g.AttachCount++
			case hostStepDone(kept, model.ExecutorHostStepInventory):
				g.AlreadyAcceptedCount++
			case hostStepDone(kept, model.ExecutorHostStepLoginCheck):
				g.InventoryOnlyCount++
			default:
				g.CheckOnlyCount++
			}
		case job.Action == model.ExecutorHostActionVerify:
			g.CheckOnlyCount++
		case rewrite:
			g.HostWriteCount++
			g.LoginRejectedRewriteCount++
		case kept == nil:
			g.HostWriteCount++
		case job.Action == model.ExecutorHostActionRemove:
			g.ClearOnlyCount++
		default:
			g.CheckOnlyCount++
		}
	}
	if job.Action == model.ExecutorHostActionRemove {
		for n := range out {
			v := removals[n].summary()
			out[n].Remove = &v
		}
	}
	slices.SortStableFunc(out, func(a, b ExecutorHostRetryGroup) int {
		return cmp.Or(cmp.Compare(slices.Index(retryCategories, a.Category), slices.Index(retryCategories, b.Category)), cmp.Compare(b.Count, a.Count))
	})
	return out
}

// ExecutorHostRetryKey 要納入重試的一組。
type ExecutorHostRetryKey struct {
	Category   string `json:"category"`
	ReasonCode string `json:"reason_code"`
}

// ExecutorHostRetryRequest 重試的請求。Groups 沒帶時納入全部建議直接重試的組；帶了空清單是格式錯誤。
type ExecutorHostRetryRequest struct {
	Groups          *[]ExecutorHostRetryKey  `json:"groups"`
	ConfirmedTotal  *int                     `json:"confirmed_total"`
	ConfirmedRemove *ExecutorHostRemoveInput `json:"confirmed_remove"`
}

// ExecutorHostRetrySubmission 重試開出的新工作。
type ExecutorHostRetrySubmission struct {
	ExecutorHostSubmission
	RetryOfJobID uint `json:"retry_of_job_id"`
}

func (r *ExecutorHostRetryRequest) check() error {
	if r.ConfirmedTotal != nil && *r.ConfirmedTotal < 0 {
		return hostJobField("confirmed_total")
	}
	if r.Groups == nil {
		return nil
	}
	if len(*r.Groups) == 0 || slices.ContainsFunc(*r.Groups, func(k ExecutorHostRetryKey) bool { return !slices.Contains(retryCategories, k.Category) }) {
		return hostJobField("groups")
	}
	return nil
}

// ownedJob 可以取消與重試的工作：看不到的與不存在相同；看得到但不是發起者也不是全域持有者的，是權限不足。
func (s *ExecutorHostJobService) ownedJob(ctx context.Context, tx *gorm.DB, id uint) (*model.ExecutorHostJob, hostJobView, error) {
	job, v, err := s.visibleJob(ctx, tx, id)
	if err == nil && !v.owns(job) {
		err = capabilityDenied(ErrCredentialBindForbidden, CapExecutorManage)
	}
	return job, v, err
}

// Retry 把一個已結束的工作裡沒有成功的項目開成新工作。要重試的資產有不在範圍內、看不到或已刪除的，整個拒絕，只回台數。
func (s *ExecutorHostJobService) Retry(ctx context.Context, jobID uint, req *ExecutorHostRetryRequest) (*ExecutorHostRetrySubmission, error) {
	if err := req.check(); err != nil {
		return nil, err
	}
	// 項目的資產在送出時就定下、不會再變，所以可以在交易之前先算看不看得到。看不看得到這個工作仍在交易內判定，
	// 這裡讀到的內容不回應
	var ids []uint
	if err := s.db.Model(&model.ExecutorHostJobItem{}).Where("job_id = ?", jobID).Pluck("asset_id", &ids).Error; err != nil {
		return nil, fmt.Errorf("讀取工作的資產失敗: %w", err)
	}
	visible, err := s.visibleAssets(ctx, ids)
	if err != nil {
		return nil, err
	}
	out, err := s.submitWith(ctx, func(tx *gorm.DB) (*hostJobSpec, error) {
		spec, err := s.retryTx(ctx, tx, jobID, req)
		if err == nil {
			spec.visible = visible
		}
		return spec, err
	})
	if err != nil {
		return nil, err
	}
	return &ExecutorHostRetrySubmission{ExecutorHostSubmission: *out, RetryOfJobID: jobID}, nil
}

func (s *ExecutorHostJobService) retryTx(ctx context.Context, tx *gorm.DB, jobID uint, req *ExecutorHostRetryRequest) (*hostJobSpec, error) {
	job, v, err := s.ownedJob(ctx, tx, jobID)
	if err != nil {
		return nil, err
	}
	if job.Status == model.ExecutorHostJobRunning {
		return nil, ErrExecutorHostJobNotEnded
	}
	// 組以畫面上看得到的（範圍內的）項目算，選定之後取整個工作裡屬於這幾組的。這裡讀到的現況只用來選組，不用來核對確認的內容
	seen, err := readJobItems(tx, v, job)
	if err != nil {
		return nil, err
	}
	picked := []ExecutorHostRetryKey{}
	if req.Groups != nil {
		picked = *req.Groups
	}
	var found []ExecutorHostRetryKey
	for _, g := range retryGroups(job, seen) {
		found = append(found, ExecutorHostRetryKey{g.Category, g.ReasonCode})
		if req.Groups == nil && g.DefaultSelected {
			picked = append(picked, ExecutorHostRetryKey{g.Category, g.ReasonCode})
		}
	}
	if len(picked) == 0 {
		return nil, ErrExecutorHostRetryEmpty
	}
	if slices.ContainsFunc(picked, func(k ExecutorHostRetryKey) bool { return !slices.Contains(found, k) }) {
		return nil, hostJobField("groups")
	}
	all, err := readJobItems(tx, hostJobView{reach: ExecutorHostReach{All: true}}, job)
	if err != nil {
		return nil, err
	}
	var items []model.ExecutorHostJobItem
	for i := range all {
		if all[i].retry != "" && slices.Contains(picked, ExecutorHostRetryKey{all[i].retry, all[i].ReasonCode}) {
			row, _ := all[i].retrySource(job.Action)
			items = append(items, row)
		}
	}
	spec, err := retrySpec(job, items)
	if err != nil {
		return nil, err
	}
	if req.ConfirmedTotal != nil && !spec.usesSharedKey() {
		return nil, hostJobField("confirmed_total")
	}
	spec.confirmedTotal = req.ConfirmedTotal
	if req.ConfirmedRemove != nil {
		if spec.action != model.ExecutorHostActionRemove {
			return nil, hostJobField("confirmed_remove")
		}
		if spec.confirmedRemove, err = req.ConfirmedRemove.read(); err != nil {
			return nil, err
		}
	}
	return spec, nil
}

// retrySpec 由先前的工作與其中要重做的項目組出新工作：選項沿用，登入帳號只沿用操作者指定過的，已完成的步驟帶入。
func retrySpec(job *model.ExecutorHostJob, items []model.ExecutorHostJobItem) (*hostJobSpec, error) {
	s := &hostJobSpec{action: job.Action, keySource: job.KeySource, accountName: job.AccountName, adopt: job.Adopt,
		sourceMode: job.SourceMode, unknownMode: job.SourceUnknownMode, runInventory: job.WantsInventory(),
		retry: &hostJobRetry{jobID: job.ID, confirmedTotal: job.ConfirmedTotal, items: map[uint]hostRetryItem{}}}
	if job.SharedCredentialID != nil {
		s.sharedCredentialID = *job.SharedCredentialID
	}
	for i := range items {
		it := &items[i]
		var steps []model.ExecutorHostStepResult
		if err := json.Unmarshal([]byte(it.StepResults), &steps); err != nil {
			return nil, fmt.Errorf("讀取項目 %d 的步驟結果失敗: %w", it.ID, err)
		}
		s.assetIDs = append(s.assetIDs, it.AssetID)
		r := newRetryItem(it, steps)
		r.group = ExecutorHostRetryKey{retryCategory(&hostJobItem{ExecutorHostJobItem: *it, steps: steps}), it.ReasonCode}
		s.retry.items[it.AssetID] = r
	}
	return s, nil
}

// tokenMayCancel 以 API token 操作時，它當下的範圍（只計讀寫層級的角色）是否涵蓋這個工作排隊中的全部項目。取消與摘要的
// 「可以取消」共用這個判定；發起者與全域持有者的資格由呼叫端另外判定。由人操作的一律成立。
func (s *ExecutorHostJobService) tokenMayCancel(ctx context.Context, db *gorm.DB, job *model.ExecutorHostJob) (bool, error) {
	ref, byToken := model.APITokenRefFrom(ctx)
	if !byToken {
		return true, nil
	}
	bound, stopReason, err := recheckAPIToken(ctx, s.tokens, db, &ref.ID)
	if err != nil || stopReason != "" {
		return false, err
	}
	v, err := s.view(bound, db)
	if err != nil {
		return false, err
	}
	if v.reach.All {
		return true, nil
	}
	if !v.owns(job) {
		return false, nil
	}
	var outside int64
	if err := db.Model(&model.ExecutorHostJobItem{}).Where(whereJobIDAndStatus, job.ID, model.ExecutorHostItemQueued).
		Where("asset_id NOT IN (?)", v.reach.AssetIDs).Count(&outside).Error; err != nil {
		return false, fmt.Errorf("判定取消的範圍失敗: %w", err)
	}
	return outside == 0, nil
}

// ExecutorHostCancellation 取消的結果。CancelledCount 是這一次改為已取消的台數；執行中的會做完。
type ExecutorHostCancellation struct {
	ID             uint   `json:"id"`
	Status         string `json:"status"`
	CancelledCount int    `json:"cancelled_count"`
	RunningCount   int    `json:"running_count"`
}

// Cancel 把排隊中的項目改為已取消，執行中的照常做完。認領與這裡取同一把鎖，所以每一台不是已開始就是已取消。
func (s *ExecutorHostJobService) Cancel(ctx context.Context, jobID uint) (*ExecutorHostCancellation, error) {
	out := &ExecutorHostCancellation{ID: jobID}
	err := s.db.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		if err := s.executors.accounts.assets.lockTopologyTx(tx); err != nil {
			return err
		}
		job, _, err := s.ownedJob(ctx, tx, jobID)
		if err != nil {
			return err
		}
		// 範圍不足的 token 與看不到這個工作同樣回應，一個項目都不取消
		allowed, err := s.tokenMayCancel(ctx, tx, job)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrExecutorHostJobNotFound
		}
		userID, username := model.UserFromContext(ctx)
		now := time.Now()
		res := tx.Model(&model.ExecutorHostJobItem{}).Where(whereJobIDAndStatus, jobID, model.ExecutorHostItemQueued).
			Updates(map[string]any{"status": model.ExecutorHostItemCancelled, "reason_code": model.ExecutorHostCancelledByUser, "ended_at": now})
		if res.Error != nil {
			return fmt.Errorf("取消排隊中的項目失敗: %w", res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrExecutorHostNothingQueued
		}
		out.CancelledCount = int(res.RowsAffected)
		if err := tx.Model(&model.ExecutorHostJob{}).Where("id = ?", jobID).
			Updates(map[string]any{"cancelled_by": userID, "cancelled_at": now}).Error; err != nil {
			return fmt.Errorf("更新取消的工作失敗: %w", err)
		}
		return s.writeCancelAudit(ctx, tx, job, out.CancelledCount, userID, username)
	})
	if err != nil {
		return nil, err
	}
	// 取消已經提交；結束狀態沒有寫成時，工作者會再補上
	if err := s.settleJobs(jobID); err != nil {
		log.Printf("[ExecutorHostJob] job=%d settle after cancel: %v", jobID, err)
	}
	var job model.ExecutorHostJob
	var running int64
	if err := errors.Join(s.db.First(&job, jobID).Error, s.db.Model(&model.ExecutorHostJobItem{}).
		Where(whereJobIDAndStatus, jobID, model.ExecutorHostItemRunning).Count(&running).Error); err != nil {
		return nil, fmt.Errorf("讀取取消後的工作失敗: %w", err)
	}
	out.Status, out.RunningCount = job.Status, int(running)
	return out, nil
}

// hostJobCancelAudit 取消的稽核內容。AssetName 只在單台的工作有值。
type hostJobCancelAudit struct {
	Resource       string `json:"resource"`
	Operation      string `json:"operation"`
	JobID          uint   `json:"job_id"`
	Action         string `json:"action"`
	AssetName      string `json:"asset_name,omitempty"`
	CancelledCount int    `json:"cancelled_count"`
}

func (s *ExecutorHostJobService) writeCancelAudit(ctx context.Context, tx *gorm.DB, job *model.ExecutorHostJob, cancelled int, userID uint, username string) error {
	d := hostJobCancelAudit{Resource: string(model.ResourceExecutorHostJob), Operation: "executor_host_job_cancel", JobID: job.ID,
		Action: job.Action, CancelledCount: cancelled}
	if job.ItemCount == 1 {
		var names []string
		if err := tx.Unscoped().Model(&model.Asset{}).Where("id IN (?)", tx.Model(&model.ExecutorHostJobItem{}).Select("asset_id").
			Where("job_id = ?", job.ID)).Pluck("name", &names).Error; err != nil {
			return fmt.Errorf("查詢取消的資產名稱失敗: %w", err)
		}
		if len(names) == 1 {
			d.AssetName = names[0]
		}
	}
	details, err := json.Marshal(d)
	if err != nil {
		return err
	}
	id := job.ID
	return port.WriteInTx(s.executors.accounts.auditTx, tx, port.AuditEvent{
		OccurredAt: time.Now(),
		Actor:      gatewayapi.Actor{UserID: userID, Username: username},
		Request:    gatewayapi.RequestMeta{ClientIP: clientIPFromContext(ctx)},
		Action:     string(model.ActionUpdate),
		Resource:   string(model.ResourceExecutorHostJob),
		ResourceID: &id,
		Status:     string(model.StatusSuccess),
		Details:    string(details),
	})
}
