package asset

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz/disclosure"
)

// 工作的讀取：清單、摘要與逐台項目。
//
// 可見的工作是自己發起的、全域持有者的全部，以及至少有一個項目在範圍內的；其餘與不存在同樣回應。
// 範圍外的項目不列出，只回台數，其他數字都只算範圍內的。

var (
	// ErrExecutorHostJobNotFound 工作不存在，或主體看不到
	ErrExecutorHostJobNotFound = errors.New("主機動作的工作不存在")
	// ErrExecutorHostNothingQueued 已經沒有排隊中的項目可以取消
	ErrExecutorHostNothingQueued = errors.New("這個工作沒有排隊中的項目")
	// ErrExecutorHostJobNotEnded 工作還沒結束，不能重試
	ErrExecutorHostJobNotEnded = errors.New("這個工作還沒結束")
	// ErrExecutorHostRetryEmpty 沒有指定要哪幾組，而且沒有建議直接重試的項目
	ErrExecutorHostRetryEmpty = errors.New("這個工作沒有可以直接重試的項目")
	// ErrExecutorHostJobFilter 項目篩選的狀態或重試類別不在值域內
	ErrExecutorHostJobFilter = errors.New("項目篩選的條件不正確")
)

// ExecutorHostReach 主體的專用帳號管理涵蓋哪些資產。
type ExecutorHostReach struct {
	// All 涵蓋全系統，包含已刪除的資產
	All bool
	// AssetIDs 範圍內資產識別的子查詢；All 為真時為 nil
	AssetIDs *gorm.DB
}

// hostJobView 讀取者看得到什麼。
type hostJobView struct {
	userID uint
	reach  ExecutorHostReach
}

func (s *ExecutorHostJobService) view(ctx context.Context, db *gorm.DB) (hostJobView, error) {
	if s.scope == nil {
		return hostJobView{}, ErrExecutorScopePortMissing
	}
	userID, _ := model.UserFromContext(ctx)
	if userID == 0 {
		return hostJobView{}, capabilityDenied(ErrCredentialBindForbidden, CapExecutorManage)
	}
	reach, err := s.scope.ManagementReach(ctx, db)
	if err != nil {
		return hostJobView{}, err
	}
	if !reach.All && reach.AssetIDs == nil {
		return hostJobView{}, ErrExecutorScopePortMissing
	}
	return hostJobView{userID: userID, reach: reach}, nil
}

// owns 取消、重試與看到確認總台數的資格：發起者或全域持有者。
func (v hostJobView) owns(job *model.ExecutorHostJob) bool {
	return v.reach.All || job.InitiatedBy == v.userID
}

// jobs 看得到的工作。
func (v hostJobView) jobs(db *gorm.DB) *gorm.DB {
	q := db.Model(&model.ExecutorHostJob{})
	if v.reach.All {
		return q
	}
	return q.Where("executor_host_jobs.initiated_by = ? OR EXISTS (?)", v.userID, v.items(db).Select("1").
		Where("executor_host_job_items.job_id = executor_host_jobs.id"))
}

// items 範圍內的項目。
func (v hostJobView) items(db *gorm.DB) *gorm.DB {
	q := db.Model(&model.ExecutorHostJobItem{})
	if v.reach.All {
		return q
	}
	return q.Where("executor_host_job_items.asset_id IN (?)", v.reach.AssetIDs)
}

// visibleJob 讀取者看得到的那個工作。
func (s *ExecutorHostJobService) visibleJob(ctx context.Context, db *gorm.DB, id uint) (*model.ExecutorHostJob, hostJobView, error) {
	v, err := s.view(ctx, db)
	if err != nil {
		return nil, v, err
	}
	var rows []model.ExecutorHostJob
	if err := v.jobs(db).Where("executor_host_jobs.id = ?", id).Limit(1).Find(&rows).Error; err != nil {
		return nil, v, fmt.Errorf("查詢主機動作的工作失敗: %w", err)
	}
	if len(rows) == 0 {
		return nil, v, ErrExecutorHostJobNotFound
	}
	return &rows[0], v, nil
}

// APITokenLabel 發起某件事的 API token：識別與當時的名稱。由人發起的為 nil。
type APITokenLabel struct {
	ID   uint   `json:"id"`
	Name string `json:"name"`
}

func apiTokenLabel(id *uint, name *string) *APITokenLabel {
	if id == nil {
		return nil
	}
	out := &APITokenLabel{ID: *id}
	if name != nil {
		out.Name = *name
	}
	return out
}

// ExecutorHostJobRow 清單的一列。
type ExecutorHostJobRow struct {
	RunLoginCheck *bool `json:"run_login_check"`
	// 範圍外的台數，不指出是哪幾台
	disclosure.AssetCountField
	ID           uint                   `json:"id"`
	Action       string                 `json:"action"`
	Status       string                 `json:"status"`
	StopReason   string                 `json:"stop_reason"`
	ItemCount    int                    `json:"item_count"`
	Counts       ExecutorHostItemCounts `json:"counts"`
	SingleAsset  *ExecutorHostAssetRef  `json:"single_asset"`
	RetryOfJobID *uint                  `json:"retry_of_job_id"`
	// RetryOfAPIToken 原工作由 API token 送出時的那一把；看不到原工作的人也讀得到，用來說明這次重試沿用誰的設定
	RetryOfAPIToken *APITokenLabel `json:"retry_of_api_token"`
	InitiatedBy     uint           `json:"initiated_by"`
	InitiatedByName string         `json:"initiated_by_name"`
	APIToken        *APITokenLabel `json:"api_token"`
	CreatedAt       time.Time      `json:"created_at"`
	EndedAt         *time.Time     `json:"ended_at"`
}

func outOfScopeAssets(n int) disclosure.AssetCountField {
	return disclosure.AssetCountField{OutOfScopeAssetCount: disclosure.AssetCountValue{Value: disclosure.Count(disclosure.OutOfScopeAssetCount, n)}}
}

func (c *ExecutorHostItemCounts) add(status string, n int) {
	switch status {
	case model.ExecutorHostItemQueued:
		c.Queued += n
	case model.ExecutorHostItemRunning:
		c.Running += n
	case model.ExecutorHostItemSucceeded:
		c.Succeeded += n
	case model.ExecutorHostItemFailed:
		c.Failed += n
	case model.ExecutorHostItemSkipped:
		c.Skipped += n
	case model.ExecutorHostItemCancelled:
		c.Cancelled += n
	case model.ExecutorHostItemInterrupted:
		c.Interrupted += n
	}
}

// List 看得到的工作，編號新到舊。
func (s *ExecutorHostJobService) List(ctx context.Context, page, pageSize int) ([]ExecutorHostJobRow, int64, error) {
	v, err := s.view(ctx, s.db)
	if err != nil {
		return nil, 0, err
	}
	var total int64
	if err := v.jobs(s.db).Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("計算主機動作的工作失敗: %w", err)
	}
	var jobs []model.ExecutorHostJob
	if err := v.jobs(s.db).Order("executor_host_jobs.id DESC").Limit(pageSize).Offset((page - 1) * pageSize).Find(&jobs).Error; err != nil {
		return nil, 0, fmt.Errorf("查詢主機動作的工作失敗: %w", err)
	}
	rows, err := s.jobRows(v, jobs)
	return rows, total, err
}

func (s *ExecutorHostJobService) jobRows(v hostJobView, jobs []model.ExecutorHostJob) ([]ExecutorHostJobRow, error) {
	out := make([]ExecutorHostJobRow, len(jobs))
	if len(jobs) == 0 {
		return out, nil
	}
	ids, singles, origins := make([]uint, len(jobs)), []uint{}, []uint{}
	for i := range jobs {
		ids[i] = jobs[i].ID
		if jobs[i].ItemCount == 1 {
			singles = append(singles, jobs[i].ID)
		}
		if jobs[i].RetryOfJobID != nil {
			origins = append(origins, *jobs[i].RetryOfJobID)
		}
	}
	var counted []struct {
		JobID  uint
		Status string
		N      int
	}
	if err := v.items(s.db).Where("job_id IN ?", ids).Select("job_id, status, COUNT(*) AS n").Group("job_id, status").Scan(&counted).Error; err != nil {
		return nil, fmt.Errorf("計算主機動作的項目失敗: %w", err)
	}
	counts, inScope := map[uint]*ExecutorHostItemCounts{}, map[uint]int{}
	for _, c := range counted {
		if counts[c.JobID] == nil {
			counts[c.JobID] = &ExecutorHostItemCounts{}
		}
		counts[c.JobID].add(c.Status, c.N)
		inScope[c.JobID] += c.N
	}
	var stops []struct {
		JobID      uint
		ReasonCode string
	}
	if err := s.db.Model(&model.ExecutorHostJobItem{}).Where("job_id IN ? AND reason_code IN ?", ids, hostJobStopReasons()).
		Distinct("job_id", "reason_code").Order("job_id, reason_code").Scan(&stops).Error; err != nil {
		return nil, fmt.Errorf("查詢自動停下的工作失敗: %w", err)
	}
	stopped := map[uint]string{}
	for _, r := range stops {
		stopped[r.JobID] = r.ReasonCode
	}
	var visible []uint
	originTokens := map[uint]*APITokenLabel{}
	if len(origins) > 0 {
		var rows []model.ExecutorHostJob
		if err := s.db.Select("id", "api_token_id", "api_token_name").Where("id IN ? AND api_token_id IS NOT NULL", origins).Find(&rows).Error; err != nil {
			return nil, fmt.Errorf("查詢原工作的 API token 失敗: %w", err)
		}
		for _, r := range rows {
			originTokens[r.ID] = apiTokenLabel(r.APITokenID, r.APITokenName)
		}
		if err := v.jobs(s.db).Where("executor_host_jobs.id IN ?", origins).Pluck("executor_host_jobs.id", &visible).Error; err != nil {
			return nil, fmt.Errorf("查詢原工作失敗: %w", err)
		}
	}
	single, err := s.singleAssets(v, singles)
	if err != nil {
		return nil, err
	}
	for i := range jobs {
		j := &jobs[i]
		out[i] = ExecutorHostJobRow{ID: j.ID, RunLoginCheck: j.RunLoginCheck, Action: j.Action, Status: j.Status, ItemCount: inScope[j.ID], AssetCountField: outOfScopeAssets(j.ItemCount - inScope[j.ID]),
			SingleAsset: single[j.ID], InitiatedBy: j.InitiatedBy, InitiatedByName: j.InitiatedByName, CreatedAt: j.CreatedAt, EndedAt: j.EndedAt,
			APIToken: apiTokenLabel(j.APITokenID, j.APITokenName), StopReason: stopped[j.ID]}
		if c := counts[j.ID]; c != nil {
			out[i].Counts = *c
		}
		if j.RetryOfJobID != nil {
			out[i].RetryOfAPIToken = originTokens[*j.RetryOfJobID]
			if slices.Contains(visible, *j.RetryOfJobID) {
				out[i].RetryOfJobID = j.RetryOfJobID
			}
		}
	}
	return out, nil
}

// hostJobStopReasons 讓整個工作停下、其餘排隊中的一次取消的原因。
func hostJobStopReasons() []string {
	return append([]string{model.ExecutorHostConsecutiveAuthFailures}, model.ExecutorHostTokenStopReasons()...)
}

// singleAssets 只有一台的工作各是哪一台，以工作識別為鍵；範圍外的不在裡面。
func (s *ExecutorHostJobService) singleAssets(v hostJobView, jobIDs []uint) (map[uint]*ExecutorHostAssetRef, error) {
	out := map[uint]*ExecutorHostAssetRef{}
	if len(jobIDs) == 0 {
		return out, nil
	}
	var items []model.ExecutorHostJobItem
	if err := v.items(s.db).Select("job_id", "asset_id").Where("job_id IN ?", jobIDs).Find(&items).Error; err != nil {
		return nil, fmt.Errorf("查詢單台工作的資產失敗: %w", err)
	}
	refs, err := assetRefs(s.db, itemAssets(items))
	if err != nil {
		return nil, err
	}
	for _, i := range items {
		ref := refs[i.AssetID]
		out[i.JobID] = &ref
	}
	return out, nil
}

func itemAssets(items []model.ExecutorHostJobItem) []uint {
	ids := make([]uint, len(items))
	for i := range items {
		ids[i] = items[i].AssetID
	}
	return DedupeBatchIDs(ids)
}

// assetRefs 資產的名稱與位址，包含已刪除的。
func assetRefs(db *gorm.DB, ids []uint) (map[uint]ExecutorHostAssetRef, error) {
	out := map[uint]ExecutorHostAssetRef{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []model.Asset
	if err := db.Unscoped().Select("id", "name", "host", "deleted_at").Where("id IN ?", ids).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("查詢資產名稱失敗: %w", err)
	}
	for _, a := range rows {
		out[a.ID] = ExecutorHostAssetRef{ID: a.ID, Name: a.Name, Host: a.Host, Deleted: a.DeletedAt.Valid}
	}
	return out, nil
}

// ExecutorHostCredentialRef 工作用的共用憑證，只在讀取者看得到這筆憑證時提供。
type ExecutorHostCredentialRef struct {
	ID   uint   `json:"id"`
	Name string `json:"name"`
}

// ExecutorHostReasonCount 一種狀態與原因的台數。
type ExecutorHostReasonCount struct {
	Status     string `json:"status"`
	ReasonCode string `json:"reason_code"`
	Count      int    `json:"count"`
}

// ExecutorHostAutoStop 連續驗證失敗而停下的說明。InFlight 是停下當時正在執行、之後照常做完的。
type ExecutorHostAutoStop struct {
	InFlightPassed *int      `json:"in_flight_passed"`
	At             time.Time `json:"at"`
	Threshold      int       `json:"threshold"`
	CancelledCount int       `json:"cancelled_count"`
	InFlightCount  int       `json:"in_flight_count"`
	InFlightFailed int       `json:"in_flight_failed"`
}

// ExecutorHostTokenStop 因 API token 不能再使用而停下的說明。台數只計讀取者範圍內的。
type ExecutorHostTokenStop struct {
	ReasonCode     string    `json:"reason_code"`
	At             time.Time `json:"at"`
	CancelledCount int       `json:"cancelled_count"`
	InFlightCount  int       `json:"in_flight_count"`
	InFlightFailed int       `json:"in_flight_failed"`
}

// ExecutorHostNotice 要提醒的台數與前幾台。
type ExecutorHostNotice struct {
	Count  int                    `json:"count"`
	Assets []ExecutorHostAssetRef `json:"assets"`
}

// ExecutorHostNotReady 已設定專用帳號但現在還不能用的台數。
type ExecutorHostNotReady struct {
	Count            int `json:"count"`
	HostFailed       int `json:"host_failed"`
	Interrupted      int `json:"interrupted"`
	LoginCheckFailed int `json:"login_check_failed"`
}

// ExecutorHostNotices 摘要上方的提示。
type ExecutorHostNotices struct {
	RuleRestoreFailed ExecutorHostNotice   `json:"rule_restore_failed"`
	RuleFileKept      ExecutorHostNotice   `json:"rule_file_kept"`
	NotReady          ExecutorHostNotReady `json:"not_ready"`
}

// ExecutorHostAttachCredential 只投影可見憑證的種類與佈署資格。
type ExecutorHostAttachCredential struct {
	SecretType string `json:"secret_type"`
	ExecutorDeployment
}

// ExecutorHostJobSummary 工作的摘要。
type ExecutorHostJobSummary struct {
	AttachCounts         map[string]int        `json:"attach_counts"`
	AttachLoginFailures  map[string]int        `json:"attach_login_failures"`
	AttachAssets         *ExecutorAttachAssets `json:"attach_assets"`
	AttachInterrupted    *int                  `json:"attach_interrupted"`
	InventoryInterrupted *int                  `json:"inventory_interrupted"`
	ExecutorHostJobRow
	KeySource              string                        `json:"key_source"`
	AccountName            string                        `json:"account_name"`
	AttachCredential       *ExecutorHostAttachCredential `json:"attach_credential"`
	SharedCredential       *ExecutorHostCredentialRef    `json:"shared_credential"`
	SharedCredentialHidden bool                          `json:"shared_credential_hidden"`
	ConfirmedTotal         *int                          `json:"confirmed_total"`
	Adopt                  bool                          `json:"adopt"`
	LoginAccountOrigin     string                        `json:"login_account_origin"`
	SourceMode             string                        `json:"source_mode"`
	SourceUnknownMode      string                        `json:"source_unknown_mode"`
	SourceCount            int                           `json:"source_count"`
	RunInventory           bool                          `json:"run_inventory"`
	CancelledByName        string                        `json:"cancelled_by_name"`
	CancelledAt            *time.Time                    `json:"cancelled_at"`
	CanCancel              bool                          `json:"can_cancel"`
	CanRetry               bool                          `json:"can_retry"`
	Reasons                []ExecutorHostReasonCount     `json:"reasons"`
	AutoStop               *ExecutorHostAutoStop         `json:"auto_stop"`
	TokenStop              *ExecutorHostTokenStop        `json:"token_stop"`
	Notices                ExecutorHostNotices           `json:"notices"`
	RetryGroups            []ExecutorHostRetryGroup      `json:"retry_groups"`
	// FirstTrust 沒有主機金鑰紀錄的那些台後來怎麼了；沒有記這項資料的舊工作為空
	FirstTrust *ExecutorHostFirstTrustSummary `json:"first_trust"`
	*ExecutorHostDebugField
}

// hostNoticeAssets 提示裡列出的資產數。
const hostNoticeAssets = 5

// Get 工作的摘要。
func (s *ExecutorHostJobService) Get(ctx context.Context, id uint) (*ExecutorHostJobSummary, error) {
	job, v, err := s.visibleJob(ctx, s.db, id)
	if err != nil {
		return nil, err
	}
	rows, err := s.jobRows(v, []model.ExecutorHostJob{*job})
	if err != nil {
		return nil, err
	}
	items, err := readJobItems(s.db, v, job)
	if err != nil {
		return nil, err
	}
	out := &ExecutorHostJobSummary{ExecutorHostJobRow: rows[0], KeySource: job.KeySource, Adopt: job.Adopt,
		LoginAccountOrigin: model.ExecutorHostAccountOriginDefault, SourceMode: job.SourceMode, SourceUnknownMode: job.SourceUnknownMode,
		SourceCount: len(splitSources(job.SourceRestriction)), RunInventory: job.WantsInventory(), CancelledAt: job.CancelledAt,
		Reasons: hostReasonCounts(items), AutoStop: hostAutoStop(job.Action, items), TokenStop: hostTokenStop(items), RetryGroups: []ExecutorHostRetryGroup{}}
	if len(items) > 0 && !slices.ContainsFunc(items, func(i hostJobItem) bool { return i.SourceAccountOrigin == model.ExecutorHostAccountOriginDefault }) {
		out.LoginAccountOrigin = model.ExecutorHostAccountOriginSpecified
	}
	cred, visible, err := s.jobCredential(ctx, job)
	if err != nil {
		return nil, err
	}
	out.AccountName = jobAccountName(job, cred, visible)
	if out.SharedCredentialHidden = cred != nil && !visible; cred != nil && visible {
		out.SharedCredential = &ExecutorHostCredentialRef{ID: cred.ID}
		if cred.Name != nil {
			out.SharedCredential.Name = *cred.Name
		}
		if job.Action == model.ExecutorHostActionAttach && !cred.DeletedAt.Valid {
			out.AttachCredential, err = s.attachCredential(cred)
			if err != nil {
				return nil, err
			}
		}
	}
	if job.Action == model.ExecutorHostActionAttach {
		if err := out.describeAttach(s.db, items); err != nil {
			return nil, err
		}
	}
	if job.CancelledBy != nil {
		if out.CancelledByName, err = s.scope.Username(ctx, *job.CancelledBy); err != nil {
			return nil, err
		}
	}
	if out.Notices, err = s.notices(items); err != nil {
		return nil, err
	}
	if out.FirstTrust, err = s.firstTrustSummary(v, job, items); err != nil {
		return nil, err
	}
	if out.ExecutorHostDebugField, err = s.debugField(ctx, v, job, items); err != nil {
		return nil, err
	}
	ended := job.Status != model.ExecutorHostJobRunning
	if ended {
		out.RetryGroups = retryGroups(job, items)
	}
	if v.owns(job) {
		// 以 API token 讀取時，總台數要這個工作的每一台都在範圍內才給
		if _, byToken := model.APITokenRefFrom(ctx); !byToken || len(items) == job.ItemCount {
			out.ConfirmedTotal = job.ConfirmedTotal
		}
		out.CanRetry = ended && len(out.RetryGroups) > 0
		var queued int64
		if err := s.db.Model(&model.ExecutorHostJobItem{}).Where("job_id = ? AND status = ?", job.ID, model.ExecutorHostItemQueued).Count(&queued).Error; err != nil {
			return nil, fmt.Errorf("計算排隊中的項目失敗: %w", err)
		}
		if out.CanCancel = queued > 0; out.CanCancel {
			if out.CanCancel, err = s.tokenMayCancel(ctx, s.db, job); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// jobCredential 工作用的共用憑證，以及讀取者看不看得到它；沒有用到時為 nil。已刪除的照樣讀得到名稱。
func (s *ExecutorHostJobService) jobCredential(ctx context.Context, job *model.ExecutorHostJob) (*model.Credential, bool, error) {
	if job.SharedCredentialID == nil {
		return nil, false, nil
	}
	var rows []model.Credential
	if err := s.db.Unscoped().Select("id", "name", "username", "secret_type", "current_version_id", "deleted_at").Where("id = ?", *job.SharedCredentialID).Limit(1).Find(&rows).Error; err != nil {
		return nil, false, fmt.Errorf("查詢工作的共用憑證失敗: %w", err)
	}
	if len(rows) == 0 {
		return &model.Credential{ID: *job.SharedCredentialID}, false, nil
	}
	visible, err := s.executors.sharedCredentialVisible(ctx, s.db, rows[0].ID)
	return &rows[0], visible, err
}

// 可見性判定後才查公鑰，不讀取秘密內容。
func (s *ExecutorHostJobService) attachCredential(c *model.Credential) (*ExecutorHostAttachCredential, error) {
	kind := c.SecretType
	var key string
	if kind == model.ChangeSecretTypeSSHKey {
		kind = "private_key"
		if c.CurrentVersionID != nil {
			if err := s.db.Model(&model.CredentialSecretVersion{}).Where("id=? AND credential_id=?", *c.CurrentVersionID, c.ID).Select("public_key").Scan(&key).Error; err != nil {
				return nil, err
			}
		}
	}
	return &ExecutorHostAttachCredential{SecretType: kind, ExecutorDeployment: executorDeployment(c, usablePublicKey(key))}, nil
}

// jobAccountName 專用帳號名。選用既有共用鑰匙的取自憑證，憑證看不到就不給。
func jobAccountName(job *model.ExecutorHostJob, cred *model.Credential, visible bool) string {
	if job.AccountName == "" && cred != nil && visible {
		return cred.Username
	}
	return job.AccountName
}

// hostJobItem 一個項目，連同解開的步驟結果與這台現在的狀態。
type hostJobItem struct {
	model.ExecutorHostJobItem
	steps []model.ExecutorHostStepResult
	now   hostAssetState
	// retry 可以重試時屬於哪一類，工作還沒結束或不能重試的為空字串
	retry string
}

// hostAssetState 一台資產現在的專用帳號、佈署紀錄與最近一次測試登入。
type hostAssetState struct {
	exec *model.AssetAccount
	prov *model.ExecutorHostProvision
	// checked 現在這把鑰匙最近一次測試登入通過
	checked bool
	// removed 主機上已移除的就是現在這一個，只剩平台還沒清除
	removed bool
}

func loadHostAssetStates(db *gorm.DB, assetIDs []uint) (map[uint]hostAssetState, error) {
	out := map[uint]hostAssetState{}
	if len(assetIDs) == 0 {
		return out, nil
	}
	var execs []model.AssetAccount
	if err := db.Where("asset_id IN ? AND purpose = ?", assetIDs, model.AccountPurposeExecutor).Find(&execs).Error; err != nil {
		return nil, fmt.Errorf("查詢專用帳號失敗: %w", err)
	}
	if len(execs) == 0 {
		return out, nil
	}
	ids := make([]uint, len(execs))
	for i := range execs {
		ids[i] = execs[i].ID
	}
	var provs []model.ExecutorHostProvision
	if err := db.Where("asset_account_id IN ?", ids).Find(&provs).Error; err != nil {
		return nil, fmt.Errorf("查詢佈署紀錄失敗: %w", err)
	}
	var checks []model.ExecutorLoginCheck
	if err := db.Where("asset_account_id IN ?", ids).Find(&checks).Error; err != nil {
		return nil, fmt.Errorf("查詢測試登入結果失敗: %w", err)
	}
	removed, err := removedOnHosts(db, assetIDs, 0)
	if err != nil {
		return nil, err
	}
	for i := range execs {
		x := &execs[i]
		n := hostAssetState{exec: x}
		for j := range provs {
			if provs[j].AssetAccountID == x.ID {
				n.prov = &provs[j]
			}
		}
		n.removed = removed[x.AssetID].is(x.AssetID, x, n.prov)
		n.checked = slices.ContainsFunc(checks, func(c model.ExecutorLoginCheck) bool {
			return c.AssetAccountID == x.ID && c.Result == "" && x.EffectiveVersionID != nil && c.CredentialVersionID == *x.EffectiveVersionID
		})
		out[x.AssetID] = n
	}
	return out, nil
}

// notReady 這一台現在是不是「已設定專用帳號但還不能用」。看的是現在：之後已由別的工作做成功，或專用帳號已清除、
// 更換的都不算。原本就已佈署、這次重新佈署沒有成功的，以及測試登入沒有真的做的也不算：沒有依據說它不能用。
func (i *hostJobItem) notReady() bool {
	if i.Status != model.ExecutorHostItemFailed && i.Status != model.ExecutorHostItemInterrupted ||
		i.now.exec == nil || i.ExecutorAccountID == nil || *i.ExecutorAccountID != i.now.exec.ID {
		return false
	}
	return i.now.prov != nil && i.now.prov.State == model.ExecutorHostStatePending ||
		i.FailedStep == model.ExecutorHostStepLoginCheck && !i.now.checked &&
			(i.Status == model.ExecutorHostItemInterrupted || i.loginAttempted())
}

// loginAttempted 測試登入真的連過主機。次數已滿、帳號忙碌、時間用完與服務錯誤都沒有結果；正在改密與取不出秘密的有結果，
// 但在連線之前就停了。
func (i *hostJobItem) loginAttempted() bool {
	v := i.step(model.ExecutorHostStepLoginCheck)
	return v != nil && v.LoginCheck != nil && v.LoginCheck.Code != model.ExecCheckRotationPending && v.LoginCheck.Code != model.ExecCheckUnavailable
}

func (i *hostJobItem) step(name string) *model.ExecutorHostStepResult {
	for n := range i.steps {
		if i.steps[n].Step == name {
			return &i.steps[n]
		}
	}
	return nil
}

func (i *hostJobItem) flags() []string {
	out := []string{}
	for _, v := range i.steps {
		for _, f := range v.Flags {
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	return out
}

// readJobItems 工作裡範圍內的全部項目，至多 500 個，依識別由小到大。不帶主機回報的訊息與偵錯資訊。
func readJobItems(db *gorm.DB, v hostJobView, job *model.ExecutorHostJob) ([]hostJobItem, error) {
	var rows []model.ExecutorHostJobItem
	if err := v.items(db).Omit("diagnostic", "debug_info").Where("job_id = ?", job.ID).Order("id").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("查詢主機動作的項目失敗: %w", err)
	}
	return describeItems(db, job, rows)
}

func describeItems(db *gorm.DB, job *model.ExecutorHostJob, rows []model.ExecutorHostJobItem) ([]hostJobItem, error) {
	states, err := loadHostAssetStates(db, itemAssets(rows))
	if err != nil {
		return nil, err
	}
	blocked, err := attachPasswordRejected(db, job)
	if err != nil {
		return nil, err
	}
	out := make([]hostJobItem, len(rows))
	for i := range rows {
		out[i] = hostJobItem{ExecutorHostJobItem: rows[i], now: states[rows[i].AssetID]}
		// 讀不懂的步驟結果當成沒有：項目照樣列得出來
		if json.Unmarshal([]byte(rows[i].StepResults), &out[i].steps) != nil {
			out[i].steps = nil
		}
		if job.Status != model.ExecutorHostJobRunning {
			out[i].retry = out[i].retryForJob(job.Action == model.ExecutorHostActionAttach, blocked)
		}
	}
	return out, nil
}

func hostReasonCounts(items []hostJobItem) []ExecutorHostReasonCount {
	out := []ExecutorHostReasonCount{}
	for i := range items {
		if items[i].ReasonCode == "" {
			continue
		}
		n := slices.IndexFunc(out, func(r ExecutorHostReasonCount) bool {
			return r.Status == items[i].Status && r.ReasonCode == items[i].ReasonCode
		})
		if n < 0 {
			n, out = len(out), append(out, ExecutorHostReasonCount{Status: items[i].Status, ReasonCode: items[i].ReasonCode})
		}
		out[n].Count++
	}
	slices.SortStableFunc(out, func(a, b ExecutorHostReasonCount) int { return cmp.Compare(b.Count, a.Count) })
	return out
}

func hostAutoStop(action string, items []hostJobItem) *ExecutorHostAutoStop {
	v := hostStopOf(items, model.ExecutorHostConsecutiveAuthFailures)
	if v == nil {
		return nil
	}
	var passed *int
	if action == model.ExecutorHostActionAttach {
		n := 0
		for i := range items {
			it := &items[i]
			if step := it.step(model.ExecutorHostStepLoginCheck); it.inFlightAt(v.At) && step != nil && step.LoginCheck != nil && step.Result == model.ExecutorHostStepResultOK {
				n++
			}
		}
		passed = &n
	}
	return &ExecutorHostAutoStop{InFlightPassed: passed, At: v.At, Threshold: hostAuthFailureLimit, CancelledCount: v.CancelledCount,
		InFlightCount: v.InFlightCount, InFlightFailed: v.InFlightFailed}
}

func hostTokenStop(items []hostJobItem) *ExecutorHostTokenStop {
	return hostStopOf(items, model.ExecutorHostTokenStopReasons()...)
}

func (i *hostJobItem) inFlightAt(at time.Time) bool {
	return i.StartedAt != nil && !i.StartedAt.After(at) && (i.EndedAt == nil || i.EndedAt.After(at))
}

// hostStopOf 因 reasons 之一而一次取消其餘項目的說明；沒有項目是這樣取消的為 nil。
func hostStopOf(items []hostJobItem, reasons ...string) *ExecutorHostTokenStop {
	var out *ExecutorHostTokenStop
	for i := range items {
		if !slices.Contains(reasons, items[i].ReasonCode) || items[i].EndedAt == nil {
			continue
		}
		if out == nil {
			out = &ExecutorHostTokenStop{ReasonCode: items[i].ReasonCode, At: *items[i].EndedAt}
		}
		if items[i].EndedAt.Before(out.At) {
			out.At = *items[i].EndedAt
		}
		out.CancelledCount++
	}
	if out == nil {
		return nil
	}
	for i := range items {
		it := &items[i]
		if !it.inFlightAt(out.At) {
			continue
		}
		out.InFlightCount++
		if it.Status == model.ExecutorHostItemFailed {
			out.InFlightFailed++
		}
	}
	return out
}

func (s *ExecutorHostJobService) notices(items []hostJobItem) (ExecutorHostNotices, error) {
	var n ExecutorHostNotices
	var restore, kept []uint
	for i := range items {
		flags := items[i].flags()
		if slices.Contains(flags, model.ExecutorHostFlagRuleRestoreFailed) {
			restore = append(restore, items[i].AssetID)
		}
		if slices.Contains(flags, model.ExecutorHostFlagRuleFileKept) {
			kept = append(kept, items[i].AssetID)
		}
		if !items[i].notReady() {
			continue
		}
		n.NotReady.Count++
		switch {
		case items[i].Status == model.ExecutorHostItemInterrupted:
			n.NotReady.Interrupted++
		case items[i].FailedStep == model.ExecutorHostStepLoginCheck:
			n.NotReady.LoginCheckFailed++
		default:
			n.NotReady.HostFailed++
		}
	}
	var err error
	if n.RuleRestoreFailed, err = s.notice(restore); err != nil {
		return n, err
	}
	n.RuleFileKept, err = s.notice(kept)
	return n, err
}

func (s *ExecutorHostJobService) notice(ids []uint) (ExecutorHostNotice, error) {
	n := ExecutorHostNotice{Count: len(ids), Assets: []ExecutorHostAssetRef{}}
	ids = ids[:min(len(ids), hostNoticeAssets)]
	refs, err := assetRefs(s.db, ids)
	if err != nil {
		return n, err
	}
	for _, id := range ids {
		n.Assets = append(n.Assets, refs[id])
	}
	return n, nil
}

// ExecutorHostItemQuery 項目清單的篩選與分頁。
type ExecutorHostItemQuery struct {
	Page, PageSize int
	Statuses       []string
	ReasonCode     string
	// AssetID 只取這一台；0 為不篩選。範圍外的與不在這個工作裡的相同，都是空清單
	AssetID uint
	// Category 重試類別；工作進行中不生效
	Category string
	// FirstTrust 只取平台第一次記下主機金鑰的那些台，位址由 API token 設定的排在前面，同一組依記下的先後
	FirstTrust bool
}

// ExecutorHostStepView 一個步驟的結果。
type ExecutorHostStepView struct {
	Step       string    `json:"step"`
	Result     string    `json:"result"`
	ReasonCode string    `json:"reason_code"`
	At         time.Time `json:"at"`
}

// ExecutorHostInventoryCancelled 盤點因 API token 不能再使用，或不再具有所需權限而取消。
type ExecutorHostInventoryCancelled struct {
	ReasonCode string    `json:"reason_code"`
	At         time.Time `json:"at"`
}

// cancelledInventories 項目排入的盤點裡已取消的，以盤點識別為鍵。
func cancelledInventories(db *gorm.DB, items []hostJobItem) (map[uint]*ExecutorHostInventoryCancelled, error) {
	var ids []uint
	for i := range items {
		if items[i].InventoryScanID != nil {
			ids = append(ids, *items[i].InventoryScanID)
		}
	}
	out := map[uint]*ExecutorHostInventoryCancelled{}
	if len(ids) == 0 {
		return out, nil
	}
	var scans []model.HostAccountScan
	if err := db.Select("id", "failure_reason", "finished_at").Where("id IN ? AND status = ?", ids, model.HostAccountScanCancelled).
		Find(&scans).Error; err != nil {
		return nil, fmt.Errorf("查詢取消的盤點失敗: %w", err)
	}
	for _, v := range scans {
		c := &ExecutorHostInventoryCancelled{ReasonCode: v.FailureReason}
		if v.FinishedAt != nil {
			c.At = *v.FinishedAt
		}
		out[v.ID] = c
	}
	return out, nil
}

// ExecutorHostItemView 逐台項目。
type ExecutorHostItemView struct {
	AttachResult           string                        `json:"attach_result,omitempty"`
	ID                     uint                          `json:"id"`
	JobID                  uint                          `json:"job_id"`
	Asset                  ExecutorHostAssetRef          `json:"asset"`
	Status                 string                        `json:"status"`
	LoginAccount           *ExecutorHostLoginAccount     `json:"login_account"`
	LoginAccountAvailable  bool                          `json:"login_account_available"`
	CurrentDefaultUsername string                        `json:"current_default_username"`
	ExecutorUsername       string                        `json:"executor_username"`
	CurrentStep            string                        `json:"current_step"`
	FailedStep             string                        `json:"failed_step"`
	ReasonCode             string                        `json:"reason_code"`
	Flags                  []string                      `json:"flags"`
	HostOrigin             string                        `json:"host_origin"`
	Steps                  []ExecutorHostStepView        `json:"steps"`
	Reverted               bool                          `json:"reverted"`
	OutcomeUnknown         bool                          `json:"outcome_unknown"`
	NotReady               bool                          `json:"not_ready"`
	LoginCheck             *model.ExecutorHostLoginCheck `json:"login_check"`
	SourceRestricted       bool                          `json:"source_restricted"`
	SourceCount            int                           `json:"source_count"`
	InventoryScanID        *uint                         `json:"inventory_scan_id"`
	// InventoryCancelled 這一台排入的盤點在連線之前就取消；項目本身的結果不受影響
	InventoryCancelled *ExecutorHostInventoryCancelled `json:"inventory_cancelled"`
	Diagnostic         string                          `json:"diagnostic"`
	DiagnosticExpired  bool                            `json:"diagnostic_expired"`
	*ExecutorHostItemDebug
	RetryCategory string     `json:"retry_category"`
	StartedAt     *time.Time `json:"started_at"`
	EndedAt       *time.Time `json:"ended_at"`
	// FirstTrust 這一台的連線讓平台第一次記下主機金鑰時的紀錄；沒有發生為空
	FirstTrust *ExecutorHostFirstTrust `json:"first_trust"`
}

// ExecutorHostItemDebug 取得 root 失敗的細分與偵錯資訊。以 API token 讀取時整組省略：說的是主機的 sudo 規則。
type ExecutorHostItemDebug struct {
	Cause            string                       `json:"cause"`
	DebugInfo        *model.ExecutorHostDebugInfo `json:"debug_info"`
	DebugInfoExpired bool                         `json:"debug_info_expired"`
}

// hostItemRank 項目的排序：執行中、失敗與中斷、成功、排隊中、略過、已取消。
var hostItemRank = map[string]int{model.ExecutorHostItemRunning: 0, model.ExecutorHostItemFailed: 1, model.ExecutorHostItemInterrupted: 1,
	model.ExecutorHostItemSucceeded: 2, model.ExecutorHostItemQueued: 3, model.ExecutorHostItemSkipped: 4, model.ExecutorHostItemCancelled: 5}

// compareHostItems 同一組內依結束時間新到舊，沒有結束的依開始時間新到舊，再依識別由小到大。
func compareHostItems(a, b hostJobItem) int {
	newer := func(x, y *time.Time) int {
		switch {
		case x == nil && y == nil:
			return 0
		case x == nil:
			return 1
		case y == nil:
			return -1
		}
		return y.Compare(*x)
	}
	return cmp.Or(cmp.Compare(hostItemRank[a.Status], hostItemRank[b.Status]), newer(a.EndedAt, b.EndedAt),
		newer(a.StartedAt, b.StartedAt), cmp.Compare(a.ID, b.ID))
}

// Items 工作的逐台項目。篩選與重試分組用同一份判定，所以在記憶體裡做：一個工作至多 500 台。
func (s *ExecutorHostJobService) Items(ctx context.Context, jobID uint, q ExecutorHostItemQuery) ([]ExecutorHostItemView, int64, error) {
	for _, status := range q.Statuses {
		if _, ok := hostItemRank[status]; !ok {
			return nil, 0, ErrExecutorHostJobFilter
		}
	}
	if q.Category != "" && !slices.Contains(retryCategories, q.Category) {
		return nil, 0, ErrExecutorHostJobFilter
	}
	job, v, err := s.visibleJob(ctx, s.db, jobID)
	if err != nil {
		return nil, 0, err
	}
	items, err := readJobItems(s.db, v, job)
	if err != nil {
		return nil, 0, err
	}
	ended := job.Status != model.ExecutorHostJobRunning
	items = slices.DeleteFunc(items, func(i hostJobItem) bool {
		return q.AssetID != 0 && i.AssetID != q.AssetID || len(q.Statuses) > 0 && !slices.Contains(q.Statuses, i.Status) || q.ReasonCode != "" && i.ReasonCode != q.ReasonCode ||
			ended && q.Category != "" && i.retry != q.Category || q.FirstTrust && i.FirstTrustAt == nil
	})
	order := compareHostItems
	if q.FirstTrust {
		order = compareFirstTrust
	}
	slices.SortFunc(items, order)
	total := len(items)
	from := min((q.Page-1)*q.PageSize, total)
	views, err := s.itemViews(ctx, job, items[from:min(from+q.PageSize, total)])
	return views, int64(total), err
}

// itemViews 項目對外的樣子。呼叫端只給讀取者範圍內的項目：主機回報的訊息與偵錯資訊只給管理得到這台的人，以 API token
// 讀取時不給，也不標示為已清除。
func (s *ExecutorHostJobService) itemViews(ctx context.Context, job *model.ExecutorHostJob, items []hostJobItem) ([]ExecutorHostItemView, error) {
	out := make([]ExecutorHostItemView, len(items))
	if len(items) == 0 {
		return out, nil
	}
	ids, assetIDs, accountIDs := make([]uint, len(items)), make([]uint, len(items)), []uint{}
	for i := range items {
		ids[i], assetIDs[i] = items[i].ID, items[i].AssetID
		for _, id := range []*uint{items[i].SourceAccountID, items[i].ExecutorAccountID} {
			if id != nil {
				accountIDs = append(accountIDs, *id)
			}
		}
	}
	refs, err := assetRefs(s.db, assetIDs)
	if err != nil {
		return nil, err
	}
	var accounts []model.AssetAccount
	if err := s.db.Unscoped().Select("id", "asset_id", "username", "is_default", "deleted_at").
		Where("id IN ? OR asset_id IN ? AND is_default = ? AND deleted_at IS NULL", accountIDs, assetIDs, true).Find(&accounts).Error; err != nil {
		return nil, fmt.Errorf("查詢項目的帳號失敗: %w", err)
	}
	var messages []struct {
		ID                    uint
		Diagnostic, DebugInfo string
	}
	_, byToken := model.APITokenRefFrom(ctx)
	if !byToken {
		if err := s.db.Model(&model.ExecutorHostJobItem{}).Select("id", "diagnostic", "debug_info").
			Where("id IN ? AND (diagnostic <> '' OR debug_info <> '') AND ended_at > ?", ids, diagnosticCutoff()).Scan(&messages).Error; err != nil {
			return nil, fmt.Errorf("查詢主機回報的訊息失敗: %w", err)
		}
	}
	cancelledScans, err := cancelledInventories(s.db, items)
	if err != nil {
		return nil, err
	}
	visible, err := s.scope.AccountVisibleAssets(ctx, assetIDs)
	if err != nil {
		return nil, err
	}
	cred, credVisible, err := s.jobCredential(ctx, job)
	if err != nil {
		return nil, err
	}
	account := func(match func(*model.AssetAccount) bool) *model.AssetAccount {
		if n := slices.IndexFunc(accounts, func(a model.AssetAccount) bool { return match(&a) }); n >= 0 {
			return &accounts[n]
		}
		return nil
	}
	for n := range items {
		i := &items[n]
		row := ExecutorHostItemView{ID: i.ID, JobID: i.JobID, Asset: refs[i.AssetID], Status: i.Status, LoginAccountAvailable: i.SourceAccountID != nil,
			CurrentStep: i.CurrentStep, FailedStep: i.FailedStep, ReasonCode: i.ReasonCode, Flags: i.flags(), Steps: []ExecutorHostStepView{},
			OutcomeUnknown: i.outcomeUnknown(), NotReady: i.notReady(), SourceRestricted: i.SourceRestriction != "",
			SourceCount: len(splitSources(i.SourceRestriction)), InventoryScanID: i.InventoryScanID, RetryCategory: i.retry,
			StartedAt: i.StartedAt, EndedAt: i.EndedAt, FirstTrust: i.firstTrust()}
		if job.Action == model.ExecutorHostActionAttach {
			row.AttachResult = i.attachResult(i.InventoryScanID != nil && cancelledScans[*i.InventoryScanID] != nil)
		}
		if i.SourceAccountID != nil && visible[i.AssetID] {
			row.LoginAccount = &ExecutorHostLoginAccount{ID: i.SourceAccountID, Origin: i.SourceAccountOrigin}
			if a := account(func(a *model.AssetAccount) bool { return a.ID == *i.SourceAccountID && !a.DeletedAt.Valid }); a != nil {
				row.LoginAccount.Username = a.Username
			}
		}
		if i.ReasonCode == model.ExecutorHostDefaultAccountChanged && visible[i.AssetID] {
			if a := account(func(a *model.AssetAccount) bool { return a.AssetID == i.AssetID && a.IsDefault && !a.DeletedAt.Valid }); a != nil {
				row.CurrentDefaultUsername = a.Username
			}
		}
		row.ExecutorUsername = jobAccountName(job, cred, credVisible)
		if i.ExecutorAccountID != nil {
			if a := account(func(a *model.AssetAccount) bool { return a.ID == *i.ExecutorAccountID }); a != nil {
				row.ExecutorUsername = a.Username
			}
		} else if job.Action != model.ExecutorHostActionProvision && job.Action != model.ExecutorHostActionAttach && i.now.exec != nil {
			row.ExecutorUsername = i.now.exec.Username
		}
		if v := i.step(model.ExecutorHostStepHost); v != nil {
			row.HostOrigin = v.Origin
		}
		if i.InventoryScanID != nil {
			row.InventoryCancelled = cancelledScans[*i.InventoryScanID]
		}
		if !byToken {
			row.ExecutorHostItemDebug = &ExecutorHostItemDebug{}
		}
		for _, v := range i.steps {
			if v.Settled != nil {
				// 還在執行中：定案的內容只供重新啟動後收尾，結束之後才列出
				continue
			}
			if !byToken && v.Step == model.ExecutorHostStepConnect {
				row.Cause, row.DebugInfoExpired = v.Cause, v.HasDebugInfo
			}
			row.Steps = append(row.Steps, ExecutorHostStepView{Step: v.Step, Result: v.Result, ReasonCode: v.Reason, At: v.At})
			row.Reverted = row.Reverted || v.Result == model.ExecutorHostStepResultReverted
			row.DiagnosticExpired = row.DiagnosticExpired || v.HasDiagnostic && !byToken
			if v.LoginCheck != nil {
				row.LoginCheck = v.LoginCheck
			}
		}
		for _, m := range messages {
			if m.ID == i.ID {
				row.Diagnostic, row.DiagnosticExpired = m.Diagnostic, row.DiagnosticExpired && m.Diagnostic == ""
				var d model.ExecutorHostDebugInfo
				if json.Unmarshal([]byte(m.DebugInfo), &d) == nil {
					row.DebugInfo, row.DebugInfoExpired = &d, false
				}
			}
		}
		out[n] = row
	}
	return out, nil
}

// outcomeUnknown 主機上的結果不確定：已開始主機動作、中斷了，而且沒有收到主機完成的結果。
func (i *hostJobItem) outcomeUnknown() bool {
	return i.Status == model.ExecutorHostItemInterrupted && i.CorrelationID != "" &&
		!hostStepDone(i.steps, model.ExecutorHostStepHost) && !hostStepDone(i.steps, model.ExecutorHostStepRecord)
}

// 主機回報的訊息保存 30 天。滿期的在讀取時就不給，本文由工作者定時清空。
const (
	hostDiagnosticKeep  = 30 * 24 * time.Hour
	hostDiagnosticSweep = time.Hour
)

func diagnosticCutoff() time.Time { return time.Now().Add(-hostDiagnosticKeep) }

// clearDiagnostics 清空滿期的訊息與偵錯資訊。步驟結果上「這一步曾有」的記號留著，讀取時據此說「已清除」。
func (s *ExecutorHostJobService) clearDiagnostics() error {
	if err := s.db.Model(&model.ExecutorHostJobItem{}).Where("(diagnostic <> '' OR debug_info <> '') AND ended_at <= ?", diagnosticCutoff()).
		UpdateColumns(map[string]any{"diagnostic": "", "debug_info": ""}).Error; err != nil {
		return fmt.Errorf("清空滿期的主機訊息失敗: %w", err)
	}
	return nil
}
