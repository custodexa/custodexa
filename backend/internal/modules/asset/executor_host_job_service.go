package asset

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/kernel/dberr"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

// 專用帳號主機動作的工作：預檢、送出，與一組在背景逐項執行的工作者（executor_host_job_worker.go）。
//
// 送出把整批寫進資料庫就回應，執行一律在背景。發起者的授權在送出時判一次，之後每一台開始前再以發起者當下的
// 能力判一次；工作上只存發起者是誰，不存「已授權」。

// CapExecutorManage 管理資產專用帳號的能力，主機動作的每一步都要。
const CapExecutorManage = "asset:executor-manage"

// ExecutorHostScopePort 主機動作工作的範圍判定（消費者側窄介面）。
type ExecutorHostScopePort interface {
	// ManageableAssets ids 中存在，而且主體對它同時持有全部 capabilities 的資產。主體取自 ctx 的請求主體或
	// 背景發起者，在 db 內重解。
	ManageableAssets(ctx context.Context, db *gorm.DB, capabilities []string, ids []uint) (map[uint]bool, error)
	// VisibleAssets ids 中請求主體看得到的資產，與單資產路由的逐資產可視守門同一口徑。只在交易外呼叫。
	VisibleAssets(ctx context.Context, ids []uint) (map[uint]bool, error)
	// AccountVisibleAssets ids 中主體可以檢視其帳號的資產。只在交易外呼叫。
	AccountVisibleAssets(ctx context.Context, ids []uint) (map[uint]bool, error)
	// ManagementReach 請求主體的專用帳號管理涵蓋哪些資產，在 db 內重解。沒有這項能力時涵蓋零筆。
	ManagementReach(ctx context.Context, db *gorm.DB) (ExecutorHostReach, error)
	// Username 使用者的帳號名，含已停用與已刪除的；查無回空字串
	Username(ctx context.Context, userID uint) (string, error)
}

// ExecutorHostJobDeps 建立工作服務所需的協作者。
type ExecutorHostJobDeps struct {
	Executors *AssetExecutorService
	Items     *ExecutorHostItemService
	Scope     ExecutorHostScopePort
	Policies  hostPolicyReader
	Ownership CredentialOwnershipScopePort
	// Tokens 重驗送出工作的 API token。沒有注入時，由 API token 送出的工作一律不執行
	Tokens APITokenRecheckPort
	// Version 平台版本，寫進偵錯資訊
	Version string
}

// ExecutorHostJobService 工作的預檢、送出與執行。
type ExecutorHostJobService struct {
	db        *gorm.DB
	executors *AssetExecutorService
	scope     ExecutorHostScopePort
	policies  InventoryPolicyReader
	ownership CredentialOwnershipScopePort
	tokens    APITokenRecheckPort
	workers   *hostJobWorkers
	version   string
	// exports 處理中的偵錯資訊匯出
	exports chan struct{}
	// exporting 正在匯出的使用者，到送完為止
	exporting                 sync.Map
	exportWait, exportTimeout time.Duration
}

// NewExecutorHostJobService 建立服務。工作者要另外啟動（Start）。
func NewExecutorHostJobService(db *gorm.DB, d ExecutorHostJobDeps) *ExecutorHostJobService {
	s := &ExecutorHostJobService{db: db, executors: d.Executors, scope: d.Scope, policies: d.Policies, ownership: d.Ownership, tokens: d.Tokens,
		version: d.Version, exports: make(chan struct{}, hostDebugExportSlots), exportWait: hostDebugExportWait, exportTimeout: hostDebugExportTimeout}
	if d.Items != nil {
		d.Items.tokens, d.Items.policies, d.Items.version = d.Tokens, d.Policies, d.Version
	}
	s.workers = newHostJobWorkers(d.Items)
	return s
}

// ExecutorHostSkipCount 一種略過原因與它的台數。
type ExecutorHostSkipCount struct {
	ReasonCode string `json:"reason_code"`
	Count      int    `json:"count"`
}

// ExecutorHostAssetRef 工作與預檢裡的資產。
type ExecutorHostAssetRef struct {
	ID      uint   `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	Deleted bool   `json:"deleted"`
}

// ExecutorHostLoginAccount 登入帳號，只在主體可以檢視這台的帳號時提供。
type ExecutorHostLoginAccount struct {
	ID       *uint  `json:"id"`
	Username string `json:"username"`
	Origin   string `json:"origin"`
}

// ExecutorHostPrecheckItem 預檢的一台。
type ExecutorHostPrecheckItem struct {
	Asset                 ExecutorHostAssetRef      `json:"asset"`
	Result                string                    `json:"result"`
	ReasonCode            string                    `json:"reason_code"`
	LoginAccount          *ExecutorHostLoginAccount `json:"login_account"`
	LoginAccountAvailable bool                      `json:"login_account_available"`
	ExecutorUsername      string                    `json:"executor_username"`
	FirstContact          bool                      `json:"first_contact"`
	PendingHostDecision   bool                      `json:"pending_host_decision"`
	SourceState           string                    `json:"source_state"`
	SourceCount           int                       `json:"source_count"`
	SourceOutdated        bool                      `json:"source_outdated"`
	SourceApplied         string                    `json:"source_applied"`
}

// 預檢的逐台結果。
const (
	ExecutorHostPrecheckRun  = "run"
	ExecutorHostPrecheckSkip = "skip"
)

// ExecutorHostSourceSummary 重新佈署選「維持」時，各台目前來源限定的台數。
type ExecutorHostSourceSummary struct {
	Restricted         int `json:"restricted"`
	RestrictedOutdated int `json:"restricted_outdated"`
	Unrestricted       int `json:"unrestricted"`
	Unknown            int `json:"unknown"`
}

// ExecutorHostRemoveSummary 在主機上移除時，會執行的之中平台建立的與接管的台數。Confirmation 代表這一批各台要移除的
// 是哪一份佈署紀錄，送出時原樣帶回；任何一台換了對象就不同，台數相同也一樣。
type ExecutorHostRemoveSummary struct {
	Created      int    `json:"created"`
	Adopted      int    `json:"adopted"`
	Confirmation string `json:"confirmation"`
}

// ExecutorHostPrecheck 預檢的結果。範圍外或不存在的只回台數，不指出是哪幾台。
type ExecutorHostPrecheck struct {
	SelectedCount     int                        `json:"selected_count"`
	RunCount          int                        `json:"run_count"`
	SkipCount         int                        `json:"skip_count"`
	UnavailableCount  int                        `json:"unavailable_count"`
	FirstContactCount *int                       `json:"first_contact_count"`
	SharedKeyTotal    *int                       `json:"shared_key_total"`
	SourceListCount   int                        `json:"source_list_count"`
	Source            *ExecutorHostSourceSummary `json:"source"`
	Remove            *ExecutorHostRemoveSummary `json:"remove"`
	SkipReasons       []ExecutorHostSkipCount    `json:"skip_reasons"`
	Items             []ExecutorHostPrecheckItem `json:"items"`
}

// ExecutorHostItemCounts 各狀態的項目數。
type ExecutorHostItemCounts struct {
	Queued      int `json:"queued"`
	Running     int `json:"running"`
	Succeeded   int `json:"succeeded"`
	Failed      int `json:"failed"`
	Skipped     int `json:"skipped"`
	Cancelled   int `json:"cancelled"`
	Interrupted int `json:"interrupted"`
}

// ExecutorHostSubmission 送出的結果。
type ExecutorHostSubmission struct {
	ID          uint                    `json:"id"`
	Status      string                  `json:"status"`
	ItemCount   int                     `json:"item_count"`
	Counts      ExecutorHostItemCounts  `json:"counts"`
	SkipReasons []ExecutorHostSkipCount `json:"skip_reasons"`
}

// skipCounts 略過的原因與台數，台數多到少；同數依原因碼的宣告順序。
func (p *hostJobPlan) skipCounts() []ExecutorHostSkipCount {
	n := map[string]int{}
	for i := range p.items {
		if s := p.items[i].skip; s != "" {
			n[s]++
		}
	}
	out := []ExecutorHostSkipCount{}
	for _, code := range model.ExecutorHostSkipReasons() {
		if n[code] > 0 {
			out = append(out, ExecutorHostSkipCount{ReasonCode: code, Count: n[code]})
		}
	}
	slices.SortStableFunc(out, func(a, b ExecutorHostSkipCount) int { return cmp.Compare(b.Count, a.Count) })
	return out
}

// authorize 能力與範圍：先判主體有沒有這些能力，再算出可以動的資產。每一台都要同時有專用帳號管理與鑰匙取得方式
// 所需的憑證能力，而且主體看得到它；缺其中一項範圍的、看不到的，都與範圍外同一個結果，不指出是哪一種。
// credentialCaps 為假時只判專用帳號管理，用在判斷是不是全部接續。
func (s *ExecutorHostJobService) authorize(ctx context.Context, db *gorm.DB, spec *hostJobSpec, credentialCaps bool) (map[uint]bool, CredentialManagementDecision, error) {
	if s.scope == nil {
		return nil, CredentialManagementDecision{}, ErrExecutorScopePortMissing
	}
	gate := s.executors.accounts.mgmt
	caps := []string{CapExecutorManage}
	if credentialCaps {
		caps = append(caps, spec.credentialCaps()...)
	}
	d, err := gate.require(ctx, db, CredentialManagementRequest{Operation: CredOpCreate, Capabilities: caps})
	if err != nil {
		return nil, d, err
	}
	if credentialCaps && spec.sharedCredentialID != 0 {
		if _, err := gate.require(ctx, db, CredentialManagementRequest{Operation: CredOpBind,
			Capabilities: []string{CredCapBind}, CredentialIDs: []uint{spec.sharedCredentialID}}); err != nil {
			return nil, d, err
		}
	}
	allowed, err := s.scope.ManageableAssets(ctx, db, caps, spec.assetIDs)
	for id := range allowed {
		if !spec.visible[id] {
			delete(allowed, id)
		}
	}
	return allowed, d, err
}

// hostPlanned 授權與逐台判定的結果。spec 是要記在工作上的內容：接續時以已登錄的憑證為準，不是請求帶來的。
type hostPlanned struct {
	spec     *hostJobSpec
	plan     *hostJobPlan
	decision CredentialManagementDecision
}

// plan 授權並逐台判定。
//
// 全部是接續尚未確認的建立時，不產生憑證也不新掛，所以不要求憑證能力，也沒有總台數要確認。請求自己指定了共用
// 憑證的，仍要先通過那一筆憑證的判定：否則逐一試編號就能問出範圍外的憑證登錄在哪一台。
// 重試的沒有一台要新掛時（例如主機都已完成、只重做測試登入）也一樣。
func (s *ExecutorHostJobService) plan(ctx context.Context, db *gorm.DB, spec *hostJobSpec) (*hostPlanned, error) {
	sources := policySourceList(s.policies)
	named := spec.retry == nil && spec.sharedCredentialID != 0
	if spec.action == model.ExecutorHostActionProvision && !named {
		allowed, d, err := s.authorize(ctx, db, spec, false)
		if err != nil {
			return nil, err
		}
		// 判定的錯誤留給下面：先確認有沒有能力，才回報其他問題
		if p, err := planHostJob(db, spec, allowed, sources); err == nil {
			if r := p.resume(spec); r != nil {
				p.sharedTotal = nil
				return &hostPlanned{r, p, d}, nil
			}
			if spec.retry != nil && p.newMounts() == 0 {
				p.sharedTotal = nil
				return &hostPlanned{spec, p, d}, nil
			}
		}
	}
	allowed, d, err := s.authorize(ctx, db, spec, !spec.attachResumeOnly())
	if err != nil {
		return nil, err
	}
	p, err := planHostJob(db, spec, allowed, sources)
	if err != nil {
		return nil, err
	}
	if r := p.resume(spec); r != nil && named {
		p.sharedTotal = nil
		spec = r
	}
	return &hostPlanned{spec, p, d}, nil
}

// Precheck 逐台預先判定：不連線、不寫入。送出時會在交易內重做，這裡的結果不帶過去。
func (s *ExecutorHostJobService) Precheck(ctx context.Context, req *ExecutorHostJobRequest) (*ExecutorHostPrecheck, error) {
	spec, err := newHostJobSpec(req)
	if err != nil {
		return nil, err
	}
	if spec.visible, err = s.visibleAssets(ctx, spec.assetIDs); err != nil {
		return nil, err
	}
	planned, err := s.plan(ctx, s.db, spec)
	if err != nil {
		return nil, err
	}
	spec, plan := planned.spec, planned.plan
	if spec.keySource == model.ExecutorHostKeySourceGenerateShared {
		userID, _ := model.UserFromContext(ctx)
		if _, err := resolveSharedOwnershipTx(ctx, s.db, s.ownership, userID, CredCapCreate, spec.ownership); err != nil {
			return nil, err
		}
		if spec.sharedName != "" {
			if err := assertSharedNameFree(s.db, spec.sharedName, 0); err != nil {
				return nil, err
			}
		}
	}
	accounts, err := s.scope.AccountVisibleAssets(ctx, spec.assetIDs)
	if err != nil {
		return nil, err
	}
	return plan.precheck(spec, accounts), nil
}

// visibleAssets 主體看得到哪些資產。判定要讀授權服務自己的連線，所以在送出的交易之前算好帶進去，
// 與單資產路由在處理請求之前先過可視守門相同；專用帳號管理與憑證的範圍仍在交易內判定。
func (s *ExecutorHostJobService) visibleAssets(ctx context.Context, ids []uint) (map[uint]bool, error) {
	if s.scope == nil {
		return nil, ErrExecutorScopePortMissing
	}
	if id, _ := model.UserFromContext(ctx); id == 0 || len(ids) == 0 {
		return nil, nil // 沒有主體時由後面的能力判定拒絕
	}
	return s.scope.VisibleAssets(ctx, ids)
}

func (p *hostJobPlan) precheck(spec *hostJobSpec, accountVisible map[uint]bool) *ExecutorHostPrecheck {
	out := &ExecutorHostPrecheck{SelectedCount: len(spec.assetIDs), UnavailableCount: p.unavailable, SharedKeyTotal: p.sharedTotal,
		SourceListCount: len(p.policySources), SkipReasons: p.skipCounts(), Items: make([]ExecutorHostPrecheckItem, 0, len(p.items))}
	if spec.action != model.ExecutorHostActionAttach || spec.runInventory {
		n := p.firstConnections()
		out.FirstContactCount = &n
	}
	if spec.sourceMode == model.ExecutorHostSourceKeep {
		out.Source = &ExecutorHostSourceSummary{}
	}
	if spec.action == model.ExecutorHostActionRemove {
		n := p.removal()
		out.Remove = &n
	}
	for idx := range p.items {
		i := &p.items[idx]
		row := ExecutorHostPrecheckItem{Asset: ExecutorHostAssetRef{ID: i.asset.ID, Name: i.asset.Name, Host: i.asset.Host},
			Result: ExecutorHostPrecheckSkip, ReasonCode: i.skip, FirstContact: i.firstContact && (i.connects || !i.runs()), SourceState: i.sourceState,
			SourceCount: i.sourceCount, SourceOutdated: i.sourceOutdated, SourceApplied: i.sourceApplied,
			LoginAccountAvailable: i.login != nil}
		if i.exec != nil {
			row.ExecutorUsername = i.exec.Username
		}
		if i.login != nil && accountVisible[i.asset.ID] {
			id := i.login.ID
			row.LoginAccount = &ExecutorHostLoginAccount{ID: &id, Username: i.login.Username, Origin: i.origin}
		}
		if i.runs() {
			out.RunCount++
			row.Result = ExecutorHostPrecheckRun
			row.PendingHostDecision = spec.action == model.ExecutorHostActionRedeploy && i.prov == nil && !spec.adopt
		} else {
			out.SkipCount++
		}
		switch i.sourceState {
		case hostSourceRestricted:
			out.Source.Restricted++
			if i.sourceOutdated {
				out.Source.RestrictedOutdated++
			}
		case hostSourceUnrestricted:
			out.Source.Unrestricted++
		case hostSourceUnknown:
			out.Source.Unknown++
		}
		out.Items = append(out.Items, row)
	}
	return out
}

// SubmitJob 送出一個工作。含範圍外或不存在的資產時整個拒絕，只回台數；總台數不符時回重算的數字。兩者都不建立工作。
func (s *ExecutorHostJobService) SubmitJob(ctx context.Context, req *ExecutorHostJobRequest) (*ExecutorHostSubmission, error) {
	spec, err := newHostJobSpec(req)
	if err != nil {
		return nil, err
	}
	return s.submit(ctx, spec)
}

// hostSubmitAttempts 同一資產的部分唯一索引衝突時，重做整個交易的次數：重做會看到對方的項目，判為略過。
const hostSubmitAttempts = 3

func (s *ExecutorHostJobService) submit(ctx context.Context, spec *hostJobSpec) (*ExecutorHostSubmission, error) {
	var err error
	if spec.visible, err = s.visibleAssets(ctx, spec.assetIDs); err != nil {
		return nil, err
	}
	return s.submitWith(ctx, func(*gorm.DB) (*hostJobSpec, error) { return spec, nil })
}

// submitWith build 在送出的交易內、取得拓撲序列化鎖之後組出請求；重試由此以鎖後的狀態決定要重做哪些項目。
func (s *ExecutorHostJobService) submitWith(ctx context.Context, build func(tx *gorm.DB) (*hostJobSpec, error)) (*ExecutorHostSubmission, error) {
	userID, _ := model.UserFromContext(ctx)
	if userID == 0 {
		return nil, capabilityDenied(ErrCredentialBindForbidden, CapExecutorManage)
	}
	var secret preparedSecret
	for attempt := 1; ; {
		var out *ExecutorHostSubmission
		err := s.db.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
			if err := s.executors.accounts.assets.lockTopologyTx(tx); err != nil {
				return err
			}
			spec, err := build(tx)
			if err != nil {
				return err
			}
			out, err = s.submitTx(ctx, tx, spec, secret)
			return err
		})
		if err == nil {
			s.workers.wake()
			return out, nil
		}
		if errors.Is(err, errHostSharedKeyNeeded) && secret.privateKeyEnc == "" {
			// 判定都通過、確定要一把新的才產生。產生與加密在交易之外：可能要向外部金鑰服務加密，不佔著全域的
			// 序列化鎖。之後整個交易重做一次
			if secret, err = s.executors.prepareSecret(ctx, &SetExecutorRequest{Source: ExecutorSourceGenerate}, ""); err != nil {
				return nil, err
			}
			continue
		}
		if attempt >= hostSubmitAttempts || !isActiveItemConflict(err) {
			return nil, err
		}
		attempt++
	}
}

// errHostSharedKeyNeeded 交易內判定要產生一把共用鑰匙，而鑰匙還沒備妥。
var errHostSharedKeyNeeded = errors.New("共用鑰匙尚未產生")

// isActiveItemConflict 同一資產已有未結束項目的唯一索引衝突（另一個送出同時成立）。
func isActiveItemConflict(err error) bool {
	return dberr.IsUniqueViolation(err) && (strings.Contains(err.Error(), "uniq_executor_host_job_items_active") ||
		strings.Contains(err.Error(), "executor_host_job_items.asset_id"))
}

// submitTx 呼叫端已在 tx 內取得拓撲序列化鎖。
func (s *ExecutorHostJobService) submitTx(ctx context.Context, tx *gorm.DB, spec *hostJobSpec, secret preparedSecret) (*ExecutorHostSubmission, error) {
	removes := spec.action == model.ExecutorHostActionRemove
	if removes && spec.confirmedRemove == nil {
		return nil, hostJobField("confirmed_remove")
	}
	planned, err := s.plan(ctx, tx, spec)
	if err != nil {
		return nil, err
	}
	spec, plan, decision := planned.spec, planned.plan, planned.decision
	if plan.unavailable > 0 {
		return nil, &BatchItemsUnavailableError{Count: plan.unavailable}
	}
	// 移除會刪掉帳號與家目錄：操作者確認的對象要等於接著寫進項目的，所以從同一份判定算，不用先前讀過的。重試時一組一個
	if removes {
		now := []ExecutorHostRemoveSummary{plan.removal()}
		if spec.retry != nil {
			now = plan.retryRemovals(spec.retry)
		}
		if err := spec.confirmedRemove.check(now); err != nil {
			return nil, err
		}
	}
	confirmed, err := spec.confirm(plan)
	if err != nil {
		return nil, err
	}
	newKey := spec.keySource == model.ExecutorHostKeySourceGenerateShared && spec.sharedCredentialID == 0 && plan.newMounts() > 0
	if newKey && secret.privateKeyEnc == "" {
		return nil, errHostSharedKeyNeeded
	}
	userID, username := model.UserFromContext(ctx)
	token, _ := model.APITokenRefFrom(ctx)
	tokenID, tokenName := token.Columns()
	job := &model.ExecutorHostJob{Action: spec.action, APITokenID: tokenID, APITokenName: tokenName, KeySource: spec.keySource, AccountName: spec.accountName, Adopt: spec.adopt,
		SourceMode: spec.sourceMode, SourceUnknownMode: spec.unknownMode, RunInventory: &spec.runInventory, ConfirmedTotal: confirmed,
		ItemCount: len(plan.items), InitiatedBy: userID, InitiatedByName: username, Status: model.ExecutorHostJobRunning}
	firstConnections := plan.firstConnections()
	if spec.action == model.ExecutorHostActionAttach {
		job.RunLoginCheck = &spec.runInventory
	}
	if spec.action != model.ExecutorHostActionAttach || spec.runInventory {
		job.FirstConnectionTotal = &firstConnections
	}
	if spec.appliesSourceList() {
		job.SourceRestriction = strings.Join(plan.policySources, ",")
	}
	if spec.sharedCredentialID != 0 {
		job.SharedCredentialID = &spec.sharedCredentialID
	}
	if spec.retry != nil {
		job.RetryOfJobID = &spec.retry.jobID
	}
	if err := tx.Create(job).Error; err != nil {
		return nil, fmt.Errorf("建立主機動作的工作失敗: %w", err)
	}
	if newKey {
		id, err := s.createSharedKeyTx(ctx, tx, spec, job.ID, secret)
		if err != nil {
			return nil, err
		}
		job.SharedCredentialID = &id
	}
	out := &ExecutorHostSubmission{ID: job.ID, ItemCount: len(plan.items), SkipReasons: plan.skipCounts()}
	items, err := plan.rows(spec, job.ID)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].Status == model.ExecutorHostItemSkipped {
			out.Counts.Skipped++
		} else {
			out.Counts.Queued++
		}
	}
	if err := tx.CreateInBatches(items, 100).Error; err != nil {
		return nil, fmt.Errorf("建立主機動作的項目失敗: %w", err)
	}
	// 授權脈絡記下發起者、當下的權限世代與還原世代；執行時以發起者當下的能力重驗，不把它當成票
	auth, err := insertJobAuthorization(s.executors.accounts.mgmt, tx, jobAuthInput{kind: model.JobAuthSourceExecutorHost, sourceID: job.ID,
		revision: 1, actorID: userID, actorName: username, via: model.JobAuthViaRequest, authzVersion: decision.AuthzVersion,
		sources: decision.Sources, capabilities: []string{CapExecutorManage}, targetBound: spec.assetIDs})
	if err != nil {
		return nil, err
	}
	job.AuthorizationID = &auth.ID
	if out.Counts.Queued == 0 {
		// 沒有一台要執行：工作照樣留下，直接結束
		now := time.Now()
		job.Status, job.EndedAt = model.ExecutorHostJobCompleted, &now
	}
	out.Status = job.Status
	if err := tx.Model(&model.ExecutorHostJob{}).Where("id = ?", job.ID).Updates(map[string]any{"authorization_id": job.AuthorizationID,
		"shared_credential_id": job.SharedCredentialID, "status": job.Status, "ended_at": job.EndedAt}).Error; err != nil {
		return nil, fmt.Errorf("更新主機動作的工作失敗: %w", err)
	}
	// 這次為整批新產生的那一把不是引用既有憑證
	alert, mounts := credentialAttachRequest{}, plan.newMounts()
	if !newKey && spec.usesSharedKey() && mounts > 0 {
		if alert, err = newCredentialAttachRequest(ctx); err != nil {
			return nil, err
		}
	}
	if err := s.writeSubmitAudit(ctx, tx, job, out.Counts, plan, alert.auditCorrelation()); err != nil {
		return nil, err
	}
	return out, alert.raiseHostJob(s.executors.accounts.alerts, tx, job, mounts)
}

// confirm 共用鑰匙的總台數確認，回要記在工作上的數字。重試時重算的數字沒有超過原本確認的，就沿用原本那個；沒有新掛的
// 台數不會變，也沿用原本的。
func (s *hostJobSpec) confirm(p *hostJobPlan) (*int, error) {
	if p.sharedTotal == nil {
		if s.retry != nil && s.usesSharedKey() {
			return s.retry.confirmedTotal, nil
		}
		return nil, nil
	}
	total := *p.sharedTotal
	if s.confirmedTotal != nil && *s.confirmedTotal == total {
		return &total, nil
	}
	if s.confirmedTotal == nil && s.retry != nil && s.retry.confirmedTotal != nil && total <= *s.retry.confirmedTotal {
		return s.retry.confirmedTotal, nil
	}
	return nil, &ExecutorSharedHostCountError{Count: total}
}

// rows 逐台的項目列。略過的一開始就是結束狀態。
func (p *hostJobPlan) rows(spec *hostJobSpec, jobID uint) ([]model.ExecutorHostJobItem, error) {
	now := time.Now()
	out := make([]model.ExecutorHostJobItem, len(p.items))
	for idx := range p.items {
		i, row := &p.items[idx], &out[idx]
		*row = model.ExecutorHostJobItem{JobID: jobID, AssetID: i.asset.ID, SourceAccountOrigin: i.origin,
			SourceRestriction: i.restriction, Status: model.ExecutorHostItemQueued, StepResults: "[]"}
		if i.login != nil {
			id := i.login.ID
			row.SourceAccountID = &id
		}
		retry := spec.retryItem(i.asset.ID)
		if id := retry.itemID; id != 0 {
			row.RetryOfItemID = &id
		}
		if !i.runs() {
			row.Status, row.ReasonCode, row.EndedAt = model.ExecutorHostItemSkipped, i.skip, &now
			continue
		}
		if i.connects {
			first := i.firstConnection()
			row.FirstConnection = &first
		}
		if i.steps != nil {
			raw, err := json.Marshal(i.steps)
			if err != nil {
				return nil, err
			}
			row.StepResults = string(raw)
			if hostStepDone(i.steps, model.ExecutorHostStepInventory) {
				row.InventoryScanID = retry.inventoryScanID
			}
		}
		// 這一台要處理的是哪一個專用帳號，送出時就定下，執行前核對
		if i.exec != nil {
			id := i.exec.ID
			row.ExecutorAccountID, row.ProvisionRef = &id, executorRef(i.asset.ID, i.exec)
		}
		switch {
		case spec.action == model.ExecutorHostActionRemove:
			// 移除的對象是操作者確認過的那一份佈署紀錄，重試也重新確認過。只剩清除平台設定的沒有確認過要動主機，不記來源
			row.ProvisionRef = ""
			if i.prov != nil {
				row.ProvisionRef = provisionRef(i.asset.ID, i.exec, i.prov)
			}
			if i.removesHost() {
				row.ProvisionOrigin = i.prov.Origin
			}
		case retry.resumed(spec.action), retry.itemID != 0 && (spec.action == model.ExecutorHostActionVerify || spec.action == model.ExecutorHostActionRedeploy):
			// 接續時鎖定原帳號；新掛載只保留重試來源，不能帶回舊帳號編號。
			row.ExecutorAccountID, row.ProvisionRef = nil, retry.executorRef
			if id := retry.executorAccountID; id != 0 {
				row.ExecutorAccountID = &id
			}
		}
	}
	return out, nil
}

// createSharedKeyTx 為這批產生一把共用鑰匙：一筆具名的共用憑證，各台執行時才掛上。
func (s *ExecutorHostJobService) createSharedKeyTx(ctx context.Context, tx *gorm.DB, spec *hostJobSpec, jobID uint, secret preparedSecret) (uint, error) {
	accounts := s.executors.accounts
	if err := accounts.assets.beginTopologyChangeTx(tx); err != nil {
		return 0, err
	}
	userID, username := model.UserFromContext(ctx)
	owner, err := resolveSharedOwnershipTx(ctx, tx, s.ownership, userID, CredCapCreate, spec.ownership)
	if err != nil {
		return 0, err
	}
	name := spec.sharedName
	if name == "" {
		name = fmt.Sprintf("%s-job-%d", spec.accountName, jobID)
	}
	if err := assertSharedNameFree(tx, name, 0); err != nil {
		return 0, err
	}
	method, err := normalizeAccountAuthMethod("")
	if err != nil {
		return 0, err
	}
	cred := &model.Credential{Name: &name, Scope: model.CredentialScopeShared, Username: spec.accountName,
		SecretType: model.ChangeSecretTypeSSHKey, AuthMethod: method, ProtocolFamily: model.ProtocolFamilySSH}
	applyOwnership(cred, owner)
	if err := tx.Create(cred).Error; err != nil {
		return 0, credentialUniqueViolation(err, "建立共用憑證失敗")
	}
	v, err := appendCredentialVersion(tx, cred.ID, cred.SecretType, "", secret.privateKeyEnc,
		model.CredentialVersionReasonGenerated, withVersionPublicKey(secret.publicKey))
	if err != nil {
		return 0, err
	}
	if err := setCredentialCurrentVersion(tx, cred.ID, v.ID); err != nil {
		return 0, err
	}
	// 之後各台要由發起者把這筆憑證掛上去：歸屬的節點上沒有掛載能力的話，每一台都會登錄失敗，在這裡就擋下
	_, err = accounts.mgmt.require(ctx, tx, CredentialManagementRequest{Operation: CredOpBind,
		Capabilities: []string{CredCapBind}, CredentialIDs: []uint{cred.ID}})
	var denied scopeDeniedTarget
	if errors.As(err, &denied) {
		return 0, ErrCredentialOwnershipInvalid
	}
	if err != nil {
		return 0, err
	}
	if err := writeCredentialAudit(accounts.auditTx, tx, credentialAudit{CredentialID: cred.ID, Operation: model.AccountOpCreate,
		Scope: cred.Scope, Fields: []string{"private_key"}, Ownership: ownershipAudit(owner)}, userID, username); err != nil {
		return 0, err
	}
	return cred.ID, accounts.assets.advanceTopologyVersionTx(tx)
}

// hostJobAuditDetails 工作送出的稽核內容：動作、選項摘要與台數。不含來源位址的內容，只記項數。AssetName 只在單台時
// 有值，多台的看逐台的紀錄。共用憑證只記識別，與其他憑證稽核一致：稽核的讀者比憑證庫廣。
type hostJobAuditDetails struct {
	Resource           string `json:"resource"`
	Operation          string `json:"operation"`
	JobID              uint   `json:"job_id"`
	Action             string `json:"action"`
	AssetName          string `json:"asset_name,omitempty"`
	ItemCount          int    `json:"item_count"`
	Queued             int    `json:"queued"`
	Skipped            int    `json:"skipped"`
	KeySource          string `json:"key_source,omitempty"`
	AccountName        string `json:"account_name,omitempty"`
	SharedCredentialID *uint  `json:"shared_credential_id,omitempty"`
	ConfirmedTotal     *int   `json:"confirmed_total,omitempty"`
	Adopt              bool   `json:"adopt,omitempty"`
	SourceMode         string `json:"source_mode,omitempty"`
	SourceUnknownMode  string `json:"source_unknown_mode,omitempty"`
	SourceCount        int    `json:"source_count,omitempty"`
	RunLoginCheck      *bool  `json:"run_login_check,omitempty"`
	RunInventory       bool   `json:"run_inventory,omitempty"`
	RetryOfJobID       *uint  `json:"retry_of_job_id,omitempty"`
	// CorrelationID 送出時產生的系統告警也帶同一個，由告警查得回這一筆；由人送出，或這次沒有新掛既有的共用憑證時為空
	CorrelationID string `json:"correlation_id,omitempty"`
}

func (s *ExecutorHostJobService) writeSubmitAudit(ctx context.Context, tx *gorm.DB, job *model.ExecutorHostJob, n ExecutorHostItemCounts, plan *hostJobPlan, correlationID string) error {
	d := hostJobAuditDetails{Resource: string(model.ResourceExecutorHostJob), Operation: "executor_host_job_submit", JobID: job.ID,
		Action: job.Action, ItemCount: job.ItemCount, Queued: n.Queued, Skipped: n.Skipped, KeySource: job.KeySource,
		AccountName: job.AccountName, SharedCredentialID: job.SharedCredentialID, ConfirmedTotal: job.ConfirmedTotal, Adopt: job.Adopt,
		SourceMode: job.SourceMode, SourceUnknownMode: job.SourceUnknownMode, RunLoginCheck: job.RunLoginCheck, RunInventory: job.WantsInventory(), RetryOfJobID: job.RetryOfJobID,
		CorrelationID: correlationID}
	if job.SourceRestriction != "" {
		d.SourceCount = len(plan.policySources)
	}
	if len(plan.items) == 1 {
		d.AssetName = plan.items[0].asset.Name
	}
	details, err := json.Marshal(d)
	if err != nil {
		return err
	}
	id := job.ID
	return port.WriteInTx(s.executors.accounts.auditTx, tx, port.AuditEvent{
		OccurredAt: time.Now(),
		Actor:      gatewayapi.Actor{UserID: job.InitiatedBy, Username: job.InitiatedByName},
		Request:    gatewayapi.RequestMeta{ClientIP: clientIPFromContext(ctx)},
		Action:     string(model.ActionCreate),
		Resource:   string(model.ResourceExecutorHostJob),
		ResourceID: &id,
		Status:     string(model.StatusSuccess),
		Details:    string(details),
	})
}
