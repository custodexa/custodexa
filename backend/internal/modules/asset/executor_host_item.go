package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 專用帳號主機動作的單台流程：給一個已認領的項目，執行到結束。
//
// 步驟依動作而定（見 model 的 ExecutorHostStep*）。三件事由這裡保證：
//   - 主機上可能已有變更時，平台上的專用帳號與標記都留著，之後才接得回去；
//   - 有正面依據確定沒有寫入時，撤回這一次剛登錄的專用帳號，這台原有的改密與盤點才不會停擺；
//   - 不知道主機上的結果時，項目是中斷、結束稽核是「結果不確定」，不說成功也不說失敗。

// ErrExecutorHostItemNotRunning 項目不存在，或不是「已認領、執行中」。
var ErrExecutorHostItemNotRunning = errors.New("主機動作的項目不在執行中")

// errJobAuthorizationQuery 查詢工作的授權脈絡時資料庫出錯：不代表授權不存在或已撤銷。由
// loadJobAuthorization 與 ErrJobAuthorizationUnreadable 一併回報。
var errJobAuthorizationQuery = errors.New("查詢工作授權脈絡失敗")

// hostAccountLockWait 等每帳號互斥的時限（登入帳號與專用帳號各一把）。
const hostAccountLockWait = 10 * time.Second

// hostStepWait 更新目前步驟只影響進行中的顯示，不能占用項目剩下的期限。
const hostStepWait = 3 * time.Second

// hostPolicyReader 主機動作讀取安全政策。GetStored 只回資料庫此刻的值，讀不到或不合法時回錯。
type hostPolicyReader interface {
	InventoryPolicyReader
	GetStored(ctx context.Context, key string) (string, error)
}

// hostInventoryInitiator 發起一次盤點（HostAccountInventoryService 實作）。
type hostInventoryInitiator interface {
	Initiate(assetID uint, actor InventoryActor) (*model.HostAccountScan, error)
}

// hostLoginChecker 由工作執行一次測試登入（ExecutorLoginCheckService 實作）。
type hostLoginChecker interface {
	RunForJob(ctx context.Context, assetID uint, actor InventoryActor, jobID uint) (*ExecutorLoginCheckResult, error)
}

// ExecutorHostItemService 執行單台的主機動作。
type ExecutorHostItemService struct {
	db        *gorm.DB
	executors *AssetExecutorService
	checks    hostLoginChecker
	inventory hostInventoryInitiator
	// tokens 登錄專用帳號時重取 API token 當下的授權，由工作服務帶入
	tokens APITokenRecheckPort
	// policies 與 version 由工作服務帶入：偵錯查詢的開關，以及寫進偵錯資訊的平台版本
	policies hostPolicyReader
	version  string

	lockWait time.Duration
	// stepWait 取得 root 之後更新目前步驟的時限
	stepWait time.Duration
	// runHost 撥號、提權並執行腳本；測試可替換
	runHost func(ctx context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult
}

// NewExecutorHostItemService 建立服務。登入帳號的憑證由 assets 取得；checks 與 inventory 是既有的
// 測試登入與盤點服務。
func NewExecutorHostItemService(db *gorm.DB, executors *AssetExecutorService, assets inventoryCredentialFetcher,
	hostKeys *HostKeyService, checks hostLoginChecker, inventory hostInventoryInitiator) *ExecutorHostItemService {
	return &ExecutorHostItemService{db: db, executors: executors, checks: checks, inventory: inventory,
		lockWait: hostAccountLockWait, stepWait: hostStepWait,
		runHost: func(ctx context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult {
			return q.execute(ctx, assets, hostKeys, dc)
		}}
}

// Run 執行一個狀態為 running 的項目直到結束，項目的狀態、步驟結果與稽核都在這裡寫入。
//
// ctx 的期限即這個項目的總期限，由認領的一方設定。項目失敗、中斷或略過都不是錯誤，回 nil。途中讀取或
// 寫入資料庫失敗時，會再試一次把項目收尾，收得掉同樣回 nil。回錯只有兩種：項目不在執行中；或收尾也
// 寫不進資料庫，此時項目停在 running，由啟動時的重啟處理收尾。
//
// 重試：StepResults 帶入先前已完成（ok）的步驟，這裡就不重做；沒有帶入的從頭做起。例外是移除的主機
// 步驟：要這台之後沒有再動過主機才沿用（見 removedOnHost）。
// 發起者的授權、認領與是否停下同一工作的其他項目，由呼叫端負責。
func (s *ExecutorHostItemService) Run(ctx context.Context, itemID uint) (err error) {
	r := &hostItemRun{s: s, ctx: ctx}
	defer func() {
		if recover() != nil {
			// 不記 panic 的內容：可能帶著參數值
			log.Printf("[ExecutorHostItem] item=%d panic recovered", itemID)
			r.item.ID = itemID
			err = r.closeUnexpected()
		}
	}()
	err = r.loadAndRun(itemID)
	if err == nil || errors.Is(err, ErrExecutorHostItemNotRunning) {
		return err
	}
	log.Printf("[ExecutorHostItem] item=%d not finished: %v", itemID, err)
	r.item.ID = itemID
	if r.settle() == nil {
		return nil
	}
	return err
}

func (r *hostItemRun) loadAndRun(itemID uint) error {
	s := r.s
	if err := s.db.Where("id = ? AND status = ?", itemID, model.ExecutorHostItemRunning).Limit(1).Find(&r.item).Error; err != nil {
		return err
	}
	if r.item.ID == 0 {
		return ErrExecutorHostItemNotRunning
	}
	if err := s.db.First(&r.job, r.item.JobID).Error; err != nil {
		return err
	}
	token := hostJobToken(&r.job)
	if err := json.Unmarshal([]byte(r.item.StepResults), &r.steps); err != nil {
		return r.fail(model.ExecutorHostStepRegister, model.ExecutorHostUnexpected)
	}
	auth, err := loadJobAuthorization(s.db, r.job.AuthorizationID)
	if errors.Is(err, errJobAuthorizationQuery) {
		// 沒讀到不等於被撤權
		return r.end(model.ExecutorHostItemFailed, "", model.ExecutorHostUnexpected)
	}
	if err != nil {
		return r.end(model.ExecutorHostItemCancelled, "", model.ExecutorHostAuthorizationRevoked)
	}
	// 只帶歸因標示，不代表這是一次 API token 請求：既有服務寫的稽核都有標示，而依請求判斷的逐台告警不會各發一則
	r.initiator = model.WithAuditAttribution(initiatorContext(auth), token)
	r.actor = InventoryActor{UserID: auth.ActorID, Username: auth.ActorName, APIToken: token, HostJobID: r.job.ID, HostItemID: r.item.ID}
	return r.run()
}

// hostItemRun 一個項目的執行狀態。
type hostItemRun struct {
	s         *ExecutorHostItemService
	ctx       context.Context
	initiator context.Context
	actor     InventoryActor
	job       model.ExecutorHostJob
	item      model.ExecutorHostJobItem
	asset     model.Asset
	steps     []model.ExecutorHostStepResult

	exec *model.AssetAccount
	prov *model.ExecutorHostProvision
	// registered 專用帳號是這一次登錄的；newRecord 只有佈署紀錄是這一次建的（重新佈署）
	registered, newRecord bool
	// markedUncertain 這一次把佈署紀錄標為來源限定不確定
	markedUncertain bool
	// open 已寫開始稽核、還沒寫結束稽核；touched 已開始撥號
	open    *model.AssetAccountAudit
	touched bool
	// checked 這一次已經測試登入過
	checked bool
	// reported 撥號得到的結果；還沒有結果時為 nil
	reported *hostRunResult
	// settled 偵錯查詢之前已定案並保存的結果
	settled *hostRunResult
	// probe 與 debug 寫進結束稽核的查詢狀態，以及寫進項目的偵錯資訊；不在範圍內時為空
	probe string
	debug *model.ExecutorHostDebugInfo
	// ending 主機動作以外的收尾要寫的內容，寫入失敗時照同一份再寫
	ending map[string]any
}

func (r *hostItemRun) run() error {
	if err := r.s.db.Limit(1).Find(&r.asset, r.item.AssetID).Error; err != nil {
		return err
	}
	if r.asset.ID == 0 || !inventoryPlatformSupported(&r.asset) {
		return r.skip(model.ExecutorHostSkipPlatformUnsupported)
	}
	var withInventory bool
	switch r.job.Action {
	case model.ExecutorHostActionProvision, model.ExecutorHostActionRedeploy:
		next := r.hostAction
		if r.done(model.ExecutorHostStepRecord) {
			next = r.sameExecutor
		}
		if ended, err := next(); ended || err != nil {
			return err
		}
		withInventory = r.job.Action == model.ExecutorHostActionProvision && r.job.WantsInventory()
	case model.ExecutorHostActionRemove:
		_, err := r.hostAction()
		return err
	case model.ExecutorHostActionAttach:
		if ended, err := r.attach(); ended || err != nil {
			return err
		}
		withInventory = true
	case model.ExecutorHostActionVerify:
		if ended, err := r.sameExecutor(); ended || err != nil {
			return err
		}
		withInventory = r.job.WantsInventory()
	default:
		return r.fail(model.ExecutorHostStepRegister, model.ExecutorHostParamInvalid)
	}
	r.actor.HostExecutorID, r.actor.HostExecutorUsername = r.exec.ID, r.exec.Username
	if ended, err := r.loginCheck(); ended || err != nil {
		return err
	}
	if withInventory {
		if ended, err := r.startInventory(); ended || err != nil {
			return err
		}
	}
	return r.end(model.ExecutorHostItemSucceeded, "", "")
}

// sameExecutor 這一次沒有主機步驟要做：測試登入或盤點連線之前，核對專用帳號還是項目上記下的那一個。
func (r *hostItemRun) sameExecutor() (ended bool, err error) {
	if r.exec, err = findExecutor(r.s.db, r.asset.ID); err != nil {
		return true, err
	}
	if r.exec == nil {
		return true, r.skip(model.ExecutorHostSkipNoExecutor)
	}
	if r.replaced() {
		step := model.ExecutorHostStepLoginCheck
		if r.done(step) {
			step = model.ExecutorHostStepInventory
		}
		return true, r.fail(step, model.ExecutorHostProvisionOriginChanged)
	}
	return false, nil
}

// replaced 現在的專用帳號不是項目上記下的那一個：掛載不同，或同一筆掛載改了帳號名。改密與金鑰輪替不算。
//
// 建立而還沒登錄過的沒有記，之後另外設定的由 hostAction 既有的條件略過。移除比掛載，帳號名與佈署紀錄在取得互斥之後一併
// 比對（見 prepare）；只剩清除平台設定的不會走到那裡，所以在這裡比。
func (r *hostItemRun) replaced() bool {
	id := r.item.ExecutorAccountID
	if id == nil {
		return r.job.Action != model.ExecutorHostActionProvision && r.job.Action != model.ExecutorHostActionAttach
	}
	if *id != r.exec.ID {
		return true
	}
	if r.job.Action == model.ExecutorHostActionRemove {
		return r.done(model.ExecutorHostStepHost) && r.prov != nil && r.item.ProvisionRef != provisionRef(r.asset.ID, r.exec, r.prov)
	}
	return r.item.ProvisionRef != "" && r.item.ProvisionRef != executorRef(r.asset.ID, r.exec)
}

// changedOr 測試登入、盤點與清除在自己的交易裡才發現專用帳號換過時的原因碼。這一次已連過主機的沿用那一步原本的原因碼，
// 不說成沒有連線。
func (r *hostItemRun) changedOr(err error, reason string) string {
	if !r.touched && !r.checked && (errors.Is(err, ErrExecutorStateChanged) || errors.Is(err, ErrAssetExecutorNotFound)) {
		return model.ExecutorHostProvisionOriginChanged
	}
	return reason
}

func (r *hostItemRun) done(step string) bool { return hostStepDone(r.steps, step) }

func hostStepDone(steps []model.ExecutorHostStepResult, step string) bool {
	return slices.ContainsFunc(steps, func(v model.ExecutorHostStepResult) bool {
		return v.Step == step && v.Result == model.ExecutorHostStepResultOK
	})
}

// note 記一個步驟的結果，同一步驟只留最近一次。
func (r *hostItemRun) note(v model.ExecutorHostStepResult) {
	v.At = time.Now()
	for i := range r.steps {
		if r.steps[i].Step == v.Step {
			r.steps[i] = v
			return
		}
	}
	r.steps = append(r.steps, v)
}

func hostStepOK(step string) model.ExecutorHostStepResult {
	return model.ExecutorHostStepResult{Step: step, Result: model.ExecutorHostStepResultOK}
}

func (r *hostItemRun) noteOK(step string) { r.note(hostStepOK(step)) }

// tentative 先記下一個步驟的結果再執行 fn；fn 失敗或途中 panic 時還原，步驟結果不會說成沒有發生的事。
func (r *hostItemRun) tentative(v model.ExecutorHostStepResult, fn func() error) (err error) {
	was, kept := slices.Clone(r.steps), false
	defer func() {
		if !kept {
			r.steps = was
		}
	}()
	r.note(v)
	err = fn()
	kept = err == nil
	return err
}

// update 只更新仍在執行中的項目；已被別處收尾時回錯，所在交易整筆回滾。
func (r *hostItemRun) update(tx *gorm.DB, fields map[string]any) error {
	// 還沒讀到先前的步驟結果時不寫這一欄，免得蓋掉重試要接續的內容
	if r.steps != nil {
		steps, err := json.Marshal(r.steps)
		if err != nil {
			return err
		}
		fields["step_results"] = string(steps)
	}
	res := tx.Model(&model.ExecutorHostJobItem{}).
		Where("id = ? AND status = ?", r.item.ID, model.ExecutorHostItemRunning).Updates(fields)
	if res.Error != nil {
		return fmt.Errorf("更新主機動作的項目失敗: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrExecutorHostItemNotRunning
	}
	return nil
}

func (r *hostItemRun) enter(step string) error {
	return r.update(r.s.db, map[string]any{"current_step": step})
}

// enterHost 主機已確認取得 root，目前步驟由連線改為主機。在連線的收訊 goroutine 執行，所以只寫這一欄、不碰 r.steps，
// 並自己攔下 panic；寫不進去或逾時只影響進行中的顯示。
func (r *hostItemRun) enterHost() {
	defer func() {
		if recover() != nil {
			log.Printf("[ExecutorHostItem] item=%d step panic recovered", r.item.ID)
		}
	}()
	ctx, cancel := context.WithTimeout(r.ctx, r.s.stepWait)
	defer cancel()
	// 明寫交易：途中 panic 時才會回滾並放回資料庫連線
	err := r.s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return tx.Model(&model.ExecutorHostJobItem{}).
			Where("id = ? AND status = ?", r.item.ID, model.ExecutorHostItemRunning).
			Update("current_step", model.ExecutorHostStepHost).Error
	})
	if err != nil {
		log.Printf("[ExecutorHostItem] item=%d step not saved: %v", r.item.ID, err)
	}
}

func (r *hostItemRun) endFields(status, step, reason string) map[string]any {
	return map[string]any{"status": status, "current_step": "", "failed_step": step, "reason_code": reason, "ended_at": time.Now()}
}

func (r *hostItemRun) end(status, step, reason string) error {
	r.ending = r.endFields(status, step, reason)
	return r.finish()
}

// finish 寫入主機動作以外的收尾；沒有連過主機就結束的，同一交易補一筆稽核。
func (r *hostItemRun) finish() error {
	return r.s.db.Transaction(func(tx *gorm.DB) error {
		if err := r.update(tx, r.ending); err != nil {
			return err
		}
		return auditHostNotConnected(r.s.executors.accounts.auditTx, tx, r.item.ID)
	})
}

func (r *hostItemRun) skip(reason string) error {
	return r.end(model.ExecutorHostItemSkipped, "", reason)
}

// fail 主機動作以外的步驟失敗。主機上的結果此時已知（或根本沒有主機動作），所以是失敗而不是中斷。
func (r *hostItemRun) fail(step, reason string) error {
	r.note(model.ExecutorHostStepResult{Step: step, Result: model.ExecutorHostStepResultFailed, Reason: reason})
	return r.end(model.ExecutorHostItemFailed, step, reason)
}

// closeUnexpected 非預期錯誤的收尾。已開始撥號而沒有收尾時不能證明主機沒有被寫入，記為結果未知。
func (r *hostItemRun) closeUnexpected() error {
	if r.open != nil {
		res := hostFailure(model.ExecutorHostUnexpected)
		res.ScriptSent, res.Unknown = r.touched, r.touched
		if r.reported != nil {
			res.Origin, res.UID, res.Home, res.Secret = r.reported.Origin, r.reported.UID, r.reported.Home, r.reported.Secret
		}
		return r.closeHost(res)
	}
	return r.end(model.ExecutorHostItemFailed, "", model.ExecutorHostUnexpected)
}

// settle 讀寫資料庫失敗之後再收尾一次。先前已決定的結果照原樣寫，其餘比照非預期錯誤。
func (r *hostItemRun) settle() error {
	switch {
	case r.open == nil && r.ending != nil:
		return r.finish()
	case r.open != nil && r.reported != nil && !r.reported.succeeded():
		return r.closeHost(*r.reported)
	}
	return r.closeUnexpected()
}

// loginCheck 測試登入，結果記在這個項目自己的步驟結果裡。ended 為真表示項目已結束。
func (r *hostItemRun) loginCheck() (ended bool, err error) {
	const step = model.ExecutorHostStepLoginCheck
	if r.done(step) {
		return false, nil
	}
	if r.ctx.Err() != nil {
		return true, r.fail(step, model.ExecutorHostTimeout)
	}
	if err := r.enter(step); err != nil {
		return true, err
	}
	res, err := r.s.checks.RunForJob(r.ctx, r.asset.ID, r.actor, r.job.ID)
	switch {
	case errors.Is(err, ErrExecutorCheckBusy), errors.Is(err, ErrExecutorCheckRateLimited):
		return true, r.fail(step, model.ExecutorHostAccountBusy)
	case err != nil:
		return true, r.fail(step, r.changedOr(err, model.ExecutorHostLoginCheckFailed))
	}
	r.checked = true
	v := model.ExecutorHostStepResult{Step: step, Result: model.ExecutorHostStepResultOK, Secret: res.Secret,
		LoginCheck: &model.ExecutorHostLoginCheck{Code: res.Code, Method: res.Method, InventoryRead: res.InventoryRead,
			CheckedAt: res.CheckedAt, CorrelationID: res.CorrelationID}}
	if !res.Success {
		v.Result, v.Reason = model.ExecutorHostStepResultFailed, model.ExecutorHostLoginCheckFailed
		r.note(v)
		return true, r.end(model.ExecutorHostItemFailed, step, v.Reason)
	}
	r.note(v)
	return false, nil
}

// startInventory 發起盤點，取得盤點識別即完成；盤點本身的結果由既有的畫面呈現。
func (r *hostItemRun) startInventory() (ended bool, err error) {
	const step = model.ExecutorHostStepInventory
	if r.done(step) {
		return false, nil
	}
	if r.ctx.Err() != nil {
		return true, r.fail(step, model.ExecutorHostTimeout)
	}
	if err := r.enter(step); err != nil {
		return true, err
	}
	scan, err := r.s.inventory.Initiate(r.asset.ID, r.actor)
	if err != nil || scan == nil || scan.ID == 0 {
		return true, r.fail(step, r.changedOr(err, model.ExecutorHostInventoryNotAccepted))
	}
	r.noteOK(step)
	return false, r.update(r.s.db, map[string]any{"inventory_scan_id": scan.ID})
}
