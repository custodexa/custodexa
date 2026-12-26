package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/shutdown"
)

// 工作者：固定數量的 goroutine 依先後從資料庫認領項目，認領後交給單台流程執行到結束。
//
// 認領是一個短交易，第一個動作取拓撲序列化鎖（與權限、範圍的寫入同一把），鎖後才判定發起者現在的能力與
// 範圍，通過才把項目改為執行中，兩者一起提交。撤權先提交的，判定看得到、不撥號；認領先提交的，這一台照做完，
// 下一台看得到。撥號一律在提交之後。

const (
	// hostJobWorkerCount 同時執行的項目數。
	hostJobWorkerCount = 4
	// hostSmallJobItems 第 0 號工作者只認領不超過這個台數的工作：單台的操作不必等幾百台做完。
	hostSmallJobItems = 5
	// hostItemDeadline 每個項目的總期限，自認領起算，不含排隊時間。
	hostItemDeadline = 180 * time.Second
	// hostAuthFailureLimit 最近完成的項目連續這麼多台都是同一類驗證失敗，就停下這個工作其餘的項目。
	hostAuthFailureLimit = 5
	// hostWorkerPoll 沒有收到通知時多久看一次資料庫；出錯之後也等這麼久。
	hostWorkerPoll = 5 * time.Second
	// hostStopGrace 停止時等執行中項目結束的時間。等不到就留給下次啟動時收為中斷。
	hostStopGrace = 5 * time.Second
	// hostClaimGiveUp 認領時無法判定（資料庫或權限讀取失敗）的項目會隔一段時間再試，持續這麼久仍不行就以失敗
	// 結束，免得一筆擋住後面全部的工作。
	hostClaimGiveUp = 30 * time.Second
)

// hostItemUnfinished 未結束的項目狀態，與部分唯一索引的條件相同。
var hostItemUnfinished = []string{model.ExecutorHostItemQueued, model.ExecutorHostItemRunning}

// hostItemRunner 執行一個已認領的項目直到結束（ExecutorHostItemService 實作）。
type hostItemRunner interface {
	Run(ctx context.Context, itemID uint) error
}

// hostJobWorkers 工作者的執行狀態。
type hostJobWorkers struct {
	items    hostItemRunner
	poll     time.Duration
	deadline time.Duration
	grace    time.Duration
	giveUp   time.Duration

	signals []chan struct{}
	stop    chan struct{}
	wg      sync.WaitGroup
	started bool

	mu sync.Mutex
	// undecided 認領時無法判定的項目，第一次發生的時間
	undecided map[uint]time.Time

	// beforeClaim 測試接縫：認領交易內、判定通過之後、改狀態之前
	beforeClaim func(tx *gorm.DB, itemID uint)
}

func newHostJobWorkers(items hostItemRunner) *hostJobWorkers {
	w := &hostJobWorkers{items: items, poll: hostWorkerPoll, deadline: hostItemDeadline, grace: hostStopGrace,
		giveUp: hostClaimGiveUp, stop: make(chan struct{}), undecided: map[uint]time.Time{}}
	for range hostJobWorkerCount {
		w.signals = append(w.signals, make(chan struct{}, 1))
	}
	return w
}

// wake 通知每一個工作者有新的項目。通知已在等著時不必再放一個。
func (w *hostJobWorkers) wake() {
	for _, c := range w.signals {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

// Start 收掉上次停在執行中的項目，再啟動工作者。收束沒有成功之前不認領：認領之後就分不出哪些是上次留下的。
// 收束寫不進資料庫時隔一段時間再試，不阻擋服務啟動；這段期間照常可以送出，項目先排著。
func (s *ExecutorHostJobService) Start() {
	w := s.workers
	if w.started {
		return
	}
	w.started = true
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		for !s.recoverOnce() {
			select {
			case <-w.stop:
				return
			case <-time.After(w.poll):
			}
		}
		for n := range w.signals {
			w.wg.Add(1)
			go s.work(n)
		}
	}()
}

func (s *ExecutorHostJobService) recoverOnce() (ok bool) {
	defer func() {
		if recover() != nil {
			log.Printf("[ExecutorHostJob] startup recovery panic recovered")
		}
	}()
	n, err := s.RecoverInterrupted()
	if err != nil {
		log.Printf("[ExecutorHostJob] startup recovery failed, will retry: %v", err)
		return false
	}
	if n > 0 {
		log.Printf("[ExecutorHostJob] startup recovery closed %d interrupted items", n)
	}
	return true
}

// Stop 停止認領，並等執行中的項目一小段時間。沒有等到的不取消：主機上的動作停不下來，結果由下次啟動時收為中斷。
func (s *ExecutorHostJobService) Stop() {
	s.StopContext(context.Background())
}

// StopContext 停止接新工作，僅在資源收尾仍有餘裕時等待。
func (s *ExecutorHostJobService) StopContext(ctx context.Context) {
	w := s.workers
	if !w.started {
		return
	}
	select {
	case <-w.stop:
		return
	default:
		close(w.stop)
	}
	done := make(chan struct{})
	go func() { w.wg.Wait(); close(done) }()
	wait, cancel := shutdown.WorkerWait(ctx, w.grace)
	defer cancel()
	select {
	case <-done:
	case <-wait.Done():
		log.Printf("[ExecutorHostJob] stopped with items still running; they will be closed at next start")
	}
}

func (s *ExecutorHostJobService) work(n int) {
	w := s.workers
	defer w.wg.Done()
	var swept time.Time
	for {
		select {
		case <-w.stop:
			return
		default:
		}
		if n == 0 && time.Since(swept) >= hostDiagnosticSweep {
			// 滿期的主機訊息由一個工作者定時清空，啟動時先清一次；失敗就等下一輪
			swept = time.Now()
			if err := s.clearDiagnostics(); err != nil {
				log.Printf("[ExecutorHostJob] %v", err)
			}
		}
		found, err := s.step(n == 0)
		if err != nil {
			log.Printf("[ExecutorHostJob] worker=%d: %v", n, err)
		} else if found {
			continue
		}
		select {
		case <-w.stop:
			return
		case <-w.signals[n]:
		case <-time.After(w.poll):
		}
	}
}

// step 認領並執行一個項目。found 為假表示現在沒有可認領的。任何 panic 都在這裡收住：一個項目的意外不能讓
// 整個服務停掉，也不能讓這個工作者從此消失。
func (s *ExecutorHostJobService) step(smallOnly bool) (found bool, err error) {
	var c hostClaim
	defer func() {
		if recover() == nil {
			return
		}
		// 不記 panic 的內容：可能帶著參數值
		log.Printf("[ExecutorHostJob] item=%d worker panic recovered", c.itemID)
		err = errors.New("主機動作的工作者發生未預期的錯誤")
		if c.run {
			s.closeStuck(c)
		}
	}()
	id, err := s.nextQueued(s.db, smallOnly)
	if err != nil {
		return false, err
	}
	if id == 0 {
		if smallOnly {
			// 補上先前沒寫進去的工作結束狀態；一個工作者做就夠
			err = s.settleJobs(0)
		}
		return false, err
	}
	c, err = s.claim(smallOnly)
	if err != nil {
		return true, s.claimFailed(c.itemID, err)
	}
	if c.itemID == 0 {
		return true, nil
	}
	s.workers.forget(c.itemID)
	if c.run {
		s.execute(c)
	}
	return true, s.settle(c.jobID)
}

// hostClaim 一次認領的結果。run 為假表示項目在認領時就結束了（撤權、預設帳號已換、整個工作停下等）。
type hostClaim struct {
	itemID, jobID uint
	run           bool
	deadline      time.Time
}

func (s *ExecutorHostJobService) nextQueued(db *gorm.DB, smallOnly bool) (uint, error) {
	q := db.Model(&model.ExecutorHostJobItem{}).Where("executor_host_job_items.status = ?", model.ExecutorHostItemQueued)
	if smallOnly {
		q = q.Joins("JOIN executor_host_jobs ON executor_host_jobs.id = executor_host_job_items.job_id").
			Where("executor_host_jobs.item_count <= ?", hostSmallJobItems)
	}
	var ids []uint
	if err := q.Order("executor_host_job_items.id").Limit(1).Pluck("executor_host_job_items.id", &ids).Error; err != nil {
		return 0, fmt.Errorf("查詢排隊中的主機動作失敗: %w", err)
	}
	if len(ids) == 0 {
		return 0, nil
	}
	return ids[0], nil
}

// claim 認領最早的一個排隊中項目。回錯時 itemID 是判定不了的那一個，還沒選到項目就失敗的為 0。
func (s *ExecutorHostJobService) claim(smallOnly bool) (c hostClaim, err error) {
	err = s.db.Transaction(func(tx *gorm.DB) error {
		c = hostClaim{}
		if err := s.executors.accounts.assets.lockTopologyTx(tx); err != nil {
			return err
		}
		id, err := s.nextQueued(tx, smallOnly)
		if err != nil || id == 0 {
			return err
		}
		c.itemID = id
		var item model.ExecutorHostJobItem
		var job model.ExecutorHostJob
		if err := tx.First(&item, id).Error; err != nil {
			return err
		}
		if err := tx.First(&job, item.JobID).Error; err != nil {
			return err
		}
		stopped, err := s.stopOnAuthFailures(tx, job.ID)
		if err != nil {
			return err
		}
		if stopped {
			c = hostClaim{itemID: id, jobID: job.ID}
			return nil
		}
		status, reason, tokenStop, err := s.judgeClaim(tx, &job, &item)
		if err != nil {
			return err
		}
		if tokenStop != "" {
			if err := s.stopQueued(tx, job.ID, tokenStop); err != nil {
				return err
			}
			c = hostClaim{itemID: id, jobID: job.ID}
			return nil
		}
		if s.workers.beforeClaim != nil {
			s.workers.beforeClaim(tx, id)
		}
		now := time.Now()
		fields := map[string]any{"status": model.ExecutorHostItemRunning, "claimed_at": now, "started_at": now}
		if status != "" {
			fields = map[string]any{"status": status, "reason_code": reason, "ended_at": now}
		}
		res := tx.Model(&model.ExecutorHostJobItem{}).Where("id = ? AND status = ?", id, model.ExecutorHostItemQueued).Updates(fields)
		if res.Error != nil {
			return fmt.Errorf("認領主機動作的項目失敗: %w", res.Error)
		}
		if res.RowsAffected == 0 {
			// 判定期間被取消了
			c = hostClaim{}
			return nil
		}
		if err := auditHostNotConnected(s.executors.accounts.auditTx, tx, id); err != nil {
			return err
		}
		c = hostClaim{itemID: id, jobID: job.ID, run: status == "", deadline: now.Add(s.workers.deadline)}
		return nil
	})
	if err != nil {
		return hostClaim{itemID: c.itemID}, err
	}
	return c, nil
}

// judgeClaim 開始前的重新判定。status 非空表示不執行，直接以它結束；tokenStop 非空表示送出工作的 API token 已不能
// 再使用，整個工作其餘的都不執行；err 表示無法判定。
//
// 由 API token 送出的工作先看 token 本身，再看它當下的授權：能力與範圍都取自帶角色限定的主體，不是所屬帳號的全部權限。
func (s *ExecutorHostJobService) judgeClaim(tx *gorm.DB, job *model.ExecutorHostJob, item *model.ExecutorHostJobItem) (status, reason, tokenStop string, err error) {
	cancelled := func(reason string) (string, string, string, error) {
		return model.ExecutorHostItemCancelled, reason, "", nil
	}
	gate := s.executors.accounts.mgmt
	auth, err := loadJobAuthorization(tx, job.AuthorizationID)
	if errors.Is(err, errJobAuthorizationQuery) {
		return "", "", "", err
	}
	if err != nil {
		return cancelled(model.ExecutorHostAuthorizationRevoked)
	}
	actor, tokenStop, err := recheckAPIToken(initiatorContext(auth), s.tokens, tx, job.APITokenID)
	if err != nil || tokenStop != "" {
		return "", "", tokenStop, err
	}
	switch restoreStopReason(gate, tx, auth) {
	case "":
	case model.ChangeSecretReasonAuthzRestored:
		return cancelled(model.ExecutorHostAuthorizationRevoked)
	default:
		return "", "", "", errHostClaimUndecided
	}
	exec, err := findExecutor(tx, item.AssetID)
	if err != nil {
		return "", "", "", err
	}
	stop, _ := revalidateActor(gate, tx, actor, auth,
		&CredentialManagementRequest{AssetIDs: []uint{item.AssetID}}, []string{CapExecutorManage})
	needsRegistration := job.Action == model.ExecutorHostActionProvision && exec == nil ||
		job.Action == model.ExecutorHostActionAttach && referencesSharedCredential(job.Action, job.KeySource) && item.ExecutorAccountID == nil
	if stop == "" && needsRegistration {
		// 還沒登錄的，登錄時要有鑰匙取得方式所需的憑證能力
		var req *SetExecutorRequest
		if req, err = hostRegisterRequest(job); err != nil {
			return "", "", "", err
		}
		if cerr := s.executors.requireSourceCaps(actor, tx, req, item.AssetID, 0); cerr != nil {
			stop = revalidationReason(cerr)
		}
	}
	switch stop {
	case "":
	case model.ChangeSecretReasonAuthzRevoked:
		return cancelled(hostAuthorizationLost(job))
	default:
		return "", "", "", errHostClaimUndecided
	}
	status, reason, err = s.judgeLogin(tx, job, item, exec)
	return status, reason, "", err
}

// hostAuthorizationLost 開始之前權限已不涵蓋這一台時的原因碼：由 API token 送出的說的是那把 token，不說成發起者失去授權。
func hostAuthorizationLost(job *model.ExecutorHostJob) string {
	if job.APITokenID != nil {
		return model.ExecutorHostTokenScopeLost
	}
	return model.ExecutorHostAuthorizationRevoked
}

// errHostClaimUndecided 讀不到權限或還原世代，不能證明發起者還有權。
var errHostClaimUndecided = errors.New("無法判定發起者的授權")

// judgeLogin 登入帳號在排隊期間有沒有換過。取自預設的，預設換了就以原因碼結束，不改用新的；操作者指定的不受影響。
func (s *ExecutorHostJobService) judgeLogin(tx *gorm.DB, job *model.ExecutorHostJob, item *model.ExecutorHostJobItem, exec *model.AssetAccount) (status, reason string, err error) {
	if job.Action == model.ExecutorHostActionVerify || item.SourceAccountID == nil {
		return "", "", nil
	}
	if job.Action != model.ExecutorHostActionRemove {
		var steps []model.ExecutorHostStepResult
		if json.Unmarshal([]byte(item.StepResults), &steps) == nil && hostStepDone(steps, model.ExecutorHostStepRecord) {
			// 主機那一步已在先前做完，這次用不到登入帳號
			return "", "", nil
		}
	}
	if exec != nil && exec.ID == *item.SourceAccountID {
		return model.ExecutorHostItemSkipped, model.ExecutorHostSkipLoginIsExecutor, nil
	}
	if item.SourceAccountOrigin != model.ExecutorHostAccountOriginDefault {
		return "", "", nil
	}
	var current []uint
	if err := tx.Model(&model.AssetAccount{}).Where("asset_id = ? AND is_default = ?", item.AssetID, true).
		Limit(1).Pluck("id", &current).Error; err != nil {
		return "", "", fmt.Errorf("查詢預設登入帳號失敗: %w", err)
	}
	if len(current) == 0 || current[0] != *item.SourceAccountID {
		return model.ExecutorHostItemFailed, model.ExecutorHostDefaultAccountChanged, nil
	}
	return "", "", nil
}

func (w *hostJobWorkers) forget(itemID uint) {
	w.mu.Lock()
	delete(w.undecided, itemID)
	w.mu.Unlock()
}

// claimFailed 無法判定時項目留在排隊中，稍後再試；持續太久就以失敗結束，不當成撤權。寫不進去時維持排隊。
func (s *ExecutorHostJobService) claimFailed(itemID uint, cause error) error {
	w := s.workers
	if itemID == 0 {
		return cause
	}
	w.mu.Lock()
	since, seen := w.undecided[itemID]
	if !seen {
		since = time.Now()
		w.undecided[itemID] = since
	}
	w.mu.Unlock()
	if time.Since(since) < w.giveUp {
		return cause
	}
	var item model.ExecutorHostJobItem
	if err := s.db.Select("id", "job_id").First(&item, itemID).Error; err != nil {
		return errors.Join(cause, err)
	}
	if err := s.db.Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&model.ExecutorHostJobItem{}).Where("id = ? AND status = ?", itemID, model.ExecutorHostItemQueued).
			Updates(map[string]any{"status": model.ExecutorHostItemFailed, "reason_code": model.ExecutorHostUnexpected, "ended_at": time.Now()})
		if res.Error != nil || res.RowsAffected == 0 {
			return res.Error
		}
		return auditHostNotConnected(s.executors.accounts.auditTx, tx, itemID)
	}); err != nil {
		return errors.Join(cause, err)
	}
	w.forget(itemID)
	return errors.Join(cause, s.settle(item.JobID))
}

// execute 執行已認領的項目。單台流程自己會收尾；它收不了（資料庫一直寫不進去）的，在這裡收為中斷。
func (s *ExecutorHostJobService) execute(c hostClaim) {
	ctx, cancel := context.WithDeadline(context.Background(), c.deadline)
	defer cancel()
	if err := s.workers.items.Run(ctx, c.itemID); err != nil && !errors.Is(err, ErrExecutorHostItemNotRunning) {
		log.Printf("[ExecutorHostJob] item=%d not finished: %v", c.itemID, err)
		s.closeStuck(c)
	}
}

// closeStuck 把停在執行中的項目收為中斷。寫不進去就隔一段時間再試，直到成功或服務停止；停止後由下次啟動收尾。
func (s *ExecutorHostJobService) closeStuck(c hostClaim) {
	for {
		err := s.interruptItem(c.itemID)
		if err == nil {
			if err = s.settle(c.jobID); err == nil {
				return
			}
		}
		log.Printf("[ExecutorHostJob] item=%d close failed: %v", c.itemID, err)
		select {
		case <-s.workers.stop:
			return
		case <-time.After(s.workers.poll):
		}
	}
}

// settle 一個項目結束之後：連續驗證失敗就停下其餘的，再更新工作的狀態。
func (s *ExecutorHostJobService) settle(jobID uint) error {
	if err := s.db.Transaction(func(tx *gorm.DB) error {
		_, err := s.stopOnAuthFailures(tx, jobID)
		return err
	}); err != nil {
		return err
	}
	return s.settleJobs(jobID)
}

// settleJobs 沒有未結束項目的工作改為結束。按過取消的是 cancelled，其餘（含連續驗證失敗而停下的）是 completed。
// jobID 為 0 時處理全部。
func (s *ExecutorHostJobService) settleJobs(jobID uint) error {
	q := s.db.Model(&model.ExecutorHostJob{}).Where("status = ?", model.ExecutorHostJobRunning).
		Where("NOT EXISTS (?)", s.db.Model(&model.ExecutorHostJobItem{}).Select("1").
			Where("executor_host_job_items.job_id = executor_host_jobs.id AND executor_host_job_items.status IN ?", hostItemUnfinished))
	if jobID != 0 {
		q = q.Where("id = ?", jobID)
	}
	if err := q.Updates(map[string]any{"ended_at": time.Now(),
		"status": gorm.Expr("CASE WHEN cancelled_at IS NULL THEN ? ELSE ? END", model.ExecutorHostJobCompleted, model.ExecutorHostJobCancelled)}).Error; err != nil {
		return fmt.Errorf("更新主機動作工作的狀態失敗: %w", err)
	}
	return nil
}

// stopOnAuthFailures 最近完成的幾台都是同一類驗證失敗時，取消其餘排隊中的項目，免得同一組錯的帳密對幾百台各試一次。
// 與整個工作的那一筆稽核同一交易；兩個工作者同時偵測到時，只有真的取消到項目的那一個寫。
func (s *ExecutorHostJobService) stopOnAuthFailures(tx *gorm.DB, jobID uint) (bool, error) {
	var recent []model.ExecutorHostJobItem
	if err := tx.Where("job_id = ? AND status IN ?", jobID,
		[]string{model.ExecutorHostItemSucceeded, model.ExecutorHostItemFailed, model.ExecutorHostItemInterrupted}).
		Order("ended_at DESC, id DESC").Limit(hostAuthFailureLimit).Find(&recent).Error; err != nil {
		return false, fmt.Errorf("查詢最近完成的項目失敗: %w", err)
	}
	if len(recent) < hostAuthFailureLimit || slices.ContainsFunc(recent, func(i model.ExecutorHostJobItem) bool { return !authFailure(&i) }) {
		return false, nil
	}
	return true, s.stopQueued(tx, jobID, model.ExecutorHostConsecutiveAuthFailures)
}

// stopQueued 工作自己停下：取消其餘排隊中的項目，真的取消到才寫整個工作的那一筆稽核，兩者同一交易。
func (s *ExecutorHostJobService) stopQueued(tx *gorm.DB, jobID uint, reason string) error {
	res := tx.Model(&model.ExecutorHostJobItem{}).Where("job_id = ? AND status = ?", jobID, model.ExecutorHostItemQueued).
		Updates(map[string]any{"status": model.ExecutorHostItemCancelled, "reason_code": reason, "ended_at": time.Now()})
	if res.Error != nil {
		return fmt.Errorf("停下其餘項目失敗: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return nil
	}
	if err := s.writeStopAudit(tx, jobID, reason, int(res.RowsAffected)); err != nil {
		return err
	}
	log.Printf("[ExecutorHostJob] job=%d stopped reason=%s cancelled=%d", jobID, reason, res.RowsAffected)
	return nil
}

// authFailure 這一台是不是因為驗證被拒而失敗：登入帳號被拒、提權密碼被拒，或測試登入時送的是密碼而被拒。
// 測試登入以金鑰被拒不算：對方沒有收到可以累計的密碼錯誤，而找出哪幾台還沒準備好正是那個動作的用途。
func authFailure(i *model.ExecutorHostJobItem) bool {
	switch i.ReasonCode {
	case model.ExecutorHostLoginFailed, model.ExecutorHostEscalationPasswordRejected:
		return true
	case model.ExecutorHostLoginCheckFailed:
	default:
		return false
	}
	var steps []model.ExecutorHostStepResult
	if json.Unmarshal([]byte(i.StepResults), &steps) != nil {
		return false
	}
	return slices.ContainsFunc(steps, func(v model.ExecutorHostStepResult) bool {
		return v.Step == model.ExecutorHostStepLoginCheck && v.LoginCheck != nil && v.LoginCheck.Code == model.ExecCheckLoginFailed &&
			v.Secret == model.ExecutorHostSecretPassword
	})
}
