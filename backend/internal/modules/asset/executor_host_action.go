package asset

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/model"
)

// 單台流程中會動到主機的一段：登錄、撥號、執行腳本、更新佈署紀錄或清除，以及它的開始與結束稽核。

// hostAction 執行主機動作。ended 為真表示項目已結束（略過、失敗、中斷，或移除已完成）。
func (r *hostItemRun) hostAction() (ended bool, err error) {
	db := r.s.db
	if r.exec, err = findExecutor(db, r.asset.ID); err != nil {
		return true, err
	}
	if r.exec != nil {
		if r.prov, err = findHostProvision(db, r.exec.ID); err != nil {
			return true, err
		}
	}
	remove, provision := r.job.Action == model.ExecutorHostActionRemove, r.job.Action == model.ExecutorHostActionProvision
	switch {
	case r.exec == nil && (!provision || r.item.ExecutorAccountID != nil):
		// 建立而送出時已有專用帳號的，只接續那一個：清除了就不重新登錄
		return true, r.skip(model.ExecutorHostSkipNoExecutor)
	case r.exec != nil && r.replaced():
		// 送出時認定的不是這一個。停在開始稽核之前：不替它建佈署紀錄，項目上也仍是原來那一個
		step := model.ExecutorHostStepConnect
		if remove && r.done(model.ExecutorHostStepHost) {
			step = model.ExecutorHostStepClear
		}
		return true, r.fail(step, model.ExecutorHostProvisionOriginChanged)
	case provision && r.exec == nil:
		if err := r.register(); err != nil {
			if errors.Is(err, ErrExecutorHostItemNotRunning) {
				return true, err
			}
			log.Printf("[ExecutorHostItem] item=%d register failed: %v", r.item.ID, err)
			if r.job.APITokenID != nil && authorizationDenied(err) {
				// 開始之後、登錄之前權限被撤回：什麼都還沒做，與開始之前就不涵蓋的相同
				return true, r.end(model.ExecutorHostItemCancelled, "", model.ExecutorHostTokenScopeLost)
			}
			return true, r.fail(model.ExecutorHostStepRegister, model.ExecutorHostRegisterFailed)
		}
	case provision:
		// 重試帶入了這一個專用帳號的登錄：主機已完成過，這次是要重寫
		rewrite := r.done(model.ExecutorHostStepRegister) && r.item.ExecutorAccountID != nil && *r.item.ExecutorAccountID == r.exec.ID
		if r.prov == nil || r.prov.State != model.ExecutorHostStatePending && !rewrite {
			return true, r.skip(model.ExecutorHostSkipExecutorExists)
		}
	case remove && r.prov == nil:
		return true, r.skip(model.ExecutorHostSkipNoProvisionRecord)
	case !remove:
		reason, err := r.keyUnusable()
		if err != nil {
			return true, err
		}
		if reason != "" {
			return true, r.skip(reason)
		}
	}
	if remove && r.done(model.ExecutorHostStepHost) {
		current, err := r.removedOnHost()
		if err != nil {
			return true, err
		}
		if current {
			// 主機上已移除，只剩平台這一側
			return true, r.clear(nil)
		}
		// 之後又動過主機：先前的結果作廢，照一般的移除重做。操作者只確認過清除平台設定的沒有記來源，在 prepare 停下
		r.steps = slices.DeleteFunc(r.steps, func(v model.ExecutorHostStepResult) bool {
			return v.Step == model.ExecutorHostStepConnect || v.Step == model.ExecutorHostStepHost || v.Step == model.ExecutorHostStepClear
		})
	}
	if r.open == nil {
		// 開始稽核寫不進去就不撥號
		var next hostItemStart
		err := r.attributed().Transaction(func(tx *gorm.DB) (err error) {
			next, err = r.begin(tx, r.exec)
			return err
		})
		if errors.Is(err, ErrExecutorHostItemNotRunning) {
			return true, err
		}
		if err != nil {
			log.Printf("[ExecutorHostItem] item=%d start not recorded: %v", r.item.ID, err)
			return true, r.fail(model.ExecutorHostStepConnect, model.ExecutorHostUnexpected)
		}
		r.started(next)
	}
	unlock, reason := r.lockAccounts()
	if reason != "" {
		return true, r.closeHost(hostFailure(reason))
	}
	defer unlock()
	req, reason := r.prepare()
	if reason != "" {
		return true, r.closeHost(hostFailure(reason))
	}
	res := r.dial(req)
	if remove && res.accountMissing() {
		// 不能說已收回：平台的設定與佈署紀錄留著，等操作者核對主機上的規則檔屬於哪個帳號
		res.Reason = model.ExecutorHostRuleFileConflict
	}
	if remove && res.succeeded() {
		res = r.removeCurrentKey(req.remove, res)
	}
	r.reported = &res
	if !res.succeeded() {
		return true, r.closeHost(res)
	}
	r.noteHost(res)
	if remove {
		return true, r.clear(&res)
	}
	if err := r.record(req.deploy, res); err != nil {
		log.Printf("[ExecutorHostItem] item=%d record failed: %v", r.item.ID, err)
		return true, r.closeRecordFailed(res)
	}
	return false, nil
}

// removedOnHost 帶入的「主機上已移除」是否仍然成立，見 removedOnHosts。
func (r *hostItemRun) removedOnHost() (bool, error) {
	removed, err := removedOnHosts(r.s.db, []uint{r.asset.ID}, r.item.ID)
	return removed[r.asset.ID].is(r.asset.ID, r.exec, r.prov), err
}

// attributed 帶稽核歸因的資料庫句柄，不受項目期限影響：期限到了仍要能收尾。
func (r *hostItemRun) attributed() *gorm.DB {
	return r.s.db.WithContext(model.AuditAttributionContext(r.initiator))
}

func findHostProvision(db *gorm.DB, accountID uint) (*model.ExecutorHostProvision, error) {
	var rows []model.ExecutorHostProvision
	if err := db.Where("asset_account_id = ?", accountID).Limit(1).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("查詢佈署紀錄失敗: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

// keyUnusable 重新佈署只適用於有公鑰可寫的金鑰型專用帳號；回傳略過的原因碼。
func (r *hostItemRun) keyUnusable() (string, error) {
	cred, err := loadCredential(r.s.db, r.exec.CredentialID)
	if err != nil {
		return "", err
	}
	if cred.SecretType != model.ChangeSecretTypeSSHKey {
		return model.ExecutorHostSkipNotKeyExecutor, nil
	}
	key, err := effectivePublicKey(r.s.db, r.exec)
	if err != nil {
		return "", err
	}
	if key == "" {
		return model.ExecutorHostSkipPublicKeyMissing, nil
	}
	return "", nil
}

// hostItemStart 開始交易提交後才生效的狀態。
type hostItemStart struct {
	exec      *model.AssetAccount
	prov      *model.ExecutorHostProvision
	newRecord bool
	audit     *model.AssetAccountAudit
	steps     []model.ExecutorHostStepResult
}

func (r *hostItemRun) started(n hostItemStart) {
	r.exec, r.prov, r.newRecord, r.open, r.steps = n.exec, n.prov, n.newRecord, n.audit, n.steps
}

// hostRegisterRequest 建立動作要登錄的專用帳號。產生一把共用的，執行時就是一筆已存在的共用憑證。
func hostRegisterRequest(job *model.ExecutorHostJob) (*SetExecutorRequest, error) {
	var none uint
	if job.KeySource == model.ExecutorHostKeySourceGenerate {
		return &SetExecutorRequest{Source: ExecutorSourceGenerate, Username: job.AccountName, ExpectedAccountID: &none}, nil
	}
	if job.SharedCredentialID == nil {
		return nil, ErrExecutorSourceInvalid
	}
	return &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: *job.SharedCredentialID, ExpectedAccountID: &none}, nil
}

// register 在平台登錄專用帳號。專用帳號、佈署紀錄與開始稽核在同一個交易：任何一樣寫不進去就都沒有。
//
// 登錄本來就要檢查權限。由 API token 送出的工作，這裡以 token 當下授權的角色判定；它是否仍有效只在開始之前看，
// 這裡不再看。登錄之後的步驟以發起者本人判定（r.initiator）。
func (r *hostItemRun) register() error {
	req, err := hostRegisterRequest(&r.job)
	if err != nil {
		return err
	}
	actor, _, err := recheckAPIToken(r.initiator, r.s.tokens, r.s.db, r.job.APITokenID)
	if err != nil {
		return err
	}
	var next hostItemStart
	_, err = r.s.executors.set(actor, r.asset.ID, req, &executorJobRef{jobID: r.job.ID, confirmedTotal: r.job.ConfirmedTotal,
		inTx: func(tx *gorm.DB, account *model.AssetAccount) (err error) {
			next, err = r.begin(tx, account)
			return err
		}})
	if err != nil && next.audit == nil {
		return err
	}
	if err != nil {
		// 交易可能已提交而回應組裝失敗：以資料庫的現況為準
		exec, ferr := findExecutor(r.s.db, r.asset.ID)
		if ferr != nil || exec == nil || exec.ID != next.exec.ID {
			return err
		}
	}
	r.started(next)
	r.registered, r.newRecord = true, false
	return nil
}

// begin 在撥號之前寫下：佈署紀錄（沒有時建立，產生標記）、開始稽核、項目的關聯識別，以及項目要處理的專用帳號。剛登錄的
// 也在這時記下帳號名的摘要，之後的重試據此認出改過名的。
func (r *hostItemRun) begin(tx *gorm.DB, exec *model.AssetAccount) (hostItemStart, error) {
	n := hostItemStart{exec: exec, prov: r.prov}
	if n.prov == nil {
		marker := make([]byte, model.ExecutorHostMarkerHexLen/2)
		if _, err := rand.Read(marker); err != nil {
			return n, err
		}
		// 來源先照操作者的指定記，主機一回報就以主機的為準（hostValues）。主機沒來得及回報時，
		// 移除靠標記辨認帳號是不是平台建立的，所以標記一律帶給腳本
		origin := model.ExecutorHostOriginCreated
		if r.job.Adopt {
			origin = model.ExecutorHostOriginAdopted
		}
		n.prov = &model.ExecutorHostProvision{AssetAccountID: exec.ID, Origin: origin,
			Marker: hex.EncodeToString(marker), State: model.ExecutorHostStatePending}
		if err := tx.Create(n.prov).Error; err != nil {
			return n, fmt.Errorf("建立佈署紀錄失敗: %w", err)
		}
		n.newRecord = true
	}
	var err error
	if n.audit, err = hostActionAudit(tx, &r.job, &r.item, exec, n.prov.Origin, n.newRecord); err != nil {
		return n, err
	}
	n.audit.Operation, n.audit.CorrelationID = model.AccountOpExecutorHostStart, uuid.NewString()
	if err := writeAssetAccountAudit(r.s.executors.accounts.auditTx, tx, *n.audit, r.actor.UserID, r.actor.Username); err != nil {
		return n, err
	}
	// 步驟結果在交易提交之後才由 started 套用；沒有提交成功（含途中 panic）就維持原樣
	was := r.steps
	defer func() { r.steps = was }()
	r.steps = slices.Clone(was)
	if r.job.Action == model.ExecutorHostActionProvision {
		r.noteOK(model.ExecutorHostStepRegister)
	}
	n.steps = r.steps
	fields := map[string]any{"correlation_id": n.audit.CorrelationID, "executor_account_id": exec.ID, "current_step": model.ExecutorHostStepConnect}
	if r.job.Action != model.ExecutorHostActionRemove {
		// 移除的摘要是操作者確認過的佈署紀錄，送出時就定下
		fields["provision_ref"] = executorRef(r.asset.ID, exec)
	}
	return n, r.update(tx, fields)
}

// hostActionAudit 主機動作的稽核內容，開始與結束共用。origin 為佈署紀錄的來源；registered 表示專用帳號是這一次才登錄的，
// 這時記工作選的鑰匙取得方式，接續先前登錄的則記掛載上的實際來源。
func hostActionAudit(tx *gorm.DB, job *model.ExecutorHostJob, item *model.ExecutorHostJobItem, exec *model.AssetAccount,
	origin string, registered bool) (*model.AssetAccountAudit, error) {
	action := &model.ExecutorHostActionAudit{Action: job.Action,
		Adopt: origin == model.ExecutorHostOriginAdopted || job.Adopt && job.Action != model.ExecutorHostActionRemove}
	if item.SourceAccountID != nil {
		var login []model.AssetAccount
		if err := tx.Unscoped().Where("id = ? AND asset_id = ?", *item.SourceAccountID, item.AssetID).Limit(1).Find(&login).Error; err != nil {
			return nil, err
		}
		action.LoginAccountID = *item.SourceAccountID
		if len(login) > 0 {
			action.LoginUsername = login[0].Username
		}
	}
	if job.Action != model.ExecutorHostActionRemove {
		restricted := item.SourceRestriction != ""
		action.SourceRestricted = &restricted
		if restricted {
			action.SourceCount = strings.Count(item.SourceRestriction, ",") + 1
		}
	}
	var names []string
	if err := tx.Unscoped().Model(&model.Asset{}).Where("id = ?", item.AssetID).Limit(1).Pluck("name", &names).Error; err != nil {
		return nil, err
	}
	a := &model.AssetAccountAudit{AssetID: item.AssetID, AssetName: strings.Join(names, ""), AccountID: exec.ID, Username: exec.Username, HostJobID: job.ID,
		ExecutorSource: exec.ExecutorSource, HostAction: action}
	if job.Action == model.ExecutorHostActionProvision && registered {
		a.ExecutorSource = job.KeySource
	}
	a.CredentialID, a.CredentialScope = credentialAuditRef(tx, exec.CredentialID)
	return a, nil
}

// lockAccounts 依識別由小到大取登入帳號與專用帳號的每帳號互斥。
func (r *hostItemRun) lockAccounts() (unlock func(), reason string) {
	if r.item.SourceAccountID == nil || *r.item.SourceAccountID == 0 {
		return nil, model.ExecutorHostLoginSecretUnavailable
	}
	first, second := min(*r.item.SourceAccountID, r.exec.ID), max(*r.item.SourceAccountID, r.exec.ID)
	busy := func() string {
		if r.ctx.Err() != nil {
			return model.ExecutorHostTimeout
		}
		return model.ExecutorHostAccountBusy
	}
	unlockFirst, err := waitRotationAccountLock(r.ctx, first, r.s.lockWait)
	if err != nil {
		return nil, busy()
	}
	unlockSecond, err := waitRotationAccountLock(r.ctx, second, r.s.lockWait)
	if err != nil {
		unlockFirst()
		return nil, busy()
	}
	return func() { unlockSecond(); unlockFirst() }, ""
}

// prepare 取得互斥之後重讀現況並組出主機動作的參數；回傳的原因碼非空時不撥號。
func (r *hostItemRun) prepare() (q hostRequest, reason string) {
	db := r.s.db
	exec, err := findExecutor(db, r.asset.ID)
	if err != nil {
		return q, model.ExecutorHostUnexpected
	}
	if exec == nil || exec.ID != r.exec.ID || exec.Username != r.exec.Username {
		return q, model.ExecutorHostProvisionOriginChanged
	}
	prov, err := findHostProvision(db, exec.ID)
	if err != nil || prov == nil {
		return q, model.ExecutorHostUnexpected
	}
	r.exec, r.prov = exec, prov
	var login []model.AssetAccount
	if err := db.Where("id = ? AND asset_id = ?", *r.item.SourceAccountID, r.asset.ID).Limit(1).Find(&login).Error; err != nil || len(login) == 0 {
		return q, model.ExecutorHostLoginSecretUnavailable
	}
	switch err := executorMountState(db, &login[0]); {
	case errors.Is(err, ErrExecutorBusy):
		return q, model.ExecutorHostLoginAccountRotating
	case err != nil:
		return q, model.ExecutorHostLoginSecretUnavailable
	}
	// 專用帳號正在改密時，現在的公鑰可能即將作廢，主機移除之後也清不掉平台這一側
	if errors.Is(executorMountState(db, exec), ErrExecutorBusy) {
		return q, model.ExecutorHostAccountBusy
	}
	key, err := effectivePublicKey(db, exec)
	if err != nil {
		return q, model.ExecutorHostUnexpected
	}
	q.ready = r.enterHost
	q.dialing = r.dialing
	r.allowDebug(&q)
	if r.job.Action == model.ExecutorHostActionRemove {
		// 操作者確認的是送出時的那一份紀錄與它的來源，換過就停下
		if prov.Origin != r.item.ProvisionOrigin || provisionRef(r.asset.ID, exec, prov) != r.item.ProvisionRef {
			return hostRequest{}, model.ExecutorHostProvisionOriginChanged
		}
		q.remove = removeParams(exec, prov, key)
		return q, ""
	}
	q.deploy = r.deployParams(key)
	// 這次要寫的清單與紀錄不同時，先標為不確定再送：在中間停掉也不會漏
	if r.item.SourceRestriction != prov.SourceRestriction && !prov.SourceUncertain {
		res := db.Model(&model.ExecutorHostProvision{}).Where("asset_account_id = ?", exec.ID).Update("source_uncertain", true)
		if res.Error != nil || res.RowsAffected == 0 {
			return hostRequest{}, model.ExecutorHostUnexpected
		}
		r.markedUncertain = true
	}
	return q, ""
}

// removeParams 標記不論來源都帶：主機上帳號的標記相符，就是平台建立的，即使紀錄寫的是接管。
func removeParams(exec *model.AssetAccount, prov *model.ExecutorHostProvision, currentKey string) *executorhost.RemoveParams {
	p := &executorhost.RemoveParams{Account: exec.Username, Origin: prov.Origin, Marker: prov.Marker}
	if prov.Origin == model.ExecutorHostOriginAdopted {
		// 還沒確認過的接管沒有記下寫了哪一把，寫的就是現在這把
		if p.DeployedPublicKey = prov.DeployedPublicKey; p.DeployedPublicKey == "" {
			p.DeployedPublicKey = currentKey
		}
		return p
	}
	if prov.HostUID != nil && prov.HostHome != nil && *prov.HostHome != "" {
		p.HostUID, p.HostHome = prov.HostUID, *prov.HostHome
	}
	return p
}

// removeCurrentKey 接管的帳號，移除紀錄上的公鑰之後再移除現在這把。輪替之後紀錄沒有跟上時，主機上兩把都在，
// 而腳本一次只認一把。兩把相同，或主機沒有回報這是接管的帳號（由平台建立而已整個刪除，或帳號已不在）時不做。
//
// 主機在第一次已經寫入，所以第二次不論停在哪裡都不算「確定沒有寫入」，也不回報成功；專用帳號與紀錄留著，
// 重試從第一把重做，那一行已不在時腳本照樣走完。兩次之間以認領時的同一套規則重驗發起者。
func (r *hostItemRun) removeCurrentKey(p *executorhost.RemoveParams, first hostRunResult) hostRunResult {
	if first.Origin != model.ExecutorHostOriginAdopted {
		return first
	}
	key, err := effectivePublicKey(r.s.db, r.exec)
	if err == nil && (key == "" || key == p.DeployedPublicKey) {
		return first
	}
	var second hostRunResult
	if err != nil {
		second = hostFailure(model.ExecutorHostUnexpected)
	} else if reason := r.recheckInitiator(); reason != "" {
		second = hostFailure(reason)
	} else {
		again := *p
		again.DeployedPublicKey = key
		// 不帶 settle：主機在第一次已被改動，沒取得 root 也不能說成沒有改動，所以不提前定案、不查詢
		second = r.dial(hostRequest{remove: &again, dialing: r.dialing})
	}
	second.Phase, second.ScriptSent = first.Phase, true
	second.Origin, second.Secret = first.Origin, first.Secret
	for _, flag := range first.Flags {
		if !slices.Contains(second.Flags, flag) {
			second.Flags = append(second.Flags, flag)
		}
	}
	return second
}

// recheckInitiator 同一個項目要再連一次主機之前，重驗發起者，規則與認領時相同；回傳停下的原因碼。
func (r *hostItemRun) recheckInitiator() string {
	db, gate := r.s.db, r.s.executors.accounts.mgmt
	auth, err := loadJobAuthorization(db, r.job.AuthorizationID)
	if errors.Is(err, errJobAuthorizationQuery) {
		return model.ExecutorHostUnexpected
	}
	if err != nil {
		return model.ExecutorHostAuthorizationRevoked
	}
	stop := restoreStopReason(gate, db, auth)
	if stop == "" {
		stop, _ = revalidateAuthorizationVersion(gate, db, nil, auth,
			CredentialManagementRequest{AssetIDs: []uint{r.asset.ID}}, []string{CapExecutorManage})
	}
	switch stop {
	case "":
		return ""
	case model.ChangeSecretReasonAuthzRevoked, model.ChangeSecretReasonAuthzRestored:
		return model.ExecutorHostAuthorizationRevoked
	default:
		return model.ExecutorHostUnexpected
	}
}

// deployParams 來源清單只取項目上的那一份，不看工作的選項，也不查安全政策。
func (r *hostItemRun) deployParams(key string) *executorhost.DeployParams {
	p := &executorhost.DeployParams{Account: r.exec.Username, Marker: r.prov.Marker, PublicKey: key,
		KeyComment: executorKeyComment(r.exec), SourceRestriction: r.item.SourceRestriction, Adopt: r.job.Adopt}
	if r.prov.DeployedPublicKey != key {
		p.PreviousPublicKey = r.prov.DeployedPublicKey
	}
	// 接管過的帳號不必再指定一次，但主機上要還是同一個帳號。依據是佈署紀錄，不是請求的旗標
	if !p.Adopt && r.prov.Origin == model.ExecutorHostOriginAdopted && r.prov.State == model.ExecutorHostStateDeployed {
		p.ExpectedHostUID = r.prov.HostUID
	}
	return p
}

// dialing 撥號之前記下這一台已開始連線；記不下來就不撥號。
func (r *hostItemRun) dialing() error {
	err := markHostItemDialing(r.s.db, r.item.ID)
	if err != nil {
		log.Printf("[ExecutorHostItem] item=%d dial not recorded: %v", r.item.ID, err)
	}
	return err
}

// dial 撥號並執行。途中的非預期錯誤不能證明主機沒有被寫入，一律當成送出後結果未知。
func (r *hostItemRun) dial(q hostRequest) (res hostRunResult) {
	r.touched = true
	defer func() {
		if recover() != nil {
			log.Printf("[ExecutorHostItem] item=%d host action panic recovered", r.item.ID)
			if r.settled != nil {
				res = *r.settled
				return
			}
			res = hostFailure(model.ExecutorHostUnexpected)
			res.ScriptSent, res.Unknown = true, true
		}
	}()
	return r.s.runHost(r.ctx, q, HostKeyDialContext{AssetID: r.asset.ID, AccountID: *r.item.SourceAccountID,
		UserID: r.actor.UserID, Username: r.actor.Username, ConnectionRef: "executor-host:" + r.open.CorrelationID,
		APIToken: r.actor.APIToken, AddressSetter: HostKeyAddressSetterOf(&r.asset), HostItemID: r.item.ID})
}

// noteHost 把執行器的一個結果拆成連線與主機兩步，回傳停在哪一步。取得 root 才算連線完成，腳本沒有送出就是還沒取得。
func (r *hostItemRun) noteHost(res hostRunResult) string {
	if !res.ScriptSent {
		r.note(hostConnectFailed(res))
		return model.ExecutorHostStepConnect
	}
	r.note(model.ExecutorHostStepResult{Step: model.ExecutorHostStepConnect, Result: model.ExecutorHostStepResultOK, Secret: res.Secret})
	host := model.ExecutorHostStepResult{Step: model.ExecutorHostStepHost, Result: model.ExecutorHostStepResultOK, Flags: res.Flags, Origin: res.Origin}
	if !res.succeeded() {
		host.Result, host.Reason = model.ExecutorHostStepResultFailed, res.Reason
	}
	r.note(host)
	return model.ExecutorHostStepHost
}

// hostValues 主機回報、已驗過形狀的來源、uid 與家目錄。不論這一次的結果為何都保存。
//
// 佈署時主機回報帳號由平台建立而還沒回報 uid 與家目錄：帳號是這一次才要建的，紀錄上的值屬於先前那個
// 帳號，清掉，之後的移除只憑標記。移除時不清：帳號列已不在的主機，要靠紀錄的值核對殘留。
func (r *hostItemRun) hostValues(res hostRunResult) map[string]any {
	v := map[string]any{}
	if res.Origin != "" {
		v["origin"] = res.Origin
	}
	if res.Origin == model.ExecutorHostOriginCreated && r.job.Action != model.ExecutorHostActionRemove {
		v["host_uid"], v["host_home"] = nil, nil
	}
	if res.UID != nil {
		v["host_uid"] = *res.UID
	}
	if res.Home != "" {
		v["host_home"] = res.Home
	}
	return v
}

func (r *hostItemRun) updateProvision(tx *gorm.DB, fields map[string]any) (int64, error) {
	if len(fields) == 0 {
		return 0, nil
	}
	res := tx.Model(&model.ExecutorHostProvision{}).Where("asset_account_id = ?", r.exec.ID).Updates(fields)
	if res.Error != nil {
		return 0, fmt.Errorf("更新佈署紀錄失敗: %w", res.Error)
	}
	return res.RowsAffected, nil
}

// writeEnd 結束稽核，與項目或佈署紀錄的更新同一交易。
func (r *hostItemRun) writeEnd(tx *gorm.DB, status model.AuditStatus, step, reason string) error {
	end, action := *r.open, *r.open.HostAction
	end.Operation, end.Status, end.HostAction = model.AccountOpExecutorHostDone, status, &action
	action.Step, action.ReasonCode, action.Probe = step, reason, r.probe
	return writeAssetAccountAudit(r.s.executors.accounts.auditTx, tx, end, r.actor.UserID, r.actor.Username)
}

// record 主機已完成：更新佈署紀錄並寫結束稽核，接著才做測試登入。
func (r *hostItemRun) record(p *executorhost.DeployParams, res hostRunResult) error {
	return r.tentative(hostStepOK(model.ExecutorHostStepRecord), func() error { return r.recordTx(p, res) })
}

func (r *hostItemRun) recordTx(p *executorhost.DeployParams, res hostRunResult) error {
	err := r.attributed().Transaction(func(tx *gorm.DB) error {
		fields := r.hostValues(res)
		fields["state"] = model.ExecutorHostStateDeployed
		fields["source_restriction"], fields["source_uncertain"] = p.SourceRestriction, false
		fields["deployed_public_key"], fields["source_account_id"] = p.PublicKey, *r.item.SourceAccountID
		fields["deployed_at"] = time.Now()
		n, err := r.updateProvision(tx, fields)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrExecutorStateChanged
		}
		if err := r.writeEnd(tx, model.StatusSuccess, "", ""); err != nil {
			return err
		}
		return r.update(tx, map[string]any{"current_step": model.ExecutorHostStepLoginCheck})
	})
	if err == nil {
		r.open = nil
	}
	return err
}

// closeRecordFailed 主機已完成而佈署紀錄沒有更新成功：專用帳號與標記都留著，重試會核對後重寫同一份。
func (r *hostItemRun) closeRecordFailed(res hostRunResult) error {
	r.note(model.ExecutorHostStepResult{Step: model.ExecutorHostStepRecord, Result: model.ExecutorHostStepResultFailed, Reason: model.ExecutorHostUnexpected})
	return r.closeWith(model.ExecutorHostItemFailed, model.StatusFailure, model.ExecutorHostStepRecord, model.ExecutorHostUnexpected, "",
		func(tx *gorm.DB) error {
			_, err := r.updateProvision(tx, r.hostValues(res))
			return err
		})
}

// closeHost 主機動作沒有成功時的收尾。
//
//   - 確定沒有寫入：撤回這一次剛登錄的專用帳號；只有佈署紀錄是這一次建的就撤回紀錄；接續先前登錄的
//     都不撤回，主機上可能有上一次建到一半的帳號，撤回會丟掉標記。
//   - 其餘：專用帳號、紀錄與標記都留著。
//
// 結果未知記為中斷與「結果不確定」，其他是失敗。
func (r *hostItemRun) closeHost(res hostRunResult) error {
	step := r.noteHost(res)
	if r.probe, r.debug = "", nil; res.Debug != nil {
		r.probe = res.Debug.Probe
		if !res.stored {
			r.debug = res.Debug
		}
		log.Printf("[ExecutorHostItem] item=%d reason=%s probe=%s", r.item.ID, res.Reason, r.probe)
	}
	status, audit := model.ExecutorHostItemFailed, model.StatusFailure
	if res.Unknown {
		status, audit = model.ExecutorHostItemInterrupted, model.StatusUnknown
	}
	if res.wroteNothing() && r.registered {
		err := r.tentative(model.ExecutorHostStepResult{Step: model.ExecutorHostStepRegister, Result: model.ExecutorHostStepResultReverted},
			func() error { return r.closeWith(status, audit, step, res.Reason, res.Diagnostic, r.revert) })
		if err == nil || errors.Is(err, ErrExecutorHostItemNotRunning) {
			return err
		}
		// 撤不回來也要把項目與稽核收掉；登錄仍記為完成，專用帳號看得到、可以重試或清除
		log.Printf("[ExecutorHostItem] item=%d revert failed: %v", r.item.ID, err)
	}
	return r.closeWith(status, audit, step, res.Reason, res.Diagnostic, func(tx *gorm.DB) error {
		if res.wroteNothing() && r.newRecord {
			return deleteExecutorHostProvisions(tx, []uint{r.exec.ID})
		}
		fields := r.hostValues(res)
		if res.wroteNothing() && r.markedUncertain {
			fields["source_uncertain"] = false
		}
		_, err := r.updateProvision(tx, fields)
		return err
	})
}

// closeWith 同一交易寫入平台側的變更、結束稽核與項目的結束。
func (r *hostItemRun) closeWith(status string, audit model.AuditStatus, step, reason, diagnostic string, platform func(*gorm.DB) error) error {
	if diagnostic != "" {
		for i := range r.steps {
			r.steps[i].HasDiagnostic = r.steps[i].HasDiagnostic || r.steps[i].Step == step
		}
	}
	err := r.attributed().Transaction(func(tx *gorm.DB) error {
		if err := platform(tx); err != nil {
			return err
		}
		if err := r.writeEnd(tx, audit, step, reason); err != nil {
			return err
		}
		fields := r.endFields(status, step, reason)
		fields["diagnostic"] = capDiagnostic(diagnostic)
		if r.debug != nil {
			fields["debug_info"] = r.debugText(r.debug)
		}
		return r.update(tx, fields)
	})
	if err == nil {
		r.open = nil
	}
	return err
}

// 項目上保存的主機訊息的上限，含截斷標示。主機回報的每一列已各自限長、只收可列印的 ASCII，所以字元數就是位元組數。
const (
	hostDiagnosticMax = 4000
	hostDiagnosticCut = "\n[truncated]"
)

func capDiagnostic(s string) string {
	if len(s) <= hostDiagnosticMax {
		return s
	}
	return s[:hostDiagnosticMax-len(hostDiagnosticCut)] + hostDiagnosticCut
}

// revert 撤回這一次登錄的專用帳號，項目上的摘要一併清空：沒有要接續的對象了，重試時重新登錄。已經被別人清除或更換時
// 沒有東西要撤回，摘要留著；改過名的不撤回，回錯由呼叫端照「登錄還在」收尾。
func (r *hostItemRun) revert(tx *gorm.DB) error {
	id := r.exec.ID
	err := r.s.executors.clearTx(tx, r.asset.ID, &id, r.jobRef(nil), r.actor.UserID, r.actor.Username)
	switch {
	case err == nil:
		return r.update(tx, map[string]any{"provision_ref": ""})
	case errors.Is(err, errExecutorRenamed):
		return err
	case errors.Is(err, ErrExecutorStateChanged), errors.Is(err, ErrAssetExecutorNotFound):
		return nil
	}
	return err
}

func (r *hostItemRun) jobRef(inTx func(*gorm.DB, *model.AssetAccount) error) *executorJobRef {
	ref := &executorJobRef{jobID: r.job.ID, correlationID: r.item.CorrelationID, username: r.exec.Username, inTx: inTx}
	if r.open != nil {
		ref.correlationID = r.open.CorrelationID
	}
	return ref
}

// clear 主機上已移除，以既有的清除移除平台上的專用帳號，結束稽核與項目同一交易。res 為 nil 表示
// 主機步驟在先前的項目已完成，這一次沒有主機動作。專用帳號在這之前改了名或換過的不清除。
func (r *hostItemRun) clear(res *hostRunResult) error {
	if res != nil {
		if err := r.enter(model.ExecutorHostStepClear); err != nil {
			log.Printf("[ExecutorHostItem] item=%d step not saved: %v", r.item.ID, err)
		}
	}
	id := r.exec.ID
	err := r.tentative(hostStepOK(model.ExecutorHostStepClear), func() error {
		return r.s.executors.clear(r.initiator, r.asset.ID, &id, r.jobRef(func(tx *gorm.DB, _ *model.AssetAccount) error {
			if r.open != nil {
				if err := r.writeEnd(tx, model.StatusSuccess, "", ""); err != nil {
					return err
				}
			}
			return r.update(tx, r.endFields(model.ExecutorHostItemSucceeded, "", ""))
		}))
	})
	if err == nil {
		r.open = nil
		return nil
	}
	log.Printf("[ExecutorHostItem] item=%d clear failed: %v", r.item.ID, err)
	if r.open == nil {
		return r.fail(model.ExecutorHostStepClear, r.changedOr(err, model.ExecutorHostClearFailed))
	}
	r.note(model.ExecutorHostStepResult{Step: model.ExecutorHostStepClear, Result: model.ExecutorHostStepResultFailed, Reason: model.ExecutorHostClearFailed})
	return r.closeWith(model.ExecutorHostItemFailed, model.StatusFailure, model.ExecutorHostStepClear, model.ExecutorHostClearFailed, res.Diagnostic,
		func(tx *gorm.DB) error {
			_, err := r.updateProvision(tx, r.hostValues(*res))
			return err
		})
}
