package asset

import (
	"errors"
	"slices"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// attach 僅登錄平台掛載。沿用已成功的登錄時，核對原專用帳號，不再申請掛載能力。
func (r *hostItemRun) attach() (bool, error) {
	if r.item.ExecutorAccountID != nil || r.done(model.ExecutorHostStepRegister) {
		if ended, err := r.sameExecutor(); ended || err != nil {
			return ended, err
		}
		if !r.done(model.ExecutorHostStepRegister) {
			return true, r.fail(model.ExecutorHostStepRegister, model.ExecutorHostProvisionOriginChanged)
		}
		if !r.job.WantsInventory() {
			return true, r.end(model.ExecutorHostItemSucceeded, "", "")
		}
		return false, nil
	}
	req, err := hostRegisterRequest(&r.job)
	if err != nil || r.job.ConfirmedTotal == nil {
		return true, r.fail(model.ExecutorHostStepRegister, model.ExecutorHostRegisterFailed)
	}
	var account *model.AssetAccount
	// 認領後還可能撤權。在拓撲鎖內重取限定角色，再以同一交易重驗來源、設定與更新進度。
	err = r.tentative(hostStepOK(model.ExecutorHostStepRegister), func() error {
		return r.s.db.WithContext(hostJobAttribution(&r.job)).Transaction(func(tx *gorm.DB) error {
			svc := r.s.executors
			if err := svc.accounts.assets.lockTopologyTx(tx); err != nil {
				return err
			}
			actor, _, err := recheckAPIToken(r.initiator, r.s.tokens, tx, r.job.APITokenID)
			if err != nil {
				return err
			}
			if err = svc.requireSourceCaps(actor, tx, req, r.asset.ID, 0); err != nil {
				return err
			}
			ref := &executorJobRef{jobID: r.job.ID, confirmedTotal: r.job.ConfirmedTotal, attach: true}
			account, err = svc.setTx(actor, tx, r.asset.ID, req, preparedSecret{}, ref, credentialAttachRequest{})
			if err != nil {
				return err
			}
			fields := map[string]any{"current_step": model.ExecutorHostStepLoginCheck}
			if !r.job.WantsInventory() {
				fields = r.endFields(model.ExecutorHostItemSucceeded, "", "")
			}
			fields["executor_account_id"], fields["provision_ref"] = account.ID, executorRef(r.asset.ID, account)
			return r.update(tx, fields)
		})
	})
	switch {
	case err == nil:
		r.exec = account
		r.item.ExecutorAccountID = &account.ID
		r.item.ProvisionRef = executorRef(r.asset.ID, account)
		return !r.job.WantsInventory(), nil
	case errors.Is(err, ErrExecutorHostItemNotRunning):
		return true, err
	case errors.Is(err, ErrExecutorStateChanged):
		return true, r.skip(model.ExecutorHostSkipExecutorExists)
	case authorizationDenied(err):
		return true, r.end(model.ExecutorHostItemCancelled, "", hostAuthorizationLost(&r.job))
	case errors.Is(err, ErrCredentialRotationActive), errors.Is(err, ErrCredentialOutOfSync):
		return true, r.fail(model.ExecutorHostStepRegister, model.ExecutorHostAccountBusy)
	default:
		return true, r.fail(model.ExecutorHostStepRegister, model.ExecutorHostRegisterFailed)
	}
}

type ExecutorAttachAssets struct {
	LoginFailed []uint `json:"login_failed"`
	Untested    []uint `json:"untested"`
}

// attachResult 先看步驟，狀態本身無法分辨只差盤點的重試與未掛上就取消的項目。
func (i *hostJobItem) attachResult(cancelled bool) string {
	switch {
	case i.Status == model.ExecutorHostItemQueued || i.Status == model.ExecutorHostItemRunning:
		return "pending"
	case !hostStepDone(i.steps, model.ExecutorHostStepRegister):
		switch i.Status {
		case model.ExecutorHostItemSkipped:
			if i.StartedAt == nil {
				return "precheck_skipped"
			}
			return "runtime_skipped"
		case model.ExecutorHostItemCancelled:
			return "cancelled"
		default:
			return "attach_failed"
		}
	case i.InventoryScanID != nil:
		if cancelled {
			return "inventory_cancelled"
		}
		return "inventory_started"
	case hostStepDone(i.steps, model.ExecutorHostStepLoginCheck):
		return "inventory_not_accepted"
	}
	if v := i.step(model.ExecutorHostStepLoginCheck); v != nil && v.LoginCheck != nil {
		return "login_failed"
	}
	return "untested"
}

func (out *ExecutorHostJobSummary) describeAttach(db *gorm.DB, items []hostJobItem) error {
	cancelled, err := cancelledInventories(db, items)
	if err != nil {
		return err
	}
	counts := map[string]int{
		"pending": 0, "precheck_skipped": 0, "runtime_skipped": 0, "cancelled": 0, "attach_failed": 0,
		"inventory_cancelled": 0, "inventory_started": 0, "inventory_not_accepted": 0, "login_failed": 0, "untested": 0,
	}
	failures := map[string]int{}
	assets := &ExecutorAttachAssets{LoginFailed: []uint{}, Untested: []uint{}}
	interrupted, accepted := 0, 0
	for idx := range items {
		i := &items[idx]
		key := i.attachResult(i.InventoryScanID != nil && cancelled[*i.InventoryScanID] != nil)
		counts[key]++
		switch key {
		case "login_failed":
			failures[i.step(model.ExecutorHostStepLoginCheck).LoginCheck.Code]++
			assets.LoginFailed = append(assets.LoginFailed, i.AssetID)
		case "untested":
			assets.Untested = append(assets.Untested, i.AssetID)
		case "attach_failed":
			if i.Status == model.ExecutorHostItemInterrupted {
				interrupted++
			}
		case "inventory_started":
			if i.Status == model.ExecutorHostItemInterrupted {
				accepted++
			}
		}
	}
	out.AttachCounts, out.AttachLoginFailures, out.AttachAssets = counts, failures, assets
	out.AttachInterrupted, out.InventoryInterrupted = &interrupted, &accepted
	return nil
}

// 整份工作只有一個登入失敗分組。僅用全工作結果判定是否預選，不回傳不可見項目的台數與結果。
func attachPasswordRejected(db *gorm.DB, job *model.ExecutorHostJob) (bool, error) {
	if job.Action != model.ExecutorHostActionAttach || job.Status == model.ExecutorHostJobRunning {
		return false, nil
	}
	var items []model.ExecutorHostJobItem
	if err := db.Select("reason_code", "step_results").Where("job_id=? AND reason_code=?", job.ID, model.ExecutorHostLoginCheckFailed).Find(&items).Error; err != nil {
		return false, err
	}
	return slices.ContainsFunc(items, func(i model.ExecutorHostJobItem) bool { return authFailure(&i) }), nil
}

func (i *hostJobItem) retryForJob(attach, blocked bool) string {
	c := retryCategory(i)
	if attach && c != "" && i.ReasonCode == model.ExecutorHostLoginCheckFailed {
		if blocked {
			return ExecutorHostRetryCredentialCheck
		}
		return ExecutorHostRetryReady
	}
	return c
}
