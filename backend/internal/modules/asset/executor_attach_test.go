package asset

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

func attachReq(t *testing.T, c uint, check bool, ids ...uint) *ExecutorHostJobRequest {
	t.Helper()
	var req ExecutorHostJobRequest
	raw, err := json.Marshal(map[string]any{"action": "attach", "asset_ids": ids, "shared_credential_id": c, "run_login_check": check, "confirmed_total": len(ids)})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &req))
	return &req
}

func TestAttachWorkflow(t *testing.T) {
	for _, check := range []bool{false, true} {
		t.Run(fmt.Sprint(check), func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			ids := e.hosts("attach", 3)
			c := e.sharedKey("test", "Upper")
			req := attachReq(t, c, check, ids...)
			pre, err := e.jobs.Precheck(adminCtx(), req)
			require.NoError(t, err)
			require.Equal(t, 3, pre.RunCount)
			require.Equal(t, 3, *pre.SharedKeyTotal)
			raw, err := json.Marshal(pre)
			require.NoError(t, err)
			if !check {
				require.Contains(t, string(raw), `"first_contact_count":null`)
			}
			j := e.submit(req)
			e.drain()
			for _, it := range e.itemsOf(j.ID) {
				require.Equal(t, model.ExecutorHostItemSucceeded, it.Status, it.ReasonCode)
				require.NotNil(t, it.ExecutorAccountID)
			}
			require.Empty(t, e.dials())
			var n int64
			require.NoError(t, e.db.Model(&model.ExecutorHostProvision{}).Count(&n).Error)
			require.Zero(t, n)
			sum, err := e.jobs.Get(adminCtx(), j.ID)
			require.NoError(t, err)
			raw, err = json.Marshal(sum)
			require.NoError(t, err)
			require.Contains(t, string(raw), fmt.Sprintf(`"run_login_check":%t`, check))
			if check {
				require.Contains(t, string(raw), `"inventory_started":3`)
			} else {
				require.Nil(t, sum.FirstTrust)
				require.Contains(t, string(raw), `"untested":3`)
			}
		})
	}
}

func TestAttachRequest(t *testing.T) {
	for _, x := range []struct{ k, v string }{{"adopt", "false"}, {"login_account_id", "1"}, {"run_inventory", "false"}, {"key_source", `"shared"`}, {"source_mode", `"none"`}, {"source_unknown_mode", `"skip"`}, {"account_name", `"x"`}, {"shared_credential_name", `""`}, {"shared_credential_ownership", "null"}, {"confirmed_remove", "null"}} {
		var r ExecutorHostJobRequest
		require.NoError(t, json.Unmarshal([]byte(fmt.Sprintf(`{"action":"attach","asset_ids":[1],"shared_credential_id":1,"%s":%s}`, x.k, x.v)), &r))
		_, err := newHostJobSpec(&r)
		require.Equal(t, hostJobField(x.k), err, x.k)
	}
	c := uint(1)
	r := ExecutorHostJobRequest{Action: "attach", AssetIDs: []uint{1}}
	_, err := newHostJobSpec(&r)
	require.Equal(t, hostJobField("shared_credential_id"), err)
	r.SharedCredentialID = &c
	def, err := newHostJobSpec(&r)
	require.NoError(t, err)
	yes := true
	r.RunLoginCheck = &yes
	explicit, err := newHostJobSpec(&r)
	require.NoError(t, err)
	require.Equal(t, def, explicit)
	yes = false
	no, err := newHostJobSpec(&r)
	require.NoError(t, err)
	require.False(t, no.runInventory)
	for _, action := range []string{"verify", "provision", "redeploy", "remove"} {
		r.Action = action
		_, err = newHostJobSpec(&r)
		require.Equal(t, hostJobField("run_login_check"), err)
	}
}

func TestAttachSkipAndRuntime(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("skip", 8)
	c := e.sharedKey("a", "svc")
	e.executor(ids[0], nil)
	require.NoError(t, e.db.Model(&model.Asset{}).Where("id=?", ids[1]).Update("protocol", model.ProtocolRDP).Error)
	setLogin := func(i int) {
		require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id=?", ids[i]).Update("username", "svc").Error)
	}
	setLogin(2)
	e.submit(provisionReq(ids[3]))
	require.NoError(t, e.db.Where("asset_id=?", ids[4]).Delete(&model.AssetAccount{}).Error)
	req := attachReq(t, c, false, ids...)
	req.ConfirmedTotal = nil
	p, err := e.jobs.Precheck(adminCtx(), req)
	require.NoError(t, err)
	for idx, why := range []string{model.ExecutorHostSkipExecutorExists, model.ExecutorHostSkipPlatformUnsupported, model.ExecutorHostSkipAccountNameTaken, model.ExecutorHostSkipItemActive, ""} {
		require.Equal(t, why, p.Items[idx].ReasonCode)
	}
	_, err = e.jobs.SubmitJob(adminCtx(), req)
	var count *ExecutorSharedHostCountError
	require.ErrorAs(t, err, &count)
	require.Equal(t, 4, count.Count)
	req.ConfirmedTotal = iptr(4)
	j := e.submit(req)
	previous := e.executor(ids[5], nil)
	setLogin(6)
	e.drain()
	it := e.itemsOf(j.ID)
	require.Equal(t, model.ExecutorHostSkipExecutorExists, it[ids[5]].ReasonCode)
	current, err := findExecutor(e.db, ids[5])
	require.NoError(t, err)
	require.Equal(t, previous, current.ID)
	require.Equal(t, model.ExecutorHostRegisterFailed, it[ids[6]].ReasonCode)
	require.Equal(t, model.ExecutorHostItemSucceeded, it[ids[4]].Status)
	s := e.summary(j.ID)
	for k, n := range map[string]int{"runtime_skipped": 1, "precheck_skipped": 4, "attach_failed": 1, "untested": 2} {
		require.Equal(t, n, s.AttachCounts[k], k)
	}
	next := e.hosts("rotate", 2)
	q := attachReq(t, c, false, next[0])
	q.ConfirmedTotal = iptr(3)
	sub := e.submit(q)
	require.NoError(t, e.db.Model(&model.Credential{}).Where("id=?", c).Update("active_rotation_id", 1).Error)
	res, err := e.jobs.Precheck(adminCtx(), attachReq(t, c, false, next[1]))
	require.NoError(t, err)
	require.Equal(t, model.ExecutorHostSkipCredentialRotating, res.Items[0].ReasonCode)
	e.drain()
	require.Equal(t, model.ExecutorHostAccountBusy, e.itemsOf(sub.ID)[next[0]].ReasonCode)
}

func TestAttachRetryTotalAndAuthorization(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("total", 5)
	c := e.sharedKey("a", "svc")
	a := e.submit(attachReq(t, c, false, ids[0]))
	b := attachReq(t, c, false, ids[1])
	p, err := e.jobs.Precheck(adminCtx(), b)
	require.NoError(t, err)
	require.Equal(t, 2, *p.SharedKeyTotal)
	b.ConfirmedTotal = iptr(2)
	e.submit(b)
	_, err = e.jobs.Cancel(adminCtx(), a.ID)
	require.NoError(t, err)
	key := e.summary(a.ID).RetryGroups[0]
	r := pickGroups(ExecutorHostRetryKey{key.Category, key.ReasonCode})
	n := e.jobCount()
	_, err = e.jobs.Retry(adminCtx(), a.ID, r)
	var count *ExecutorSharedHostCountError
	require.ErrorAs(t, err, &count)
	require.Equal(t, 2, count.Count)
	require.Equal(t, n, e.jobCount())
	r.ConfirmedTotal = &count.Count
	next, err := e.jobs.Retry(adminCtx(), a.ID, r)
	require.NoError(t, err)
	e.drain()
	require.False(t, *e.summary(next.ID).RunLoginCheck)
	require.Zero(t, e.scans)
	q := attachReq(t, c, true, ids[2:4]...)
	q.ConfirmedTotal = iptr(4)
	j := e.submit(q)
	e.noScan = true
	require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id=?", ids[3]).Update("username", "svc").Error)
	e.drain()
	require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id=?", ids[3]).Update("username", "seed").Error)
	e.auth.denyFor(1, CredCapBind)
	n = e.jobCount()
	_, err = e.jobs.Retry(adminCtx(), j.ID, &ExecutorHostRetryRequest{})
	require.Error(t, err)
	require.Equal(t, n, e.jobCount())
	e.noScan = false
	e.check = func(uint) *ExecutorLoginCheckResult { t.Fatal("不應重做登入"); return nil }
	x, err := e.jobs.Retry(adminCtx(), j.ID, pickGroups(ExecutorHostRetryKey{ExecutorHostRetryReady, model.ExecutorHostInventoryNotAccepted}))
	require.NoError(t, err)
	e.drain()
	require.EqualValues(t, 1, e.scans)
	require.Equal(t, model.ExecutorHostItemSucceeded, e.itemsOf(x.ID)[ids[2]].Status)
}

func TestAttachGroupedLogin(t *testing.T) {
	for _, secret := range []string{model.ExecutorHostSecretPassword, model.ExecutorHostSecretKey} {
		t.Run(secret, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			ids := e.hosts("login", 3)
			codes := map[uint]string{ids[0]: model.ExecCheckLoginFailed, ids[1]: model.ExecCheckConnectionFailed, ids[2]: model.ExecCheckEscalationDenied}
			e.check = func(id uint) *ExecutorLoginCheckResult { r := checkRejected(secret); r.Code = codes[id]; return r }
			j := e.submit(attachReq(t, e.sharedKey("a", "svc"), true, ids...))
			e.drain()
			s := e.summary(j.ID)
			require.Equal(t, 3, s.AttachCounts["login_failed"])
			require.Len(t, s.AttachLoginFailures, 3)
			require.Equal(t, ids, s.AttachAssets.LoginFailed)
			require.Len(t, s.RetryGroups, 1)
			g := s.RetryGroups[0]
			require.Equal(t, 3, g.Count)
			require.Equal(t, 3, g.CheckOnlyCount)
			require.Equal(t, secret == model.ExecutorHostSecretKey, g.DefaultSelected)
			items, total, err := e.jobs.Items(adminCtx(), j.ID, ExecutorHostItemQuery{Category: g.Category, Page: 1, PageSize: 10})
			require.NoError(t, err)
			require.EqualValues(t, 3, total)
			for _, it := range items {
				require.Equal(t, "login_failed", it.AttachResult)
			}
			e.scope.limited[1] = true
			e.scope.set(ids[0], true)
			e.scope.set(ids[1], true)
			partial := e.summary(j.ID)
			require.Equal(t, g.Category, partial.RetryGroups[0].Category)
			require.Equal(t, []uint{ids[2]}, partial.AttachAssets.LoginFailed)
			e.scope.limited[1] = false
			e.scope.set(ids[0], false)
			e.scope.set(ids[1], false)
			next, err := e.jobs.Retry(adminCtx(), j.ID, &ExecutorHostRetryRequest{})
			if secret == model.ExecutorHostSecretPassword {
				require.ErrorIs(t, err, ErrExecutorHostRetryEmpty)
			} else {
				require.NoError(t, err)
				require.Equal(t, 3, next.ItemCount)
				e.drain()
			}
			next, err = e.jobs.Retry(adminCtx(), j.ID, pickGroups(ExecutorHostRetryKey{g.Category, g.ReasonCode}))
			require.NoError(t, err)
			require.Equal(t, 3, next.ItemCount)
		})
	}
}

func TestAttachStop(t *testing.T) {
	for _, secret := range []string{model.ExecutorHostSecretPassword, model.ExecutorHostSecretKey} {
		t.Run(secret, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			e.accounts.WithSystemAlertSink(newFakeAlertSink())
			e.check = func(uint) *ExecutorLoginCheckResult { return checkRejected(secret) }
			j := e.submitAs(tokenJobCtx(), attachReq(t, e.sharedKey("test", "svc"), true, e.hosts("stop", 8)...))
			e.drain()
			s := e.summary(j)
			var rows []model.AuditLog
			require.NoError(t, e.db.Where("details LIKE ?", "%executor_host_job_stop%").Find(&rows).Error)
			if secret == model.ExecutorHostSecretPassword {
				require.Equal(t, 5, s.AttachCounts["login_failed"])
				require.Equal(t, 3, s.AttachCounts["cancelled"])
				require.Len(t, rows, 1)
				require.Equal(t, jobToken, tokenOf(rows[0]))
				var d hostJobStopAudit
				require.NoError(t, json.Unmarshal([]byte(rows[0].Details), &d))
				require.Equal(t, 3, d.CancelledCount)
				require.Equal(t, model.ExecutorHostConsecutiveAuthFailures, d.ReasonCode)
				for _, it := range e.itemsOf(j) {
					if it.Status == model.ExecutorHostItemCancelled {
						require.Nil(t, it.ExecutorAccountID)
					}
				}
			} else {
				require.Empty(t, rows)
				require.Equal(t, 8, s.AttachCounts["login_failed"])
			}
		})
	}
}

func TestAttachAlerts(t *testing.T) {
	e := secretAlertEnv(t)
	for _, level := range []string{"medium", "high"} {
		require.NoError(t, e.db.Create(&model.NotificationChannel{Name: level, Type: "webhook", URL: "https://example.invalid/" + level, Enabled: true, Language: "zh-TW", MinSeverity: level}).Error)
	}
	var want []secretAlert
	for _, kind := range []string{attachedAlert, ownSecretAlert} {
		ids := e.hosts(kind, 3)
		e.executor(ids[0], nil)
		key := e.sharedKey(kind, "svc")
		if kind == attachedAlert {
			e.secretReason(key, model.CredentialVersionReasonGenerated)
		}
		req := attachReq(t, key, true, ids...)
		req.ConfirmedTotal = iptr(2)
		e.check = func(uint) *ExecutorLoginCheckResult { return checkRejected(model.ExecutorHostSecretKey) }
		job := e.submitAs(tokenJobCtx(), req)
		w := hostJobAlert(kind, job, 2, kind)
		w.params["action"] = "attach"
		want = append(want, w)
		e.drain()
		next, err := e.jobs.Retry(tokenJobCtx(), job, &ExecutorHostRetryRequest{})
		require.NoError(t, err)
		require.Equal(t, 2, next.ItemCount)
		e.drain()
	}
	e.requireSecretAlerts(want...)
	var deliveries []model.NotificationDelivery
	require.NoError(t, e.db.Find(&deliveries).Error)
	var got []string
	for _, d := range deliveries {
		got = append(got, d.DestName+"/"+d.Severity)
	}
	require.ElementsMatch(t, []string{"medium/medium", "medium/high", "high/high"}, got)
}

func TestAttachInventoryRetry(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprint(changed), func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			id := e.hosts("retry", 1)[0]
			e.noScan = true
			j := e.submit(attachReq(t, e.sharedKey("test", "svc"), true, id))
			e.drain()
			s := e.summary(j.ID)
			require.Equal(t, 1, s.AttachCounts["inventory_not_accepted"])
			require.Equal(t, 1, s.RetryGroups[0].InventoryOnlyCount)
			if changed {
				require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("id=?", *e.itemsOf(j.ID)[id].ExecutorAccountID).Update("username", "new").Error)
			}
			e.noScan = false
			e.check = func(uint) *ExecutorLoginCheckResult { t.Fatal("不可重做測試登入"); return nil }
			next, err := e.jobs.Retry(adminCtx(), j.ID, &ExecutorHostRetryRequest{})
			require.NoError(t, err)
			e.drain()
			it := e.itemsOf(next.ID)[id]
			if changed {
				require.Zero(t, e.scans)
				require.Equal(t, model.ExecutorHostProvisionOriginChanged, it.ReasonCode)
			} else {
				require.EqualValues(t, 1, e.scans)
				require.Equal(t, model.ExecutorHostItemSucceeded, it.Status)
			}
		})
	}
}

// 同一批的十種摘要。刻意留下進行中與已掛載卻取消的列，避免只照狀態歸類。
func TestAttachTenResults(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("summary", 10)
	j := e.submit(attachReq(t, e.sharedKey("test", "svc"), true, ids...))
	now := time.Now()
	scan := model.HostAccountScan{AssetID: ids[5], Status: model.HostAccountScanCancelled}
	require.NoError(t, e.db.Create(&scan).Error)
	reg := hostStepOK(model.ExecutorHostStepRegister)
	pass := hostStepOK(model.ExecutorHostStepLoginCheck)
	rejected := model.ExecutorHostStepResult{Step: model.ExecutorHostStepLoginCheck, Result: model.ExecutorHostStepResultFailed, LoginCheck: &model.ExecutorHostLoginCheck{Code: model.ExecCheckLoginFailed}}
	cases := []struct {
		key, status string
		started     *time.Time
		scan        *uint
		steps       []model.ExecutorHostStepResult
	}{
		{"pending", "queued", nil, nil, nil}, {"precheck_skipped", "skipped", nil, nil, nil}, {"runtime_skipped", "skipped", &now, nil, nil}, {"cancelled", "cancelled", nil, nil, nil}, {"attach_failed", "interrupted", &now, nil, nil},
		{"inventory_cancelled", "succeeded", &now, &scan.ID, []model.ExecutorHostStepResult{reg, pass}}, {"inventory_started", "interrupted", &now, uptr(scan.ID + 1), []model.ExecutorHostStepResult{reg, pass}}, {"inventory_not_accepted", "cancelled", nil, nil, []model.ExecutorHostStepResult{reg, pass}}, {"login_failed", "failed", &now, nil, []model.ExecutorHostStepResult{reg, rejected}}, {"untested", "interrupted", &now, nil, []model.ExecutorHostStepResult{reg}},
	}
	for i, c := range cases {
		raw, err := json.Marshal(c.steps)
		require.NoError(t, err)
		require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("job_id=? AND asset_id=?", j.ID, ids[i]).Updates(map[string]any{"status": c.status, "started_at": c.started, "inventory_scan_id": c.scan, "step_results": string(raw)}).Error)
	}
	s := e.summary(j.ID)
	require.Len(t, s.AttachCounts, len(cases))
	for _, c := range cases {
		require.Equal(t, 1, s.AttachCounts[c.key], c.key)
	}
	require.Equal(t, 1, *s.AttachInterrupted)
	require.Equal(t, 1, *s.InventoryInterrupted)
	require.Equal(t, []uint{ids[9]}, s.AttachAssets.Untested)
	require.Equal(t, []uint{ids[8]}, s.AttachAssets.LoginFailed)
	require.Equal(t, 1, s.AttachLoginFailures[model.ExecCheckLoginFailed])
}

func TestAttachRetryCancelled(t *testing.T) {
	for _, reason := range []string{model.ExecutorHostCancelledByUser, model.ExecutorHostConsecutiveAuthFailures, model.ExecutorHostTokenRevoked} {
		t.Run(reason, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			ids := e.hosts("mixed", 4)
			j := e.submit(attachReq(t, e.sharedKey("test", "svc"), true, ids...))
			require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id=?", ids[0]).Update("username", "svc").Error)
			e.check = func(id uint) *ExecutorLoginCheckResult {
				if id == ids[1] {
					return checkRejected(model.ExecutorHostSecretKey)
				}
				return checkPassed()
			}
			e.drain()
			require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id=?", ids[0]).Update("username", "seed").Error)
			for i := 2; i < 4; i++ {
				it := e.itemsOf(j.ID)[ids[i]]
				var steps []model.ExecutorHostStepResult
				require.NoError(t, json.Unmarshal([]byte(it.StepResults), &steps))
				fields := map[string]any{"status": model.ExecutorHostItemInterrupted, "reason_code": model.ExecutorHostInterrupted}
				if i == 2 {
					raw, err := json.Marshal(steps[:2])
					require.NoError(t, err)
					fields["step_results"] = string(raw)
					fields["inventory_scan_id"] = nil
				}
				require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("id=?", it.ID).Updates(fields).Error)
			}
			var counts [4]int
			for _, g := range e.summary(j.ID).RetryGroups {
				require.Zero(t, g.HostWriteCount+g.ClearOnlyCount)
				require.Equal(t, g.Count, g.AttachCount+g.CheckOnlyCount+g.InventoryOnlyCount+g.AlreadyAcceptedCount)
				counts[0] += g.AttachCount
				counts[1] += g.CheckOnlyCount
				counts[2] += g.InventoryOnlyCount
				counts[3] += g.AlreadyAcceptedCount
			}
			require.Equal(t, [4]int{1, 1, 1, 1}, counts)
			retry, err := e.jobs.Retry(adminCtx(), j.ID, &ExecutorHostRetryRequest{})
			require.NoError(t, err)
			require.Equal(t, 4, retry.ItemCount)
			if reason == model.ExecutorHostCancelledByUser {
				_, err = e.jobs.Cancel(adminCtx(), retry.ID)
			} else {
				err = e.db.Transaction(func(tx *gorm.DB) error { return e.jobs.stopQueued(tx, retry.ID, reason) })
			}
			require.NoError(t, err)
			for _, it := range e.itemsOf(retry.ID) {
				require.Equal(t, reason, it.ReasonCode)
			}
			s := e.summary(retry.ID)
			for _, key := range []string{"untested", "inventory_not_accepted", "cancelled", "inventory_started"} {
				require.Equal(t, 1, s.AttachCounts[key], key)
			}
		})
	}
}

func TestAttachNoPublicKeyAndBusy(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("busy", 2)
	c := e.sharedKey("shared", "svc")
	require.NoError(t, e.db.Model(&model.CredentialSecretVersion{}).Where("credential_id=?", c).Update("public_key", "").Error)
	e.checkErr = func(id uint) (*ExecutorLoginCheckResult, error) {
		if id == ids[0] {
			return nil, ErrExecutorCheckBusy
		}
		return nil, ErrExecutorCheckRateLimited
	}
	j := e.submit(attachReq(t, c, true, ids...))
	e.drain()
	s := e.summary(j.ID)
	require.Nil(t, s.AttachCredential)
	require.Empty(t, s.AccountName)
	e.exec.credVisibility = sharedVisible{map[uint]bool{c: true}}
	s = e.summary(j.ID)
	require.NotNil(t, s.AttachCredential)
	require.Equal(t, "missing_public_key", *s.AttachCredential.DeployBlockReason)
	require.Equal(t, 2, s.AttachCounts["untested"])
	require.Empty(t, s.AttachLoginFailures)
	for _, it := range e.itemsOf(j.ID) {
		require.NotNil(t, it.ExecutorAccountID)
		require.Equal(t, model.ExecutorHostAccountBusy, it.ReasonCode)
	}
}

func TestAttachSubmissionOptions(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	for i, check := range []bool{false, true} {
		id := e.hosts(fmt.Sprint(i), 1)[0]
		c := e.sharedKey(fmt.Sprint(i), "svc")
		req := attachReq(t, c, check, id)
		pre, err := e.jobs.Precheck(adminCtx(), req)
		require.NoError(t, err)
		require.Equal(t, check, pre.Items[0].FirstContact)
		if check {
			require.Equal(t, 1, *pre.FirstContactCount)
		} else {
			require.Nil(t, pre.FirstContactCount)
		}
		j := e.submit(req)
		rows, _, err := e.jobs.List(adminCtx(), 1, 10)
		require.NoError(t, err)
		require.Equal(t, j.ID, rows[0].ID)
		require.Equal(t, check, *rows[0].RunLoginCheck)
		var log model.AuditLog
		require.NoError(t, e.db.Where("details LIKE ?", "%executor_host_job_submit%").Last(&log).Error)
		var d hostJobAuditDetails
		require.NoError(t, json.Unmarshal([]byte(log.Details), &d))
		require.Equal(t, j.ID, d.JobID)
		require.Equal(t, check, *d.RunLoginCheck)
		require.Equal(t, c, *d.SharedCredentialID)
		require.Equal(t, 1, *d.ConfirmedTotal)
	}
}

// 正在測試登入的那一台算進行中，不算還沒測試或沒掛上
func TestAttachLoginInProgressCountsAsPending(t *testing.T) {
	e := secretAlertEnv(t)
	ids := e.hosts("run", 1)
	c := e.sharedKey("run-key", "svc")
	var job uint
	seen := 0
	e.check = func(uint) *ExecutorLoginCheckResult {
		seen++
		counts := e.summary(job).AttachCounts
		require.Equal(t, 1, counts["pending"], "%v", counts)
		require.Zero(t, counts["untested"])
		return checkPassed()
	}
	job = e.submitAs(humanJobCtx(), attachReq(t, c, true, ids...))
	e.drain()
	require.Equal(t, 1, seen)
}
