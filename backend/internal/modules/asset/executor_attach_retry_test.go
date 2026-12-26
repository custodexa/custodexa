package asset

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

func TestAttachRetryAfterReplacement(t *testing.T) {
	for _, actor := range []string{"human", "token"} {
		t.Run(actor, func(t *testing.T) {
			e := secretAlertEnv(t)
			id := e.hosts("retry", 1)[0]
			key := e.sharedKey("fleet", "svc")
			e.noScan = true
			first := e.submit(attachReq(t, key, true, id))
			e.drain()
			old := *e.itemsOf(first.ID)[id].ExecutorAccountID
			replacement := e.replace(t, id, old, "other")
			ctx := humanJobCtx()
			if actor == "token" {
				ctx = tokenJobCtx()
			}
			retry := func(job uint) uint {
				t.Helper()
				next, err := e.jobs.Retry(ctx, job, &ExecutorHostRetryRequest{})
				require.NoError(t, err)
				return next.ID
			}

			e.noScan = false
			checks := 0
			e.check = func(uint) *ExecutorLoginCheckResult { checks++; return checkPassed() }
			before := e.counts(checks)
			require.Zero(t, e.summary(first.ID).RetryGroups[0].AttachCount, "原項目已登錄，不可排成新掛")
			changed := retry(first.ID)
			e.drain()
			require.Equal(t, model.ExecutorHostProvisionOriginChanged, e.itemsOf(changed)[id].ReasonCode)
			require.Equal(t, before, e.counts(checks))
			e.requireSecretAlerts()
			current, err := findExecutor(e.db, id)
			require.NoError(t, err)
			require.Equal(t, replacement, current.ID)

			stillOccupied := retry(changed)
			require.Equal(t, model.ExecutorHostSkipExecutorExists, e.itemsOf(stillOccupied)[id].ReasonCode)
			require.Equal(t, before, e.counts(checks))
			e.requireSecretAlerts()

			require.NoError(t, e.exec.Clear(adminCtx(), id, &replacement))
			groups := e.summary(changed).RetryGroups
			require.Len(t, groups, 1)
			require.True(t, groups[0].DefaultSelected)
			require.Equal(t, 1, groups[0].AttachCount)
			next := retry(changed)
			queued := e.itemsOf(next)[id]
			require.Equal(t, e.itemsOf(changed)[id].ID, *queued.RetryOfItemID)
			total, err := executorTotal(e.db, key, 0, map[uint]bool{}, 0)
			require.NoError(t, err)
			require.Equal(t, 1, total)
			e.drain()
			done := e.itemsOf(next)[id]
			require.Equal(t, model.ExecutorHostItemSucceeded, done.Status, done.ReasonCode)
			require.Nil(t, queued.ExecutorAccountID)
			require.Empty(t, queued.ProvisionRef)
			require.JSONEq(t, "[]", queued.StepResults)
			current, err = findExecutor(e.db, id)
			require.NoError(t, err)
			require.Equal(t, key, current.CredentialID)
			require.Equal(t, current.ID, *done.ExecutorAccountID)
			require.NotEqual(t, old, current.ID)
			require.Equal(t, 1, checks)
			require.EqualValues(t, 1, e.scans)
			total, err = executorTotal(e.db, key, 0, map[uint]bool{}, 0)
			require.NoError(t, err)
			require.Equal(t, 1, total)
			if actor == "token" {
				want := hostJobAlert(ownSecretAlert, next, 1, "fleet")
				want.params["action"] = "attach"
				e.requireSecretAlerts(want)
			} else {
				e.requireSecretAlerts()
			}
		})
	}
}

func TestAttachRetryQueuedChange(t *testing.T) {
	for _, change := range []string{"clear", "replace"} {
		t.Run(change, func(t *testing.T) {
			e := secretAlertEnv(t)
			id := e.hosts("queue", 1)[0]
			e.noScan = true
			first := e.submit(attachReq(t, e.sharedKey("fleet", "svc"), true, id))
			e.drain()
			old := *e.itemsOf(first.ID)[id].ExecutorAccountID
			next, err := e.jobs.Retry(tokenJobCtx(), first.ID, &ExecutorHostRetryRequest{})
			require.NoError(t, err)
			var replacement uint
			if change == "clear" {
				require.NoError(t, e.exec.Clear(adminCtx(), id, &old))
			} else {
				replacement = e.replace(t, id, old, "other")
			}
			e.noScan = false
			e.check = func(uint) *ExecutorLoginCheckResult { t.Fatal("不可重新測試"); return nil }
			before := e.counts(0)
			e.drain()
			item := e.itemsOf(next.ID)[id]
			require.Equal(t, before, e.counts(0))
			e.requireSecretAlerts()
			current, err := findExecutor(e.db, id)
			require.NoError(t, err)
			if change == "clear" {
				require.Nil(t, current)
				require.Equal(t, model.ExecutorHostSkipNoExecutor, item.ReasonCode)
			} else {
				require.Equal(t, replacement, current.ID)
				require.Equal(t, model.ExecutorHostProvisionOriginChanged, item.ReasonCode)
			}
		})
	}
}

func TestAttachRetryDirectClear(t *testing.T) {
	for _, actor := range []string{"human", "token"} {
		for _, stop := range []string{"login", "inventory", "accepted", "mixed", "denied"} {
			t.Run(actor+"/"+stop, func(t *testing.T) {
				e := secretAlertEnv(t)
				ids := e.hosts("direct", 2)
				key := e.sharedKey("original", "svc")
				targets := ids[:1]
				if stop == "mixed" {
					targets = ids
				}
				e.noScan = stop != "accepted"
				if stop == "login" {
					e.check = func(uint) *ExecutorLoginCheckResult { return checkRejected(model.ExecutorHostSecretKey) }
				}
				first := e.submit(attachReq(t, key, true, targets...))
				if stop == "mixed" {
					require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id=?", ids[1]).Update("username", "svc").Error)
				}
				e.drain()
				original := e.itemsOf(first.ID)[ids[0]]
				require.NotNil(t, original.ExecutorAccountID)
				if stop == "accepted" {
					require.NotNil(t, original.InventoryScanID)
					require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("id=?", original.ID).Updates(map[string]any{"status": model.ExecutorHostItemInterrupted, "reason_code": model.ExecutorHostInterrupted}).Error)
				} else if stop == "mixed" {
					require.Nil(t, e.itemsOf(first.ID)[ids[1]].ExecutorAccountID)
					require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id=?", ids[1]).Update("username", "seed").Error)
				}
				require.NoError(t, e.exec.Clear(adminCtx(), ids[0], original.ExecutorAccountID))
				ctx := humanJobCtx()
				if actor == "token" {
					ctx = tokenJobCtx()
				}
				if stop == "denied" {
					e.auth.denyFor(1, CredCapBind)
					n := e.jobCount()
					_, err := e.jobs.Retry(ctx, first.ID, &ExecutorHostRetryRequest{})
					require.ErrorIs(t, err, ErrCredentialBindForbidden)
					require.Equal(t, n, e.jobCount())
					e.requireSecretAlerts()
					return
				}
				pending := 0
				for _, g := range e.summary(first.ID).RetryGroups {
					pending += g.AttachCount
				}
				require.Equal(t, len(targets), pending)
				e.noScan = false
				checked := 0
				e.check = func(uint) *ExecutorLoginCheckResult { checked++; return checkPassed() }
				before := e.scans
				retry, err := e.jobs.Retry(ctx, first.ID, &ExecutorHostRetryRequest{ConfirmedTotal: iptr(len(targets))})
				require.NoError(t, err)
				require.Equal(t, len(targets), *e.job(retry.ID).ConfirmedTotal)
				require.Equal(t, len(targets), retry.Counts.Queued)
				for _, item := range e.itemsOf(retry.ID) {
					require.Nil(t, item.ExecutorAccountID)
					require.Empty(t, item.ProvisionRef)
					require.Nil(t, item.InventoryScanID)
					require.JSONEq(t, "[]", item.StepResults)
				}
				e.drain()
				require.Equal(t, len(targets), checked)
				require.EqualValues(t, len(targets), e.scans-before)
				for _, id := range targets {
					item := e.itemsOf(retry.ID)[id]
					require.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
					current, err := findExecutor(e.db, id)
					require.NoError(t, err)
					require.NotNil(t, current)
					require.Equal(t, key, current.CredentialID)
					require.NotEqual(t, *original.ExecutorAccountID, current.ID)
				}
				if actor == "token" {
					want := hostJobAlert(ownSecretAlert, retry.ID, len(targets), "original")
					want.params["action"] = "attach"
					e.requireSecretAlerts(want)
				} else {
					e.requireSecretAlerts()
				}
			})
		}
	}
}
