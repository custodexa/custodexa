package asset

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

func TestAttachAudit200PG(t *testing.T) {
	e := newLiveJobs(t)
	ids := e.on(e.srv, "bulk", 200)
	c := e.sharedKey("fixture", "svc")
	j := e.submitAs(tokenJobCtx(), attachReq(t, c, false, ids...))
	require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id IN ?", ids[160:190]).Update("username", "svc").Error)
	for _, id := range ids[190:] {
		e.executor(id, nil)
	}
	start := e.lastAudit()
	e.drainAll()
	s := e.summary(j)
	require.Nil(t, s.FirstTrust)
	require.Equal(t, 160, s.AttachCounts["untested"])
	require.Equal(t, 30, s.AttachCounts["attach_failed"])
	require.Equal(t, 10, s.AttachCounts["runtime_skipped"])
	require.Zero(t, e.srv.accepted.Load())
	var n int64
	require.NoError(t, e.db.Model(&model.ExecutorHostProvision{}).Count(&n).Error)
	require.Zero(t, n)
	var rows []model.AuditLog
	require.NoError(t, e.db.Where("id>?", start).Find(&rows).Error)
	require.Len(t, rows, 200)
	items := e.itemsOf(j)
	for _, row := range rows {
		require.Equal(t, jobToken, tokenOf(row))
		require.NotNil(t, row.AssetID)
		it, ok := items[*row.AssetID]
		require.True(t, ok)
		delete(items, *row.AssetID)
		var d model.AssetAccountAuditDetails
		require.NoError(t, json.Unmarshal([]byte(row.Details), &d))
		require.Equal(t, j, d.HostJobID)
		require.Equal(t, c, d.CredentialID)
		if d.Operation == "executor_set" {
			require.Equal(t, model.ExecutorHostItemSucceeded, it.Status)
			require.Equal(t, *it.ExecutorAccountID, d.AccountID)
			require.Contains(t, row.Details, `"executor_source":"attach"`)
		} else {
			require.NotNil(t, d.HostAction)
			require.True(t, d.HostAction.NotConnected)
			require.Equal(t, it.Status, d.HostAction.ItemStatus)
			require.Equal(t, it.ReasonCode, d.HostAction.ReasonCode)
		}
	}
	require.Empty(t, items)
}

func TestAttachLivePG(t *testing.T) {
	for name, ctx := range map[string]context.Context{"token": tokenJobCtx(), "human": humanJobCtx()} {
		t.Run(name, func(t *testing.T) {
			e := newLiveJobs(t)
			ids := e.on(e.srv, "live", 1)
			e.setAddressToken(22, ids...)
			c, err := e.creds.Create(adminCtx(), &CreateCredentialRequest{Name: "fixture", Username: "svc", Password: "fixture", ProtocolFamily: model.ProtocolFamilySSH})
			require.NoError(t, err)
			start := e.lastAudit()
			j := e.submitAs(ctx, attachReq(t, c.ID, true, ids...))
			e.drainAll()
			s := e.summary(j)
			require.Equal(t, 1, s.AttachCounts["login_failed"])
			require.NotNil(t, s.FirstTrust)
			v := sixClasses(s.FirstTrust)
			require.Equal(t, s.FirstTrust.NoRecord, v[0]+v[1]+v[2]+v[3]+v[4]+v[5])
			require.Len(t, s.RetryGroups, 1)
			g := s.RetryGroups[0]
			e.srv.addAccount("svc", "fixture", fakeSudoNopasswd).sudoersRead = true
			next, err := e.jobs.Retry(ctx, j, pickGroups(ExecutorHostRetryKey{g.Category, g.ReasonCode}))
			require.NoError(t, err)
			e.drainAll()
			require.Equal(t, 1, e.summary(next.ID).AttachCounts["inventory_started"])
			var rows []model.AuditLog
			require.NoError(t, e.db.Where("id>?", start).Find(&rows).Error)
			want := ""
			if name == "token" {
				want = jobToken
				require.Len(t, e.attach.snapshot(), 1)
			} else {
				require.Empty(t, e.attach.snapshot())
			}
			kinds := map[string]int{}
			for _, row := range rows {
				label := auditLabel(t, row)
				kinds[label]++
				require.Equal(t, want, tokenOf(row), label)
			}
			require.Equal(t, map[string]int{"executor_host_job_submit": 2, "executor_set": 1, "executor_login_check": 2, "executor_login_check_done": 2, "host_key_first_trust": 1, "inventory_scan": 1, "inventory_scan_done": 1}, kinds)
		})
	}
}

func TestAttachCrashPG(t *testing.T) {
	for _, point := range []string{"before", "after"} {
		t.Run(point, func(t *testing.T) {
			e := eboEnv(t)
			id := e.hosts("crash", 1)[0]
			j := e.submit(attachReq(t, e.sharedKey("fixture", "svc"), true, id))
			_, err := e.jobs.claim(false)
			require.NoError(t, err)
			r := hostItemRun{s: e.items, ctx: context.Background(), initiator: adminCtx(), job: e.job(j.ID), item: e.itemsOf(j.ID)[id]}
			require.Equal(t, model.ExecutorHostItemRunning, r.item.Status)
			require.NoError(t, e.db.First(&r.asset, id).Error)
			if point == "before" {
				cb := e.db.Callback().Update()
				require.NoError(t, cb.After("gorm:update").Register("ebo:interrupt", func(tx *gorm.DB) {
					if tx.Statement.Table == "executor_host_job_items" {
						panic("cut")
					}
				}))
				require.PanicsWithValue(t, "cut", func() { _, _ = r.attach() })
				require.NoError(t, cb.Remove("ebo:interrupt"))
				require.Nil(t, e.itemsOf(j.ID)[id].ExecutorAccountID)
			} else {
				ended, err := r.attach()
				require.NoError(t, err)
				require.False(t, ended)
				it := e.itemsOf(j.ID)[id]
				require.NotNil(t, it.ExecutorAccountID)
				require.NotEmpty(t, it.ProvisionRef)
				require.Equal(t, model.ExecutorHostStepLoginCheck, it.CurrentStep)
			}
			e.service()
			_, err = e.jobs.RecoverInterrupted()
			require.NoError(t, err)
			s := e.summary(j.ID)
			require.Len(t, s.RetryGroups, 1)
			if point == "before" {
				require.Equal(t, 1, s.RetryGroups[0].AttachCount)
			} else {
				require.Equal(t, 1, s.RetryGroups[0].CheckOnlyCount)
			}
			next, err := e.jobs.Retry(adminCtx(), j.ID, &ExecutorHostRetryRequest{})
			require.NoError(t, err)
			e.drain()
			require.Equal(t, model.ExecutorHostItemSucceeded, e.itemsOf(next.ID)[id].Status)
			var n int64
			require.NoError(t, e.db.Model(&model.AuditLog{}).Where("details LIKE ?", "%executor_set%").Count(&n).Error)
			require.EqualValues(t, 1, n)
		})
	}
}

func TestAttachAcceptedCrashPG(t *testing.T) {
	e := newLiveJobs(t)
	e.srv.addAccount("svc", "fixture", fakeSudoNopasswd).sudoersRead = true
	id := e.on(e.srv, "accepted", 1)[0]
	c, err := e.creds.Create(adminCtx(), &CreateCredentialRequest{Name: "fixture", Username: "svc", Password: "fixture", ProtocolFamily: model.ProtocolFamilySSH})
	require.NoError(t, err)
	j := e.submit(attachReq(t, c.ID, true, id))
	claim, err := e.jobs.claim(false)
	require.NoError(t, err)
	cb := e.db.Callback().Update()
	require.NoError(t, cb.After("gorm:commit_or_rollback_transaction").Register("ebo:accepted", func(tx *gorm.DB) {
		fields, _ := tx.Statement.Dest.(map[string]any)
		if tx.Statement.Table == "executor_host_job_items" && fields["inventory_scan_id"] != nil {
			panic("cut")
		}
	}))
	r := hostItemRun{s: e.items, ctx: context.Background()}
	require.PanicsWithValue(t, "cut", func() { _ = r.loadAndRun(claim.itemID) })
	e.scans.Wait()
	require.NoError(t, cb.Remove("ebo:accepted"))
	e.service()
	n, err := e.jobs.RecoverInterrupted()
	require.NoError(t, err)
	require.Equal(t, 1, n)
	s := e.summary(j.ID)
	require.Equal(t, 1, s.AttachCounts["inventory_started"])
	require.Equal(t, 1, *s.InventoryInterrupted)
	require.Equal(t, 1, s.RetryGroups[0].AlreadyAcceptedCount)
	before := e.srv.accepted.Load()
	next, err := e.jobs.Retry(adminCtx(), j.ID, &ExecutorHostRetryRequest{})
	require.NoError(t, err)
	e.drainAll()
	require.Equal(t, before, e.srv.accepted.Load())
	require.Equal(t, model.ExecutorHostItemSucceeded, e.itemsOf(next.ID)[id].Status)
	require.Equal(t, e.itemsOf(j.ID)[id].InventoryScanID, e.itemsOf(next.ID)[id].InventoryScanID)
	var scans int64
	require.NoError(t, e.db.Model(&model.HostAccountScan{}).Count(&scans).Error)
	require.EqualValues(t, 1, scans)
}
