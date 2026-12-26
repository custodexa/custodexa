package asset_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/testgate"
)

func scopedAttach(c uint, ids ...uint) *asset.ExecutorHostJobRequest {
	n := len(ids)
	return &asset.ExecutorHostJobRequest{Action: model.ExecutorHostActionAttach, AssetIDs: ids, SharedCredentialID: &c, ConfirmedTotal: &n}
}

func TestAttachHiddenCredentialPG(t *testing.T) {
	e := newScopedJobs(t)
	far := e.sharedKey("outside", "svc", "sw-b")
	login := e.sharedKey("login", "login", "sw-b")
	id := e.target("target", "sw-a")
	require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id=?", id).Update("credential_id", login).Error)
	for _, uid := range []uint{e.operator("none"), e.operator("partial", authz.PermCredentialBind)} {
		var want string
		for _, c := range []uint{far, 999999, login} {
			req := scopedAttach(c, id)
			pre, err := e.jobs.Precheck(e.ctx(uid), req)
			require.Error(t, err)
			require.Nil(t, pre)
			sub, sendErr := e.jobs.SubmitJob(e.ctx(uid), req)
			require.Error(t, sendErr)
			require.Nil(t, sub)
			got := fmt.Sprintf("%T %v %T %v", err, err, sendErr, sendErr)
			if want == "" {
				want = got
			}
			require.Equal(t, want, got)
		}
	}
}

func TestAttachTokenScopePG(t *testing.T) {
	for _, kind := range []string{"capability", "owner", "claimed"} {
		t.Run(kind, func(t *testing.T) {
			e := newScopedJobs(t)
			o := e.tokenOperator("attach", hostJobPerms...)
			id := e.target("target", "sw-a")
			c := e.sharedKey("shared", "svc", "sw-a")
			j := e.submit(o.ctx(), scopedAttach(c, id))
			drop := func() { o.drop(o.granted, authz.PermCredentialBind) }
			switch kind {
			case "owner":
				require.NoError(t, e.db.Model(&model.Credential{}).Where("id=?", c).Update("owner_node_id", e.nodes["sw-b"]).Error)
			case "claimed":
				e.host.BeforeRegister = drop
			default:
				drop()
			}
			e.host.OnCheck = func() { t.Fatal("不應測試登入") }
			e.drain()
			require.Equal(t, []string{model.ExecutorHostItemCancelled + " " + model.ExecutorHostTokenScopeLost}, e.outcomes(j, id))
			require.Empty(t, e.host.Dialed)
			require.Zero(t, e.executors(id))
			require.Equal(t, []uint{id}, o.deniedAudits(j))
			require.Nil(t, e.itemOf(j, id).DialStartedAt)
		})
	}
}

func TestAttachRevokedMidwayPG(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN)
	e := newScopedJobs(t)
	o := e.tokenOperator("attach", hostJobPerms...)
	ids := e.targets("revoke", 200, "sw-a")
	c := e.sharedKey("shared", "svc", "sw-a")
	inv := e.inventory()
	j := e.submit(o.ctx(), scopedAttach(c, ids...))
	e.host.OnCheck = func() { o.setToken("revoked_at", time.Now()) }
	e.drain()
	inv.Wait()
	require.EqualValues(t, 1, e.executors(ids...))
	require.Equal(t, model.HostAccountScanCancelled, e.lastScan(ids[0]).Status)
	require.Empty(t, inv.Dialed())
	ctx := e.ctx(o.user)
	s := e.summary(ctx, j)
	require.Equal(t, 199, s.AttachCounts["cancelled"])
	require.Equal(t, 1, s.AttachCounts["inventory_cancelled"])
	require.NotNil(t, s.TokenStop)
	require.Equal(t, model.ExecutorHostItemSucceeded, e.itemOf(j, ids[0]).Status)
	for _, id := range ids[1:] {
		require.Equal(t, model.ExecutorHostTokenRevoked, e.itemOf(j, id).ReasonCode)
	}
	keys := []asset.ExecutorHostRetryKey{{Category: asset.ExecutorHostRetryNotStarted, ReasonCode: model.ExecutorHostTokenRevoked}}
	sub, err := e.jobs.Retry(ctx, j, &asset.ExecutorHostRetryRequest{Groups: &keys})
	require.NoError(t, err)
	next := e.summary(ctx, sub.ID)
	require.NotNil(t, next.RetryOfAPIToken)
	require.Equal(t, o.token, next.RetryOfAPIToken.ID)
	var job model.ExecutorHostJob
	require.NoError(t, e.db.First(&job, sub.ID).Error)
	require.Nil(t, job.APITokenID)
}

func TestAttachCancelScopePG(t *testing.T) {
	e := newScopedJobs(t)
	o := e.tokenOperator("cancel", hostJobPerms...)
	wide := o.wideToken()
	ids := []uint{e.target("a", "sw-a"), e.target("b", "sw-b")}
	c := e.sharedKey("shared", "svc", "sw-a")
	j := e.submit(e.ctx(o.user), scopedAttach(c, ids...))
	_, err := e.jobs.Cancel(o.ctx(), j)
	require.Error(t, err)
	for _, id := range ids {
		require.Equal(t, model.ExecutorHostItemQueued, e.itemOf(j, id).Status)
	}
	_, err = e.jobs.Cancel(wide.ctx(), j)
	require.NoError(t, err)
}
