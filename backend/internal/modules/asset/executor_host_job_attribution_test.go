package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/sshmaterial"
)

// 以 API token 發起的主機動作工作、測試登入與盤點：背景執行期間寫下的每一筆稽核都帶 token；由人發起的都不帶。

const jobTokenName = "deploy-ci"

// tokenJobCtx 與 adminCtx 同一個操作者，以 API token 認證。
func tokenJobCtx() context.Context {
	ctx := model.WithRequestCredential(adminCtx(), model.RequestCredentialAPIToken)
	return model.WithAPITokenRef(ctx, model.APITokenRef{ID: 61, Name: jobTokenName})
}

func humanJobCtx() context.Context {
	return model.WithRequestCredential(adminCtx(), model.RequestCredentialHumanSession)
}

func tokenOf(r model.AuditLog) string {
	if r.APITokenID == nil && r.APITokenName == nil {
		return ""
	}
	if r.APITokenID == nil || r.APITokenName == nil {
		return "只有半套"
	}
	return fmt.Sprintf("%d:%s", *r.APITokenID, *r.APITokenName)
}

const jobToken = "61:" + jobTokenName

// contextScope 記下每次範圍判定收到的脈絡。
type contextScope struct {
	mu   sync.Mutex
	seen []context.Context
	deny error
}

func (s *contextScope) setDeny(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deny = err
}

func (s *contextScope) AuthorizeExecutorManage(ctx context.Context, _ *gorm.DB, _ uint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, ctx)
	return s.deny
}

// liveJobs 測試登入、盤點與主機金鑰服務都是真的，連到行程內的 SSH 靶機；只有主機端的腳本由替身回答。
type liveJobs struct {
	*jobEnv
	srv    *execSSHServer
	keys   *HostKeyService
	raised *fakeAlertSink
	attach *fakeAlertSink
	scans  *HostAccountInventoryService
	checks *ExecutorLoginCheckService
	ctxs   *contextScope
}

func newLiveJobs(t *testing.T) *liveJobs {
	t.Helper()
	db := openPGTopologyDB(t)
	old := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = old })
	e := &liveJobs{jobEnv: newJobEnv(t, db), srv: newExecSSHServer(t), raised: newFakeAlertSink(), attach: newFakeAlertSink(), ctxs: &contextScope{}}
	require.NoError(t, db.AutoMigrate(&model.HostAccountScan{}, &model.HostAccountFinding{}, &model.AssetHostKeyMismatch{}))
	e.accounts.WithSystemAlertSink(e.attach)
	e.exec.scope = e.ctxs
	e.keys = NewHostKeyService(db)
	e.keys.SetAuditTxSink(audit.NewTxSink())
	e.keys.SetSystemAlertSink(e.raised)
	e.keys.SetAPITokenOwnerLookup(func(_ *gorm.DB, id uint) (string, error) { return fmt.Sprintf("owner-%d", id), nil })
	e.checks = NewExecutorLoginCheckService(db, e.assets, e.keys, audit.NewTxSink(), nil)
	e.checks.UseInitiatorRecheck(allowTokenRecheck{}, allowExecutorScope{})
	e.scans = NewHostAccountInventoryService(db, e.assets, e.keys, invPolicies{}, audit.NewTxSink(), e.raised)
	e.scans.UseExecutorIdentity(e.assets, nil)
	e.scans.UseAPITokenRecheck(usableToken{}, e.scope)
	t.Cleanup(e.scans.Wait)
	e.items = NewExecutorHostItemService(db, e.exec, e.assets, e.keys, e.checks, e.scans)
	e.items.runHost = e.onHost
	e.srv.addAccount("seed", "seed-pw", fakeSudoNone)
	e.service()
	return e
}

// onHost 真的以登入帳號連到靶機（含主機金鑰的判定），再照腳本會做的事改靶機上的帳號。
func (e *liveJobs) onHost(ctx context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult {
	var a model.Asset
	require.NoError(e.t, e.db.First(&a, dc.AssetID).Error)
	dc.Path = HostKeyPathExecutorHostProvision
	if q.dialing() != nil {
		return hostFailure(model.ExecutorHostUnexpected)
	}
	cb, _ := e.keys.CallbackFor(dc)
	client, err := dialSSHCredentials(ctx, fmt.Sprintf("%s:%d", a.Host, a.Port), "seed",
		sshmaterial.NewPassword(material.Adopt([]byte("seed-pw"))), nil, cb)
	if err != nil {
		return hostFailure(hostDialReason(ctx, err))
	}
	defer client.Close()
	q.connected()
	if q.remove != nil {
		return hostOK(q.remove.Origin, 1005)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(q.deploy.PublicKey))
	require.NoError(e.t, err)
	acct := e.srv.addAccount(q.deploy.Account, "", fakeSudoNopasswd)
	acct.key, acct.sudoersRead = pub, true
	return hostOK(model.ExecutorHostOriginCreated, 1005)
}

// on 建 n 台指向 srv 的主機。
func (e *liveJobs) on(srv *execSSHServer, prefix string, n int) []uint {
	ids := e.hosts(prefix, n)
	host, port := splitHostPortT(e.t, srv.addr())
	require.NoError(e.t, e.db.Model(&model.Asset{}).Where("id IN ?", ids).Updates(map[string]any{"host": host, "port": port}).Error)
	return ids
}

func (e *liveJobs) setAddressToken(token uint, ids ...uint) {
	require.NoError(e.t, e.db.Model(&model.Asset{}).Where("id IN ?", ids).Updates(map[string]any{
		"address_token_id": token, "address_token_name": fmt.Sprintf("setter-%d", token), "address_token_at": firstTrustSetAt}).Error)
}

func (e *liveJobs) drainAll() {
	e.drain()
	e.scans.Wait()
}

func (e *liveJobs) lastAudit() uint {
	var id uint
	require.NoError(e.t, e.db.Model(&model.AuditLog{}).Select("COALESCE(MAX(id),0)").Scan(&id).Error)
	return id
}

// auditLabel 稽核列屬於哪一種動作：明細裡有操作名稱的以操作名稱，沒有連線的另外標出來。
func auditLabel(t *testing.T, r model.AuditLog) string {
	var d struct {
		Operation  string `json:"operation"`
		HostAction struct {
			NotConnected bool   `json:"not_connected"`
			ItemStatus   string `json:"item_status"`
		} `json:"host_action"`
	}
	require.NoError(t, json.Unmarshal([]byte(r.Details), &d), r.Details)
	switch {
	case d.Operation == "":
		return string(r.Action)
	case d.HostAction.NotConnected:
		return d.Operation + "/not_connected/" + d.HostAction.ItemStatus
	}
	return d.Operation
}

// everyJobAudit 建立（含盤點）與移除的工作從送出到結束會寫的每一種稽核。多出一種就要先確認它帶不帶標示。
var everyJobAudit = []string{
	"create",             // 整個工作共用的那一筆憑證
	"executor_clear",     // 清除專用帳號，或登錄後主機步驟失敗而收回
	"executor_host_done", // 主機動作結束
	"executor_host_done/not_connected/failed", // 認領後、連線前就失敗
	"executor_host_done/not_connected/interrupted",
	"executor_host_done/not_connected/skipped",
	"executor_host_job_stop",    // 連續驗證失敗停下
	"executor_host_job_submit",  // 送出工作
	"executor_host_start",       // 主機動作開始
	"executor_login_check",      // 測試登入開始
	"executor_login_check_done", // 測試登入結束
	"executor_set",              // 設定專用帳號
	"host_key_first_trust",      // 位址由 token 設定的主機第一次連線
	"host_key_mismatch",
	"host_key_reused", // 同位址的下一台沿用
	"inventory_scan",
	"inventory_scan_done",
}

func (e *liveJobs) walk(ctx context.Context) []model.AuditLog {
	t := e.t
	good := e.on(e.srv, "good", 2)
	// 位址由另一把 token 設定：由人送出時也會留首次記錄的稽核，而且不帶那把 token 的標示
	e.setAddressToken(22, good...)
	// 主機金鑰與平台記下的不同
	other := newExecSSHServer(t)
	other.addAccount("seed", "seed-pw", fakeSudoNone)
	changed := e.on(other, "changed", 1)[0]
	err, _ := hostKeyDial(e.keys, changed, HostKeyPathExecutorLoginCheck, other.addr(), genHostKey(t))
	require.NoError(t, err)
	late, taken, crashed := e.on(e.srv, "late", 1)[0], e.on(e.srv, "taken", 1)[0], e.on(e.srv, "crashed", 1)[0]
	// 登入帳號被拒的一批
	closed := newExecSSHServer(t)
	denied := e.on(closed, "denied", hostAuthFailureLimit+3)

	from := e.lastAudit()
	req := provisionReq(append(slices.Clone(good), changed, late, taken, crashed)...)
	inventory := true
	req.RunInventory = &inventory
	out, err := e.jobs.SubmitJob(ctx, req)
	require.NoError(t, err)

	// 排隊期間平台上的變化，由別人操作：不屬於這個工作
	gap := e.lastAudit()
	require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id = ?", late).Update("is_default", false).Error)
	e.executor(taken, deployed(""))
	resume := e.lastAudit()

	for range 5 {
		_, err := e.jobs.step(false)
		require.NoError(t, err)
	}
	// 最後一台認領後、登錄前服務重啟
	_, err = e.jobs.claim(false)
	require.NoError(t, err)
	e.service()
	_, err = e.jobs.RecoverInterrupted()
	require.NoError(t, err)
	e.scans.Wait()
	items := e.itemsOf(out.ID)
	assert.Equal(t, map[string]int{
		model.ExecutorHostItemSucceeded:                     2,
		"failed:" + model.ExecutorHostHostKeyMismatch:       1,
		"failed:" + model.ExecutorHostDefaultAccountChanged: 1,
		"skipped:" + model.ExecutorHostSkipExecutorExists:   1,
		"interrupted:" + model.ExecutorHostInterrupted:      1,
	}, countReasons(items))

	shared := provisionReq(denied...)
	shared.KeySource, shared.SharedCredentialName = model.ExecutorHostKeySourceGenerateShared, "walk-key"
	shared.ConfirmedTotal = iptr(len(denied))
	stopped, err := e.jobs.SubmitJob(ctx, shared)
	require.NoError(t, err)
	e.drainAll()
	assert.Equal(t, 3, countReasons(e.itemsOf(stopped.ID))["cancelled:"+model.ExecutorHostConsecutiveAuthFailures])

	remove := removeReq(good[0])
	now := e.removalNow(good[0])
	remove.ConfirmedRemove = confirmRemove(now.Created, now.Adopted, now.Confirmation)
	removed, err := e.jobs.SubmitJob(ctx, remove)
	require.NoError(t, err)
	e.drainAll()
	assert.Equal(t, map[string]int{model.ExecutorHostItemSucceeded: 1}, countReasons(e.itemsOf(removed.ID)))

	var rows []model.AuditLog
	require.NoError(t, e.db.Where("id > ? AND NOT (id > ? AND id <= ?)", from, gap, resume).Order("id").Find(&rows).Error)
	return rows
}

func TestExecutorHostJobEveryAuditCarriesTokenPG(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx  context.Context
		want string
	}{"以 token 送出": {tokenJobCtx(), jobToken}, "由人送出": {humanJobCtx(), ""}} {
		t.Run(name, func(t *testing.T) {
			e := newLiveJobs(t)
			rows := e.walk(tc.ctx)
			kinds := map[string]int{}
			for _, r := range rows {
				label := auditLabel(t, r)
				kinds[label]++
				assert.Equal(t, tc.want, tokenOf(r), "#%d %s", r.ID, label)
				assert.EqualValues(t, 1, r.UserID, label)
			}
			var got []string
			for k := range kinds {
				got = append(got, k)
			}
			slices.Sort(got)
			t.Logf("稽核動作：%v", kinds)
			assert.Equal(t, everyJobAudit, got, "工作會寫的稽核種類")

			for _, ctx := range e.ctxs.seen {
				if _, background := model.BackgroundInitiatorFrom(ctx); background {
					_, is := model.APITokenRefFrom(ctx)
					assert.False(t, is, "背景執行不是一次 API token 請求")
				}
			}
			assert.Empty(t, e.attach.snapshot(), "逐台沒有掛載告警")
		})
	}
}

// switchToken 可以在執行途中改變結果的重驗。
type switchToken struct{ reason string }

func (s *switchToken) RecheckAPIToken(ctx context.Context, _ *gorm.DB, _ uint) (context.Context, string, error) {
	return ctx, s.reason, nil
}

type lostManage struct{}

func (lostManage) Error() string                 { return "沒有專用帳號管理" }
func (lostManage) AssetCapabilityDenied() string { return CapExecutorManage }

// 因 token 失效或授權不再涵蓋而取消時寫下的稽核，連同同一個工作其餘的稽核，逐列都帶 token：
// 盤點在連線前取消、登錄時才發現授權不再涵蓋的那一台、其餘排隊中的整批取消。
func TestExecutorHostJobTokenLossAuditsCarryTokenPG(t *testing.T) {
	e := newLiveJobs(t)
	token := &switchToken{}
	e.jobs.tokens, e.items.tokens = token, token
	e.scans.UseAPITokenRecheck(token, e.scope)
	ids := e.on(e.srv, "loss", 4)
	from := e.lastAudit()
	req := provisionReq(ids...)
	inventory := true
	req.RunInventory = &inventory
	job, err := e.jobs.SubmitJob(tokenJobCtx(), req)
	require.NoError(t, err)
	step := func() {
		_, err := e.jobs.step(false)
		require.NoError(t, err)
		e.scans.Wait()
	}

	e.scope.set(ids[0], true) // 盤點看的範圍；工作本身照常
	step()
	e.ctxs.setDeny(lostManage{})
	step()
	e.ctxs.setDeny(nil)
	token.reason = model.ExecutorHostTokenRevoked
	step()

	assert.Equal(t, map[string]int{
		model.ExecutorHostItemSucceeded:                 1,
		"cancelled:" + model.ExecutorHostTokenScopeLost: 1,
		"cancelled:" + model.ExecutorHostTokenRevoked:   2,
	}, countReasons(e.itemsOf(job.ID)))
	var scan model.HostAccountScan
	require.NoError(t, e.db.Where("asset_id = ?", ids[0]).First(&scan).Error)
	assert.Equal(t, model.HostAccountScanCancelled, scan.Status)

	var rows []model.AuditLog
	require.NoError(t, e.db.Where("id > ?", from).Order("id").Find(&rows).Error)
	kinds := map[string]int{}
	for _, r := range rows {
		label := auditLabel(t, r)
		kinds[label]++
		assert.Equal(t, jobToken, tokenOf(r), "#%d %s", r.ID, label)
	}
	t.Logf("稽核動作：%v", kinds)
	assert.Equal(t, map[string]int{
		"executor_host_job_submit": 1, "executor_host_job_stop": 1,
		"executor_host_start": 1, "executor_host_done": 1, "executor_host_done/not_connected/cancelled": 1,
		"executor_set": 1, "executor_login_check": 1, "executor_login_check_done": 1, "host_key_first_trust": 1,
		"inventory_scan": 1, "inventory_scan_done": 1,
	}, kinds)
}

// 重啟後補記的結束稽核；重試由誰發起就帶誰的標示。
func TestExecutorHostJobTokenSnapshot(t *testing.T) {
	audits := func(e *jobEnv, jobID uint) map[string]string {
		var rows []model.AuditLog
		require.NoError(e.t, e.db.Where("details LIKE ? OR details LIKE ?", fmt.Sprintf(`%%"job_id":%d,%%`, jobID),
			fmt.Sprintf(`%%"executor_host_job_id":%d,%%`, jobID)).Find(&rows).Error)
		require.NotEmpty(e.t, rows)
		out := map[string]string{}
		for _, r := range rows {
			label := auditLabel(e.t, r)
			if was, seen := out[label]; seen {
				require.Equal(e.t, was, tokenOf(r), label)
			}
			out[label] = tokenOf(r)
		}
		return out
	}
	allOf := func(t *testing.T, got map[string]string, want string, labels ...string) {
		t.Helper()
		for _, l := range labels {
			v, ok := got[l]
			assert.True(t, ok, "%s 沒有出現：%v", l, got)
			assert.Equal(t, want, v, l)
		}
		for l, v := range got {
			assert.Equal(t, want, v, l)
		}
	}
	failing := func(context.Context, uint, hostRequest) hostRunResult {
		return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
	}
	retry := func(e *jobEnv, ctx context.Context, jobID uint) uint {
		out, err := e.jobs.Retry(ctx, jobID, &ExecutorHostRetryRequest{Groups: &[]ExecutorHostRetryKey{
			{Category: ExecutorHostRetryReady, ReasonCode: model.ExecutorHostConnectionFailed}}})
		require.NoError(e.t, err)
		return out.ID
	}
	start, done, submit := model.AccountOpExecutorHostStart, model.AccountOpExecutorHostDone, "executor_host_job_submit"

	t.Run("token 送出，由人與由另一次 token 重試", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		e.host = failing
		out, err := e.jobs.SubmitJob(tokenJobCtx(), provisionReq(e.hosts("snap", 1)...))
		require.NoError(t, err)
		e.drain()
		allOf(t, audits(e, out.ID), jobToken, submit, start, done)
		byHuman := retry(e, humanJobCtx(), out.ID)
		e.drain()
		allOf(t, audits(e, byHuman), "", submit, start, done)
		assert.Nil(t, e.job(byHuman).APITokenID)
		assert.Equal(t, uint(61), *e.job(out.ID).APITokenID, "原工作的紀錄不變")
		byToken := retry(e, tokenJobCtx(), byHuman)
		e.drain()
		allOf(t, audits(e, byToken), jobToken, submit, start, done)
	})
	t.Run("執行中重啟", func(t *testing.T) {
		e := newJobEnv(t, setupCredentialDB(t))
		id := e.hosts("snap", 1)[0]
		out, err := e.jobs.SubmitJob(tokenJobCtx(), provisionReq(id))
		require.NoError(t, err)
		e.host = func(context.Context, uint, hostRequest) hostRunResult {
			require.NoError(t, e.db.Callback().Update().Before("gorm:update").Register("crash", func(tx *gorm.DB) { _ = tx.AddError(errors.New("gone")) }))
			return hostOK(model.ExecutorHostOriginCreated, 1005)
		}
		c, err := e.jobs.claim(false)
		require.NoError(t, err)
		require.Error(t, e.items.Run(t.Context(), c.itemID))
		require.NoError(t, e.db.Callback().Update().Remove("crash"))
		assert.NotContains(t, audits(e, out.ID), done)
		e.service()
		_, err = e.jobs.RecoverInterrupted()
		require.NoError(t, err)
		assert.Equal(t, model.ExecutorHostItemInterrupted, e.itemsOf(out.ID)[id].Status)
		allOf(t, audits(e, out.ID), jobToken, submit, start, done)
	})
}

// 一個工作掛同一筆共用憑證到很多台：逐台登錄不各發一則掛載告警。
func TestExecutorHostJobTokenNoPerHostAttachAlert(t *testing.T) {
	const n = 100
	e := newJobEnv(t, setupCredentialDB(t))
	sink := newFakeAlertSink()
	e.accounts.WithSystemAlertSink(sink)
	e.assets.WithSystemAlertSink(sink)
	req := provisionReq(e.hosts("many", n)...)
	req.KeySource, req.SharedCredentialName, req.ConfirmedTotal = model.ExecutorHostKeySourceGenerateShared, "many-key", iptr(n)
	out, err := e.jobs.SubmitJob(tokenJobCtx(), req)
	require.NoError(t, err)
	e.drain()
	assert.Equal(t, map[string]int{model.ExecutorHostItemSucceeded: n}, countReasons(e.itemsOf(out.ID)))
	var mounted int64
	require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("credential_id = ?", *e.job(out.ID).SharedCredentialID).Count(&mounted).Error)
	assert.EqualValues(t, n, mounted)
	assert.Empty(t, sink.snapshot())
}

// 直接以 token 發起測試登入與盤點：結束、重啟後的中斷，以及金鑰不符時主機金鑰的稽核都帶 token。
func TestTokenLoginCheckAndInventoryAttributionPG(t *testing.T) {
	setup := func(t *testing.T) (*liveJobs, uint, InventoryActor) {
		e := newLiveJobs(t)
		id := e.on(e.srv, "direct", 1)[0]
		e.executor(id, deployed(""))
		require.NoError(t, e.db.Model(&model.AssetHostKey{}).Where("asset_id = ?", id).Delete(&model.AssetHostKey{}).Error)
		return e, id, InventoryActor{UserID: 1, Username: "admin", APIToken: model.APITokenRef{ID: 61, Name: jobTokenName}}
	}
	rowsOf := func(e *liveJobs, action model.AuditAction) []model.AuditLog {
		var rows []model.AuditLog
		require.NoError(e.t, e.db.Where("action = ?", action).Order("id").Find(&rows).Error)
		return rows
	}
	expect := func(e *liveJobs, want string, actions ...model.AuditAction) {
		for _, a := range actions {
			rows := rowsOf(e, a)
			require.NotEmpty(e.t, rows, a)
			assert.Equal(e.t, want, tokenOf(rows[len(rows)-1]), a)
		}
	}
	wrongKey := func(e *liveJobs, id uint) {
		err, _ := hostKeyDial(e.keys, id, HostKeyPathExecutorLoginCheck, e.srv.addr(), genHostKey(e.t))
		require.NoError(e.t, err)
	}
	t.Run("測試登入遇金鑰不符", func(t *testing.T) {
		e, id, actor := setup(t)
		wrongKey(e, id)
		for want, a := range map[string]InventoryActor{jobToken: actor, "": {UserID: 1, Username: "admin"}} {
			res, err := e.checks.Run(t.Context(), id, a)
			require.NoError(t, err)
			require.Equal(t, model.ExecCheckHostKeyMismatch, res.Code)
			expect(e, want, model.ActionExecutorLoginCheck, model.ActionExecutorLoginCheckDone, model.ActionHostKeyMismatch)
		}
	})
	t.Run("盤點遇金鑰不符", func(t *testing.T) {
		e, id, actor := setup(t)
		wrongKey(e, id)
		for want, a := range map[string]InventoryActor{jobToken: actor, "": {UserID: 1, Username: "admin"}} {
			scan, err := e.scans.Initiate(id, a)
			require.NoError(t, err)
			e.scans.Wait()
			require.NoError(t, e.db.First(scan, scan.ID).Error)
			require.Equal(t, model.InventoryHostKeyMismatch, scan.FailureReason)
			assert.Equal(t, want == jobToken, scan.APITokenID != nil)
			expect(e, want, model.ActionInventoryScan, model.ActionInventoryScanDone, model.ActionHostKeyMismatch)
		}
	})
	t.Run("盤點因重啟而中斷", func(t *testing.T) {
		e, id, actor := setup(t)
		for range cap(e.scans.slots) {
			e.scans.slots <- struct{}{}
		}
		_, err := e.scans.Initiate(id, actor)
		require.NoError(t, err)
		again := NewHostAccountInventoryService(e.db, e.assets, e.keys, invPolicies{}, audit.NewTxSink(), e.raised)
		n, err := again.RecoverInterrupted()
		require.NoError(t, err)
		require.Equal(t, 1, n)
		expect(e, jobToken, model.ActionInventoryScan, model.ActionInventoryScanDone)
		for range cap(e.scans.slots) {
			<-e.scans.slots
		}
		e.scans.Wait()
		assert.Len(t, rowsOf(e, model.ActionInventoryScanDone), 1)
	})
}

// 互動連線不符而放行時，憑證送出後的補記也帶撥號脈絡上的 token。
func TestHostKeyCredentialSentCarriesToken(t *testing.T) {
	db := setupHostKeyDB(t)
	svc, _ := newHostKeyTestService(db)
	require.NoError(t, first(hostKeyDial(svc, 1, HostKeyPathTerminal, "host:22", genHostKey(t))))
	cb, res := svc.CallbackFor(HostKeyDialContext{AssetID: 1, Path: HostKeyPathTerminal, UserID: 1, Username: "admin", ClientIP: "192.0.2.8",
		APIToken: model.APITokenRef{ID: 61, Name: jobTokenName}})
	require.NoError(t, cb("host:22", nil, genHostKey(t)))
	svc.RecordCredentialSent(res, "success")
	var rows []model.AuditLog
	require.NoError(t, db.Where("action IN ?", []model.AuditAction{model.ActionHostKeyMismatch, model.ActionHostKeyCredSent}).Find(&rows).Error)
	require.Len(t, rows, 2)
	for _, r := range rows {
		assert.Equal(t, jobToken, tokenOf(r), r.Action)
		assert.Equal(t, "192.0.2.8", r.ClientIP)
	}
}

func first(err error, _ *HostKeyDialResult) error { return err }

// 三處撥號都在連線之前記下「已開始連線」；撥號前就停下的不記；記不下來就不撥號。
func TestHostItemDialStartedBeforeDialPG(t *testing.T) {
	setup := func(t *testing.T) (*liveJobs, uint, model.ExecutorHostJobItem) {
		e := newLiveJobs(t)
		id := e.on(e.srv, "mark", 1)[0]
		e.executor(id, deployed(""))
		// 項目已結束：盤點在項目結束之後才撥號，照樣要記
		item := model.ExecutorHostJobItem{JobID: 1, AssetID: id, SourceAccountOrigin: "default", Status: model.ExecutorHostItemSucceeded, StepResults: "[]"}
		require.NoError(t, e.db.Create(&item).Error)
		return e, id, item
	}
	marked := func(e *liveJobs, id uint) *time.Time {
		var item model.ExecutorHostJobItem
		require.NoError(e.t, e.db.First(&item, id).Error)
		return item.DialStartedAt
	}
	broken := func(e *liveJobs) {
		require.NoError(e.t, e.db.Exec("ALTER TABLE executor_host_job_items RENAME COLUMN dial_started_at TO gone").Error)
	}
	runs := map[string]func(e *liveJobs, id, item uint){
		"測試登入": func(e *liveJobs, id, item uint) {
			_, _ = e.checks.RunForJob(e.t.Context(), id, InventoryActor{UserID: 1, Username: "admin", HostItemID: item}, 1)
		},
		"盤點": func(e *liveJobs, id, item uint) {
			_, err := e.scans.Initiate(id, InventoryActor{UserID: 1, Username: "admin", HostJobID: 1, HostItemID: item})
			require.NoError(e.t, err)
			e.scans.Wait()
		},
	}
	for name, run := range runs {
		t.Run(name, func(t *testing.T) {
			e, id, item := setup(t)
			var atDial *time.Time
			observe := func(dc HostKeyDialContext) ssh.HostKeyCallback {
				cb, _ := e.keys.CallbackFor(dc)
				atDial = marked(e, item.ID)
				if name == "盤點" {
					// 盤點先取回呼再記，改在撥號時看
					return func(h string, a net.Addr, k ssh.PublicKey) error { atDial = marked(e, item.ID); return cb(h, a, k) }
				}
				return cb
			}
			e.checks.hostKeyFor, e.scans.hostKeyFor = observe, observe
			run(e, id, item.ID)
			require.NotNil(t, atDial, "撥號時已經記下")
			before := len(e.srv.authAttempts())
			require.Positive(t, before)
			run(e, id, item.ID)
			assert.True(t, atDial.Equal(*marked(e, item.ID)), "只記第一次")

			e, id, item = setup(t)
			broken(e)
			run(e, id, item.ID)
			assert.Empty(t, e.srv.authAttempts(), "記不下來就不撥號")
		})
		t.Run(name+"在撥號前停下", func(t *testing.T) {
			e, id, item := setup(t)
			exec, err := findExecutor(e.db, id)
			require.NoError(t, err)
			busy := func() {
				require.NoError(t, e.db.Model(&model.Credential{}).Where("id = ?", exec.CredentialID).Update("active_rotation_id", 7).Error)
			}
			if name == "盤點" {
				// 受理之後、輪到它執行之前才開始改密
				for range cap(e.scans.slots) {
					e.scans.slots <- struct{}{}
				}
				scan, err := e.scans.Initiate(id, InventoryActor{UserID: 1, Username: "admin", HostJobID: 1, HostItemID: item.ID})
				require.NoError(t, err)
				busy()
				for range cap(e.scans.slots) {
					<-e.scans.slots
				}
				e.scans.Wait()
				require.NoError(t, e.db.First(scan, scan.ID).Error)
				assert.Equal(t, model.HostAccountScanFailed, scan.Status)
			} else {
				busy()
				run(e, id, item.ID)
			}
			assert.Nil(t, marked(e, item.ID))
			assert.Empty(t, e.srv.authAttempts())
		})
	}
	t.Run("主機動作", func(t *testing.T) {
		addr, check, _ := hostTestExec(t, func(ch ssh.Channel, _ string, req *ssh.Request) int { req.Reply(true, nil); return 1 })
		creds := func(pw []byte) *AssetCredentials {
			return &AssetCredentials{Username: "ops", Password: material.Adopt(pw)}
		}
		var calls int
		dialed := false
		seen := func(h string, a net.Addr, k ssh.PublicKey) error { dialed = true; return check(h, a, k) }
		script := executorhost.Script{}
		refuse := hostHooks{dialing: func() error { calls++; return errors.New("not recorded") }}
		r := runHostSSH(t.Context(), addr, creds(hostTestSecret()), seen, script, true, hostReadyTimeout, refuse)
		assert.Equal(t, []any{1, false, true}, []any{calls, dialed, r.wroteNothing()}, "記不下來就不撥號")
		r = runHostSSH(t.Context(), addr, creds([]byte("two\nlines")), seen, script, true, hostReadyTimeout, refuse)
		assert.Equal(t, model.ExecutorHostLoginSecretInvalid, r.Reason)
		assert.Equal(t, 1, calls, "憑證不能用時還沒開始連線")
		allow := hostHooks{dialing: func() error { calls++; assert.False(t, dialed); return nil }}
		_ = runHostSSH(t.Context(), addr, creds(hostTestSecret()), seen, script, true, hostReadyTimeout, allow)
		assert.Equal(t, 2, calls)
		assert.True(t, dialed)
	})
}

var _ port.SystemAlertSink = (*fakeAlertSink)(nil)
