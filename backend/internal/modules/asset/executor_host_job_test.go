package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
)

// 主機動作的工作：預檢、送出，以及每一項實際交給單台流程做到結束。撥號與測試登入以替身回答，其餘都是真的。

// jobScope 範圍替身：outside 內的資產不在範圍內。limited 內的使用者只讀得到範圍內的，其餘是全域持有者。
type jobScope struct {
	mu      sync.Mutex
	outside map[uint]bool
	limited map[uint]bool
	// before 下一次判定範圍之前呼叫一次；db 是判定用的連線。送出時這個時間點在讀取現況、逐台判定之前
	before func(db *gorm.DB)
}

func (s *jobScope) ManagementReach(ctx context.Context, db *gorm.DB) (ExecutorHostReach, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, _ := model.UserFromContext(ctx)
	if !s.limited[id] {
		return ExecutorHostReach{All: true}, nil
	}
	q := db.Model(&model.Asset{}).Select("assets.id")
	for out, yes := range s.outside {
		if yes {
			q = q.Where("assets.id <> ?", out)
		}
	}
	return ExecutorHostReach{AssetIDs: q}, nil
}

func (s *jobScope) Username(_ context.Context, id uint) (string, error) {
	return fmt.Sprintf("user-%d", id), nil
}

func (s *jobScope) set(id uint, outside bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outside[id] = outside
}

func (s *jobScope) ManageableAssets(_ context.Context, db *gorm.DB, _ []string, ids []uint) (map[uint]bool, error) {
	s.mu.Lock()
	before := s.before
	s.before = nil
	s.mu.Unlock()
	if before != nil {
		before(db)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []uint
	if err := db.Model(&model.Asset{}).Where("id IN ?", ids).Pluck("id", &found).Error; err != nil {
		return nil, err
	}
	out := map[uint]bool{}
	for _, id := range found {
		if !s.outside[id] {
			out[id] = true
		}
	}
	return out, nil
}

func (s *jobScope) VisibleAssets(_ context.Context, ids []uint) (map[uint]bool, error) {
	out := map[uint]bool{}
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

func (s *jobScope) AccountVisibleAssets(_ context.Context, ids []uint) (map[uint]bool, error) {
	out := map[uint]bool{}
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// jobPolicy probe 為空字串時不做偵錯查詢。
type jobPolicy struct {
	list, probe string
	// err 有設時，要求讀得到才算的讀法回錯；stuck 有設時一直等到呼叫端放手，至多等這麼久
	err   error
	stuck time.Duration
}

func (p *jobPolicy) GetStored(ctx context.Context, key string) (string, error) {
	if p.stuck > 0 {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(p.stuck):
		}
	}
	return p.Get(key), p.err
}

func (p *jobPolicy) Get(key string) string {
	if key == policy.PolicyExecutorFailureProbe {
		return p.probe
	}
	return p.list
}

// jobEnv 工作的測試環境。host、check 會被多個工作者同時呼叫。
type jobEnv struct {
	*executorFixture
	t      *testing.T
	jobs   *ExecutorHostJobService
	items  *ExecutorHostItemService
	scope  *jobScope
	policy *jobPolicy

	mu     sync.Mutex
	dialed []uint
	host   func(ctx context.Context, assetID uint, q hostRequest) hostRunResult
	check  func(assetID uint) *ExecutorLoginCheckResult
	// checkErr 有設就取代 check，可以回錯誤（測試登入沒有做）
	checkErr func(assetID uint) (*ExecutorLoginCheckResult, error)
	scans    uint
	// noScan 盤點不受理
	noScan bool
}

func (e *jobEnv) RunForJob(_ context.Context, assetID uint, actor InventoryActor, _ uint) (*ExecutorLoginCheckResult, error) {
	if e.checkErr != nil {
		return e.checkErr(assetID)
	}
	// 與真的測試登入相同：撥號之前記下
	if err := markHostItemDialing(e.db, actor.HostItemID); err != nil {
		return nil, ErrExecutorCheckInternal
	}
	return e.check(assetID), nil
}

func (e *jobEnv) Initiate(uint, InventoryActor) (*model.HostAccountScan, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.noScan {
		return nil, errors.New("not accepted")
	}
	e.scans++
	return &model.HostAccountScan{ID: e.scans}, nil
}

func (e *jobEnv) dials() []uint {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.dialed)
}

func checkPassed() *ExecutorLoginCheckResult {
	return &ExecutorLoginCheckResult{Success: true, Method: model.ExecutorCheckMethodSudoNopasswd,
		InventoryRead: model.ExecutorCheckInventoryOK, CheckedAt: time.Now(), CorrelationID: "check", Secret: model.ExecutorHostSecretKey}
}

func checkRejected(secret string) *ExecutorLoginCheckResult {
	return &ExecutorLoginCheckResult{Code: model.ExecCheckLoginFailed, CheckedAt: time.Now(), CorrelationID: "check", Secret: secret}
}

func newJobEnv(t *testing.T, db *gorm.DB) *jobEnv {
	t.Helper()
	e := &jobEnv{executorFixture: newExecutorFixture(t, db), t: t, scope: &jobScope{outside: map[uint]bool{}, limited: map[uint]bool{}},
		policy: &jobPolicy{list: itemTestSources}}
	require.NoError(t, db.AutoMigrate(&model.ExecutorHostJob{}, &model.ExecutorHostJobItem{}, &model.CredentialJobAuthorization{}, &model.AssetHostKey{}, &model.ExecutorLoginCheck{}, &model.HostAccountScan{}))
	// 部分唯一索引只由 migration 建立
	require.NoError(t, db.Exec("CREATE UNIQUE INDEX uniq_executor_host_job_items_active ON executor_host_job_items (asset_id) WHERE status IN ('queued','running')").Error)
	e.host = func(context.Context, uint, hostRequest) hostRunResult {
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.check = func(uint) *ExecutorLoginCheckResult { return checkPassed() }
	e.items = NewExecutorHostItemService(db, e.exec, e.assets, nil, e, e)
	e.items.lockWait = 60 * time.Millisecond
	e.items.runHost = func(ctx context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult {
		e.mu.Lock()
		e.dialed = append(e.dialed, dc.AssetID)
		e.mu.Unlock()
		if q.dialing() != nil {
			return hostFailure(model.ExecutorHostUnexpected)
		}
		return e.host(ctx, dc.AssetID, q)
	}
	e.service()
	return e
}

// usableToken 一律仍可使用的 API token。重驗本身在 executor_host_job_token_test.go 以真的 token 測。
type usableToken struct{}

func (usableToken) RecheckAPIToken(ctx context.Context, _ *gorm.DB, _ uint) (context.Context, string, error) {
	return ctx, "", nil
}

// service 重新建立工作服務，等同行程重啟：記憶體裡的狀態都沒了，資料庫還在。
func (e *jobEnv) service() {
	e.jobs = NewExecutorHostJobService(e.db, ExecutorHostJobDeps{Executors: e.exec, Items: e.items, Scope: e.scope,
		Policies: e.policy, Ownership: globalOwnershipScopeForTest{}, Tokens: usableToken{}})
	e.jobs.workers.poll = 20 * time.Millisecond
}

func (e *jobEnv) start() {
	e.jobs.Start()
	e.t.Cleanup(e.jobs.Stop)
}

// hosts 建 n 台可以當目標的主機。
func (e *jobEnv) hosts(prefix string, n int) []uint {
	e.t.Helper()
	ids := make([]uint, n)
	for i := range ids {
		ids[i] = e.executorFixture.host(e.t, fmt.Sprintf("%s-%d", prefix, i), model.ProtocolSSH).ID
	}
	return ids
}

func (e *jobEnv) loginOf(assetID uint) model.AssetAccount {
	e.t.Helper()
	var a model.AssetAccount
	require.NoError(e.t, e.db.Where("asset_id = ? AND is_default = ?", assetID, true).First(&a).Error)
	return a
}

// executor 平台上登錄專用帳號（每台一把鑰匙）；p 非 nil 時另建佈署紀錄。
func (e *jobEnv) executor(assetID uint, p *model.ExecutorHostProvision) uint {
	e.t.Helper()
	got, err := e.exec.Set(adminCtx(), assetID, &SetExecutorRequest{Source: ExecutorSourceGenerate, Username: "cx-exec", ExpectedAccountID: uptr(0)})
	require.NoError(e.t, err)
	if p != nil {
		p.AssetAccountID, p.Marker = got.AccountID, strings.Repeat("ab", 16)
		if p.Origin == "" {
			p.Origin = model.ExecutorHostOriginCreated
		}
		require.NoError(e.t, e.db.Create(p).Error)
	}
	return got.AccountID
}

func deployed(sources string) *model.ExecutorHostProvision {
	uid, home := int64(1005), "/home/cx-exec"
	return &model.ExecutorHostProvision{State: model.ExecutorHostStateDeployed, SourceRestriction: sources, HostUID: &uid, HostHome: &home}
}

func provisionReq(ids ...uint) *ExecutorHostJobRequest {
	return &ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: ids, AccountName: "cx-exec",
		KeySource: model.ExecutorHostKeySourceGenerate, SourceMode: model.ExecutorHostSourceNone}
}

func redeployReq(ids ...uint) *ExecutorHostJobRequest {
	return &ExecutorHostJobRequest{Action: model.ExecutorHostActionRedeploy, AssetIDs: ids, SourceMode: model.ExecutorHostSourceNone}
}

func removeReq(ids ...uint) *ExecutorHostJobRequest {
	return &ExecutorHostJobRequest{Action: model.ExecutorHostActionRemove, AssetIDs: ids}
}

// confirmRemove values 為預檢或重試分組回的確認值。
func confirmRemove(created, adopted int, values ...string) *ExecutorHostRemoveInput {
	return &ExecutorHostRemoveInput{Created: &created, Adopted: &adopted, Confirmations: values}
}

// removalNow 預檢回的、現在要移除的對象。
func (e *jobEnv) removalNow(ids ...uint) ExecutorHostRemoveSummary {
	e.t.Helper()
	pre, err := e.jobs.Precheck(adminCtx(), removeReq(ids...))
	require.NoError(e.t, err)
	return *pre.Remove
}

// submit 移除而沒有帶確認內容時照畫面的流程：先預檢，把回來的帶上。
func (e *jobEnv) submit(req *ExecutorHostJobRequest) *ExecutorHostSubmission {
	e.t.Helper()
	if req.Action == model.ExecutorHostActionRemove && req.ConfirmedRemove == nil {
		now := e.removalNow(req.AssetIDs...)
		req.ConfirmedRemove = confirmRemove(now.Created, now.Adopted, now.Confirmation)
	}
	out, err := e.jobs.SubmitJob(adminCtx(), req)
	require.NoError(e.t, err)
	return out
}

func (e *jobEnv) job(id uint) model.ExecutorHostJob {
	e.t.Helper()
	var j model.ExecutorHostJob
	require.NoError(e.t, e.db.First(&j, id).Error)
	return j
}

// itemsOf 工作的項目，以資產識別為鍵。
func (e *jobEnv) itemsOf(jobID uint) map[uint]model.ExecutorHostJobItem {
	e.t.Helper()
	var rows []model.ExecutorHostJobItem
	require.NoError(e.t, e.db.Where("job_id = ?", jobID).Find(&rows).Error)
	out := map[uint]model.ExecutorHostJobItem{}
	for _, r := range rows {
		out[r.AssetID] = r
	}
	return out
}

func (e *jobEnv) wait(jobID uint) model.ExecutorHostJob {
	e.t.Helper()
	var j model.ExecutorHostJob
	require.Eventually(e.t, func() bool { j = e.job(jobID); return j.Status != model.ExecutorHostJobRunning }, 30*time.Second, 10*time.Millisecond)
	return j
}

func countReasons(items map[uint]model.ExecutorHostJobItem) map[string]int {
	out := map[string]int{}
	for _, i := range items {
		out[strings.TrimSuffix(i.Status+":"+i.ReasonCode, ":")]++
	}
	return out
}

func (e *jobEnv) tableCounts() map[string]int64 {
	e.t.Helper()
	tables, err := e.db.Migrator().GetTables()
	require.NoError(e.t, err)
	out := map[string]int64{}
	for _, n := range tables {
		var c int64
		require.NoError(e.t, e.db.Table(n).Count(&c).Error)
		out[n] = c
	}
	return out
}

func TestExecutorHostPrecheckSourceStates(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("src", 5)
	// 內容相同、次序不同的清單不算較舊
	e.executor(ids[0], deployed("2001:db8::/64,192.0.2.10"))
	e.executor(ids[1], deployed("192.0.2.99"))
	e.executor(ids[2], deployed(""))
	e.executor(ids[3], nil)
	uncertain := deployed("192.0.2.10")
	uncertain.SourceUncertain = true
	e.executor(ids[4], uncertain)

	req := redeployReq(ids...)
	req.SourceMode = model.ExecutorHostSourceKeep
	got, err := e.jobs.Precheck(adminCtx(), req)
	require.NoError(t, err)
	assert.Equal(t, &ExecutorHostSourceSummary{Restricted: 2, RestrictedOutdated: 1, Unrestricted: 1, Unknown: 2}, got.Source)
	assert.Equal(t, 3, got.RunCount)
	assert.Equal(t, 2, got.SkipCount)
	assert.Equal(t, 2, got.SourceListCount)
	assert.Equal(t, []ExecutorHostSkipCount{{ReasonCode: model.ExecutorHostSkipSourceUnknown, Count: 2}}, got.SkipReasons)
	for i, want := range []struct {
		state    string
		outdated bool
		count    int
		result   string
	}{{"restricted", false, 2, "run"}, {"restricted", true, 1, "run"}, {"unrestricted", false, 0, "run"},
		{"unknown", false, 0, "skip"}, {"unknown", false, 0, "skip"}} {
		r := got.Items[i]
		assert.Equal(t, want.state, r.SourceState, i)
		assert.Equal(t, want.outdated, r.SourceOutdated, i)
		assert.Equal(t, want.count, r.SourceCount, i)
		assert.Equal(t, want.result, r.Result, i)
	}

	for mode, list := range map[string]string{model.ExecutorHostSourceNone: "", model.ExecutorHostSourceApply: itemTestSources} {
		req.SourceUnknownMode = mode
		got, err = e.jobs.Precheck(adminCtx(), req)
		require.NoError(t, err)
		assert.Equal(t, 5, got.RunCount, mode)
		assert.Equal(t, 2, got.Source.Unknown, "指定處理方式之後仍標示不知道")
		assert.Equal(t, mode, got.Items[3].SourceApplied)
		assert.Equal(t, model.ExecutorHostSourceKeep, got.Items[1].SourceApplied)
		job := e.itemsOf(e.submit(req).ID)
		assert.Equal(t, list, job[ids[3]].SourceRestriction)
		assert.Equal(t, list, job[ids[4]].SourceRestriction)
		assert.Equal(t, "192.0.2.99", job[ids[1]].SourceRestriction, "維持的是那一台現在的清單，不是政策的")
		require.NoError(t, e.db.Exec("DELETE FROM executor_host_job_items").Error)
	}

	e.policy.list = ""
	req.SourceUnknownMode = model.ExecutorHostSourceNone
	_, err = e.jobs.Precheck(adminCtx(), req)
	assert.NoError(t, err)
	req.SourceUnknownMode = model.ExecutorHostSourceApply
	_, err = e.jobs.Precheck(adminCtx(), req)
	assert.ErrorIs(t, err, ErrExecutorHostSourceListEmpty, "不知道的那幾台要套用清單，清單卻是空的")
	req.SourceMode, req.SourceUnknownMode = model.ExecutorHostSourceApply, ""
	_, err = e.jobs.Precheck(adminCtx(), req)
	assert.ErrorIs(t, err, ErrExecutorHostSourceListEmpty)
	_, err = e.jobs.SubmitJob(adminCtx(), req)
	assert.ErrorIs(t, err, ErrExecutorHostSourceListEmpty)
}

func TestExecutorHostPrecheckReasonsAndNoSideEffects(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	server := newExecSSHServer(t)
	noKey, err := e.creds.Create(adminCtx(), &CreateCredentialRequest{Name: "pw-pool", Username: "cx-pool", Password: string(hostTestSecret()), SecretType: model.ChangeSecretTypePassword, ProtocolFamily: model.ProtocolFamilySSH})
	require.NoError(t, err)
	fromShared := func(cred uint, ids ...uint) *ExecutorHostJobRequest {
		return &ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: ids, SourceMode: model.ExecutorHostSourceNone,
			KeySource: model.ExecutorHostKeySourceShared, SharedCredentialID: &cred}
	}
	for _, tc := range []struct {
		reason string
		setup  func(id uint) *ExecutorHostJobRequest
	}{
		{"", func(id uint) *ExecutorHostJobRequest { return provisionReq(id) }},
		{model.ExecutorHostSkipPlatformUnsupported, func(id uint) *ExecutorHostJobRequest {
			require.NoError(t, e.db.Model(&model.Asset{}).Where("id = ?", id).Update("protocol", model.ProtocolRDP).Error)
			return provisionReq(id)
		}},
		{model.ExecutorHostSkipItemActive, func(id uint) *ExecutorHostJobRequest { e.submit(provisionReq(id)); return provisionReq(id) }},
		{model.ExecutorHostSkipExecutorExists, func(id uint) *ExecutorHostJobRequest { e.executor(id, deployed("")); return provisionReq(id) }},
		{model.ExecutorHostSkipNoExecutor, func(id uint) *ExecutorHostJobRequest { return redeployReq(id) }},
		{model.ExecutorHostSkipNoProvisionRecord, func(id uint) *ExecutorHostJobRequest { e.executor(id, nil); return removeReq(id) }},
		{model.ExecutorHostSkipNotKeyExecutor, func(id uint) *ExecutorHostJobRequest {
			_, err := e.exec.Set(adminCtx(), id, &SetExecutorRequest{Source: ExecutorSourceInline, Username: "cx-exec", Password: string(hostTestSecret()), ExpectedAccountID: uptr(0)})
			require.NoError(t, err)
			return redeployReq(id)
		}},
		{model.ExecutorHostSkipPublicKeyMissing, func(id uint) *ExecutorHostJobRequest { return fromShared(noKey.ID, id) }},
		{model.ExecutorHostSkipAccountNameTaken, func(id uint) *ExecutorHostJobRequest {
			r := provisionReq(id)
			r.AccountName = e.loginOf(id).Username
			return r
		}},
		{model.ExecutorHostSkipSourceUnknown, func(id uint) *ExecutorHostJobRequest {
			e.executor(id, nil)
			r := redeployReq(id)
			r.SourceMode = model.ExecutorHostSourceKeep
			return r
		}},
		{model.ExecutorHostSkipNoLoginAccount, func(id uint) *ExecutorHostJobRequest {
			require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id = ?", id).Update("is_default", false).Error)
			return provisionReq(id)
		}},
		{model.ExecutorHostSkipLoginIsExecutor, func(id uint) *ExecutorHostJobRequest {
			r := redeployReq(id)
			r.LoginAccountID = uptr(e.executor(id, deployed("")))
			return r
		}},
		{model.ExecutorHostSkipCredentialRotating, func(id uint) *ExecutorHostJobRequest {
			require.NoError(t, e.db.Model(&model.Credential{}).Where("id = ?", e.loginOf(id).CredentialID).Update("active_rotation_id", 9).Error)
			return provisionReq(id)
		}},
	} {
		t.Run("原因="+tc.reason, func(t *testing.T) {
			id := e.hosts("skip"+tc.reason, 1)[0]
			host, port, err := net.SplitHostPort(server.addr())
			require.NoError(t, err)
			require.NoError(t, e.db.Model(&model.Asset{}).Where("id = ?", id).Updates(map[string]any{"host": host, "port": port}).Error)
			req := tc.setup(id)
			before := e.tableCounts()
			got, err := e.jobs.Precheck(adminCtx(), req)
			require.NoError(t, err)
			require.Len(t, got.Items, 1)
			assert.Equal(t, tc.reason, got.Items[0].ReasonCode)
			assert.Equal(t, before, e.tableCounts(), "預檢不寫入任何表")
			if tc.reason == "" {
				assert.Equal(t, 1, got.RunCount)
				assert.True(t, got.Items[0].FirstContact)
				assert.Equal(t, 1, *got.FirstContactCount)
				return
			}
			// 送出以同樣的判定略過，不進佇列；工作直接結束
			if req.KeySource == model.ExecutorHostKeySourceShared {
				req.ConfirmedTotal = got.SharedKeyTotal
			}
			out := e.submit(req)
			assert.Equal(t, model.ExecutorHostJobCompleted, out.Status)
			assert.Equal(t, 1, out.Counts.Skipped)
			assert.Equal(t, tc.reason, e.itemsOf(out.ID)[id].ReasonCode)
		})
	}
	assert.Empty(t, server.authAttempts(), "預檢與送出都不連線")
	assert.Empty(t, e.dials())
}

// sharedKey 憑證庫裡的一把共用鑰匙。
func (e *jobEnv) sharedKey(name, user string) uint {
	e.t.Helper()
	c, err := e.creds.Create(adminCtx(), &CreateCredentialRequest{Name: name, Username: user, PrivateKey: executorTestKey(e.t), SecretType: model.ChangeSecretTypeSSHKey, ProtocolFamily: model.ProtocolFamilySSH})
	require.NoError(e.t, err)
	return c.ID
}

func TestExecutorHostPrecheckOutOfScope(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("scope", 3)
	e.scope.set(ids[1], true)
	req := provisionReq(ids[0], ids[1], ids[2], 987654)
	got, err := e.jobs.Precheck(adminCtx(), req)
	require.NoError(t, err)
	assert.Equal(t, 4, got.SelectedCount)
	assert.Equal(t, 2, got.RunCount)
	assert.Equal(t, 2, got.UnavailableCount, "範圍外與不存在的合在一起回數量")
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "scope-1")
	assert.NotContains(t, string(raw), "987654")
	assert.NotContains(t, string(raw), fmt.Sprintf(`"id":%d,`, ids[1]))

	before := e.tableCounts()
	_, err = e.jobs.SubmitJob(adminCtx(), req)
	var unavailable *BatchItemsUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, BatchItemsUnavailableError{Count: 2}, *unavailable)
	assert.NotContains(t, err.Error(), "987654")
	assert.Equal(t, before, e.tableCounts(), "整個工作不成立")
}

// 沒有佈署紀錄的重新佈署：預檢說不準主機上有沒有這個帳號，標為待主機判定，由主機的結果決定。
func TestExecutorHostRedeployWithoutRecord(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("norecord", 2)
	for _, id := range ids {
		e.executor(id, nil)
	}
	got, err := e.jobs.Precheck(adminCtx(), redeployReq(ids...))
	require.NoError(t, err)
	assert.True(t, got.Items[0].PendingHostDecision && got.Items[1].PendingHostDecision)
	e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
		if id == ids[1] {
			return hostEnded("check", model.ExecutorHostAccountExists)
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	e.start()
	out := e.submit(redeployReq(ids...))
	assert.Equal(t, model.ExecutorHostJobCompleted, e.wait(out.ID).Status)
	items := e.itemsOf(out.ID)
	assert.Equal(t, model.ExecutorHostItemSucceeded, items[ids[0]].Status, items[ids[0]].ReasonCode)
	assert.Equal(t, model.ExecutorHostItemFailed, items[ids[1]].Status)
	assert.Equal(t, model.ExecutorHostAccountExists, items[ids[1]].ReasonCode)
}

func TestExecutorHostSubmitLimitsAndConfirmation(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	many := make([]uint, 501)
	for i := range many {
		many[i] = uint(i + 1)
	}
	var size *ExecutorHostJobSizeError
	_, err := e.jobs.SubmitJob(adminCtx(), provisionReq(many...))
	require.ErrorAs(t, err, &size)
	assert.Equal(t, ExecutorHostJobSizeError{Max: 500, Count: 501}, *size)
	_, err = e.jobs.SubmitJob(adminCtx(), provisionReq())
	assert.ErrorAs(t, err, &size)

	ids := e.hosts("limit", 4)
	cred := e.sharedKey("fleet", "cx-fleet")
	req := &ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: []uint{ids[0], ids[1], ids[0]},
		SourceMode: model.ExecutorHostSourceApply, KeySource: model.ExecutorHostKeySourceShared, SharedCredentialID: &cred, ConfirmedTotal: iptr(2)}
	first := e.submit(req)
	assert.Equal(t, 2, first.ItemCount, "重複的只算一次")
	job := e.job(first.ID)
	require.NotNil(t, job.ConfirmedTotal)
	assert.Equal(t, 2, *job.ConfirmedTotal)

	// 對方的工作還在排隊，也算進總台數；預檢當時看到的數字已經不對
	before := e.tableCounts()
	req.AssetIDs = []uint{ids[2]}
	req.ConfirmedTotal = iptr(1)
	_, err = e.jobs.SubmitJob(adminCtx(), req)
	var count *ExecutorSharedHostCountError
	require.ErrorAs(t, err, &count)
	assert.Equal(t, 3, count.Count)
	req.ConfirmedTotal = nil
	_, err = e.jobs.SubmitJob(adminCtx(), req)
	require.ErrorAs(t, err, &count)
	assert.Equal(t, before, e.tableCounts(), "台數不符不留下工作")

	var row model.AuditLog
	require.NoError(t, e.db.Where("resource = ?", model.ResourceExecutorHostJob).First(&row).Error)
	assert.EqualValues(t, 1, row.UserID)
	var d hostJobAuditDetails
	require.NoError(t, json.Unmarshal([]byte(row.Details), &d))
	assert.Equal(t, hostJobAuditDetails{Resource: "executor_host_job", Operation: "executor_host_job_submit", JobID: first.ID,
		Action: "provision", ItemCount: 2, Queued: 2, KeySource: "shared", SharedCredentialID: &cred, ConfirmedTotal: iptr(2),
		SourceMode: "apply", SourceCount: 2, RunInventory: true}, d)
	assert.NotContains(t, row.Details, "192.0.2.10")
	var auth model.CredentialJobAuthorization
	require.NoError(t, e.db.First(&auth, *job.AuthorizationID).Error)
	assert.Equal(t, model.JobAuthSourceExecutorHost, auth.SourceKind)
	assert.Equal(t, first.ID, auth.SourceID)
	assert.EqualValues(t, 1, auth.ActorID)
}

// 總台數以交易內的現況重算：預檢之後別人掛上一台，照預檢的數字送出要被擋下。
func TestExecutorHostSubmitRecountsInTx(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("recount", 2)
	cred := e.sharedKey("recount", "cx-fleet")
	req := &ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: ids[:1], SourceMode: model.ExecutorHostSourceNone,
		KeySource: model.ExecutorHostKeySourceShared, SharedCredentialID: &cred}
	got, err := e.jobs.Precheck(adminCtx(), req)
	require.NoError(t, err)
	require.Equal(t, 1, *got.SharedKeyTotal)
	req.ConfirmedTotal = got.SharedKeyTotal
	_, err = e.exec.Set(adminCtx(), ids[1], &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: cred, AcknowledgedHostCount: iptr(1), ExpectedAccountID: uptr(0)})
	require.NoError(t, err)
	_, err = e.jobs.SubmitJob(adminCtx(), req)
	var count *ExecutorSharedHostCountError
	require.ErrorAs(t, err, &count)
	assert.Equal(t, 2, count.Count)
}

func TestExecutorHostSubmitCapabilities(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("cap", 1)[0]
	cred := e.sharedKey("cap", "cx-fleet")
	for _, tc := range []struct{ source, denied string }{
		{model.ExecutorHostKeySourceGenerate, CapExecutorManage}, {model.ExecutorHostKeySourceGenerate, CredCapCreate},
		{model.ExecutorHostKeySourceGenerateShared, CredCapCreate}, {model.ExecutorHostKeySourceGenerateShared, CredCapBind},
		{model.ExecutorHostKeySourceShared, CredCapBind},
	} {
		e.auth.actorDenied = nil
		e.auth.denyFor(1, tc.denied)
		req := provisionReq(id)
		req.KeySource = tc.source
		if req.KeySource == model.ExecutorHostKeySourceShared {
			req.AccountName, req.SharedCredentialID = "", &cred
		} else if req.KeySource == model.ExecutorHostKeySourceGenerateShared {
			req.ConfirmedTotal = iptr(1)
		}
		before := e.tableCounts()
		_, err := e.jobs.SubmitJob(adminCtx(), req)
		assert.Error(t, err, tc)
		_, err = e.jobs.Precheck(adminCtx(), req)
		assert.Error(t, err, tc)
		assert.Equal(t, before, e.tableCounts())
	}
}

// 產生一把共用的：送出時建立一筆憑證，各台執行時掛上；稽核上的台數是送出時確認的總數，不是當下掛了幾台。
func TestExecutorHostSharedKeyJob(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("fleet", 3)
	req := provisionReq(ids...)
	req.KeySource, req.SharedCredentialName, req.ConfirmedTotal = model.ExecutorHostKeySourceGenerateShared, "fleet key", iptr(3)
	out := e.submit(req)
	job := e.job(out.ID)
	require.NotNil(t, job.SharedCredentialID)
	e.start()
	assert.Equal(t, model.ExecutorHostJobCompleted, e.wait(out.ID).Status)
	keys := map[string]bool{}
	for _, id := range ids {
		exec, err := findExecutor(e.db, id)
		require.NoError(t, err)
		require.NotNil(t, exec)
		assert.Equal(t, *job.SharedCredentialID, exec.CredentialID)
		key, err := effectivePublicKey(e.db, exec)
		require.NoError(t, err)
		keys[key] = true
	}
	assert.Len(t, keys, 1)
	var rows []model.AuditLog
	require.NoError(t, e.db.Where("details LIKE ?", `%"operation":"`+model.AccountOpExecutorSet+`"%`).Find(&rows).Error)
	require.Len(t, rows, 3)
	for _, r := range rows {
		var d model.AssetAccountAuditDetails
		require.NoError(t, json.Unmarshal([]byte(r.Details), &d))
		assert.Equal(t, 3, d.HostCount)
		assert.Equal(t, out.ID, d.HostJobID)
	}
}

// pending 平台已登錄專用帳號、主機還沒確認完成。cred 為 0 時每台一把鑰匙，否則掛上那一筆共用憑證。
func (e *jobEnv) pending(assetID, cred uint) uint {
	e.t.Helper()
	if cred == 0 {
		return e.executor(assetID, &model.ExecutorHostProvision{State: model.ExecutorHostStatePending})
	}
	got, err := e.exec.Set(adminCtx(), assetID, &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: cred, AcknowledgedHostCount: iptr(1), ExpectedAccountID: uptr(0)})
	require.NoError(e.t, err)
	require.NoError(e.t, e.db.Create(&model.ExecutorHostProvision{AssetAccountID: got.AccountID, Marker: strings.Repeat("ab", 16),
		Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStatePending}).Error)
	return got.AccountID
}

func (e *jobEnv) credentials() (n int64) {
	e.t.Helper()
	require.NoError(e.t, e.db.Model(&model.Credential{}).Count(&n).Error)
	return n
}

// 接續尚未確認的建立：工作記的是已登錄的憑證，不是請求帶來的；不產生憑證，所以不要求憑證能力與總台數確認。
func TestExecutorHostResumePending(t *testing.T) {
	const hiddenName = "hidden fleet key"
	for _, tc := range []struct {
		name, source string
		shared       bool
	}{
		{"每台一把", model.ExecutorHostKeySourceGenerate, false},
		{"請求寫產生一把共用", model.ExecutorHostKeySourceGenerateShared, false},
		{"已登錄的是共用鑰匙", model.ExecutorHostKeySourceGenerate, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			id := e.hosts("resume", 1)[0]
			var cred uint
			if tc.shared {
				cred = e.sharedKey(hiddenName, "cx-exec")
			}
			account := e.pending(id, cred)
			e.auth.denyFor(1, CredCapCreate, CredCapBind)
			before := e.credentials()
			req := provisionReq(id)
			req.KeySource = tc.source

			pre, err := e.jobs.Precheck(adminCtx(), req)
			require.NoError(t, err)
			assert.Equal(t, 1, pre.RunCount)
			assert.Nil(t, pre.SharedKeyTotal, "沒有總台數要確認，也不透露這把鑰匙掛了幾台")
			out := e.submit(req)
			assert.Equal(t, 1, out.Counts.Queued)
			raw, err := json.Marshal([]any{pre, out})
			require.NoError(t, err)
			assert.NotContains(t, string(raw), hiddenName)
			assert.NotContains(t, string(raw), "credential", "看不到憑證的人從回應看不出用的是哪一筆")

			job := e.job(out.ID)
			assert.Nil(t, job.ConfirmedTotal)
			if tc.shared {
				assert.Equal(t, model.ExecutorHostKeySourceShared, job.KeySource)
				require.NotNil(t, job.SharedCredentialID)
				assert.Equal(t, cred, *job.SharedCredentialID)
				assert.Empty(t, job.AccountName)
			} else {
				assert.Equal(t, model.ExecutorHostKeySourceGenerate, job.KeySource)
				assert.Nil(t, job.SharedCredentialID)
				assert.Equal(t, "cx-exec", job.AccountName)
			}
			_, err = e.jobs.step(false)
			require.NoError(t, err)
			item := e.itemsOf(out.ID)[id]
			assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
			assert.Equal(t, account, *item.ExecutorAccountID)
			assert.Equal(t, before, e.credentials(), "沒有產生新的憑證")
		})
	}
}

// 指定的憑證或帳號名不是已登錄的那一個：那一台略過，預檢與送出相同，而且所需的能力與台數確認照舊。
func TestExecutorHostResumeOtherAccount(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("other", 1)[0]
	e.pending(id, 0)
	cred := e.sharedKey("other", "cx-exec")
	other := &ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: []uint{id}, SourceMode: model.ExecutorHostSourceNone,
		KeySource: model.ExecutorHostKeySourceShared, SharedCredentialID: &cred}
	renamed := provisionReq(id)
	renamed.AccountName = "cx-other"

	var count *ExecutorSharedHostCountError
	_, err := e.jobs.SubmitJob(adminCtx(), other)
	require.ErrorAs(t, err, &count, "仍要確認總台數")
	for _, tc := range []struct {
		denied string
		req    *ExecutorHostJobRequest
	}{{CredCapBind, other}, {CredCapCreate, renamed}} {
		var missing *CapabilityDeniedError
		e.auth.denyFor(1, tc.denied)
		_, err := e.jobs.SubmitJob(adminCtx(), tc.req)
		assert.ErrorAs(t, err, &missing, tc.denied)
		_, err = e.jobs.Precheck(adminCtx(), tc.req)
		assert.ErrorAs(t, err, &missing, tc.denied)
		e.auth.actorDenied = nil

		pre, err := e.jobs.Precheck(adminCtx(), tc.req)
		require.NoError(t, err)
		assert.Equal(t, model.ExecutorHostSkipExecutorExists, pre.Items[0].ReasonCode, tc.denied)
		tc.req.ConfirmedTotal = pre.SharedKeyTotal
		out := e.submit(tc.req)
		assert.Equal(t, model.ExecutorHostJobCompleted, out.Status)
		assert.Equal(t, model.ExecutorHostSkipExecutorExists, e.itemsOf(out.ID)[id].ReasonCode, tc.denied)
	}
	_, err = e.jobs.step(false)
	require.NoError(t, err)
	assert.Empty(t, e.dials())
}

// 只有全部都是接續才免除：夾雜新建立的照一般判定；預檢之後登錄被撤回的，送出時就是一般的建立。
func TestExecutorHostResumeFallsBackToCreate(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("fallback", 2)
	account := e.pending(ids[0], 0)
	e.auth.denyFor(1, CredCapCreate)
	var missing *CapabilityDeniedError
	_, err := e.jobs.SubmitJob(adminCtx(), provisionReq(ids...))
	assert.ErrorAs(t, err, &missing)

	pre, err := e.jobs.Precheck(adminCtx(), provisionReq(ids[0]))
	require.NoError(t, err)
	require.Equal(t, 1, pre.RunCount)
	require.NoError(t, e.exec.Clear(adminCtx(), ids[0], &account))
	before := e.tableCounts()
	_, err = e.jobs.SubmitJob(adminCtx(), provisionReq(ids[0]))
	assert.ErrorAs(t, err, &missing)
	assert.Equal(t, before, e.tableCounts())

	e.auth.actorDenied = nil
	out := e.submit(provisionReq(ids[0]))
	_, err = e.jobs.step(false)
	require.NoError(t, err)
	item := e.itemsOf(out.ID)[ids[0]]
	assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
	assert.NotEqual(t, account, *item.ExecutorAccountID)
}

// 接續不要求掛載憑證的能力，但免除只給全部都是接續的那一批：夾雜新建立、而新建立的那幾台要掛共用鑰匙時，沒有這項
// 能力的人整批被拒。
func TestExecutorHostResumeMixedNeedsBind(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("mixed", 2)
	cred := e.sharedKey("mixed", "cx-exec")
	e.pending(ids[0], cred)
	e.auth.denyFor(1, CredCapBind)
	newShared, existing := provisionReq(ids...), provisionReq(ids...)
	newShared.KeySource, newShared.ConfirmedTotal = model.ExecutorHostKeySourceGenerateShared, iptr(1)
	existing.KeySource, existing.AccountName, existing.SharedCredentialID, existing.ConfirmedTotal = model.ExecutorHostKeySourceShared, "", &cred, iptr(2)
	before := e.tableCounts()
	for _, req := range []*ExecutorHostJobRequest{newShared, existing} {
		var missing *CapabilityDeniedError
		_, err := e.jobs.Precheck(adminCtx(), req)
		require.ErrorAs(t, err, &missing, req.KeySource)
		assert.Equal(t, []string{CredCapBind}, missing.Required, req.KeySource)
		_, err = e.jobs.SubmitJob(adminCtx(), req)
		require.ErrorAs(t, err, &missing, req.KeySource)
	}
	assert.Equal(t, before, e.tableCounts())
	// 同一個人只送接續的那一台可以成立
	assert.Equal(t, 1, e.submit(provisionReq(ids[0])).Counts.Queued)
}

// 單台送出與逐台的開始、結束都記當下的資產名稱；共用憑證只記識別。
func TestExecutorHostAuditNames(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("named", 1)[0]
	cred := e.sharedKey("do not record this name", "cx-exec")
	req := &ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: []uint{id}, SourceMode: model.ExecutorHostSourceNone,
		KeySource: model.ExecutorHostKeySourceShared, SharedCredentialID: &cred, ConfirmedTotal: iptr(1)}
	e.submit(req)
	_, err := e.jobs.step(false)
	require.NoError(t, err)
	var rows []model.AuditLog
	require.NoError(t, e.db.Where("details LIKE ? OR details LIKE ? OR details LIKE ?", `%"executor_host_job_submit"%`,
		`%"`+model.AccountOpExecutorHostStart+`"%`, `%"`+model.AccountOpExecutorHostDone+`"%`).Find(&rows).Error)
	require.Len(t, rows, 3)
	for _, r := range rows {
		assert.Contains(t, r.Details, `"asset_name":"named-0"`)
		assert.NotContains(t, r.Details, "do not record this name")
	}
}
