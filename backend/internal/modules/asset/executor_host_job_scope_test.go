package asset_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/authz"
)

// 主機動作的工作接上真的範圍與憑證判定：持節點範圍的人只能送範圍內的資產；背景執行時以發起者當下的
// 能力與範圍重驗，資產移出範圍或帳號停用之後不再撥號。

// realCredentials 與正式組裝相同的判定：能力由解析器、目標由範圍判定器。
type realCredentials struct {
	resolver *authz.Resolver
	scope    *authz.ScopeEvaluator
	db       *gorm.DB // 交易外先判時 db 為 nil，範圍判定改用這條連線
}

func outOfScope(s *asset.ExecutorHostJobSummary) int {
	n, _ := s.OutOfScopeAssetCount.DisclosedCount()
	return n
}

func (a realCredentials) RestoreGeneration(db *gorm.DB) (string, error) {
	return authz.RestoreGeneration(db)
}

func (a realCredentials) AuthorizeCredentialManagement(ctx context.Context, db *gorm.DB, actor asset.CredentialManagementActor,
	req asset.CredentialManagementRequest) (asset.CredentialManagementDecision, error) {
	p, ok := authz.CredentialActorPrincipal(ctx, actor.UserID)
	if !ok {
		return asset.CredentialManagementDecision{Missing: "principal"}, nil
	}
	d, err := a.resolver.HasAllCapabilitiesFiltered(db, actor.UserID, p.Facts.RoleFilter, req.Capabilities)
	out := asset.CredentialManagementDecision{Allowed: d.Allowed, Missing: d.Missing, AuthzVersion: d.Version, Sources: d.Sources}
	if err != nil || !d.Allowed && d.Missing == "principal" {
		return out, err
	}
	if db == nil {
		db = a.db
	}
	if len(req.CredentialIDs)+len(req.AssetIDs) == 0 {
		if d.Allowed || req.Operation != asset.CredOpCreate {
			return out, nil
		}
		missing, err := a.scope.CredentialCapabilityMissing(ctx, db, actor.UserID, req.Capabilities)
		out.Allowed, out.Missing, out.ScopeNarrowingRequired = missing == "", missing, missing == ""
		return out, err
	}
	missing, denied, err := a.scope.DecideCredentialManagement(ctx, db, actor.UserID, req.Capabilities, req.CredentialIDs, req.AssetIDs)
	out.Allowed, out.Missing = missing == "" && denied == nil, missing
	if denied != nil {
		out.Missing, out.ScopeDenial = "", denied
	}
	return out, err
}

type noSourceList struct{}

func (noSourceList) Get(string) string { return "" }

// scopedJobs 真的範圍與憑證判定、真的資料列，只有連到主機的那一層是替身。
type scopedJobs struct {
	*swEnv
	eval  *authz.ScopeEvaluator
	scope *authz.AssetWriteScope
	exec  *asset.AssetExecutorService
	jobs  *asset.ExecutorHostJobService
	host  *asset.ExternalHostRunner
}

func newScopedJobs(t *testing.T) *scopedJobs {
	e := newSwEnv(t)
	require.NoError(t, e.db.AutoMigrate(&model.ExecutorHostProvision{}, &model.ExecutorHostJob{}, &model.ExecutorHostJobItem{},
		&model.CredentialJobAuthorization{}, &model.ExecutorLoginCheck{}))
	eval := authz.NewScopeEvaluator(authz.ProductCatalogue(), asset.NewScopeTopologyReader(), authz.CredentialScopeResolver())
	s := &scopedJobs{swEnv: e, eval: eval, scope: authz.NewAssetWriteScope(eval), host: &asset.ExternalHostRunner{}}
	gate := realCredentials{authz.NewResolver(e.db), eval, e.db}
	accounts := asset.NewAssetAccountService(e.svc, asset.ColumnCodecForExternalTest(t), audit.NewTxSink()).
		WithManagementAuthorizer(gate).WithSystemAlertSink(swNoopAlerts{}).WithAccountWriteScope(s.scope)
	s.exec = asset.NewAssetExecutorService(accounts, s.scope).WithCredentialVisibility(authz.NewCredentialScopeReader(eval, e.db))
	s.jobs = asset.NewExecutorHostJobsForExternalTest(e.db, asset.ExecutorHostJobDeps{Executors: s.exec,
		Scope: authz.NewExecutorHostJobScope(eval, e.db, authz.NewAssetAuthorizationService(e.db)), Policies: noSourceList{},
		Ownership: authz.NewCredentialOwnershipScope(eval)}, s.host)
	return s
}

// target 有預設登入帳號的資產。
func (e *scopedJobs) target(name string, nodes ...string) uint {
	id := e.asset(name, nodes...)
	cred := model.Credential{Username: "ops", Scope: model.CredentialScopeDedicated, SecretType: model.ChangeSecretTypePassword,
		ProtocolFamily: model.ProtocolFamilySSH, AuthMethod: "sql"}
	require.NoError(e.t, e.db.Create(&cred).Error)
	v := model.CredentialSecretVersion{CredentialID: cred.ID, VersionNo: 1, PasswordEnc: "enc"}
	require.NoError(e.t, e.db.Create(&v).Error)
	require.NoError(e.t, e.db.Create(&model.AssetAccount{AssetID: id, Username: "ops", CredentialID: cred.ID, EffectiveVersionID: &v.ID,
		IsDefault: true, Purpose: model.AccountPurposeLogin}).Error)
	return id
}

func (e *scopedJobs) step() {
	_, err := e.jobs.StepForExternalTest()
	require.NoError(e.t, err)
}

func TestExecutorHostJobRealScope(t *testing.T) {
	e := newScopedJobs(t)
	jobs, host, target, step := e.jobs, e.host, e.target, e.step
	a1, a2, a3, a4 := target("eh-1", "sw-a"), target("eh-2", "sw-a"), target("eh-3", "sw-a"), target("eh-4", "sw-a")
	far := target("eh-far", "sw-b")
	operator := e.user("eh-operator")
	e.grantNodes(operator, e.role(authz.PermAssetView, authz.PermAssetExecutorManage, authz.PermCredentialCreate), "sw-a")
	req := func(ids ...uint) *asset.ExecutorHostJobRequest {
		return &asset.ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: ids, AccountName: "cx-exec",
			KeySource: model.ExecutorHostKeySourceGenerate, SourceMode: model.ExecutorHostSourceNone}
	}

	pre, err := jobs.Precheck(e.ctx(operator), req(a1, far))
	require.NoError(t, err)
	assert.Equal(t, 1, pre.RunCount)
	assert.Equal(t, 1, pre.UnavailableCount)
	require.NotNil(t, pre.Items[0].LoginAccount)
	assert.Equal(t, "ops", pre.Items[0].LoginAccount.Username)
	_, err = jobs.SubmitJob(e.ctx(operator), req(a1, far))
	var unavailable *asset.BatchItemsUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, 1, unavailable.Count)

	// 建立憑證的範圍只到別的節點：對這台少一項能力，與範圍外同樣處理
	split := e.user("eh-split")
	e.grantNodes(split, e.role(authz.PermAssetExecutorManage), "sw-a")
	e.grantNodes(split, e.role(authz.PermCredentialCreate), "sw-b")
	pre, err = jobs.Precheck(e.ctx(split), req(a1))
	require.NoError(t, err)
	assert.Equal(t, 1, pre.UnavailableCount)
	// 沒有資產檢視的人看不到登入帳號，只知道有沒有
	blind := e.user("eh-blind")
	e.grantNodes(blind, e.role(authz.PermAssetExecutorManage, authz.PermCredentialCreate), "sw-a")
	pre, err = jobs.Precheck(e.ctx(blind), req(a1))
	require.NoError(t, err)
	assert.Nil(t, pre.Items[0].LoginAccount)
	assert.True(t, pre.Items[0].LoginAccountAvailable)
	_, err = jobs.Precheck(e.ctx(e.manager), req(a1))
	assert.Error(t, err, "沒有專用帳號管理能力")

	out, err := jobs.SubmitJob(e.ctx(operator), req(a1, a2, a3, a4))
	require.NoError(t, err)
	item := func(id uint) (i model.ExecutorHostJobItem) {
		require.NoError(t, e.db.Where("job_id = ? AND asset_id = ?", out.ID, id).First(&i).Error)
		return i
	}
	step()
	assert.Equal(t, model.ExecutorHostItemSucceeded, item(a1).Status, item(a1).ReasonCode)
	require.NoError(t, e.db.Model(&model.AssetNode{}).Where("asset_id = ?", a2).Update("node_id", e.nodes["sw-b"]).Error)
	step()
	step()
	assert.Equal(t, model.ExecutorHostItemSucceeded, item(a3).Status, item(a3).ReasonCode)
	require.NoError(t, e.db.Model(&model.User{}).Where("id = ?", operator).Update("active", false).Error)
	step()
	for _, id := range []uint{a2, a4} {
		assert.Equal(t, model.ExecutorHostItemCancelled, item(id).Status)
		assert.Equal(t, model.ExecutorHostAuthorizationRevoked, item(id).ReasonCode)
	}
	assert.Equal(t, []uint{a1, a3}, host.Dialed)
	var job model.ExecutorHostJob
	require.NoError(t, e.db.First(&job, out.ID).Error)
	assert.Equal(t, model.ExecutorHostJobCompleted, job.Status)

	// 讀取以各自現在的範圍：移出範圍的那一台只剩台數；沒有交集的人看不到這個工作；全域持有者看得到全部
	require.NoError(t, e.db.Model(&model.User{}).Where("id = ?", operator).Update("active", true).Error)
	read := func(user uint) (*asset.ExecutorHostJobSummary, []asset.ExecutorHostItemView) {
		sum, err := jobs.Get(e.ctx(user), out.ID)
		require.NoError(t, err)
		items, _, err := jobs.Items(e.ctx(user), out.ID, asset.ExecutorHostItemQuery{Page: 1, PageSize: 50})
		require.NoError(t, err)
		return sum, items
	}
	sum, items := read(operator)
	assert.Equal(t, []int{3, 1, 2, 1}, []int{sum.ItemCount, outOfScope(sum), sum.Counts.Succeeded, sum.Counts.Cancelled})
	assert.Len(t, items, 3)
	assert.True(t, sum.CanRetry, "發起者")
	assert.Equal(t, "ops", items[0].LoginAccount.Username)
	sum, items = read(blind)
	assert.False(t, sum.CanRetry)
	assert.Nil(t, items[0].LoginAccount)
	assert.True(t, items[0].LoginAccountAvailable)
	elsewhere := e.user("eh-elsewhere")
	e.grantNodes(elsewhere, e.role(authz.PermAssetView, authz.PermAssetExecutorManage), "sw-b")
	sum, items = read(elsewhere)
	assert.Equal(t, []any{1, 3, a2}, []any{sum.ItemCount, outOfScope(sum), items[0].Asset.ID})
	require.NoError(t, e.db.Model(&model.AssetNode{}).Where("asset_id = ?", a2).Update("node_id", e.nodes["sw-a"]).Error)
	_, err = jobs.Get(e.ctx(elsewhere), out.ID)
	assert.ErrorIs(t, err, asset.ErrExecutorHostJobNotFound)
	rows, total, err := jobs.List(e.ctx(elsewhere), 1, 20)
	require.NoError(t, err)
	assert.Zero(t, total)
	assert.Empty(t, rows)
	_, err = jobs.Get(e.ctx(e.manager), out.ID)
	assert.Error(t, err, "沒有專用帳號管理能力")
	global := e.user("eh-global")
	e.grantGlobal(global, e.role(authz.PermAssetExecutorManage))
	sum, items = read(global)
	assert.Equal(t, []int{4, 0, 4}, []int{sum.ItemCount, outOfScope(sum), len(items)})
	assert.True(t, sum.CanRetry, "全域持有者可以動別人的工作")
}

// sharedKey 歸屬在一個節點的共用金鑰憑證。
func (e *scopedJobs) sharedKey(name, user, node string) uint {
	private, _, err := asset.GenerateSSHKeyPair("scoped")
	require.NoError(e.t, err)
	c, err := e.creds.Create(e.ctx(e.super), &asset.CreateCredentialRequest{Name: name, Username: user, PrivateKey: private,
		SecretType: model.ChangeSecretTypeSSHKey, ProtocolFamily: model.ProtocolFamilySSH})
	require.NoError(e.t, err)
	require.NoError(e.t, e.db.Model(&model.Credential{}).Where("id = ?", c.ID).
		Updates(map[string]any{"owner_kind": model.CredentialOwnerNode, "owner_node_id": e.nodes[node]}).Error)
	return c.ID
}

// pending 平台上已登錄這把共用鑰匙、主機還沒確認完成。
func (e *scopedJobs) pending(id, cred uint, hosts int) {
	none := uint(0)
	got, err := e.exec.Set(e.ctx(e.super), id, &asset.SetExecutorRequest{Source: asset.ExecutorSourceShared, CredentialID: cred,
		ExpectedAccountID: &none, AcknowledgedHostCount: &hosts})
	require.NoError(e.t, err)
	require.NoError(e.t, e.db.Create(&model.ExecutorHostProvision{AssetAccountID: got.AccountID, Marker: strings.Repeat("ab", 16),
		Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStatePending}).Error)
}

func (e *scopedJobs) operator(name string, caps ...authz.Permission) uint {
	u := e.user(name)
	e.grantNodes(u, e.role(append([]authz.Permission{authz.PermAssetView, authz.PermAssetExecutorManage}, caps...)...), "sw-a")
	return u
}

func resumeReq(user string, id uint) *asset.ExecutorHostJobRequest {
	return &asset.ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: []uint{id}, AccountName: user,
		KeySource: model.ExecutorHostKeySourceGenerate, SourceMode: model.ExecutorHostSourceNone}
}

// 請求明指共用憑證時，即使它就是已登錄的那一筆，也要先通過那一筆憑證的判定；範圍外的憑證與不存在的同一個結果，
// 問不出它登錄在哪一台。
func TestExecutorHostJobNamedCredentialIsJudged(t *testing.T) {
	e := newScopedJobs(t)
	mine, far := e.sharedKey("named-mine", "svc-mine", "sw-a"), e.sharedKey("named-far", "svc-far", "sw-b")
	onFar, empty, onMine := e.target("nm-1", "sw-a"), e.target("nm-2", "sw-a"), e.target("nm-3", "sw-a")
	e.pending(onFar, far, 1)
	e.pending(onMine, mine, 1)
	none, binder := e.operator("nm-none"), e.operator("nm-binder", authz.PermCredentialBind)
	named := func(cred, id uint) *asset.ExecutorHostJobRequest {
		r := resumeReq("", id)
		r.KeySource, r.SharedCredentialID = model.ExecutorHostKeySourceShared, &cred
		return r
	}
	const missing = 9900001
	for name, actor := range map[string]uint{"沒有掛載能力": none, "掛載能力只到自己的節點": binder} {
		var first string
		for _, id := range []uint{onFar, empty} {
			for _, cred := range []uint{far, missing} {
				_, perr := e.jobs.Precheck(e.ctx(actor), named(cred, id))
				_, serr := e.jobs.SubmitJob(e.ctx(actor), named(cred, id))
				require.Error(t, perr, name)
				require.Error(t, serr, name)
				got := fmt.Sprintf("%T %v %T %v", perr, perr, serr, serr)
				if first == "" {
					first = got
				}
				assert.Equal(t, first, got, name)
			}
		}
	}
	_, err := e.jobs.SubmitJob(e.ctx(none), named(mine, onMine))
	assert.Error(t, err, "明指已登錄的那一筆，沒有掛載能力仍要拒絕")
	var jobs int64
	require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Count(&jobs).Error)
	assert.Zero(t, jobs)
	out, err := e.jobs.SubmitJob(e.ctx(none), resumeReq("svc-mine", onMine))
	require.NoError(t, err, "不指憑證的接續不要求憑證能力")

	// 讀取：看不到這筆憑證的人，每一個讀取端點都不帶它的識別、名稱與台數
	var job model.ExecutorHostJob
	require.NoError(t, e.db.First(&job, out.ID).Error)
	require.Equal(t, mine, *job.SharedCredentialID, "工作列記著已登錄的憑證")
	sum, err := e.jobs.Get(e.ctx(none), out.ID)
	require.NoError(t, err)
	assert.Nil(t, sum.SharedCredential)
	assert.True(t, sum.SharedCredentialHidden)
	list, _, err := e.jobs.List(e.ctx(none), 1, 20)
	require.NoError(t, err)
	items, _, err := e.jobs.Items(e.ctx(none), out.ID, asset.ExecutorHostItemQuery{Page: 1, PageSize: 50})
	require.NoError(t, err)
	raw, err := json.Marshal([]any{out, sum, list, items})
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "named-mine")
	assert.NotRegexp(t, `credential_id|"shared_credential":\{`, string(raw))
	full, err := e.jobs.Get(e.ctx(e.super), out.ID)
	require.NoError(t, err)
	assert.Equal(t, &asset.ExecutorHostCredentialRef{ID: mine, Name: "named-mine"}, full.SharedCredential)
}

// 接續的工作沒有人確認過總台數：排隊期間登錄被清除時就略過，有掛載能力的人也不能就此把共用鑰匙掛回去。
func TestExecutorHostJobResumeClearedNeedsConfirmedTotal(t *testing.T) {
	e := newScopedJobs(t)
	key := e.sharedKey("cleared", "svc-cleared", "sw-a")
	id := e.target("cl-1", "sw-a")
	e.pending(id, key, 1)
	out, err := e.jobs.SubmitJob(e.ctx(e.operator("cl-op", authz.PermCredentialCreate, authz.PermCredentialBind)), resumeReq("svc-cleared", id))
	require.NoError(t, err)
	require.NoError(t, e.exec.Clear(e.ctx(e.super), id, nil))
	e.step()
	var item model.ExecutorHostJobItem
	require.NoError(t, e.db.Where("job_id = ?", out.ID).First(&item).Error)
	assert.Equal(t, []string{model.ExecutorHostItemSkipped, model.ExecutorHostSkipNoExecutor}, []string{item.Status, item.ReasonCode})
	assert.Empty(t, e.host.Dialed)
	var mounted int64
	require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("credential_id = ?", key).Count(&mounted).Error)
	assert.Zero(t, mounted)
}

// 有請求主體時只看請求主體：同一個脈絡裡就算帶著別人的背景發起者標示，也不會借用那個人的權限。
func TestExecutorHostScopePrefersRequestPrincipal(t *testing.T) {
	e := newScopedJobs(t)
	id := e.target("pp-1", "sw-a")
	low := e.user("pp-low")
	background := func(user uint) context.Context {
		return model.WithBackgroundInitiator(context.Background(), user, "bg")
	}
	with := func(ctx context.Context, user uint) context.Context {
		return authz.ContextWithPrincipal(ctx, &authz.Principal{UserID: user})
	}
	jobScope := authz.NewExecutorHostJobScope(e.eval, e.db, authz.NewAssetAuthorizationService(e.db))
	for name, tc := range map[string]struct {
		ctx   context.Context
		allow bool
	}{
		"只有背景發起者，有權":     {background(e.super), true},
		"只有背景發起者，無權":     {background(low), false},
		"請求主體無權，背景發起者有權": {with(background(e.super), low), false},
		"請求主體有權，背景發起者無權": {with(background(low), e.super), true},
		"兩者皆無": {context.Background(), false},
	} {
		assert.Equal(t, tc.allow, e.scope.AuthorizeExecutorManage(tc.ctx, e.db, id) == nil, name)
		got, err := jobScope.ManageableAssets(tc.ctx, e.db, []string{asset.CapExecutorManage}, []uint{id})
		assert.Equal(t, tc.allow, err == nil && got[id], name)
	}
}

// 送出、取消與重試是使用者的請求，稽核列帶來源位址；工作者寫的逐台稽核沒有請求，維持空白。
func TestExecutorHostJobAuditClientIP(t *testing.T) {
	e := newScopedJobs(t)
	ids := []uint{e.target("ip-1", "sw-a"), e.target("ip-2", "sw-a")}
	const ip = "198.51.100.23"
	ctx := asset.ContextWithClientIP(e.ctx(e.super), ip)
	req := resumeReq("cx-exec", ids[0])
	req.AssetIDs = ids
	out, err := e.jobs.SubmitJob(ctx, req)
	require.NoError(t, err)
	e.step()
	_, err = e.jobs.Cancel(ctx, out.ID)
	require.NoError(t, err)
	_, err = e.jobs.Retry(ctx, out.ID, &asset.ExecutorHostRetryRequest{Groups: &[]asset.ExecutorHostRetryKey{
		{Category: asset.ExecutorHostRetryNotStarted, ReasonCode: model.ExecutorHostCancelledByUser}}})
	require.NoError(t, err)
	var rows []model.AuditLog
	require.NoError(t, e.db.Where("details LIKE ?", `%"operation":"executor_host_%`).Order("id").Find(&rows).Error)
	got := make([]string, len(rows))
	for i, r := range rows {
		var d struct {
			Operation string `json:"operation"`
		}
		require.NoError(t, json.Unmarshal([]byte(r.Details), &d))
		got[i] = d.Operation + " " + r.ClientIP
	}
	assert.Equal(t, []string{"executor_host_job_submit " + ip, "executor_host_start ", "executor_host_done ",
		"executor_host_job_cancel " + ip, "executor_host_job_submit " + ip}, got)
}
