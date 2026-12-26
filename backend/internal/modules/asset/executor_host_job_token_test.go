package asset_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
	"github.com/custodexa/backend/internal/modules/keyvault"
	"github.com/custodexa/backend/internal/testgate"
)

// 由 API token 送出的工作，執行時重驗：token 本身、它當下授權的角色、範圍與憑證能力都是真的判定。

var hostJobPerms = []authz.Permission{authz.PermAssetView, authz.PermAssetExecutorManage, authz.PermCredentialCreate, authz.PermCredentialBind}

// tokenOperator 一個帳號與它的一把 token。token 只授權 granted；帳號另外經 other 這個全域角色取得同樣的能力，所以
// 只看帳號的判定永遠成立。
type tokenOperator struct {
	e              *scopedJobs
	user, token    uint
	granted, other uint
}

func (e *scopedJobs) tokenOperator(name string, perms ...authz.Permission) *tokenOperator {
	e.t.Helper()
	o := &tokenOperator{e: e, user: e.user(name), granted: e.role(perms...), other: e.role(perms...)}
	e.grantNodes(o.user, o.granted, "sw-a")
	e.grantGlobal(o.user, o.other)
	o.token = o.issue(o.granted)
	return o
}

// issue 建一把授權 role、層級為讀寫的 token。
func (o *tokenOperator) issue(role uint) uint { return o.issueAt(role, model.APITokenLevelReadWrite) }

func (o *tokenOperator) issueAt(role uint, level string) uint {
	o.e.t.Helper()
	o.e.seq++
	row := model.APIToken{UserID: o.user, Name: "ci-deploy", TokenHash: fmt.Sprintf("hash-%d", o.e.seq)}
	require.NoError(o.e.t, o.e.db.Create(&row).Error)
	require.NoError(o.e.t, o.e.db.Create(&model.APITokenRole{APITokenID: row.ID, RoleID: role, Level: level}).Error)
	return row.ID
}

// ctx 以這把 token 認證的請求。
func (o *tokenOperator) ctx() context.Context { return o.ctxOf(o.token, o.granted) }

func (o *tokenOperator) ctxOf(token uint, roles ...uint) context.Context {
	ctx := authz.ContextWithPrincipal(o.e.ctx(o.user), &authz.Principal{UserID: o.user, Facts: authz.TokenFacts{
		SubjectKind: model.KindHuman, RoleFilter: authz.NewRoleFilter(roles)}})
	ctx = model.WithRequestCredential(ctx, model.RequestCredentialAPIToken)
	return model.WithAPITokenRef(ctx, model.APITokenRef{ID: token, Name: "ci-deploy"})
}

func (o *tokenOperator) setToken(col string, v any) {
	require.NoError(o.e.t, o.e.db.Model(&model.APIToken{}).Where("id = ?", o.token).Update(col, v).Error)
}

func (o *tokenOperator) setUser(col string, v any) {
	require.NoError(o.e.t, o.e.db.Model(&model.User{}).Where("id = ?", o.user).Update(col, v).Error)
}

func (o *tokenOperator) drop(role uint, perms ...authz.Permission) {
	for _, p := range perms {
		res := o.e.db.Where("role_id = ? AND permission_key = ?", role, string(p)).Delete(&model.RolePermission{})
		require.NoError(o.e.t, res.Error)
		require.EqualValues(o.e.t, 1, res.RowsAffected)
	}
}

func (e *scopedJobs) submit(ctx context.Context, req *asset.ExecutorHostJobRequest) uint {
	e.t.Helper()
	out, err := e.jobs.SubmitJob(ctx, req)
	require.NoError(e.t, err)
	return out.ID
}

func (e *scopedJobs) targets(prefix string, n int, nodes ...string) []uint {
	ids := make([]uint, n)
	for i := range ids {
		ids[i] = e.target(fmt.Sprintf("%s-%d", prefix, i), nodes...)
	}
	return ids
}

func (e *scopedJobs) drain() {
	e.t.Helper()
	for range 200 {
		found, err := e.jobs.StepForExternalTest()
		require.NoError(e.t, err)
		if !found {
			return
		}
	}
	e.t.Fatal("項目一直沒有做完")
}

func (e *scopedJobs) itemOf(job, id uint) (i model.ExecutorHostJobItem) {
	e.t.Helper()
	require.NoError(e.t, e.db.Where("job_id = ? AND asset_id = ?", job, id).First(&i).Error)
	return i
}

// outcomes 這個工作每一台的「狀態 原因碼」。
func (e *scopedJobs) outcomes(job uint, ids ...uint) []string {
	out := make([]string, len(ids))
	for n, id := range ids {
		i := e.itemOf(job, id)
		out[n] = i.Status
		if i.ReasonCode != "" {
			out[n] += " " + i.ReasonCode
		}
	}
	return out
}

func (e *scopedJobs) executors(ids ...uint) (n int64) {
	require.NoError(e.t, e.db.Model(&model.AssetAccount{}).Where("asset_id IN ? AND purpose = ?", ids, model.AccountPurposeExecutor).Count(&n).Error)
	return n
}

type jobAudit struct {
	Operation  string `json:"operation"`
	JobID      uint   `json:"job_id"`
	HostJobID  uint   `json:"executor_host_job_id"`
	ReasonCode string `json:"reason_code"`
	Cancelled  int    `json:"cancelled_count"`
	Running    int    `json:"running_count"`
	HostAction struct {
		ReasonCode   string `json:"reason_code"`
		NotConnected bool   `json:"not_connected"`
		ItemStatus   string `json:"item_status"`
	} `json:"host_action"`
	row model.AuditLog
}

// audits 這個工作某一種操作的稽核。
func (e *scopedJobs) audits(job uint, operation string) (out []jobAudit) {
	e.t.Helper()
	var rows []model.AuditLog
	require.NoError(e.t, e.db.Where("details LIKE ?", `%"operation":"`+operation+`"%`).Order("id").Find(&rows).Error)
	for _, r := range rows {
		a := jobAudit{row: r}
		require.NoError(e.t, json.Unmarshal([]byte(r.Details), &a))
		if a.JobID == job || a.HostJobID == job {
			out = append(out, a)
		}
	}
	return out
}

const opJobStop = "executor_host_job_stop"

// deniedAudits 單台因授權不再涵蓋而取消的稽核，逐欄核對內容，回傳各筆的資產。
func (o *tokenOperator) deniedAudits(job uint) (assets []uint) {
	t := o.e.t
	t.Helper()
	for _, a := range o.e.audits(job, model.AccountOpExecutorHostDone) {
		if a.row.Status != model.StatusDenied {
			continue
		}
		assert.Equal(t, model.ExecutorHostTokenScopeLost, a.HostAction.ReasonCode)
		assert.True(t, a.HostAction.NotConnected)
		assert.Equal(t, model.ExecutorHostItemCancelled, a.HostAction.ItemStatus)
		require.NotNil(t, a.row.APITokenID)
		assert.Equal(t, o.token, *a.row.APITokenID)
		assert.Equal(t, o.user, a.row.UserID)
		require.NotNil(t, a.row.AssetID)
		assets = append(assets, *a.row.AssetID)
	}
	return assets
}

func TestExecutorHostJobTokenStopsQueued(t *testing.T) {
	past := time.Now().Add(-time.Second)
	for name, tc := range map[string]struct {
		change func(o *tokenOperator)
		want   string
		stops  bool
	}{
		"撤銷 token":   {func(o *tokenOperator) { o.setToken("revoked_at", past) }, model.ExecutorHostTokenRevoked, true},
		"token 到期":   {func(o *tokenOperator) { o.setToken("expires_at", past) }, model.ExecutorHostTokenExpired, true},
		"所屬帳號停用":     {func(o *tokenOperator) { o.setUser("active", false) }, model.ExecutorHostTokenOwnerDisabled, true},
		"所屬帳號刪除":     {func(o *tokenOperator) { o.setUser("deleted_at", past) }, model.ExecutorHostTokenOwnerDisabled, true},
		"token 紀錄不在": {func(o *tokenOperator) { require.NoError(o.e.t, o.e.db.Delete(&model.APIToken{}, o.token).Error) }, model.ExecutorHostTokenRevoked, true},
		"還原世代": {func(o *tokenOperator) {
			require.NoError(o.e.t, o.e.db.Exec("UPDATE authz_state SET restore_generation = 'gen-restored' WHERE id = 1").Error)
		}, model.ExecutorHostTokenRestored, true},
		"所屬帳號被移除該角色": {func(o *tokenOperator) {
			require.NoError(o.e.t, o.e.db.Where("user_id = ? AND role_id = ?", o.user, o.granted).Delete(&model.UserRole{}).Error)
		}, model.ExecutorHostTokenScopeLost, false},
		"授權角色失去專用帳號管理": {func(o *tokenOperator) { o.drop(o.granted, authz.PermAssetExecutorManage) }, model.ExecutorHostTokenScopeLost, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScopedJobs(t)
			o := e.tokenOperator("tk-stop", hostJobPerms...)
			ids := e.targets("tk", 4, "sw-a")
			job := e.submit(o.ctx(), provisionFor(ids...))
			e.step()
			tc.change(o)
			e.drain()
			cancelled := model.ExecutorHostItemCancelled + " " + tc.want
			assert.Equal(t, []string{model.ExecutorHostItemSucceeded, cancelled, cancelled, cancelled}, e.outcomes(job, ids...))
			assert.Equal(t, ids[:1], e.host.Dialed, "尚未開始的沒有撥號")
			assert.EqualValues(t, 1, e.executors(ids...), "尚未開始的沒有登錄")
			var row model.ExecutorHostJob
			require.NoError(t, e.db.First(&row, job).Error)
			assert.Equal(t, model.ExecutorHostJobCompleted, row.Status)

			stops, denied := e.audits(job, opJobStop), o.deniedAudits(job)
			if !tc.stops {
				assert.Empty(t, stops)
				assert.Equal(t, ids[1:], denied, "每台恰一筆")
				return
			}
			assert.Empty(t, denied)
			require.Len(t, stops, 1)
			assert.Equal(t, []any{tc.want, 3, 0, o.token}, []any{stops[0].ReasonCode, stops[0].Cancelled, stops[0].Running, *stops[0].row.APITokenID})
			assert.Len(t, e.audits(job, model.AccountOpExecutorHostDone), 1, "被取消的不逐台寫")
		})
	}
}

// 同樣的情形由人發起時照現況：只看帳號自己的權限，取消時不寫稽核。
func TestExecutorHostJobHumanUnaffectedByToken(t *testing.T) {
	e := newScopedJobs(t)
	o := e.tokenOperator("hm-1", hostJobPerms...)
	ids := e.targets("hm", 3, "sw-a")
	job := e.submit(e.ctx(o.user), provisionFor(ids...))
	o.setToken("revoked_at", time.Now())
	o.drop(o.granted, authz.PermAssetExecutorManage, authz.PermCredentialCreate)
	e.step()
	o.setUser("active", false)
	e.drain()
	gone := model.ExecutorHostItemCancelled + " " + model.ExecutorHostAuthorizationRevoked
	assert.Equal(t, []string{model.ExecutorHostItemSucceeded, gone, gone}, e.outcomes(job, ids...))
	assert.Empty(t, e.audits(job, opJobStop))
	assert.Len(t, e.audits(job, model.AccountOpExecutorHostDone), 1)
}

func TestExecutorHostJobTokenScopeLostOneAsset(t *testing.T) {
	e := newScopedJobs(t)
	o := e.tokenOperator("tk-one", hostJobPerms...)
	ids := e.targets("one", 4, "sw-a")
	job := e.submit(o.ctx(), provisionFor(ids...))
	e.step()
	require.NoError(t, e.db.Model(&model.AssetNode{}).Where("asset_id = ?", ids[2]).Update("node_id", e.nodes["sw-b"]).Error)
	e.drain()
	ok := model.ExecutorHostItemSucceeded
	assert.Equal(t, []string{ok, ok, model.ExecutorHostItemCancelled + " " + model.ExecutorHostTokenScopeLost, ok}, e.outcomes(job, ids...))
	assert.Equal(t, []uint{ids[0], ids[1], ids[3]}, e.host.Dialed)
	assert.Equal(t, []uint{ids[2]}, o.deniedAudits(job))
	assert.Empty(t, e.audits(job, opJobStop))
}

// 專用帳號已經登錄的動作沒有「登錄」這一步再擋一次，開始之前的重驗是唯一的關卡：所屬帳號經別的角色仍有權限，
// token 的授權角色失去專用帳號管理，一台都不執行。
func TestExecutorHostJobTokenScopeLostRegisteredActions(t *testing.T) {
	for _, action := range []string{model.ExecutorHostActionVerify, model.ExecutorHostActionRedeploy, model.ExecutorHostActionRemove} {
		t.Run(action, func(t *testing.T) {
			e := newScopedJobs(t)
			o := e.tokenOperator("tk-reg", hostJobPerms...)
			id := e.target("reg", "sw-a")
			e.submit(o.ctx(), provisionFor(id))
			e.drain()
			require.EqualValues(t, 1, e.executors(id))
			req := &asset.ExecutorHostJobRequest{Action: action, AssetIDs: []uint{id}}
			if action == model.ExecutorHostActionRedeploy {
				req.SourceMode = model.ExecutorHostSourceNone
			}
			if action == model.ExecutorHostActionRemove {
				pre, err := e.jobs.Precheck(o.ctx(), req)
				require.NoError(t, err)
				req.ConfirmedRemove = &asset.ExecutorHostRemoveInput{Created: &pre.Remove.Created, Adopted: &pre.Remove.Adopted,
					Confirmations: []string{pre.Remove.Confirmation}}
			}
			job := e.submit(o.ctx(), req)
			require.Equal(t, []string{model.ExecutorHostItemQueued}, e.outcomes(job, id))
			dialed, checked := len(e.host.Dialed), 0
			e.host.OnCheck = func() { checked++ }
			o.drop(o.granted, authz.PermAssetExecutorManage)
			e.drain()
			assert.Equal(t, []string{model.ExecutorHostItemCancelled + " " + model.ExecutorHostTokenScopeLost}, e.outcomes(job, id))
			assert.Equal(t, []int{dialed, 0}, []int{len(e.host.Dialed), checked}, "沒有主機動作，也沒有測試登入")
			assert.EqualValues(t, 1, e.executors(id), "平台上的設定不變")
			assert.Equal(t, []uint{id}, o.deniedAudits(job))
		})
	}
}

// 工作記下的 token 不屬於發起者時，不以那把 token 的角色判定，也不退回發起者的完整權限：一台都不執行。
func TestExecutorHostJobTokenOfAnotherOwner(t *testing.T) {
	e := newScopedJobs(t)
	o, other := e.tokenOperator("tk-mine", hostJobPerms...), e.tokenOperator("tk-other", hostJobPerms...)
	ids := e.targets("own", 2, "sw-a")
	job := e.submit(o.ctx(), provisionFor(ids...))
	require.NoError(t, e.db.Model(&model.APIToken{}).Where("id = ?", o.token).Update("user_id", other.user).Error)
	e.drain()
	lost := model.ExecutorHostItemCancelled + " " + model.ExecutorHostTokenScopeLost
	assert.Equal(t, []string{lost, lost}, e.outcomes(job, ids...))
	assert.Empty(t, e.host.Dialed)
	assert.Zero(t, e.executors(ids...))
}

// 讀不到 token 不等於失效：留在排隊，之後讀得到就照常執行。
func TestExecutorHostJobTokenUnreadableStaysQueued(t *testing.T) {
	for _, table := range []string{"api_tokens", "api_token_roles"} {
		t.Run(table, func(t *testing.T) {
			e := newScopedJobs(t)
			o := e.tokenOperator("tk-read", hostJobPerms...)
			ids := e.targets("read", 2, "sw-a")
			job := e.submit(o.ctx(), provisionFor(ids...))
			require.NoError(t, e.db.Migrator().RenameTable(table, table+"_gone"))
			_, err := e.jobs.StepForExternalTest()
			require.Error(t, err)
			assert.Equal(t, []string{model.ExecutorHostItemQueued, model.ExecutorHostItemQueued}, e.outcomes(job, ids...))
			assert.Empty(t, e.host.Dialed)
			assert.Empty(t, e.audits(job, opJobStop))
			require.NoError(t, e.db.Migrator().RenameTable(table+"_gone", table))
			e.drain()
			assert.Equal(t, []string{model.ExecutorHostItemSucceeded, model.ExecutorHostItemSucceeded}, e.outcomes(job, ids...))
		})
	}
}

func TestExecutorHostJobTokenLastUsedUnchanged(t *testing.T) {
	e := newScopedJobs(t)
	o := e.tokenOperator("tk-used", hostJobPerms...)
	at := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)
	o.setToken("last_used_at", at)
	o.setToken("last_used_ip", "192.0.2.4")
	job := e.submit(o.ctx(), provisionFor(e.targets("used", 2, "sw-a")...))
	e.drain()
	require.Len(t, e.host.Dialed, 2, "job %d", job)
	var row model.APIToken
	require.NoError(t, e.db.First(&row, o.token).Error)
	assert.True(t, at.Equal(*row.LastUsedAt), row.LastUsedAt)
	assert.Equal(t, "192.0.2.4", row.LastUsedIP)
}

func sharedFor(cred uint, total int, ids ...uint) *asset.ExecutorHostJobRequest {
	return &asset.ExecutorHostJobRequest{Action: model.ExecutorHostActionProvision, AssetIDs: ids, KeySource: model.ExecutorHostKeySourceShared,
		SharedCredentialID: &cred, ConfirmedTotal: &total, SourceMode: model.ExecutorHostSourceNone}
}

// token 的授權角色失去憑證能力，而所屬帳號經別的角色仍有：尚未開始的全部取消，沒有新掛載。同樣情形由人發起時照常。
func TestExecutorHostJobTokenCredentialCapabilityLost(t *testing.T) {
	generate := func(_ *scopedJobs, ids []uint) *asset.ExecutorHostJobRequest { return provisionFor(ids...) }
	shared := func(e *scopedJobs, ids []uint) *asset.ExecutorHostJobRequest {
		return sharedFor(e.sharedKey("tk-shared", "cx-exec", "sw-a"), len(ids), ids...)
	}
	for name, tc := range map[string]struct {
		req    func(*scopedJobs, []uint) *asset.ExecutorHostJobRequest
		change func(*tokenOperator)
	}{
		"失去憑證建立": {generate, func(o *tokenOperator) { o.drop(o.granted, authz.PermCredentialCreate) }},
		"失去憑證掛載": {shared, func(o *tokenOperator) { o.drop(o.granted, authz.PermCredentialBind) }},
		"憑證移出範圍": {shared, func(o *tokenOperator) {
			require.NoError(o.e.t, o.e.db.Model(&model.Credential{}).Where("name = ?", "tk-shared").Update("owner_node_id", o.e.nodes["sw-b"]).Error)
		}},
	} {
		for _, by := range []string{"token", "人"} {
			t.Run(name+"／"+by, func(t *testing.T) {
				e := newScopedJobs(t)
				o := e.tokenOperator("tk-cap", hostJobPerms...)
				ids := e.targets("cap", 3, "sw-a")
				ctx := o.ctx()
				if by == "人" {
					ctx = e.ctx(o.user)
				}
				job := e.submit(ctx, tc.req(e, ids))
				e.step()
				tc.change(o)
				e.drain()
				ok, lost := model.ExecutorHostItemSucceeded, model.ExecutorHostItemCancelled+" "+model.ExecutorHostTokenScopeLost
				if by == "人" {
					assert.Equal(t, []string{ok, ok, ok}, e.outcomes(job, ids...))
					return
				}
				assert.Equal(t, []string{ok, lost, lost}, e.outcomes(job, ids...))
				assert.Equal(t, ids[:1], e.host.Dialed)
				assert.EqualValues(t, 1, e.executors(ids...))
				assert.Equal(t, ids[1:], o.deniedAudits(job))
			})
		}
	}
}

// 認領之後、登錄之前撤回：沒有登錄、沒有撥號，與開始之前就不涵蓋的相同。這個時點不重判 token 是否有效，所以撤銷 token
// 的這一台照做完。
func TestExecutorHostJobTokenLostBeforeRegisterPG(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN)
	for name, change := range map[string]func(*tokenOperator){
		"授權角色失去憑證建立":   func(o *tokenOperator) { o.drop(o.granted, authz.PermCredentialCreate) },
		"授權角色失去專用帳號管理": func(o *tokenOperator) { o.drop(o.granted, authz.PermAssetExecutorManage) },
		"資產移出範圍": func(o *tokenOperator) {
			require.NoError(o.e.t, o.e.db.Model(&model.AssetNode{}).Where("1 = 1").Update("node_id", o.e.nodes["sw-b"]).Error)
		},
		"停用所屬帳號":   func(o *tokenOperator) { o.setUser("active", false) },
		"撤銷 token": nil,
	} {
		t.Run(name, func(t *testing.T) {
			e := newScopedJobs(t)
			o := e.tokenOperator("tk-late", hostJobPerms...)
			id := e.target("late", "sw-a")
			job := e.submit(o.ctx(), provisionFor(id))
			e.host.BeforeRegister = func() {
				if change == nil {
					o.setToken("revoked_at", time.Now())
					return
				}
				change(o)
			}
			e.step()
			if change == nil {
				assert.Equal(t, []string{model.ExecutorHostItemSucceeded}, e.outcomes(job, id))
				return
			}
			assert.Equal(t, []string{model.ExecutorHostItemCancelled + " " + model.ExecutorHostTokenScopeLost}, e.outcomes(job, id))
			assert.Empty(t, e.host.Dialed)
			assert.Zero(t, e.executors(id))
			assert.Equal(t, []uint{id}, o.deniedAudits(job))
			assert.Len(t, e.audits(job, model.AccountOpExecutorHostDone), 1, "這一台恰一筆")
			assert.Empty(t, e.audits(job, opJobStop))
			assert.Nil(t, e.itemOf(job, id).DialStartedAt)
		})
	}
}

// 兩個工作者同時偵測到撤銷：整個工作只有一筆停下的稽核。
func TestExecutorHostJobTokenStopAuditOncePG(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN)
	e := newScopedJobs(t)
	o := e.tokenOperator("tk-twice", hostJobPerms...)
	ids := e.targets("twice", 6, "sw-a")
	job := e.submit(o.ctx(), provisionFor(ids...))
	o.setToken("revoked_at", time.Now())
	const workers = 4
	start, done := make(chan struct{}), make(chan error, workers)
	for range workers {
		go func() {
			<-start
			_, err := e.jobs.StepForExternalTest()
			done <- err
		}()
	}
	close(start)
	for range workers {
		require.NoError(t, <-done)
	}
	for _, got := range e.outcomes(job, ids...) {
		assert.Equal(t, model.ExecutorHostItemCancelled+" "+model.ExecutorHostTokenRevoked, got)
	}
	stops := e.audits(job, opJobStop)
	require.Len(t, stops, 1)
	assert.Equal(t, len(ids), stops[0].Cancelled)
	assert.Empty(t, e.host.Dialed)
}

// 已開始的那一台照既定步驟做完，途中不因 token 失效而停下。
func TestExecutorHostJobTokenRevokedMidItem(t *testing.T) {
	revoke := func(o *tokenOperator) func() { return func() { o.setToken("revoked_at", time.Now()) } }
	t.Run("建立的主機步驟執行中", func(t *testing.T) {
		e := newScopedJobs(t)
		o := e.tokenOperator("mid-1", hostJobPerms...)
		ids := e.targets("mid", 2, "sw-a")
		job := e.submit(o.ctx(), provisionFor(ids...))
		checked := 0
		e.host.AfterHost, e.host.OnCheck = revoke(o), func() { checked++ }
		e.drain()
		assert.Equal(t, []string{model.ExecutorHostItemSucceeded, model.ExecutorHostItemCancelled + " " + model.ExecutorHostTokenRevoked}, e.outcomes(job, ids...))
		assert.Equal(t, 1, checked, "之後的測試登入照連")
	})
	t.Run("移除的主機步驟執行中，之後清除平台設定", func(t *testing.T) {
		e := newScopedJobs(t)
		o := e.tokenOperator("mid-2", hostJobPerms...)
		id := e.target("mid", "sw-a")
		e.submit(o.ctx(), provisionFor(id))
		e.drain()
		remove := &asset.ExecutorHostJobRequest{Action: model.ExecutorHostActionRemove, AssetIDs: []uint{id}}
		pre, err := e.jobs.Precheck(o.ctx(), remove)
		require.NoError(t, err)
		remove.ConfirmedRemove = &asset.ExecutorHostRemoveInput{Created: &pre.Remove.Created, Adopted: &pre.Remove.Adopted,
			Confirmations: []string{pre.Remove.Confirmation}}
		job := e.submit(o.ctx(), remove)
		e.host.AfterHost = func() {
			revoke(o)()
			o.drop(o.granted, authz.PermAssetExecutorManage)
		}
		e.drain()
		assert.Equal(t, []string{model.ExecutorHostItemSucceeded}, e.outcomes(job, id), "清除以發起者本人判定")
		assert.Zero(t, e.executors(id))
	})
}

// 接管的帳號在主機上有兩把公鑰時，移除會連兩次。兩次之間只撤銷 token 不影響：移除已開始，照做完；停用發起者本人就停在
// 第二次連線之前，平台設定留著。
func TestExecutorHostJobAdoptedRemoveSecondDial(t *testing.T) {
	for _, tc := range []struct {
		name    string
		between func(*tokenOperator)
		dials   int
		outcome string
		kept    int64
	}{
		{"沒有變更", func(*tokenOperator) {}, 2, model.ExecutorHostItemSucceeded, 0},
		{"只撤銷 token", func(o *tokenOperator) { o.setToken("revoked_at", time.Now()) }, 2, model.ExecutorHostItemSucceeded, 0},
		{"停用發起者本人", func(o *tokenOperator) { o.setUser("active", false) }, 1,
			model.ExecutorHostItemFailed + " " + model.ExecutorHostAuthorizationRevoked, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newScopedJobs(t)
			o := e.tokenOperator("twice", hostJobPerms...)
			id := e.target("adopted", "sw-a")
			e.submit(o.ctx(), provisionFor(id))
			e.drain()
			// 改成接管的帳號，紀錄上的公鑰是輪替之前的那一把
			var current model.ExecutorHostProvision
			require.NoError(t, e.db.First(&current).Error)
			const recorded = "ssh-ed25519 before-rotation"
			deployed := current.DeployedPublicKey
			require.NotEqual(t, recorded, deployed)
			require.NoError(t, e.db.Model(&current).Updates(map[string]any{"origin": model.ExecutorHostOriginAdopted, "deployed_public_key": recorded}).Error)

			remove := &asset.ExecutorHostJobRequest{Action: model.ExecutorHostActionRemove, AssetIDs: []uint{id}}
			pre, err := e.jobs.Precheck(o.ctx(), remove)
			require.NoError(t, err)
			remove.ConfirmedRemove = &asset.ExecutorHostRemoveInput{Created: &pre.Remove.Created, Adopted: &pre.Remove.Adopted,
				Confirmations: []string{pre.Remove.Confirmation}}
			job := e.submit(o.ctx(), remove)
			e.host.Dialed, e.host.Adopted = nil, true
			e.host.AfterHost = func() {
				if len(e.host.RemovedKeys) == 1 {
					tc.between(o)
				}
			}
			e.drain()

			assert.Equal(t, []string{tc.outcome}, e.outcomes(job, id))
			assert.Len(t, e.host.Dialed, tc.dials)
			assert.Equal(t, []string{recorded, deployed}[:tc.dials], e.host.RemovedKeys, "先移除紀錄上的，再移除現在這把")
			assert.Equal(t, tc.kept, e.executors(id))
			done := e.audits(job, model.AccountOpExecutorHostDone)
			require.Len(t, done, 1, "結束稽核恰一筆")
			if tc.dials == 1 {
				assert.Equal(t, model.ExecutorHostAuthorizationRevoked, done[0].HostAction.ReasonCode)
				assert.False(t, done[0].HostAction.NotConnected, "第一次已連過主機")
			}
		})
	}
}

// 帶盤點的工作與直接發起的盤點。

func (e *scopedJobs) inventory() *asset.ExternalInventory {
	e.t.Helper()
	require.NoError(e.t, e.db.AutoMigrate(&model.HostAccountScan{}, &model.HostAccountFinding{}))
	i := asset.NewInventoryForExternalTest(e.db, e.svc)
	i.UseAPITokenRecheck(identity.NewAPITokenRechecker(authz.RestoreGeneration), authz.NewExecutorHostJobScope(e.eval, e.db, nil))
	e.t.Cleanup(i.Wait)
	e.host.Inventory = i.HostAccountInventoryService
	return i
}

func (e *scopedJobs) lastScan(id uint) (s model.HostAccountScan) {
	e.t.Helper()
	require.NoError(e.t, e.db.Where("asset_id = ?", id).Order("id DESC").First(&s).Error)
	return s
}

// loginTarget 預設登入帳號有可用密碼的資產：以預設帳號盤點時要取得憑證。
func (e *scopedJobs) loginTarget(name string, nodes ...string) uint {
	e.t.Helper()
	id := e.target(name, nodes...)
	enc, err := asset.ColumnCodecForExternalTest(e.t).EncryptFor(e.t.Context(), keyvault.RefCredentialVersionPassword, "test-pw")
	require.NoError(e.t, err)
	require.NoError(e.t, e.db.Model(&model.CredentialSecretVersion{}).
		Where("credential_id = (?)", e.db.Model(&model.AssetAccount{}).Select("credential_id").Where("asset_id = ?", id)).Update("password_enc", enc).Error)
	return id
}

func (o *tokenOperator) scanActor() asset.InventoryActor {
	return asset.InventoryActor{UserID: o.user, Username: "sw-op", APIToken: model.APITokenRef{ID: o.token, Name: "ci-deploy"}}
}

func withInventory(ids ...uint) *asset.ExecutorHostJobRequest {
	req, yes := provisionFor(ids...), true
	req.RunInventory = &yes
	return req
}

func TestInventoryTokenMidItemPG(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN)
	setup := func(t *testing.T) (*scopedJobs, *tokenOperator, *asset.ExternalInventory, uint) {
		e := newScopedJobs(t)
		// 沒有盤點權限：工作帶起的盤點看的是專用帳號管理
		o := e.tokenOperator("inv-op", hostJobPerms...)
		return e, o, e.inventory(), e.target("inv", "sw-a")
	}
	t.Run("只有專用帳號管理時照常執行", func(t *testing.T) {
		e, o, i, id := setup(t)
		job := e.submit(o.ctx(), withInventory(id))
		e.drain()
		i.Wait()
		assert.Equal(t, []string{model.ExecutorHostItemSucceeded}, e.outcomes(job, id))
		assert.Equal(t, model.HostAccountScanSucceeded, e.lastScan(id).Status, e.lastScan(id).FailureReason)
		assert.Len(t, i.Dialed(), 1)
		items, _, err := e.jobs.Items(e.ctx(o.user), job, asset.ExecutorHostItemQuery{Page: 1, PageSize: 50})
		require.NoError(t, err)
		assert.Nil(t, items[0].InventoryCancelled)
	})
	t.Run("測試登入執行中撤銷", func(t *testing.T) {
		e, o, i, id := setup(t)
		job := e.submit(o.ctx(), withInventory(id))
		e.host.OnCheck = func() { o.setToken("revoked_at", time.Now()) }
		e.drain()
		i.Wait()
		assert.Equal(t, []string{model.ExecutorHostItemSucceeded}, e.outcomes(job, id))
		scan := e.lastScan(id)
		assert.Equal(t, []string{model.HostAccountScanCancelled, model.ExecutorHostTokenRevoked}, []string{scan.Status, scan.FailureReason})
		assert.Empty(t, i.Dialed())
		items, _, err := e.jobs.Items(e.ctx(o.user), job, asset.ExecutorHostItemQuery{Page: 1, PageSize: 50})
		require.NoError(t, err)
		require.NotNil(t, items[0].InventoryCancelled)
		assert.Equal(t, model.ExecutorHostTokenRevoked, items[0].InventoryCancelled.ReasonCode)
		assert.True(t, scan.FinishedAt.Equal(items[0].InventoryCancelled.At))
		assert.Equal(t, scan.ID, *items[0].InventoryScanID)
		view, err := i.GetAssetInventory(id, asset.InventoryFindingQuery{})
		require.NoError(t, err)
		assert.Equal(t, &asset.APITokenLabel{ID: o.token, Name: "ci-deploy"}, view.Scan.APIToken)
	})
	t.Run("項目完成而盤點仍在排隊時撤銷", func(t *testing.T) {
		e, o, i, id := setup(t)
		release := i.Hold()
		job := e.submit(o.ctx(), withInventory(id))
		e.drain()
		assert.Equal(t, []string{model.ExecutorHostItemSucceeded}, e.outcomes(job, id))
		assert.Equal(t, model.HostAccountScanQueued, e.lastScan(id).Status)
		o.setToken("revoked_at", time.Now())
		release()
		i.Wait()
		scan := e.lastScan(id)
		assert.Equal(t, []string{model.HostAccountScanCancelled, model.ExecutorHostTokenRevoked}, []string{scan.Status, scan.FailureReason})
		assert.Empty(t, i.Dialed())
		assert.Equal(t, []string{model.ExecutorHostItemSucceeded}, e.outcomes(job, id), "項目結果不變")
	})
	t.Run("盤點連線中撤銷", func(t *testing.T) {
		e, o, i, id := setup(t)
		i.OnDial = func() { o.setToken("revoked_at", time.Now()) }
		e.submit(o.ctx(), withInventory(id))
		e.drain()
		i.Wait()
		assert.Equal(t, model.HostAccountScanSucceeded, e.lastScan(id).Status)
	})
}

func TestInventoryTokenRevokedBeforeDialPG(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN)
	const n = 30
	e := newScopedJobs(t)
	o := e.tokenOperator("inv-many", authz.PermAssetView, authz.PermAccountDiscover)
	i := e.inventory()
	ids := make([]uint, n)
	for k := range ids {
		ids[k] = e.loginTarget(fmt.Sprintf("many-%d", k), "sw-a")
	}
	release := i.Hold()
	for _, id := range ids {
		_, err := i.Initiate(id, o.scanActor())
		require.NoError(t, err)
	}
	o.setToken("revoked_at", time.Now())
	release()
	i.Wait()
	assert.Empty(t, i.Dialed())
	for _, id := range ids {
		scan := e.lastScan(id)
		assert.Equal(t, []string{model.HostAccountScanCancelled, model.ExecutorHostTokenRevoked}, []string{scan.Status, scan.FailureReason})
		require.NotNil(t, scan.FinishedAt)
	}
	var done []model.AuditLog
	require.NoError(t, e.db.Where("action = ?", model.ActionInventoryScanDone).Find(&done).Error)
	require.Len(t, done, n)
	for _, r := range done {
		assert.Contains(t, r.Details, `"status":"cancelled"`)
		assert.Contains(t, r.Details, `"failure_reason":"EXECUTOR_HOST_TOKEN_REVOKED"`)
		require.NotNil(t, r.APITokenID)
	}
}

// 直接發起的看主機帳號盤點，工作帶起的看專用帳號管理；讀不到時不撥號，也不說成已取消。
func TestInventoryTokenCapabilityByOriginPG(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN)
	perms := append(slices.Clone(hostJobPerms), authz.PermAccountDiscover)
	run := func(t *testing.T, change func(e *scopedJobs, o *tokenOperator)) (e *scopedJobs, i *asset.ExternalInventory, direct, byJob model.HostAccountScan) {
		e = newScopedJobs(t)
		o := e.tokenOperator("inv-origin", perms...)
		i = e.inventory()
		a, b := e.loginTarget("direct", "sw-a"), e.target("by-job", "sw-a")
		release := i.Hold()
		_, err := i.Initiate(a, o.scanActor())
		require.NoError(t, err)
		e.submit(o.ctx(), withInventory(b))
		e.drain()
		change(e, o)
		release()
		i.Wait()
		return e, i, e.lastScan(a), e.lastScan(b)
	}
	got := func(s model.HostAccountScan) string { return s.Status + " " + s.FailureReason }
	const fine = model.HostAccountScanSucceeded + " "
	const lost = model.HostAccountScanCancelled + " " + model.ExecutorHostTokenScopeLost
	t.Run("失去主機帳號盤點", func(t *testing.T) {
		_, i, direct, byJob := run(t, func(_ *scopedJobs, o *tokenOperator) { o.drop(o.granted, authz.PermAccountDiscover) })
		assert.Equal(t, []string{lost, fine}, []string{got(direct), got(byJob)})
		assert.Len(t, i.Dialed(), 1)
	})
	t.Run("失去專用帳號管理", func(t *testing.T) {
		_, i, direct, byJob := run(t, func(_ *scopedJobs, o *tokenOperator) { o.drop(o.granted, authz.PermAssetExecutorManage) })
		assert.Equal(t, []string{fine, lost}, []string{got(direct), got(byJob)})
		assert.Len(t, i.Dialed(), 1)
	})
	t.Run("讀不到 token", func(t *testing.T) {
		e, i, direct, byJob := run(t, func(e *scopedJobs, _ *tokenOperator) {
			require.NoError(e.t, e.db.Migrator().RenameTable("api_token_roles", "api_token_roles_gone"))
		})
		failed := model.HostAccountScanFailed + " " + model.InventoryPersistFailed
		assert.Equal(t, []string{failed, failed}, []string{got(direct), got(byJob)})
		assert.Empty(t, i.Dialed())
		require.NoError(t, e.db.Migrator().RenameTable("api_token_roles_gone", "api_token_roles"))
	})
	t.Run("由人發起不看 token", func(t *testing.T) {
		e := newScopedJobs(t)
		o := e.tokenOperator("inv-human", authz.PermAssetView)
		i := e.inventory()
		id := e.loginTarget("human", "sw-a")
		_, err := i.Initiate(id, asset.InventoryActor{UserID: o.user, Username: "sw-op"})
		require.NoError(t, err)
		i.Wait()
		assert.Equal(t, fine, got(e.lastScan(id)))
	})
}

// 盤點等專用帳號的互斥時撤銷：放開之後不連線，鎖有釋放，可以再次盤點，前一次的結果不變。
func TestInventoryTokenRevokedWhileWaitingLockPG(t *testing.T) {
	testgate.Value(t, testgate.EnvPGDSN)
	e := newScopedJobs(t)
	perms := append(slices.Clone(hostJobPerms), authz.PermAccountDiscover)
	o := e.tokenOperator("inv-lock", perms...)
	i := e.inventory()
	id := e.target("lock", "sw-a")
	e.host.Inventory = nil // 先佈署，不帶盤點
	e.submit(o.ctx(), provisionFor(id))
	e.drain()
	require.NoError(t, e.db.Create(&model.HostAccountFinding{AssetID: id, Username: "left-over", Present: true, Status: model.HostAccountFindingOpen, PrivilegedReasons: "[]", IgnoredReasons: "[]"}).Error)
	var exec model.AssetAccount
	require.NoError(t, e.db.Where("asset_id = ? AND purpose = ?", id, model.AccountPurposeExecutor).First(&exec).Error)

	unlock, err := asset.LockAccountForExternalTest(t.Context(), exec.ID)
	require.NoError(t, err)
	waiting := make(chan struct{})
	i.BeforeLock = func() { close(waiting) }
	_, err = i.Initiate(id, o.scanActor())
	require.NoError(t, err)
	<-waiting
	assert.Equal(t, model.HostAccountScanRunning, e.lastScan(id).Status)
	o.setToken("revoked_at", time.Now())
	unlock()
	i.Wait()
	scan := e.lastScan(id)
	assert.Equal(t, []string{model.HostAccountScanCancelled, model.ExecutorHostTokenRevoked}, []string{scan.Status, scan.FailureReason})
	assert.Empty(t, i.Dialed())
	var kept model.HostAccountFinding
	require.NoError(t, e.db.Where("asset_id = ?", id).First(&kept).Error)
	assert.Equal(t, []any{"left-over", true}, []any{kept.Username, kept.Present})

	i.BeforeLock = nil
	_, err = i.Initiate(id, asset.InventoryActor{UserID: o.user, Username: "sw-op"})
	require.NoError(t, err)
	i.Wait()
	assert.Equal(t, model.HostAccountScanSucceeded, e.lastScan(id).Status)
	assert.Len(t, i.Dialed(), 1)
}
