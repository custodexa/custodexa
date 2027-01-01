package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
)

// 主機動作的工作對 API token 依層級開放：讀寫層級的 token 送出、重試與人類工作階段同樣成立，工作記下是哪一把；
// 全唯讀的 token 只能讀取與預檢。agent 一律在授權判定之前被拒，不寫入工作；同一請求由人類送出會成立，所以拒絕來自
// 主體的種類，不是請求本身。
func TestExecutorHostJobRoutesForAutomation(t *testing.T) {
	apiTokenBaselineGate(t)
	e := newBaselineEnv(t)
	super := e.apiTokenPairOf("host-job", []uint{e.roleID(model.RoleAdmin)}, nil)
	ssh := e.object("asset.ssh").(uint)
	job := model.ExecutorHostJob{Action: model.ExecutorHostActionProvision, KeySource: model.ExecutorHostKeySourceGenerate, AccountName: "cx-exec",
		SourceMode: model.ExecutorHostSourceNone, ItemCount: 1, InitiatedBy: super.token.UserID, Status: model.ExecutorHostJobCompleted}
	require.NoError(t, e.db.Create(&job).Error)
	require.NoError(t, e.db.Create(&model.ExecutorHostJobItem{JobID: job.ID, AssetID: ssh, Status: model.ExecutorHostItemFailed,
		ReasonCode: model.ExecutorHostConnectionFailed, StepResults: "[]"}).Error)
	readOnly := e.apiTokenIssueLeveled(super.tokenSelf, "cmp-read-only", identity.APITokenRoleGrant{RoleID: super.grantedRole[0], Level: model.APITokenLevelRead})
	e.apiTokenRetemplate()

	submit := map[string]any{"action": "provision", "asset_ids": []uint{ssh}, "key_source": "generate", "account_name": "cx-exec", "source_mode": "none"}
	var agent *baselineSubject
	for _, s := range e.subjects {
		if s.Kind == "agent" {
			agent = s
		}
	}
	require.NotNil(t, agent)
	agentSelf := cmpIdentity{userID: agent.UserID, username: agent.Username}
	for name, req := range map[string]baselineRequest{
		"送出": levelRequest(http.MethodPost, "/api/v1/executor-host-jobs", submit),
		"重試": levelRequest(http.MethodPost, "/api/v1/executor-host-jobs/"+strconv.Itoa(int(job.ID))+"/retry", map[string]any{}),
	} {
		human := e.cmpRun(super.human, req, super.humanSelf, super.tokenSelf)
		require.Equal(t, http.StatusAccepted, human.Status, "%s 由人類送出：%v", name, human.Body)
		token := e.cmpRun(super.token, req, super.tokenSelf, super.humanSelf)
		require.Equal(t, http.StatusAccepted, token.Status, "%s 由讀寫層級的 token 送出：%v", name, token.Body)
		created := cmpRows(token.DB["executor_host_jobs"]["added"])
		require.Len(t, created, 1, name)
		assert.EqualValues(t, super.tokenID, created[0].(map[string]any)["api_token_id"], name)
		byReadOnly := e.cmpRun(readOnly, req, super.tokenSelf, super.humanSelf)
		assert.Equal(t, []any{http.StatusForbidden, string(apierror.CodeAuthAPITokenReadOnly)}, []any{byReadOnly.Status, cmpCode(byReadOnly)}, name)
		assert.Empty(t, byReadOnly.DB, name)
		byAgent := e.cmpRun(agent, req, agentSelf, super.humanSelf)
		assert.Equal(t, http.StatusForbidden, byAgent.Status, name)
		delete(byAgent.DB, "agent_tokens") // 最近使用時間，驗證身分時就會更新
		assert.Empty(t, byAgent.DB, name)
		t.Logf("%s：人類 %d、token %d %s、agent %d %s", name, human.Status, token.Status, cmpCode(token), byAgent.Status, cmpCode(byAgent))
	}

	id := strconv.Itoa(int(job.ID))
	for _, req := range []baselineRequest{
		levelRequest(http.MethodPost, "/api/v1/executor-host-jobs/precheck", submit),
		levelRequest(http.MethodGet, "/api/v1/executor-host-jobs", nil),
		levelRequest(http.MethodGet, "/api/v1/executor-host-jobs/"+id, nil),
		levelRequest(http.MethodGet, "/api/v1/executor-host-jobs/"+id+"/items", nil),
	} {
		assert.Equal(t, http.StatusOK, e.cmpRun(readOnly, req, super.tokenSelf, super.humanSelf).Status, req.Path)
		assert.Equal(t, http.StatusForbidden, e.cmpRun(agent, req, agentSelf, super.humanSelf).Status, req.Path)
	}

	// 偵錯資訊的匯出：讀寫層級的 token 也不能用，被拒時不留匯出的紀錄
	export := levelRequest(http.MethodGet, "/api/v1/executor-host-jobs/"+id+"/debug-export", nil)
	for _, subj := range []*baselineSubject{super.token, readOnly} {
		got := e.cmpRun(subj, export, super.tokenSelf, super.humanSelf)
		assert.Equal(t, []any{http.StatusForbidden, string(apierror.CodeAuthAPITokenForbiddenRoute)}, []any{got.Status, cmpCode(got)})
	}
	assert.Equal(t, http.StatusForbidden, e.cmpRun(agent, export, agentSelf, super.humanSelf).Status)
	assert.Zero(t, e.apiTokenCount("audit_logs", "details LIKE ?", "%executor_host_job_debug_export%"))
}

// token 的範圍沒有涵蓋排隊中的全部項目時，取消的回應與工作不存在逐位元組相同；同一帳號範圍足夠的另一把可以取消。
func TestExecutorHostJobTokenCancelOutOfReach(t *testing.T) {
	apiTokenBaselineGate(t)
	e := newBaselineEnv(t)
	admin := e.roleID(model.RoleAdmin)
	scoped := e.apiTokenCustomRole("cmp-cancel-node", authz.PermAssetView, authz.PermAssetExecutorManage, authz.PermCredentialCreate)
	owner := e.apiTokenUser("cmp-cancel-owner", admin)
	require.NoError(t, e.db.Create(&model.UserRole{UserID: owner.userID, RoleID: scoped, Source: model.RoleSourceManual, ScopeKind: model.ScopeKindNodes}).Error)
	require.NoError(t, e.db.Create(&model.RoleBindingNode{SubjectKind: model.BindingSubjectUser, SubjectID: owner.userID, RoleID: scoped,
		NodeID: e.object("assetGroup.1").(uint)}).Error)
	narrow := e.apiTokenIssueLeveled(owner, "cmp-narrow", identity.APITokenRoleGrant{RoleID: scoped, Level: model.APITokenLevelReadWrite})
	wide := e.apiTokenIssueLeveled(owner, "cmp-wide", identity.APITokenRoleGrant{RoleID: admin, Level: model.APITokenLevelReadWrite})
	total := 2
	job := model.ExecutorHostJob{Action: model.ExecutorHostActionProvision, KeySource: model.ExecutorHostKeySourceGenerate, AccountName: "cx-exec",
		SourceMode: model.ExecutorHostSourceNone, ItemCount: 2, ConfirmedTotal: &total, InitiatedBy: owner.userID, Status: model.ExecutorHostJobRunning}
	require.NoError(t, e.db.Create(&job).Error)
	for _, id := range []uint{e.object("asset.ssh").(uint), e.object("asset.approval").(uint)} {
		require.NoError(t, e.db.Create(&model.ExecutorHostJobItem{JobID: job.ID, AssetID: id, Status: model.ExecutorHostItemQueued, StepResults: "[]"}).Error)
	}
	e.apiTokenRetemplate()

	call := func(subj *baselineSubject, method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/executor-host-jobs/"+path, nil)
		subj.authorize(req)
		w := e.serve(req)
		awaitBackground(t)
		return w
	}
	queued := func() int64 {
		return e.apiTokenCount("executor_host_job_items", "job_id = ? AND status = ?", job.ID, model.ExecutorHostItemQueued)
	}
	mine := fmt.Sprint(job.ID)
	seen, all := call(narrow, http.MethodGet, mine), call(wide, http.MethodGet, mine)
	require.Equal(t, []int{http.StatusOK, http.StatusOK}, []int{seen.Code, all.Code}, seen.Body.String())
	assert.Contains(t, seen.Body.String(), `"can_cancel":false`)
	assert.Contains(t, all.Body.String(), `"can_cancel":true`)

	missing, refused := call(narrow, http.MethodPost, "999907/cancel"), call(narrow, http.MethodPost, mine+"/cancel")
	assert.Equal(t, http.StatusNotFound, missing.Code, missing.Body.String())
	assert.Equal(t, missing.Code, refused.Code)
	assert.Equal(t, missing.Body.Bytes(), refused.Body.Bytes())
	assert.Equal(t, missing.Header().Get("Content-Type"), refused.Header().Get("Content-Type"))
	assert.EqualValues(t, 2, queued(), "一個項目都不取消")

	ok := call(wide, http.MethodPost, mine+"/cancel")
	assert.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	assert.Zero(t, queued())
}
