package main

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/model"
)

// 主機動作的工作不開放給自動化主體：以超級管理員的 API token 與 agent 送出、重試，都在授權判定之前被拒，不寫入工作。
// 同一請求由人類工作階段送出會成立，所以拒絕來自主體的種類，不是請求本身。
func TestExecutorHostJobRoutesRejectAutomation(t *testing.T) {
	apiTokenBaselineGate(t)
	e := newBaselineEnv(t)
	super := e.apiTokenPairOf("host-job", []uint{e.roleID(model.RoleAdmin)}, nil)
	ssh := e.object("asset.ssh").(uint)
	job := model.ExecutorHostJob{Action: model.ExecutorHostActionProvision, KeySource: model.ExecutorHostKeySourceGenerate, AccountName: "cx-exec",
		SourceMode: model.ExecutorHostSourceNone, ItemCount: 1, InitiatedBy: super.token.UserID, Status: model.ExecutorHostJobCompleted}
	require.NoError(t, e.db.Create(&job).Error)
	require.NoError(t, e.db.Create(&model.ExecutorHostJobItem{JobID: job.ID, AssetID: ssh, Status: model.ExecutorHostItemFailed,
		ReasonCode: model.ExecutorHostConnectionFailed, StepResults: "[]"}).Error)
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
		assert.Equal(t, []any{http.StatusForbidden, string(apierror.CodeAuthAPITokenForbiddenRoute)}, []any{token.Status, cmpCode(token)}, name)
		assert.Empty(t, token.DB, name)
		byAgent := e.cmpRun(agent, req, agentSelf, super.humanSelf)
		assert.Equal(t, http.StatusForbidden, byAgent.Status, name)
		delete(byAgent.DB, "agent_tokens") // 最近使用時間，驗證身分時就會更新
		assert.Empty(t, byAgent.DB, name)
		t.Logf("%s：人類 %d、token %d %s、agent %d %s", name, human.Status, token.Status, cmpCode(token), byAgent.Status, cmpCode(byAgent))
	}
}
