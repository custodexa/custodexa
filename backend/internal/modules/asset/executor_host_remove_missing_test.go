package asset

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// removeOutput 主機移除腳本回報完成時的輸出，經正式的解析。rows 是開始與結束之間的各列。
func removeOutput(rows ...string) hostRunResult {
	var out strings.Builder
	for _, row := range append(append([]string{"start"}, rows...), "end ok") {
		out.WriteString("cx " + row + "\n")
	}
	res := parseHostResult([]byte(out.String()), "cx", nil, false)
	res.ScriptSent, res.Connected, res.Secret = true, true, model.ExecutorHostSecretPassword
	return res
}

// 平台上的名稱在主機上沒有帳號、規則檔又不屬於這個名稱：主機上可能還有原來名稱的帳號、公鑰與 sudo 規則，不能回報成功，
// 平台的設定與紀錄也留著。帳號真的已不在，或規則檔與帳號其中之一對得上的，照常完成。
func TestExecutorHostRemoveAccountMissing(t *testing.T) {
	const kept = "flag " + model.ExecutorHostFlagRuleFileKept
	created, adopted := model.ExecutorHostOriginCreated, model.ExecutorHostOriginAdopted
	for name, tc := range map[string]struct {
		origin string // 佈署紀錄的來源
		rows   []string
		fails  bool
	}{
		"接管/改過名，規則檔是原來那個名稱的":    {adopted, []string{kept, "phase write"}, true},
		"由平台建立/改過名，規則檔是原來那個名稱的": {created, []string{kept, "phase write"}, true},
		// 規則檔不在，或仍是平台為這個帳號寫的而已一併移除：主機都不附旗標
		"接管/帳號已被刪除，沒有留下規則檔":    {adopted, []string{"phase write"}, false},
		"由平台建立/帳號已被刪除，沒有留下規則檔": {created, []string{"phase write"}, false},
		"帳號已被刪除，密碼檔還有同名的列":     {created, []string{"phase write", "flag " + model.ExecutorHostFlagShadowEntryLeft}, false},
		"接管/帳號仍在，規則檔被改過":       {adopted, []string{kept, "value origin adopted", "phase write"}, false},
		"由平台建立/帳號仍在，規則檔被改過":    {created, []string{kept, "value origin created", "value uid 1005", "value home /home/cx-exec", "phase write"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupCredentialDB(t))
			id := e.hosts("missing", 1)[0]
			prov := deployed("")
			prov.Origin = tc.origin
			account := e.executor(id, prov)
			username := "cx-exec"
			if tc.fails {
				username = "cx-next"
				e.rename(t, account, username)
			}
			before, err := findHostProvision(e.db, account)
			require.NoError(t, err)
			var asked []string
			e.host = func(_ context.Context, _ uint, q hostRequest) hostRunResult {
				asked = append(asked, q.remove.Account)
				return removeOutput(tc.rows...)
			}
			out := e.submit(removeReq(id))
			e.drain()
			item := e.itemsOf(out.ID)[id]
			require.Equal(t, []string{username}, asked)
			ended := e.auditsByCorrelation(model.AccountOpExecutorHostDone)[item.CorrelationID]
			require.Len(t, ended, 1)
			exec, err := findExecutor(e.db, id)
			require.NoError(t, err)
			if !tc.fails {
				assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
				assert.Nil(t, exec, "平台上的設定已清除")
				assert.Equal(t, model.StatusSuccess, ended[0].row.Status)
				return
			}
			assert.Equal(t, []string{model.ExecutorHostItemFailed, model.ExecutorHostStepHost, model.ExecutorHostRuleFileConflict},
				[]string{item.Status, item.FailedStep, item.ReasonCode})
			assert.Contains(t, stepsOf(t, item)[model.ExecutorHostStepHost].Flags, model.ExecutorHostFlagRuleFileKept)
			if assert.NotNil(t, exec, "平台上的設定留著") {
				assert.Equal(t, account, exec.ID)
			}
			after, err := findHostProvision(e.db, account)
			require.NoError(t, err)
			if assert.NotNil(t, after, "佈署紀錄留著") {
				assert.Equal(t, before, after)
			}
			assert.Empty(t, e.auditsByCorrelation(model.AccountOpExecutorClear))
			assert.Equal(t, model.StatusFailure, ended[0].row.Status)
			assert.Equal(t, model.ExecutorHostRuleFileConflict, ended[0].details.HostAction.ReasonCode)

			// 重試仍是在主機上移除，不當成已完成；改回原來的名稱就能照常移除
			g := e.retryGroup(out.ID)
			assert.Equal(t, []int{1, 0}, []int{g.HostWriteCount, g.ClearOnlyCount})
			e.rename(t, account, "cx-exec")
			e.host = func(_ context.Context, _ uint, q hostRequest) hostRunResult {
				asked = append(asked, q.remove.Account)
				return hostOK(tc.origin, 1005)
			}
			again := e.retryAll(out.ID)[id]
			assert.Equal(t, model.ExecutorHostItemSucceeded, again.Status, again.ReasonCode)
			assert.Equal(t, []string{username, "cx-exec"}, asked)
		})
	}
}
