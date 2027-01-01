package asset

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 偵錯資訊的讀取、保存期限，以及不讀取它的查詢。

// denied 沒取得 root 的結果，已查到細分。
func denied(cause string) hostRunResult {
	r := hostFailure(model.ExecutorHostEscalationDenied)
	r.Secret, r.Cause = model.ExecutorHostSecretKey, cause
	r.Debug = &model.ExecutorHostDebugInfo{Format: model.ExecutorHostDebugFormat, StoppedAt: model.ExecutorHostStepConnect, Reason: r.Reason, Probe: model.ExecutorHostProbeDone}
	return r
}

// 滿 30 天就不給，並由工作者清空；細分留著。升級前的項目與已清除的分得出來。
func TestExecutorHostJobDebugRetention(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("debug", 3)
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied(model.ExecutorHostCauseSuOnly) }
	out := e.submit(provisionReq(ids...))
	e.drain()
	set := func(id uint, fields map[string]any) {
		require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("asset_id = ?", id).UpdateColumns(fields).Error)
	}
	set(ids[0], map[string]any{"ended_at": time.Now().Add(-31 * 24 * time.Hour)})
	set(ids[1], map[string]any{"ended_at": time.Now().Add(-29 * 24 * time.Hour)})
	set(ids[2], map[string]any{"debug_info": "",
		"step_results": `[{"step":"connect","result":"failed","reason":"EXECUTOR_HOST_ESCALATION_DENIED","at":"2026-12-01T00:00:00Z"}]`})
	check := func() {
		t.Helper()
		rows, _ := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{})
		got := map[uint][3]any{}
		for _, r := range rows {
			require.NotNil(t, r.ExecutorHostItemDebug)
			got[r.Asset.ID] = [3]any{r.Cause, r.DebugInfo != nil, r.DebugInfoExpired}
			assert.NotZero(t, r.ID)
		}
		assert.Equal(t, map[uint][3]any{ids[0]: {"su_only", false, true}, ids[1]: {"su_only", true, false}, ids[2]: {"", false, false}}, got)
	}
	check()
	assert.NotEmpty(t, e.itemsOf(out.ID)[ids[0]].DebugInfo, "還沒清")
	e.start()
	require.Eventually(t, func() bool { return e.itemsOf(out.ID)[ids[0]].DebugInfo == "" }, 10*time.Second, 10*time.Millisecond)
	assert.NotEmpty(t, e.itemsOf(out.ID)[ids[1]].DebugInfo)
	check()
}

// 以 API token 讀取時，逐台清單與單台區塊的 JSON 都沒有這三欄；登入操作的人有。範圍外的項目不列出。
func TestExecutorHostJobDebugReaders(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("reader", 2)
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied(model.ExecutorHostCauseNoexec) }
	out := e.submit(provisionReq(ids...))
	e.drain()
	keys := []string{"cause", "debug_info", "debug_info_expired"}
	read := func(ctx context.Context) []map[string]any {
		t.Helper()
		items, _ := e.read(ctx, out.ID, ExecutorHostItemQuery{AssetID: ids[0]})
		state, err := e.jobs.AssetState(ctx, ids[0])
		require.NoError(t, err)
		require.NotNil(t, state.LatestItem)
		raw, err := json.Marshal([]any{items[0], state.LatestItem})
		require.NoError(t, err)
		var rows []map[string]any
		require.NoError(t, json.Unmarshal(raw, &rows))
		return rows
	}
	for _, row := range read(adminCtx()) {
		assert.Equal(t, "noexec", row["cause"])
		assert.Equal(t, false, row["debug_info_expired"])
		info, _ := row["debug_info"].(map[string]any)
		assert.Equal(t, "done", info["probe"])
	}
	byToken := model.WithAPITokenRef(model.WithRequestCredential(adminCtx(), model.RequestCredentialAPIToken), model.APITokenRef{ID: 7, Name: "ci"})
	for _, row := range read(byToken) {
		assert.Equal(t, model.ExecutorHostEscalationDenied, row["reason_code"])
		for _, k := range keys {
			assert.NotContains(t, row, k)
		}
		raw, _ := json.Marshal(row)
		assert.NotContains(t, string(raw), "noexec")
	}
	e.scope.set(ids[1], true)
	e.scope.limited[2] = true
	rows, _ := e.read(userCtx(2, "u-2"), out.ID, ExecutorHostItemQuery{})
	assert.Equal(t, []uint{ids[0]}, itemNames(rows))
}

// 已定案、還在查詢的項目對外仍是執行中：不列出那一步，也不說已清除。
func TestExecutorHostJobDebugWhileRunning(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("live", 1)[0]
	e.policy.probe = "true"
	var out *ExecutorHostSubmission
	var seen []ExecutorHostItemView
	e.host = func(_ context.Context, _ uint, q hostRequest) hostRunResult {
		r := denied("")
		proceed, _ := q.settle(r)
		assert.True(t, proceed)
		seen, _ = e.read(adminCtx(), out.ID, ExecutorHostItemQuery{})
		return r
	}
	out = e.submit(provisionReq(id))
	e.drain()
	require.Len(t, seen, 1)
	assert.Equal(t, []any{model.ExecutorHostItemRunning, model.ExecutorHostStepConnect, "", "", false},
		[]any{seen[0].Status, seen[0].CurrentStep, seen[0].ReasonCode, seen[0].Cause, seen[0].DebugInfoExpired})
	assert.Nil(t, seen[0].DebugInfo)
	for _, s := range seen[0].Steps {
		assert.NotEqual(t, model.ExecutorHostStepConnect, s.Step)
	}
	raw, err := json.Marshal(seen)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "settled")
}

// 工作摘要、工作清單與重試的查詢都不讀偵錯資訊，摘要只由資料庫回答有沒有主機原文；單台區塊找最近一次項目時也不讀，只在最後依識別取那一筆。
func TestExecutorHostJobDebugNotLoaded(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	id := e.hosts("sql", 1)[0]
	e.host = func(context.Context, uint, hostRequest) hostRunResult { return denied("") }
	out := e.submit(provisionReq(id))
	e.drain()
	var mu sync.Mutex
	var queries []string
	note := func(tx *gorm.DB) {
		sql := tx.Statement.SQL.String()
		if strings.Contains(sql, "executor_host_job_items") {
			mu.Lock()
			queries = append(queries, sql)
			mu.Unlock()
		}
	}
	require.NoError(t, e.db.Callback().Query().After("gorm:query").Register("sql", note))
	require.NoError(t, e.db.Callback().Row().After("gorm:row").Register("sql", note))
	loads := func(fn func()) (n int) {
		queries = nil
		fn()
		require.NotEmpty(t, queries)
		for _, q := range queries {
			selected, _, _ := strings.Cut(q, " FROM ")
			selected = strings.Replace(selected, `debug_info NOT LIKE '%"sudo_message_excerpt":""%' AS excerpt`, "", 1)
			if strings.Contains(selected, "debug_info") || strings.Contains(selected, "*") && !strings.Contains(strings.ToLower(selected), "count(*)") {
				n++
				assert.Contains(t, q, "`id`,`diagnostic`,`debug_info`", "只有依識別取內容的那一次")
				assert.Contains(t, q, "id IN (")
			}
		}
		return n
	}
	assert.Zero(t, loads(func() { e.summary(out.ID) }), "工作摘要")
	assert.Equal(t, 1, loads(func() {
		state, err := e.jobs.AssetState(adminCtx(), id)
		require.NoError(t, err)
		require.NotNil(t, state.LatestItem)
	}), "單台區塊")
}

// 上一版寫的步驟結果照讀；這一版寫的，上一版的結構也讀得回來。
func TestExecutorHostStepResultCompatible(t *testing.T) {
	type before struct {
		Step          string    `json:"step"`
		Result        string    `json:"result"`
		Reason        string    `json:"reason,omitempty"`
		Flags         []string  `json:"flags,omitempty"`
		Origin        string    `json:"origin,omitempty"`
		Secret        string    `json:"secret,omitempty"`
		HasDiagnostic bool      `json:"diagnostic,omitempty"`
		At            time.Time `json:"at"`
	}
	now := model.ExecutorHostStepResult{Step: "connect", Result: "failed", Reason: "R", Secret: "key", At: time.Unix(1, 0).UTC(),
		HasDiagnostic: true, Cause: "su_only", HasDebugInfo: true, Settled: &model.ExecutorHostSettled{Registered: true}}
	raw, err := json.Marshal([]model.ExecutorHostStepResult{now})
	require.NoError(t, err)
	var old []before
	require.NoError(t, json.Unmarshal(raw, &old))
	assert.Equal(t, before{Step: "connect", Result: "failed", Reason: "R", Secret: "key", HasDiagnostic: true, At: now.At}, old[0])
	raw, err = json.Marshal(old)
	require.NoError(t, err)
	var back []model.ExecutorHostStepResult
	require.NoError(t, json.Unmarshal(raw, &back))
	assert.Equal(t, []any{"", false, (*model.ExecutorHostSettled)(nil)}, []any{back[0].Cause, back[0].HasDebugInfo, back[0].Settled})
}
