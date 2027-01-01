package asset

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// TestExecutorHostDebugExportFullJobPG 一個工作的上限 500 台，每台的偵錯資訊都到保存的上限：摘要與檔案的台數相同，
// 檔案大小有界，同時匯出時超過上限的排隊，全部在時限內完成，每次恰一筆稽核。
func TestExecutorHostDebugExportFullJobPG(t *testing.T) {
	e := newJobEnv(t, openPGTopologyDB(t))
	now := time.Now()
	job := model.ExecutorHostJob{Action: model.ExecutorHostActionProvision, AccountName: "cx-exec", SourceMode: model.ExecutorHostSourceNone,
		ItemCount: ExecutorHostJobMaxAssets, InitiatedBy: 1, Status: model.ExecutorHostJobCompleted, EndedAt: &now}
	require.NoError(t, e.db.Create(&job).Error)
	info := model.ExecutorHostDebugInfo{Format: model.ExecutorHostDebugFormat, Reason: model.ExecutorHostEscalationDenied,
		SudoMessage: model.ExecutorHostMessageOther, SudoMessageExcerpt: `say "sudo_message_excerpt":"" `}
	raw, err := json.Marshal(info)
	require.NoError(t, err)
	info.PlatformVersion = strings.Repeat("v", model.ExecutorHostDebugMax-len(raw))
	full, err := json.Marshal(info)
	require.NoError(t, err)
	require.Len(t, full, model.ExecutorHostDebugMax)
	info.SudoMessageExcerpt = ""
	plain, err := json.Marshal(info)
	require.NoError(t, err)
	var assets []model.Asset
	for i := range ExecutorHostJobMaxAssets {
		assets = append(assets, model.Asset{Name: fmt.Sprintf("full-%d", i), Host: fmt.Sprintf("198.51.100.%d", i%250), Port: 22, Protocol: model.ProtocolSSH, CreatedBy: 1})
	}
	require.NoError(t, e.db.CreateInBatches(&assets, 100).Error)
	var items []model.ExecutorHostJobItem
	for i, a := range assets {
		ended := now.Add(-time.Duration(i) * time.Second)
		text := full
		if i%5 == 0 {
			text = plain
		}
		items = append(items, model.ExecutorHostJobItem{JobID: job.ID, AssetID: a.ID, Status: model.ExecutorHostItemFailed, FailedStep: model.ExecutorHostStepConnect,
			ReasonCode: model.ExecutorHostEscalationDenied, EndedAt: &ended, DebugInfo: string(text),
			StepResults: `[{"step":"connect","result":"failed","reason":"EXECUTOR_HOST_ESCALATION_DENIED","cause":"su_only","has_debug_info":true,"at":"2026-12-31T00:00:00Z"}]`})
	}
	require.NoError(t, e.db.CreateInBatches(&items, 100).Error)

	start := time.Now()
	sum := e.debugSummary(adminCtx(), job.ID)
	summaryTook := time.Since(start)
	assert.Equal(t, []int{500, 400, 0}, []int{sum.ExportableCount, sum.ExcerptCount, sum.WithoutCount})
	start = time.Now()
	var file *ExecutorHostDebugExport
	var out []byte
	require.NoError(t, e.jobs.ExportDebug(adminCtx(), job.ID, func(f *ExecutorHostDebugExport, body []byte) { file, out = f, body }))
	exportTook := time.Since(start)
	assert.Equal(t, 500, file.ExportedCount)
	assert.Equal(t, items[0].ID, file.Items[0].ItemID, "結束時間新到舊")
	assert.Less(t, len(out), 4<<20)
	assert.Less(t, exportTook, hostDebugExportTimeout)

	const callers = 20
	took := make([]time.Duration, callers)
	var wg sync.WaitGroup
	start = time.Now()
	for n := range callers {
		wg.Go(func() {
			got, err := e.export(userCtx(uint(n+2), fmt.Sprintf("u-%d", n+2)), job.ID)
			took[n] = time.Since(start)
			if assert.NoError(t, err) {
				assert.Equal(t, 500, got.ExportedCount)
			}
		})
	}
	wg.Wait()
	assert.Len(t, e.exportAudits(), callers+1)
	slowest := time.Duration(0)
	for _, d := range took {
		slowest = max(slowest, d)
	}
	t.Logf("500 台、每台 %d bytes：檔案 %d bytes，摘要 %v，單次匯出 %v，%d 個同時匯出最慢 %v", len(full), len(out), summaryTook, exportTook, callers, slowest)
}
