package asset

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

// fresh 建 n 台各自獨立位址的新主機。
func (e *liveJobs) fresh(prefix string, n int) []uint {
	e.t.Helper()
	var ids []uint
	for i := range n {
		srv := newExecSSHServer(e.t)
		srv.addAccount("seed", "seed-pw", fakeSudoNone)
		ids = append(ids, e.on(srv, fmt.Sprintf("%s-%d", prefix, i), 1)...)
	}
	return ids
}

func (e *liveJobs) firstTrustAlerts() []port.SystemAlertEvent {
	var out []port.SystemAlertEvent
	for _, ev := range e.raised.snapshot() {
		if ev.Type == port.SystemAlertAPITokenHostKeyFirstTrust {
			out = append(out, ev)
		}
	}
	return out
}

// sixClasses 六類各幾台，以及送出後才成立的。
func sixClasses(s *ExecutorHostFirstTrustSummary) [7]int {
	return [7]int{s.First, s.Mismatch, s.Reused, s.Pending, s.NoKey, s.NotContacted, s.Late}
}

func (e *liveJobs) firstTrustOf(ctx uint, jobID uint) *ExecutorHostFirstTrustSummary {
	e.t.Helper()
	sum, err := e.jobs.Get(userCtx(ctx, "reader"), jobID)
	require.NoError(e.t, err)
	require.NotNil(e.t, sum.FirstTrust)
	s := sum.FirstTrust
	assert.Equal(e.t, s.NoRecord, s.First+s.Mismatch+s.Reused+s.Pending+s.NoKey+s.NotContacted, "六類加總等於送出時的數字")
	return s
}

// TestExecutorHostJobFirstTrustOneAlertPG 整批合成一則：四個工作者同時首次記錄的小工作與二十台的大工作，
// 告警都恰好一則，稽核逐台一筆；預檢、工作列與告警是同一個數字。
func TestExecutorHostJobFirstTrustOneAlertPG(t *testing.T) {
	for _, n := range []int{4, 20} {
		t.Run(fmt.Sprintf("%d 台", n), func(t *testing.T) {
			e := newLiveJobs(t)
			ids := e.fresh("web", n)
			var arrived atomic.Int32
			together := make(chan struct{})
			if n == hostJobWorkerCount {
				// 四個項目都讀完判定、還沒進交易時一起放行
				e.keys.evalWriteBarrier = func() {
					switch v := arrived.Add(1); {
					case v == hostJobWorkerCount:
						close(together)
					case v < hostJobWorkerCount:
						select {
						case <-together:
						case <-time.After(10 * time.Second):
						}
					}
				}
			}
			pre, err := e.jobs.Precheck(tokenJobCtx(), provisionReq(ids...))
			require.NoError(t, err)
			out, err := e.jobs.SubmitJob(tokenJobCtx(), provisionReq(ids...))
			require.NoError(t, err)
			assert.Equal(t, n, *pre.FirstContactCount)
			assert.Equal(t, n, *e.job(out.ID).FirstConnectionTotal)
			e.start()
			e.wait(out.ID)
			e.scans.Wait()
			if n == hostJobWorkerCount {
				select {
				case <-together:
				default:
					t.Fatal("四個項目沒有同時走到首次記錄")
				}
			}
			require.Len(t, e.firstTrustAlerts(), 1)
			ev := e.firstTrustAlerts()[0]
			assert.Equal(t, map[string]string{"scenario": audit.HostKeyFirstTrustTokenJob, "token_id": "61", "token_name": jobTokenName,
				"job_id": fmt.Sprint(out.ID), "action": model.ExecutorHostActionProvision, "item_count": fmt.Sprint(n), "asset_count": fmt.Sprint(n),
				"after_submit": "false", "job_submitted_at": e.job(out.ID).CreatedAt.UTC().Format(time.RFC3339)}, ev.Params)
			assert.Nil(t, ev.AssetID)
			rows := trustAudits(t, e.db, model.ActionHostKeyFirstTrust)
			assert.Len(t, rows, n)
			for _, r := range rows {
				assert.Equal(t, out.ID, r.d.HostJobID)
				assert.Equal(t, jobToken, tokenOf(r.AuditLog))
			}
			// 每台之後的測試登入與盤點都判為相符，仍算首次記錄
			assert.Equal(t, [7]int{n}, sixClasses(e.firstTrustOf(1, out.ID)))
			assert.True(t, *e.job(out.ID).FirstTrustAlerted)
			assert.Nil(t, e.job(out.ID).LateFirstTrustAlerted)
		})
	}
}

// failFirstSink 第一筆寫入失敗，之後照常。
type failFirstSink struct {
	port.TxSink
	calls atomic.Int32
}

func (s *failFirstSink) WriteInTx(tx *gorm.DB, ev port.AuditEvent) error {
	if s.calls.Add(1) == 1 {
		return errors.New("audit down")
	}
	return s.TxSink.WriteInTx(tx, ev)
}

// failFirstAlert 第一則告警寫不進去：這時旗標已認領、稽核已寫。
type failFirstAlert struct {
	port.SystemAlertSink
	calls atomic.Int32
}

func (s *failFirstAlert) RaiseInTx(tx *gorm.DB, ev port.SystemAlertEvent) (port.SystemAlertReceipt, error) {
	if s.calls.Add(1) == 1 {
		return port.SystemAlertReceipt{}, errors.New("alert down")
	}
	return s.SystemAlertSink.RaiseInTx(tx, ev)
}

// TestExecutorHostJobFirstTrustReclaimPG 認領旗標的交易回滾後，下一個項目能再認領；回滾的那一台沒有送出憑證。
func TestExecutorHostJobFirstTrustReclaimPG(t *testing.T) {
	for name, breakIt := range map[string]func(e *liveJobs){
		"稽核失敗": func(e *liveJobs) { e.keys.SetAuditTxSink(&failFirstSink{TxSink: audit.NewTxSink()}) },
		"告警失敗": func(e *liveJobs) { e.keys.SetSystemAlertSink(&failFirstAlert{SystemAlertSink: e.raised}) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newLiveJobs(t)
			broken := newExecSSHServer(t)
			broken.addAccount("seed", "seed-pw", fakeSudoNone)
			ids := append(e.on(broken, "broken", 1), e.fresh("ok", 1)...)
			breakIt(e)
			out, err := e.jobs.SubmitJob(tokenJobCtx(), provisionReq(ids...))
			require.NoError(t, err)
			_, err = e.jobs.step(false)
			require.NoError(t, err)
			assert.Empty(t, broken.authAttempts(), "沒有認證嘗試")
			assert.Empty(t, e.firstTrustAlerts())
			assert.Nil(t, e.job(out.ID).FirstTrustAlerted)
			e.drainAll()
			assert.Len(t, e.firstTrustAlerts(), 1)
			assert.Len(t, trustAudits(t, e.db, model.ActionHostKeyFirstTrust), 1)
			assert.Equal(t, [7]int{1, 0, 0, 0, 1}, sixClasses(e.firstTrustOf(1, out.ID)))
		})
	}
}

// TestExecutorHostJobFirstTrustClassesPG 六類各一台：加總等於送出時的數字，途中重啟不漏算，
// 結束後改位址與重置金鑰都不改清單，只持節點範圍的人看到的也加總相等，升級前的工作沒有這一段。
func TestExecutorHostJobFirstTrustClassesPG(t *testing.T) {
	e := newLiveJobs(t)
	const limited = 2
	e.scope.limited[limited] = true
	trusted := newExecSSHServer(t)
	trusted.addAccount("seed", "seed-pw", fakeSudoNone)
	same := e.on(trusted, "same", 2)
	first, reused := same[0], same[1]
	fresh := e.fresh("other", 3)
	mismatch, notContacted, last := fresh[0], fresh[1], fresh[2]
	down := newExecSSHServer(t)
	noKey := e.on(down, "down", 1)[0]
	require.NoError(t, down.listener.Close())
	e.setAddressToken(22, last)

	out, err := e.jobs.SubmitJob(humanJobCtx(), provisionReq(first, reused, mismatch, noKey, notContacted, last))
	require.NoError(t, err)
	assert.Equal(t, 6, *e.job(out.ID).FirstConnectionTotal, "同位址的兩台都算")
	assert.Equal(t, [7]int{0, 0, 0, 6}, sixClasses(e.firstTrustOf(1, out.ID)))
	// 送出之後：同一位址由別的連線先記下另一把金鑰；另一台的預設登入帳號被拿掉
	var m model.Asset
	require.NoError(t, e.db.First(&m, mismatch).Error)
	require.NoError(t, e.db.Create(&model.AssetHostKey{AssetID: 9000, Algorithm: "ssh-ed25519", Fingerprint: "SHA256:other", Host: m.Host, Port: m.Port, TrustGeneration: 1}).Error)
	require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("asset_id = ?", notContacted).Update("is_default", false).Error)
	for range 5 {
		_, err := e.jobs.step(false)
		require.NoError(t, err)
	}
	e.scans.Wait()
	assert.Equal(t, [7]int{1, 1, 1, 1, 1, 1}, sixClasses(e.firstTrustOf(1, out.ID)))
	assert.Empty(t, e.firstTrustAlerts(), "位址由人設定、由人送出的不發，也不占用旗標")
	assert.Nil(t, e.job(out.ID).FirstTrustAlerted)

	e.service()
	_, err = e.jobs.RecoverInterrupted()
	require.NoError(t, err)
	assert.Equal(t, [7]int{1, 1, 1, 1, 1, 1}, sixClasses(e.firstTrustOf(1, out.ID)), "重啟後由資料庫讀回")
	e.drainAll()
	want := [7]int{2, 1, 1, 0, 1, 1}
	assert.Equal(t, want, sixClasses(e.firstTrustOf(1, out.ID)))
	require.Len(t, e.firstTrustAlerts(), 1, "之後位址由 token 設定的那一台仍發得出")
	assert.Equal(t, audit.HostKeyFirstTrustUserJob, e.firstTrustAlerts()[0].Params["scenario"])

	before, n := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{FirstTrust: true})
	assert.EqualValues(t, 2, n)
	assert.Equal(t, []uint{last, first}, itemNames(before), "位址由 token 設定的排在前面")
	assert.EqualValues(t, 22, *before[0].FirstTrust.AddressTokenID)
	assert.Equal(t, "setter-22", *before[0].FirstTrust.AddressTokenName)
	assert.Nil(t, before[1].FirstTrust.AddressTokenID)
	require.NoError(t, e.db.Model(&model.Asset{}).Where("id IN ?", []uint{first, last}).Updates(map[string]any{"host": "10.9.9.9", "address_token_id": nil}).Error)
	_, err = e.keys.Reset(first, hostKeyActorForTest())
	require.NoError(t, err)
	after, _ := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{FirstTrust: true})
	for i := range before {
		assert.Equal(t, before[i].FirstTrust, after[i].FirstTrust, "清單讀項目上的紀錄")
		assert.Equal(t, "127.0.0.1", after[i].FirstTrust.Host)
	}
	assert.Equal(t, want, sixClasses(e.firstTrustOf(1, out.ID)))

	for _, id := range []uint{last, mismatch, noKey} {
		e.scope.set(id, true)
	}
	partial := e.firstTrustOf(limited, out.ID)
	assert.Equal(t, [7]int{1, 0, 1, 0, 0, 1}, sixClasses(partial))
	outside, _ := partial.OutOfScopeAssetCount.DisclosedCount()
	assert.Equal(t, 1, outside, "範圍外只給首次記錄的台數")
	rows, _ := e.read(userCtx(limited, "reader"), out.ID, ExecutorHostItemQuery{FirstTrust: true})
	assert.Equal(t, []uint{first}, itemNames(rows))

	require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id = ?", out.ID).Update("first_connection_total", nil).Error)
	assert.Nil(t, e.summary(out.ID).FirstTrust, "升級前的工作不顯示，不寫 0 台")
}

// TestExecutorHostJobFirstTrustLatePG 送出後才成為第一次連線的：另發一則、最多一則，不動第一則，不計入分母。
func TestExecutorHostJobFirstTrustLatePG(t *testing.T) {
	e := newLiveJobs(t)
	fresh := e.fresh("a", 1)[0]
	known := e.fresh("known", 3)
	for _, id := range known {
		var a model.Asset
		require.NoError(t, e.db.First(&a, id).Error)
		require.NoError(t, e.db.Create(&model.AssetHostKey{AssetID: 9000 + id, Algorithm: "ssh-ed25519", Fingerprint: "SHA256:known", Host: a.Host, Port: a.Port, TrustGeneration: 1}).Error)
	}
	move := func(id uint) {
		srv := newExecSSHServer(t)
		srv.addAccount("seed", "seed-pw", fakeSudoNone)
		host, dialPort := splitHostPortT(t, srv.addr())
		require.NoError(t, e.db.Model(&model.Asset{}).Where("id = ?", id).Updates(map[string]any{"host": host, "port": dialPort}).Error)
	}
	step := func() {
		_, err := e.jobs.step(false)
		require.NoError(t, err)
		e.scans.Wait()
	}
	out, err := e.jobs.SubmitJob(tokenJobCtx(), provisionReq(fresh, known[0], known[1]))
	require.NoError(t, err)
	step()
	require.Len(t, e.firstTrustAlerts(), 1)
	original := e.firstTrustAlerts()[0]
	move(known[0])
	step()
	require.Len(t, e.firstTrustAlerts(), 2)
	assert.Equal(t, original, e.firstTrustAlerts()[0])
	second := e.firstTrustAlerts()[1].Params
	assert.Equal(t, audit.HostKeyFirstTrustTokenJobLate, second["scenario"])
	assert.Equal(t, "true", second["after_submit"])
	assert.NotContains(t, second, "asset_count", "發出時還不知道後面有沒有別台")
	assert.Equal(t, [7]int{1, 0, 0, 0, 0, 0, 1}, sixClasses(e.firstTrustOf(1, out.ID)))
	move(known[1])
	step()
	assert.Len(t, e.firstTrustAlerts(), 2, "不發第三則")
	sum := e.firstTrustOf(1, out.ID)
	assert.Equal(t, [7]int{1, 0, 0, 0, 0, 0, 2}, sixClasses(sum))
	assert.Equal(t, 1, sum.NoRecord, "分母不變")
	rows, _ := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{FirstTrust: true})
	assert.Equal(t, []uint{fresh, known[0], known[1]}, itemNames(rows))
	assert.Equal(t, []bool{false, true, true}, []bool{rows[0].FirstTrust.AfterSubmit, rows[1].FirstTrust.AfterSubmit, rows[2].FirstTrust.AfterSubmit})
	assert.Len(t, trustAudits(t, e.db, model.ActionHostKeyFirstTrust), 3)

	alone, err := e.jobs.SubmitJob(tokenJobCtx(), provisionReq(known[2]))
	require.NoError(t, err)
	move(known[2])
	e.drainAll()
	all := e.firstTrustAlerts()
	require.Len(t, all, 3)
	assert.Equal(t, audit.HostKeyFirstTrustTokenJobLate, all[2].Params["scenario"], "全部都是送出後才變的工作只有這一種")
	assert.Equal(t, [7]int{6: 1}, sixClasses(e.firstTrustOf(1, alone.ID)))
}

// TestExecutorHostJobFirstTrustSettersPG 由人送出、位址由兩把 token 設定的五台；另一個工作裡位址由人設定的先首次記錄，
// 不占用旗標，送出後才變的也一樣。
func TestExecutorHostJobFirstTrustSettersPG(t *testing.T) {
	e := newLiveJobs(t)
	ids := e.fresh("m", 5)
	e.setAddressToken(22, ids[:3]...)
	e.setAddressToken(33, ids[3:]...)
	out, err := e.jobs.SubmitJob(humanJobCtx(), provisionReq(ids...))
	require.NoError(t, err)
	e.drainAll()
	require.Len(t, e.firstTrustAlerts(), 1)
	p := e.firstTrustAlerts()[0].Params
	assert.Equal(t, []string{audit.HostKeyFirstTrustUserJobMany, "5", "5", "2"}, []string{p["scenario"], p["asset_count"], p["address_asset_count"], p["address_token_count"]})
	rows, _ := e.read(adminCtx(), out.ID, ExecutorHostItemQuery{FirstTrust: true})
	got := map[uint]uint{}
	for _, r := range rows {
		got[r.Asset.ID] = *r.FirstTrust.AddressTokenID
	}
	assert.Equal(t, map[uint]uint{ids[0]: 22, ids[1]: 22, ids[2]: 22, ids[3]: 33, ids[4]: 33}, got)
	for _, r := range trustAudits(t, e.db, model.ActionHostKeyFirstTrust) {
		assert.Empty(t, tokenOf(r.AuditLog), "由人送出，不帶 token 標示")
	}

	// 送出後才成為第一次連線：位址由人設定的一台先記下，之後位址由 token 設定的一台仍發得出
	late := e.fresh("late", 2)
	for _, id := range late {
		e.keyPending(id, false)
	}
	_, err = e.jobs.SubmitJob(humanJobCtx(), provisionReq(late...))
	require.NoError(t, err)
	for _, id := range late {
		e.keyPending(id, true)
	}
	e.setAddressToken(22, late[1])
	_, err = e.jobs.step(false)
	require.NoError(t, err)
	assert.Len(t, e.firstTrustAlerts(), 1)
	e.drainAll()
	require.Len(t, e.firstTrustAlerts(), 2)
	assert.Equal(t, audit.HostKeyFirstTrustUserJobLate, e.firstTrustAlerts()[1].Params["scenario"])
}

// keyPending 這台有自己的主機金鑰紀錄；pending 為真時改為重置待重新記錄。
func (e *liveJobs) keyPending(assetID uint, pending bool) {
	e.t.Helper()
	require.NoError(e.t, e.db.Where("asset_id = ?", assetID).Delete(&model.AssetHostKey{}).Error)
	require.NoError(e.t, e.db.Create(&model.AssetHostKey{AssetID: assetID, Algorithm: "ssh-ed25519", Fingerprint: "SHA256:old", ResetPending: pending, TrustGeneration: 1}).Error)
}

// TestExecutorHostJobFirstConnectionCountPG 只剩清除平台設定的項目會執行但不連主機：金鑰已重置也不算第一次連線。
func TestExecutorHostJobFirstConnectionCountPG(t *testing.T) {
	e := newLiveJobs(t)
	ids := e.fresh("rm", 2)
	for _, id := range ids {
		e.executor(id, deployed(""))
	}
	stop := e.failClears()
	req := removeReq(ids[0])
	now := e.removalNow(ids[0])
	req.ConfirmedRemove = confirmRemove(now.Created, now.Adopted, now.Confirmation)
	out, err := e.jobs.SubmitJob(humanJobCtx(), req)
	require.NoError(t, err)
	assert.Equal(t, 1, *e.job(out.ID).FirstConnectionTotal)
	e.drainAll()
	stop()
	e.keyPending(ids[0], true)
	for _, i := range e.retryAll(out.ID) {
		assert.Nil(t, i.FirstConnection, "不連主機的為空")
		assert.Nil(t, i.DialStartedAt)
		assert.Zero(t, *e.job(i.JobID).FirstConnectionTotal)
	}
}

// TestExecutorLoginCheckRefusedNoFirstTrustPG 連不到的主機連試三次：沒有告警，也沒有主機金鑰紀錄。
func TestExecutorLoginCheckRefusedNoFirstTrustPG(t *testing.T) {
	e := newLiveJobs(t)
	down := newExecSSHServer(t)
	id := e.on(down, "down", 1)[0]
	e.setAddressToken(22, id)
	e.executor(id, deployed(""))
	require.NoError(t, down.listener.Close())
	actor := InventoryActor{UserID: 1, Username: "admin", APIToken: model.APITokenRef{ID: 61, Name: jobTokenName}}
	for range 3 {
		res, err := e.checks.Run(t.Context(), id, actor)
		require.NoError(t, err)
		assert.NotEmpty(t, res.Code)
	}
	var keys int64
	require.NoError(t, e.db.Model(&model.AssetHostKey{}).Count(&keys).Error)
	assert.Zero(t, keys)
	assert.Empty(t, e.raised.snapshot())
	assert.Zero(t, countAudit(t, e.db, model.ActionHostKeyFirstTrust))
}

// TestExecutorDialsCarrySetterPG 主機動作、測試登入與盤點撥號時都帶著載入當下的位址設定者與工作的項目：
// 握手期間設定者被清空仍有告警，首次記錄記在項目上。
func TestExecutorDialsCarrySetterPG(t *testing.T) {
	for path, connect := range map[HostKeyPath]func(e *liveJobs, id, item uint){
		HostKeyPathExecutorHostProvision: nil,
		HostKeyPathExecutorLoginCheck: func(e *liveJobs, id, item uint) {
			_, err := e.checks.Run(e.t.Context(), id, InventoryActor{UserID: 1, Username: "admin", HostItemID: item})
			require.NoError(e.t, err)
		},
		HostKeyPathAccountInventory: func(e *liveJobs, id, item uint) {
			_, err := e.scans.Initiate(id, InventoryActor{UserID: 1, Username: "admin", HostItemID: item})
			require.NoError(e.t, err)
			e.scans.Wait()
		},
	} {
		t.Run(string(path), func(t *testing.T) {
			e := newLiveJobs(t)
			id := e.on(e.srv, "setter", 1)[0]
			e.setAddressToken(22, id)
			out, err := e.jobs.SubmitJob(humanJobCtx(), provisionReq(id))
			require.NoError(t, err)
			item := e.itemsOf(out.ID)[id].ID
			e.keys.evalWriteBarrier = clearAddressSetter(t, e.db, id)
			if connect == nil {
				e.drainAll()
			} else {
				e.executor(id, deployed(""))
				require.NoError(t, e.db.Where("asset_id = ?", id).Delete(&model.AssetHostKey{}).Error)
				connect(e, id, item)
			}
			require.Len(t, e.firstTrustAlerts(), 1)
			assert.Equal(t, "22", e.firstTrustAlerts()[0].Params["address_token_id"])
			rows := trustAudits(t, e.db, model.ActionHostKeyFirstTrust)
			require.Len(t, rows, 1)
			assert.Equal(t, string(path), rows[0].d.Path)
			got := e.itemsOf(out.ID)[id]
			require.NotNil(t, got.FirstTrustAddressTokenID)
			assert.EqualValues(t, 22, *got.FirstTrustAddressTokenID)
		})
	}
}

// afterItemRead 摘要讀完項目、還沒計算首次記錄之前執行一次 fn，造出讀取途中工作繼續往下做的先後。
func (e *liveJobs) afterItemRead(fn func()) (ran func() bool) {
	e.t.Helper()
	const name = "test:after_item_read"
	var done atomic.Bool
	require.NoError(e.t, e.db.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "executor_host_job_items" && strings.Contains(tx.Statement.SQL.String(), "step_results") && done.CompareAndSwap(false, true) {
			fn()
		}
	}))
	e.t.Cleanup(func() { _ = e.db.Callback().Query().Remove(name) })
	return done.Load
}

func outsideCount(s *ExecutorHostFirstTrustSummary) int {
	n, _ := s.OutOfScopeAssetCount.DisclosedCount()
	return n
}

// TestExecutorHostJobFirstTrustReadWhileRunningPG 讀摘要的途中有主機完成首次記錄：範圍內的不得算成範圍外，
// 真的在範圍外的照算。
func TestExecutorHostJobFirstTrustReadWhileRunningPG(t *testing.T) {
	const limited = 2
	for _, tc := range []struct {
		name string
		n    int
		// outside 範圍外的是第幾台
		outside []int
		// late 送出後才成為第一次連線
		late bool
		// reader 讀取者；1 是發起者
		reader        uint
		during, after [7]int
		want          int
	}{
		{name: "範圍內", n: 1, reader: limited, during: [7]int{3: 1}, after: [7]int{1}},
		{name: "範圍內，送出後才成為第一次連線", n: 1, late: true, reader: limited, after: [7]int{6: 1}},
		{name: "另有一台在範圍外", n: 2, outside: []int{1}, reader: limited, during: [7]int{3: 1}, after: [7]int{1}, want: 1},
		{name: "發起者已沒有任何一台在範圍內", n: 2, outside: []int{0, 1}, reader: 1, want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newLiveJobs(t)
			ids := e.fresh("web", tc.n)
			if tc.late {
				for _, id := range ids {
					e.keyPending(id, false)
				}
			}
			out, err := e.jobs.SubmitJob(tokenJobCtx(), provisionReq(ids...))
			require.NoError(t, err)
			if tc.late {
				for _, id := range ids {
					e.keyPending(id, true)
				}
			}
			e.scope.limited[tc.reader] = true
			for _, i := range tc.outside {
				e.scope.set(ids[i], true)
			}
			ran := e.afterItemRead(func() {
				for range ids {
					_, err := e.jobs.step(false)
					require.NoError(t, err)
				}
				e.scans.Wait()
			})
			during := e.firstTrustOf(tc.reader, out.ID)
			require.True(t, ran(), "沒有走到讀取途中的那個時點")
			assert.Equal(t, tc.during, sixClasses(during))
			assert.Equal(t, tc.want, outsideCount(during), "讀取途中完成的")
			after := e.firstTrustOf(tc.reader, out.ID)
			assert.Equal(t, tc.after, sixClasses(after))
			assert.Equal(t, tc.want, outsideCount(after), "再讀一次")
		})
	}
}

// TestExecutorHostJobFirstTrustOutsideParamsPG 計算範圍外的台數時，查詢參數不隨工作的台數增加；上限台數的工作也算得對。
func TestExecutorHostJobFirstTrustOutsideParamsPG(t *testing.T) {
	const limited = 2
	e := newLiveJobs(t)
	e.scope.limited[limited] = true
	params := map[int]int{}
	for _, n := range []int{2, ExecutorHostJobMaxAssets} {
		assets := make([]model.Asset, n)
		for i := range assets {
			assets[i] = model.Asset{Name: fmt.Sprintf("bulk-%d-%d", n, i), Protocol: model.ProtocolSSH, Host: "192.0.2.1", Port: 22, CreatedBy: 1}
		}
		require.NoError(t, e.db.CreateInBatches(&assets, 100).Error)
		job := model.ExecutorHostJob{Action: model.ExecutorHostActionProvision, ItemCount: n, InitiatedBy: 1, InitiatedByName: "admin",
			FirstConnectionTotal: &n, Status: model.ExecutorHostJobCompleted}
		require.NoError(t, e.db.Create(&job).Error)
		yes, at := true, time.Now()
		items := make([]model.ExecutorHostJobItem, n)
		for i := range items {
			items[i] = model.ExecutorHostJobItem{JobID: job.ID, AssetID: assets[i].ID, SourceAccountOrigin: model.ExecutorHostAccountOriginDefault,
				Status: model.ExecutorHostItemSucceeded, StepResults: "[]", FirstConnection: &yes, FirstTrustAt: &at}
		}
		require.NoError(t, e.db.CreateInBatches(&items, 100).Error)
		e.scope.set(assets[n-1].ID, true)

		name := fmt.Sprintf("test:params_%d", n)
		require.NoError(t, e.db.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
			if strings.Contains(tx.Statement.SQL.String(), "first_trust_at IS NOT NULL") {
				params[n] = max(params[n], len(tx.Statement.Vars))
			}
		}))
		s := e.firstTrustOf(limited, job.ID)
		require.NoError(t, e.db.Callback().Query().Remove(name))
		assert.Equal(t, [7]int{n - 1}, sixClasses(s))
		assert.Equal(t, 1, outsideCount(s))
		require.NotZero(t, params[n], "沒有看到計算範圍外的查詢")
	}
	assert.Equal(t, params[2], params[ExecutorHostJobMaxAssets], "參數數量不隨台數增加")
}
