package asset

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
)

// 操作者確認的內容就是寫進項目、會被執行的內容：重試送出的交易進行中，另一條連線改了專用帳號或範圍，都要重新確認。

// setupJobPG 多連線的 PostgreSQL 夾具：送出的交易還開著時，另一條連線可以提交變更。
func setupJobPG(t *testing.T) *gorm.DB {
	t.Helper()
	if os.Getenv(envChangeSecretFixturePG) == "" {
		t.Skip("需要 PostgreSQL 夾具（交易進行中由另一條連線提交變更，單連線的記憶體資料庫會互鎖）")
	}
	db := openChangeSecretFixtureDB(t)
	require.NoError(t, db.AutoMigrate(&model.Asset{}, &model.AssetAccount{}, &model.Credential{}, &model.CredentialSecretVersion{},
		&model.ChangeSecretCandidate{}, &model.AuditLog{}, &model.AssetGroup{}, &model.AssetNode{}, &model.CredentialImpactConfirmation{}))
	old := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = old })
	return db
}

// duringRetry 在重試的交易讀過先前的工作之後、讀取現況做逐台判定之前，由另一條連線提交 change。
func (e *jobEnv) duringRetry(change func()) (ran *bool) {
	ran = new(bool)
	e.scope.before = func(tx *gorm.DB) {
		var inTx, other int
		require.NoError(e.t, tx.Raw("SELECT pg_backend_pid()").Scan(&inTx).Error)
		require.NoError(e.t, e.db.Raw("SELECT pg_backend_pid()").Scan(&other).Error)
		require.NotEqual(e.t, inTx, other, "要由另一條連線提交")
		change()
		*ran = true
	}
	return ran
}

func (e *jobEnv) jobCount() (n int64) {
	e.t.Helper()
	require.NoError(e.t, e.db.Model(&model.ExecutorHostJob{}).Count(&n).Error)
	return n
}

func TestExecutorHostRetryConfirmsWhatIsSubmitted(t *testing.T) {
	type change func(e *jobEnv, id, account uint)
	rename := func(e *jobEnv, _, account uint) { e.rename(e.t, account, "cx-next") }
	replace := func(e *jobEnv, id, account uint) {
		next := e.replace(e.t, id, account, "cx-exec")
		require.NoError(e.t, e.db.Create(&model.ExecutorHostProvision{AssetAccountID: next, Origin: model.ExecutorHostOriginCreated,
			Marker: "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", State: model.ExecutorHostStateDeployed}).Error)
	}
	redeploy := func(e *jobEnv, id, _ uint) {
		out := e.submit(redeployReq(id))
		e.drain()
		item := e.itemsOf(out.ID)[id]
		require.Equal(e.t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
	}
	for name, tc := range map[string]struct {
		clearOnly bool
		change    change
	}{
		"只剩清除/改名":      {true, rename},
		"只剩清除/更換掛載":    {true, replace},
		"只剩清除/重新部署":    {true, redeploy},
		"只剩清除/沒有變動":    {true, nil},
		"要在主機上移除/改名":   {false, rename},
		"要在主機上移除/更換掛載": {false, replace},
		"要在主機上移除/沒有變動": {false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			e := newJobEnv(t, setupJobPG(t))
			id := e.hosts("confirm", 1)[0]
			account := e.executor(id, deployed(""))
			jobID := uint(0)
			if tc.clearOnly {
				stop := e.failClears()
				jobID = e.submit(removeReq(id)).ID
				e.drain()
				stop()
			} else {
				jobID = e.submit(removeReq(id)).ID
				_, err := e.jobs.Cancel(adminCtx(), jobID)
				require.NoError(t, err)
			}
			g := e.retryGroup(jobID)
			require.Equal(t, map[bool][]int{true: {1, 0}, false: {0, 1}}[tc.clearOnly], []int{g.ClearOnlyCount, g.Remove.Created})
			req := pickGroups(ExecutorHostRetryKey{g.Category, g.ReasonCode})
			req.ConfirmedRemove = confirmRemove(g.Remove.Created, g.Remove.Adopted, g.Remove.Confirmation)

			var jobs int64
			var dials int
			var state any
			ran := e.duringRetry(func() {
				if tc.change != nil {
					tc.change(e, id, account)
				}
				jobs, dials, state = e.jobCount(), len(e.dials()), e.executorState()
			})
			again, err := e.jobs.Retry(adminCtx(), jobID, req)
			require.True(t, *ran)
			if tc.change != nil {
				assertRemoveCount(t, err, 1, 0)
				assert.Equal(t, jobs, e.jobCount(), "沒有建立工作")
				e.drain()
				assert.Len(t, e.dials(), dials, "沒有對主機做任何動作")
				assert.Equal(t, state, e.executorState(), "平台上的設定也沒有動")
				// 重新讀取、重新確認之後才做，而且做的就是確認的那一個
				now := e.retryGroup(jobID)
				assert.Equal(t, []int{0, 1}, []int{now.ClearOnlyCount, now.Remove.Created})
				item := e.retryAll(jobID)[id]
				assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
				assert.Len(t, e.dials(), dials+1)
				return
			}
			require.NoError(t, err)
			e.drain()
			item := e.itemsOf(again.ID)[id]
			assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
			assert.Len(t, e.dials(), dials+g.Remove.Created)
		})
	}
}

// 讀過分組之後才進到範圍內的主機沒有列在確認的內容裡，不能跟著移除。
func TestExecutorHostRetryConfirmsHostsEnteringScope(t *testing.T) {
	e := newJobEnv(t, setupCredentialDB(t))
	ids := e.hosts("enter", 2)
	for _, id := range ids {
		e.executor(id, deployed(""))
	}
	out := e.submit(removeReq(ids...))
	_, err := e.jobs.Cancel(adminCtx(), out.ID)
	require.NoError(t, err)
	e.scope.limited[1] = true
	e.scope.set(ids[1], true)
	seen := e.retryGroup(out.ID)
	require.Equal(t, 1, seen.Remove.Created, "只看得到範圍內的")
	req := pickGroups(ExecutorHostRetryKey{seen.Category, seen.ReasonCode})
	req.ConfirmedRemove = confirmRemove(1, 0, seen.Remove.Confirmation)
	e.scope.before = func(*gorm.DB) { e.scope.set(ids[1], false) }
	_, err = e.jobs.Retry(adminCtx(), out.ID, req)
	assertRemoveCount(t, err, 2, 0)
	assert.EqualValues(t, 1, e.jobCount())
	e.drain()
	assert.Empty(t, e.dials())
}

// 前一個重新佈署剛好在讀取現況的途中完成：選「維持」的不能拿完成之前的來源限定去寫，會蓋掉剛套用的限定。
func TestExecutorHostKeepSourceWhileAnotherItemEnds(t *testing.T) {
	e := newJobEnv(t, setupJobPG(t))
	id := e.hosts("keep", 1)[0]
	account := e.executor(id, deployed(""))
	apply := redeployReq(id)
	apply.SourceMode = model.ExecutorHostSourceApply
	first := e.submit(apply)

	armed := false
	require.NoError(t, e.db.Callback().Query().After("gorm:query").Register("test:ends", func(tx *gorm.DB) {
		if armed && tx.Statement.Table == "executor_host_provisions" {
			armed = false
			e.drain()
		}
	}))
	e.scope.before = func(*gorm.DB) { armed = true }
	keep := redeployReq(id)
	keep.SourceMode = model.ExecutorHostSourceKeep
	out := e.submit(keep)
	require.False(t, armed)
	require.Equal(t, model.ExecutorHostItemSucceeded, e.itemsOf(first.ID)[id].Status, "前一個已在途中完成")
	item := e.itemsOf(out.ID)[id]
	assert.Equal(t, []string{model.ExecutorHostItemSkipped, model.ExecutorHostSkipItemActive}, []string{item.Status, item.ReasonCode})
	e.drain()
	assert.Len(t, e.dials(), 1)
	prov, err := findHostProvision(e.db, account)
	require.NoError(t, err)
	assert.Equal(t, itemTestSources, prov.SourceRestriction, "剛套用的限定還在")
}

// changeAfterQuery 送出期間的第 n 個查詢之後，由另一條連線執行 change。被送出的交易擋住的不等它，提交之後自己會完成。
type changeAfterQuery struct {
	mu       sync.Mutex
	seen, at int
	change   func()
	done     chan struct{}
}

func (e *jobEnv) watchQueries() *changeAfterQuery {
	c := &changeAfterQuery{}
	require.NoError(e.t, e.db.Callback().Query().After("gorm:query").Register("test:every", func(*gorm.DB) {
		c.mu.Lock()
		change := c.change
		if change != nil {
			if c.seen++; c.seen != c.at {
				change = nil
			} else {
				c.change = nil
			}
		}
		c.mu.Unlock()
		if change == nil {
			return
		}
		go func() { defer close(c.done); change() }()
		select {
		case <-c.done:
		case <-time.After(300 * time.Millisecond):
		}
	}))
	return c
}

// during 執行 send，回這段期間看到的查詢數；n 為 0 時不變動，只數。
func (c *changeAfterQuery) during(t *testing.T, n int, change, send func()) int {
	t.Helper()
	c.mu.Lock()
	c.seen, c.at, c.change, c.done = 0, n, change, make(chan struct{})
	c.mu.Unlock()
	send()
	c.mu.Lock()
	fired := c.change == nil
	c.change = nil
	c.mu.Unlock()
	require.Equal(t, n > 0, fired, "第 %d 個查詢", n)
	if fired {
		<-c.done
	}
	return c.seen
}

// 專用帳號不論在送出的哪一個查詢之後改變，對主機做的都只能是確認過的那一個：不是要求重新確認，就是照確認的做完，
// 或在執行前停下。重新佈署沒有逐台確認，要求的是只對項目記下的那一個做。
func TestExecutorHostSubmitKeepsTargetAtEveryQuery(t *testing.T) {
	const removeAll, clearRest, removeRetry, redeploy, redeployRetry = "移除", "重試移除，只剩清除", "重試移除，要動主機", "重新佈署", "重試重新佈署"
	for _, kind := range []string{removeAll, clearRest, removeRetry, redeploy, redeployRetry} {
		for _, how := range []string{"改名", "更換掛載"} {
			t.Run(kind+"/"+how, func(t *testing.T) {
				e := newJobEnv(t, setupJobPG(t))
				watch := e.watchQueries()
				ends := map[string]int{}
				for n, total := 0, 0; n <= total; n++ {
					id := e.hosts(fmt.Sprintf("every%d", n), 1)[0]
					account := e.executor(id, deployed(""))
					prev := uint(0)
					switch kind {
					case clearRest:
						stop := e.failClears()
						prev = e.submit(removeReq(id)).ID
						e.drain()
						stop()
					case removeRetry, redeployRetry:
						req := removeReq(id)
						if kind == redeployRetry {
							req = redeployReq(id)
						}
						prev = e.submit(req).ID
						_, err := e.jobs.Cancel(adminCtx(), prev)
						require.NoError(t, err)
					}
					req := redeployReq(id)
					var retry *ExecutorHostRetryRequest
					switch kind {
					case removeAll:
						seen := e.removalNow(id)
						req = removeReq(id)
						req.ConfirmedRemove = confirmRemove(seen.Created, seen.Adopted, seen.Confirmation)
					case clearRest, removeRetry, redeployRetry:
						g := e.retryGroup(prev)
						require.Equal(t, kind == clearRest, g.ClearOnlyCount == 1)
						retry = pickGroups(ExecutorHostRetryKey{g.Category, g.ReasonCode})
						if kind != redeployRetry {
							retry.ConfirmedRemove = confirmRemove(g.Remove.Created, g.Remove.Adopted, g.Remove.Confirmation)
						}
					}
					var sent []string
					e.host = func(_ context.Context, _ uint, q hostRequest) hostRunResult {
						if q.remove != nil {
							sent = append(sent, q.remove.Account)
						} else {
							sent = append(sent, q.deploy.Account)
						}
						return hostOK(model.ExecutorHostOriginCreated, 1005)
					}
					change := func() { e.rename(t, account, "cx-next") }
					if how == "更換掛載" {
						change = func() {
							next := e.replace(t, id, account, "cx-next")
							p := deployed("")
							p.AssetAccountID, p.Marker = next, strings.Repeat("cd", 16)
							assert.NoError(t, e.db.Create(p).Error)
						}
					}
					jobs := e.jobCount()
					var job uint
					var err error
					seen := watch.during(t, n, change, func() {
						if prev != 0 {
							var out *ExecutorHostRetrySubmission
							if out, err = e.jobs.Retry(adminCtx(), prev, retry); err == nil {
								job = out.ID
							}
							return
						}
						var out *ExecutorHostSubmission
						if out, err = e.jobs.SubmitJob(adminCtx(), req); err == nil {
							job = out.ID
						}
					})
					if n == 0 {
						total = seen
					}
					e.drain()
					if err != nil {
						var again *ExecutorHostRemoveCountError
						assert.ErrorAs(t, err, &again, "第 %d 個查詢之後", n)
						assert.Equal(t, jobs, e.jobCount(), "沒有建立工作")
						assert.Empty(t, sent, "第 %d 個查詢之後", n)
						ends["重新確認"]++
						continue
					}
					item := e.itemsOf(job)[id]
					ends[item.Status+" "+item.ReasonCode]++
					allowed := []string{"cx-exec"}
					switch {
					case kind == clearRest:
						allowed = nil
					case kind == redeploy && len(sent) > 0:
						allowed = sent
						require.NotNil(t, item.ExecutorAccountID)
						assert.Equal(t, item.ProvisionRef, executorRef(id, &model.AssetAccount{ID: *item.ExecutorAccountID, Username: sent[0]}), "第 %d 個查詢之後", n)
					}
					assert.LessOrEqual(t, len(sent), 1)
					for _, name := range sent {
						assert.Contains(t, allowed, name, "第 %d 個查詢之後：%s %s", n, item.Status, item.ReasonCode)
					}
					if n == 0 {
						assert.Equal(t, []any{model.ExecutorHostItemSucceeded, "", kind != clearRest}, []any{item.Status, item.ReasonCode, len(sent) == 1})
						assert.Greater(t, total, 5)
					}
				}
				t.Logf("各查詢點的結果：%v", ends)
				if kind == removeAll || kind == clearRest || kind == removeRetry {
					assert.NotZero(t, ends["重新確認"])
				}
			})
		}
	}
}
