package asset

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// 第一個交易取得拓撲鎖後暫停，第二條連線必須在鎖上等待。
func eboRace(t *testing.T, e *jobEnv, jobFirst bool, first, second func() error) error {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	results := make(chan error, 2)
	pause := func() {
		select {
		case <-entered:
			return
		default:
			close(entered)
			<-release
		}
	}
	if jobFirst {
		e.scope.before = func(*gorm.DB) { pause() }
	} else {
		e.exec.setTxHook = pause
	}
	go func() { results <- first() }()
	select {
	case <-entered:
	case err := <-results:
		t.Fatalf("first did not reach set: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("first transaction timeout")
	}
	go func() { results <- second() }()
	var blocked int64
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		if err := e.db.Raw("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND classid::bigint=?", pgTopologyClassForTest).Scan(&blocked).Error; err != nil {
			close(release)
			t.Fatal(err)
		}
		if blocked > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(release)
	a, b := <-results, <-results
	e.exec.setTxHook = nil
	require.Positive(t, blocked)
	if a == nil {
		return b
	}
	require.NoError(t, b)
	return a
}

func TestExecutorSubmitSetInterleavePG(t *testing.T) {
	e := eboEnv(t)
	ids := e.hosts("race", 3)
	c := e.sharedKey("race", "svc")
	err := eboRace(t, e, false, func() error {
		_, err := e.exec.Set(adminCtx(), ids[0], &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: c, ExpectedAccountID: uptr(0), AcknowledgedHostCount: iptr(1)})
		return err
	}, func() error { _, err := e.jobs.SubmitJob(adminCtx(), eboProvision(c, 1, ids[1])); return err })
	var stale *ExecutorSharedHostCountError
	require.ErrorAs(t, err, &stale)
	require.Equal(t, 2, stale.Count)
	require.Zero(t, e.jobCount())
	other := e.sharedKey("reverse", "other")
	err = eboRace(t, e, true, func() error { _, err := e.jobs.SubmitJob(adminCtx(), eboProvision(other, 1, ids[1])); return err }, func() error {
		_, err := e.exec.Set(adminCtx(), ids[2], &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: other, ExpectedAccountID: uptr(0), AcknowledgedHostCount: iptr(1)})
		return err
	})
	require.ErrorAs(t, err, &stale)
	require.Equal(t, 2, stale.Count)
}

func TestImportExecutorInterleavePG(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprint(replace), func(t *testing.T) {
			e := eboEnv(t)
			id := e.hosts("set", 1)[0]
			c := e.sharedKey("race", "svc")
			var old uint
			if replace {
				old = e.executor(id, nil)
			}
			b := eboBatch(t, c, 2)
			err := eboRace(t, e, false, func() error {
				_, err := e.exec.Set(adminCtx(), id, &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: c, ExpectedAccountID: &old, AcknowledgedHostCount: iptr(1)})
				return err
			}, func() error { _, err := e.assets.ImportAssets(WithSystemCaller(adminCtx()), b, 1, "admin"); return err })
			var stale *ImportStateChangedError
			require.ErrorAs(t, err, &stale)
			require.Equal(t, map[uint]int{c: 3}, stale.ExecutorTotals)
			b.ConfirmedExecutorTotals = stale.ExecutorTotals
			r, err := e.assets.ImportAssets(WithSystemCaller(adminCtx()), b, 1, "admin")
			require.NoError(t, err)
			require.Len(t, r.AssetIDs, 2)
			eboAuditCount(t, e, r.AssetIDs, 3)
		})
	}
}

func eboAuditCount(t *testing.T, e *jobEnv, ids []uint, total int) {
	t.Helper()
	var logs []model.AuditLog
	require.NoError(t, e.db.Where("asset_id IN ? AND details LIKE ?", ids, `%"operation":"`+model.AccountOpExecutorSet+`"%`).Find(&logs).Error)
	require.Len(t, logs, len(ids))
	for _, l := range logs {
		var d model.AssetAccountAuditDetails
		require.NoError(t, json.Unmarshal([]byte(l.Details), &d))
		require.Equal(t, total, d.HostCount)
	}
}

func TestImportExecutorConfirmPG(t *testing.T) {
	e := eboEnv(t)
	ids := e.hosts("queue", 3)
	c := e.sharedKey("race", "svc")
	job := e.submit(eboProvision(c, 3, ids...))
	b := eboBatch(t, c, 2)
	ctx := WithSystemCaller(adminCtx())
	p, err := e.assets.PreviewImport(ctx, b)
	require.NoError(t, err)
	require.Equal(t, map[uint]int{c: 5}, p.ExecutorTotals)
	_, err = e.jobs.Cancel(adminCtx(), job.ID)
	require.NoError(t, err)
	b.ConfirmedExecutorTotals = p.ExecutorTotals
	_, err = e.assets.ImportAssets(ctx, b, 1, "admin")
	var stale *ImportStateChangedError
	require.ErrorAs(t, err, &stale)
	require.Equal(t, map[uint]int{c: 2}, stale.ExecutorTotals)
}

func TestImportExecutorSameCredentialPG(t *testing.T) {
	e := eboEnv(t)
	a, b := e.sharedKey("first", "svc"), e.sharedKey("second", "svc2")
	batches := []*ImportBatch{eboBatch(t, a, 2), eboBatch(t, b, 2)}
	batches[0].Rows[1].ExecutorCredentialID = eboID(b)
	batches[1].Rows[1].ExecutorCredentialID = eboID(a)
	ctx, cancel := context.WithTimeout(WithSystemCaller(adminCtx()), 15*time.Second)
	defer cancel()
	type result struct {
		idx int
		r   *ImportResult
		err error
	}
	done := make(chan result, 2)
	ready := make(chan struct{}, 2)
	start := make(chan struct{})
	// 模擬兩個行程，不共用行程內 mutex。先讓兩個交易各自取得連線才放行。
	e.assets.SetImportTxStartHookForTest(func(*gorm.DB) { ready <- struct{}{}; <-start })
	for i, x := range batches {
		x.ConfirmedExecutorTotals = map[uint]int{a: 1, b: 1}
		for k := range x.Rows {
			x.Rows[k].Name = fmt.Sprintf("batch-%d-%d", i, k)
		}
		preview, prepared, err := e.assets.validateImportBatch(ctx, x, 1, "admin", &importScope{})
		require.NoError(t, err)
		require.True(t, preview.OK)
		go func() {
			r, err := e.assets.commitImport(ctx, x, 1, "admin", preview, prepared)
			done <- result{i, r, err}
		}()
	}
	for range 2 {
		select {
		case <-ready:
		case x := <-done:
			t.Fatalf("validation %v", x.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	close(start)
	x, y := <-done, <-done
	e.assets.SetImportTxStartHookForTest(nil)
	if x.err != nil {
		x, y = y, x
	}
	require.NoError(t, x.err)
	eboAuditCount(t, e, x.r.AssetIDs, 1)
	var stale *ImportStateChangedError
	require.ErrorAs(t, y.err, &stale)
	require.Equal(t, map[uint]int{a: 2, b: 2}, stale.ExecutorTotals)
	batches[y.idx].ConfirmedExecutorTotals = stale.ExecutorTotals
	r, err := e.assets.ImportAssets(ctx, batches[y.idx], 1, "admin")
	require.NoError(t, err)
	eboAuditCount(t, e, r.AssetIDs, 2)
	for _, id := range []uint{a, b} {
		n, err := credentialBindingCount(e.db, id)
		require.NoError(t, err)
		require.EqualValues(t, 2, n)
	}
}

func TestImportExecutorOnlyRowLockPG(t *testing.T) {
	e := eboEnv(t)
	c := e.sharedKey("lock", "svc")
	tx := e.db.Begin()
	defer tx.Rollback()
	_, err := lockImportCredentials(tx, []*preparedAsset{{executorCredentialID: c}})
	require.NoError(t, err)
	err = e.db.Transaction(func(other *gorm.DB) error {
		return other.Exec("SELECT id FROM credentials WHERE id=? FOR UPDATE NOWAIT", c).Error
	})
	require.ErrorContains(t, err, "55P03")
}
