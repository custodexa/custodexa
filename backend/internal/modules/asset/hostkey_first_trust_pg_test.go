package asset

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

// gateTxSink 第一筆寫入停在稽核這一步（資產鎖與位址鎖都已持有），放行後照 fail 決定成敗；之後的照常寫。
type gateTxSink struct {
	port.TxSink
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
	fail    error
}

func (g *gateTxSink) WriteInTx(tx *gorm.DB, ev port.AuditEvent) error {
	if g.calls.Add(1) == 1 {
		close(g.entered)
		<-g.release
		if g.fail != nil {
			return g.fail
		}
	}
	return g.TxSink.WriteInTx(tx, ev)
}

type firstTrustRace struct {
	*firstTrustEnv
	gate   *gateTxSink
	raised *fakeAlertSink
}

func newFirstTrustRace(t *testing.T, fail error) *firstTrustRace {
	db := openPGTopologyDB(t)
	require.NoError(t, db.AutoMigrate(&model.AssetHostKey{}, &model.AssetHostKeyMismatch{}, &model.ExecutorHostJob{}, &model.ExecutorHostJobItem{}))
	svc, _ := newHostKeyTestService(db)
	r := &firstTrustRace{firstTrustEnv: &firstTrustEnv{t: t, db: db, svc: svc}, raised: newFakeAlertSink(),
		gate: &gateTxSink{TxSink: audit.NewTxSink(), entered: make(chan struct{}), release: make(chan struct{}), fail: fail}}
	svc.SetSystemAlertSink(r.raised)
	svc.SetAuditTxSink(r.gate)
	return r
}

func (r *firstTrustRace) waiting(namespace int) int64 {
	var n int64
	require.NoError(r.t, r.db.Raw(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND classid::bigint = ?
   AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`, namespace).Scan(&n).Error)
	return n
}

// race 第一個撥號停在交易內、第二個開始後，確認後者排在 namespace 的鎖上才放行；namespace 為 0 表示第二個不必等。
func (r *firstTrustRace) race(namespace int, first, second func() error) (error, error) {
	r.t.Helper()
	var wg sync.WaitGroup
	var err1, err2 error
	var once sync.Once
	release := func() { once.Do(func() { close(r.gate.release) }) }
	defer wg.Wait()
	defer release()
	wg.Add(1)
	go func() { defer wg.Done(); err1 = first() }()
	select {
	case <-r.gate.entered:
	case <-time.After(15 * time.Second):
		r.t.Fatal("第一個撥號沒有走到寫稽核")
	}
	done := make(chan struct{})
	wg.Add(1)
	go func() { defer wg.Done(); defer close(done); err2 = second() }()
	if namespace != 0 {
		require.Eventually(r.t, func() bool { return r.waiting(namespace) == 1 }, 15*time.Second, 20*time.Millisecond, "後到者應在等鎖")
		select {
		case <-done:
			r.t.Fatal("後到者沒有等鎖就完成")
		default:
		}
	} else {
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			r.t.Fatal("不同位址不該互相等待")
		}
		assert.Zero(r.t, r.waiting(hostKeyAddressLockNamespace))
	}
	release()
	wg.Wait()
	return err1, err2
}

func (r *firstTrustRace) totals() [3]int {
	return [3]int{len(trustAudits(r.t, r.db, model.ActionHostKeyFirstTrust)), len(trustAudits(r.t, r.db, model.ActionHostKeyReused)), len(r.raised.snapshot())}
}

// TestHostKeyFirstTrustSameAddressPG 同一位址依序判定：先到者持鎖期間後到者在等，之後依先到者的結果判定。
func TestHostKeyFirstTrustSameAddressPG(t *testing.T) {
	t.Run("同一把金鑰", func(t *testing.T) {
		r := newFirstTrustRace(t, nil)
		a, b, key := r.asset(firstTrustHost, 22), r.asset(firstTrustHost, 22), genHostKey(t)
		err1, err2 := r.race(hostKeyAddressLockNamespace,
			func() error { return r.connect(r.dial(a, 11, 0), firstTrustAddr, key) },
			func() error { return r.connect(r.dial(b, 11, 0), firstTrustAddr, key) })
		require.NoError(t, errors.Join(err1, err2))
		assert.Equal(t, [3]int{1, 1, 1}, r.totals(), "首次 1、沿用 1、告警 1")
		assert.EqualValues(t, 2, r.keys())
	})
	t.Run("先到者寫稽核失敗而回滾", func(t *testing.T) {
		r := newFirstTrustRace(t, errors.New("audit down"))
		a, b, key := r.asset(firstTrustHost, 22), r.asset(firstTrustHost, 22), genHostKey(t)
		err1, err2 := r.race(hostKeyAddressLockNamespace,
			func() error { return r.connect(r.dial(a, 11, 0), firstTrustAddr, key) },
			func() error { return r.connect(r.dial(b, 11, 0), firstTrustAddr, key) })
		require.ErrorIs(t, err1, ErrHostKeyCheckFailed)
		require.NoError(t, err2)
		assert.Equal(t, [3]int{1, 0, 1}, r.totals(), "由後到者成為首次")
		assert.Equal(t, b.ID, *trustAudits(t, r.db, model.ActionHostKeyFirstTrust)[0].AssetID)
		assert.EqualValues(t, 1, r.keys())
	})
	t.Run("金鑰不同", func(t *testing.T) {
		r := newFirstTrustRace(t, nil)
		a, b, key := r.asset(firstTrustHost, 22), r.asset(firstTrustHost, 22), genHostKey(t)
		other := newExecSSHServer(t)
		other.addAccount("seed", "seed-pw", fakeSudoNone)
		err1, err2 := r.race(hostKeyAddressLockNamespace,
			func() error { return r.connect(r.dial(a, 11, 0), other.addr(), key) },
			func() error {
				cb, _ := r.svc.CallbackFor(r.dial(b, 11, 0))
				client, err := ssh.Dial("tcp", other.addr(), &ssh.ClientConfig{User: "seed", Auth: []ssh.AuthMethod{ssh.Password("seed-pw")}, HostKeyCallback: cb})
				if err == nil {
					_ = client.Close()
				}
				return err
			})
		require.NoError(t, err1)
		require.ErrorIs(t, err2, ErrHostKeyChanged)
		assert.Empty(t, other.authAttempts(), "沒有送出憑證")
		assert.EqualValues(t, 1, r.keys(), "不符的那一台沒有信任紀錄")
		assert.EqualValues(t, 1, countAudit(t, r.db, model.ActionHostKeyMismatch), "照不符的流程留痕")
		assert.Len(t, trustAudits(t, r.db, model.ActionHostKeyFirstTrust), 1)
	})
	t.Run("不同位址互不等待", func(t *testing.T) {
		r := newFirstTrustRace(t, nil)
		a, b := r.asset(firstTrustHost, 22), r.asset("10.60.0.2", 22)
		err1, err2 := r.race(0,
			func() error { return r.connect(r.dial(a, 11, 0), firstTrustAddr, genHostKey(t)) },
			func() error { return r.connect(r.dial(b, 11, 0), "10.60.0.2:22", genHostKey(t)) })
		require.NoError(t, errors.Join(err1, err2))
		assert.Equal(t, [3]int{2, 0, 2}, r.totals())
	})
}

// TestHostKeyFirstTrustSameAssetPG 兩個撥號同時第一次連到同一台：後到者等資產鎖，之後判為相符，兩條連線都成立。
func TestHostKeyFirstTrustSameAssetPG(t *testing.T) {
	for name, second := range map[string]uint{"兩把 token": 12, "一把 token 與一個人": 0} {
		t.Run(name, func(t *testing.T) {
			r := newFirstTrustRace(t, nil)
			a, key := r.asset(firstTrustHost, 0), genHostKey(t)
			err1, err2 := r.race(hostKeyLockNamespace,
				func() error { return r.connect(r.dial(a, 11, 0), firstTrustAddr, key) },
				func() error { return r.connect(r.dial(a, second, 0), firstTrustAddr, key) })
			require.NoError(t, errors.Join(err1, err2))
			assert.Equal(t, [3]int{1, 0, 1}, r.totals())
			assert.EqualValues(t, 1, r.keys())
		})
	}
}
