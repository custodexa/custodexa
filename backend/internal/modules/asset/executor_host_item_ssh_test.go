package asset

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/material"
	"github.com/custodexa/backend/internal/model"
)

// dialItem 以真的執行器對假主機跑一個項目；handle 收到腳本結束後才呼叫，回傳結束碼。
func (e *itemEnv) dialItem(keys *HostKeyService, server ssh.Signer, action string, handle func(ssh.Channel) int) (model.ExecutorHostJobItem, int32) {
	e.t.Helper()
	var auths atomic.Int32
	password := hostTestSecret()
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, got []byte) (*ssh.Permissions, error) {
		auths.Add(1)
		if !bytes.Equal(got, password) {
			return nil, fmt.Errorf("denied")
		}
		return nil, nil
	}}
	addr, _ := hostTestServer(e.t, cfg, server, func(_ *ssh.ServerConn, ch ssh.Channel, req *ssh.Request) int {
		req.Reply(true, nil)
		fmt.Fprintln(ch, hostReady)
		_, _ = io.ReadAll(ch)
		rc := handle(ch)
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(rc)}))
		return rc
	})
	host, p, err := net.SplitHostPort(addr)
	require.NoError(e.t, err)
	port, err := strconv.Atoi(p)
	require.NoError(e.t, err)
	fetch := &hostTestFetcher{c: &AssetCredentials{Asset: &model.Asset{ID: e.asset.ID, Host: host, Port: port},
		AccountID: e.login.ID, Username: "root", Password: material.Adopt(bytes.Clone(password))}}
	svc := NewExecutorHostItemService(e.db, e.exec, fetch, keys, e, e)
	id := e.item(action, nil)
	require.NoError(e.t, svc.Run(e.t.Context(), id))
	return e.reload(id), auths.Load()
}

func TestExecutorHostItemOverSSH(t *testing.T) {
	setup := func(t *testing.T) (*itemEnv, *HostKeyService, *recordingAlertSink) {
		e := newItemEnv(t)
		require.NoError(t, e.db.AutoMigrate(&model.AssetHostKey{}, &model.AssetHostKeyMismatch{}))
		keys, alerts := newHostKeyTestService(e.db)
		return e, keys, alerts
	}
	t.Run("腳本送出後沒有任何結果列", func(t *testing.T) {
		e, keys, _ := setup(t)
		server, _ := testHostKey(t)
		item, auths := e.dialItem(keys, server, model.ExecutorHostActionProvision, func(ssh.Channel) int { return 0 })
		assert.EqualValues(t, 1, auths)
		assert.Equal(t, model.ExecutorHostItemInterrupted, item.Status)
		assert.Equal(t, model.ExecutorHostInterrupted, item.ReasonCode)
		require.NotNil(t, e.provision(), "專用帳號與佈署紀錄保留")
		assert.Equal(t, model.ExecutorHostStatePending, e.provision().State)
		assert.Equal(t, model.StatusUnknown, e.pair(item).row.Status)
	})
	t.Run("主機金鑰更換後不送認證", func(t *testing.T) {
		e, keys, alerts := setup(t)
		server, _ := testHostKey(t)
		err, _ := hostKeyDial(keys, e.asset.ID, HostKeyPathExecutorLoginCheck, "host:22", genHostKey(t))
		require.NoError(t, err)
		item, auths := e.dialItem(keys, server, model.ExecutorHostActionProvision, func(ssh.Channel) int {
			t.Error("不該執行到指令")
			return 1
		})
		assert.Zero(t, auths, "不符時零認證嘗試")
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
		assert.Equal(t, model.ExecutorHostHostKeyMismatch, item.ReasonCode)
		assert.Equal(t, model.ExecutorHostStepConnect, item.FailedStep)
		assert.Nil(t, e.mount(), "登錄已撤回")
		assert.Equal(t, model.StatusFailure, e.pair(item).row.Status)
		var row model.AuditLog
		require.NoError(t, e.db.Where("action = ?", model.ActionHostKeyMismatch).First(&row).Error)
		var details map[string]any
		require.NoError(t, json.Unmarshal([]byte(row.Details), &details))
		assert.Equal(t, hostKeyOutcomeRefused, details["outcome"], row.Details)
		assert.EqualValues(t, 42, row.UserID)
		assert.NotEmpty(t, alerts.events)
		assert.False(t, HostKeyPathExecutorHostProvision.Interactive())
	})
}

func TestExecutorCheckLimiterAcquireAsset(t *testing.T) {
	c := testLimits()
	c.MaxInFlight = 1
	l, _ := newTestLimiter(c)
	var held []func()
	for i := range 6 {
		release, ok := l.acquireAsset(uint(100 + i))
		require.True(t, ok, "不占全系統同時數，也不扣額度")
		held = append(held, release)
	}
	_, ok := l.acquireAsset(100)
	assert.False(t, ok, "同一資產同時一筆")
	_, ok = l.acquire(1, 100)
	assert.False(t, ok, "人手的測試登入與工作的同一資產也不重疊")
	release, ok := l.acquire(1, 7)
	require.True(t, ok, "工作執行中，其他資產的測試登入照常受理")
	release()
	for _, r := range held {
		r()
		r()
	}
	for range 3 {
		release, ok := l.acquireAsset(100)
		require.True(t, ok)
		release()
	}
	release, ok = l.acquire(1, 100)
	assert.True(t, ok, "資產額度沒有被工作用掉")
	release()
}

func TestExecutorLoginCheckRunForJob(t *testing.T) {
	e := newExecCheckEnv(t)
	e.withExecutor(t, delegExecutorUser, fakeSudoNopasswd, false, true)
	c := testLimits()
	c.OperatorBurst, c.AssetBurst, c.TargetBurst = 1, 1, 3
	e.svc.limiter, _ = newTestLimiter(c)

	manual, err := e.run(t.Context())
	require.NoError(t, err)
	_, err = e.run(t.Context())
	require.ErrorIs(t, err, ErrExecutorCheckRateLimited, "人手的額度已用完")
	res, err := e.svc.RunForJob(t.Context(), e.assetID, checkActor, 9)
	require.NoError(t, err)
	assert.True(t, res.Success)
	assert.Equal(t, manual.Method, res.Method)
	assert.Equal(t, manual.InventoryRead, res.InventoryRead)
	assert.Equal(t, model.ExecutorHostSecretPassword, res.Secret)
	assert.NotEqual(t, manual.CorrelationID, res.CorrelationID)
	for _, action := range []model.AuditAction{model.ActionExecutorLoginCheck, model.ActionExecutorLoginCheckDone} {
		rows := e.audits(t, action)
		require.Len(t, rows, 2)
		for i, job := range []any{nil, float64(9)} {
			var d map[string]any
			require.NoError(t, json.Unmarshal([]byte(rows[i].Details), &d))
			assert.Equal(t, []string{manual.CorrelationID, res.CorrelationID}[i], d["correlation_id"])
			assert.Equal(t, job, d["executor_host_job_id"], "直接呼叫的稽核不變，工作的另記所屬工作")
		}
	}
	_, err = e.svc.RunForJob(t.Context(), e.assetID, checkActor, 9)
	require.NoError(t, err)
	last, err := e.svc.RunForJob(t.Context(), e.assetID, checkActor, 9)
	assert.True(t, err != nil || !last.Success, "目標身分的額度仍有效")

	// 內部欄位不進回應
	raw, err := json.Marshal(res)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), res.CorrelationID)
	assert.NotContains(t, string(raw), model.ExecutorHostSecretPassword+`"`)
}
