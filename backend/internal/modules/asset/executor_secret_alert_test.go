package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

// 以 API token 設定專用帳號的兩類告警：秘密是不是只有平台持有，決定發哪一類，兩類不重複。

func TestPlatformHeldVersion(t *testing.T) {
	const generated, rotation = model.CredentialVersionReasonGenerated, model.CredentialVersionReasonRotation
	for name, tc := range map[string]struct {
		reason        string
		password, key bool
		want          bool
	}{
		"平台產生":        {generated, false, true, true},
		"改密，只有密碼":     {rotation, true, false, true},
		"改密，只有私鑰":     {rotation, false, true, true},
		"改密，兩種秘密都有":   {rotation, true, true, false},
		"人或 token 填入": {model.CredentialVersionReasonManual, false, true, false},
		"舊版搬遷":        {model.CredentialVersionReasonMigration, true, false, false},
		"脫離共用時建立":     {model.CredentialVersionReasonDetach, true, false, false},
		"讀不到版本":       {"", false, false, false},
		"不認得的來源":      {"other", false, true, false},
	} {
		v := model.CredentialSecretVersion{CreatedReason: tc.reason}
		if tc.password {
			v.PasswordEnc = "enc"
		}
		if tc.key {
			v.PrivateKeyEnc = "enc"
		}
		assert.Equal(t, tc.want, platformHeldVersion(&v), name)
	}
}

// secretAlertEnv 接真的告警落地面：參數不合目錄時產生端會失敗。
func secretAlertEnv(t *testing.T) *jobEnv {
	e := newJobEnv(t, setupCredentialDB(t))
	ensureRealAlertTables(t, e.db)
	e.accounts.WithSystemAlertSink(audit.NewSystemAlertSink(nil))
	return e
}

// platformKey 憑證庫裡一把由平台產生的共用鑰匙。
func (e *jobEnv) platformKey(name, user string) uint {
	id := e.sharedKey(name, user)
	e.secretReason(id, model.CredentialVersionReasonGenerated)
	return id
}

func (e *jobEnv) secretReason(cred uint, reason string) {
	e.t.Helper()
	var c model.Credential
	require.NoError(e.t, e.db.First(&c, cred).Error)
	require.NoError(e.t, e.db.Model(&model.CredentialSecretVersion{}).Where("id = ?", *c.CurrentVersionID).Update("created_reason", reason).Error)
}

type secretAlert struct {
	kind, target string
	params       map[string]string
	severity     string
	corr         string
}

// secretAlerts 目前為止的告警，核對操作者與 token 名稱後從參數拿掉。
func (e *jobEnv) secretAlerts() []secretAlert {
	e.t.Helper()
	var rows []model.SystemAlertDetail
	require.NoError(e.t, e.db.Order("alert_id").Find(&rows).Error)
	out := make([]secretAlert, len(rows))
	for n, r := range rows {
		a := secretAlert{kind: r.AlertType, target: r.TargetKind + " " + r.TargetID, params: map[string]string{}, corr: r.CorrelationID}
		require.NoError(e.t, json.Unmarshal([]byte(r.Params), &a.params))
		assert.Equal(e.t, []string{"admin", jobTokenName}, []string{a.params["actor"], a.params["token_name"]})
		delete(a.params, "actor")
		delete(a.params, "token_name")
		var alert model.CommandAlert
		require.NoError(e.t, e.db.First(&alert, r.AlertID).Error)
		a.severity = alert.Severity
		for _, bad := range []string{"PRIVATE KEY", "ssh-ed25519", "ssh-rsa", "Own-Secret"} {
			assert.NotContains(e.t, r.Params, bad)
		}
		out[n] = a
	}
	return out
}

const (
	attachedAlert  = string(port.SystemAlertAPITokenCredentialAttached)
	ownSecretAlert = string(port.SystemAlertAPITokenExecutorOwnSecret)
)

func TestExecutorSetTokenAlert(t *testing.T) {
	shared := func(cred uint, total int) *SetExecutorRequest {
		return &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: cred, AcknowledgedHostCount: iptr(total)}
	}
	generate := &SetExecutorRequest{Source: ExecutorSourceGenerate, Username: "cx-exec"}
	password := &SetExecutorRequest{Source: ExecutorSourceInline, Username: "cx-exec", Password: "Own-Secret-1"}
	for name, tc := range map[string]struct {
		before func(e *jobEnv, id uint) *SetExecutorRequest
		req    func(e *jobEnv, id uint) *SetExecutorRequest
		kind   string
		params map[string]string
	}{
		"平台產生": {req: func(*jobEnv, uint) *SetExecutorRequest { return generate }},
		"直填私鑰": {req: func(e *jobEnv, _ uint) *SetExecutorRequest {
			return &SetExecutorRequest{Source: ExecutorSourceInline, Username: "cx-exec", PrivateKey: executorTestKey(e.t)}
		}, kind: ownSecretAlert, params: map[string]string{"scenario": "inline", "source": "inline", "secret_type": "private_key", "change": "set"}},
		"直填密碼": {req: func(*jobEnv, uint) *SetExecutorRequest { return password },
			kind: ownSecretAlert, params: map[string]string{"scenario": "inline", "source": "inline", "secret_type": "password", "change": "set"}},
		"以直填更換": {before: func(*jobEnv, uint) *SetExecutorRequest { return generate }, req: func(*jobEnv, uint) *SetExecutorRequest { return password },
			kind: ownSecretAlert, params: map[string]string{"scenario": "inline", "source": "inline", "secret_type": "password", "change": "replace"}},
		"轉換登入帳號": {req: func(e *jobEnv, id uint) *SetExecutorRequest {
			acc, err := e.accounts.Create(WithSystemCaller(adminCtx()), id, &CreateAssetAccountRequest{Username: "old-login", Password: "Own-Secret-2"})
			require.NoError(e.t, err)
			return &SetExecutorRequest{Source: ExecutorSourceConvert, AccountID: acc.ID}
		}, kind: ownSecretAlert, params: map[string]string{"scenario": "convert", "source": "convert", "secret_type": "password", "change": "set", "account_name": "old-login"}},
		"不是平台產生的共用憑證": {req: func(e *jobEnv, _ uint) *SetExecutorRequest { return shared(e.sharedKey("ops-key", "svc"), 1) },
			kind: ownSecretAlert, params: map[string]string{"scenario": "shared_credential", "source": "shared_credential", "secret_type": "private_key", "change": "set", "credential_name": "ops-key"}},
		"平台產生的共用憑證": {req: func(e *jobEnv, _ uint) *SetExecutorRequest { return shared(e.platformKey("fleet-key", "svc"), 1) },
			kind: attachedAlert, params: map[string]string{"entry": "executor_set", "credential_name": "fleet-key"}},
		"更換為平台產生的共用憑證": {before: func(*jobEnv, uint) *SetExecutorRequest { return generate },
			req:  func(e *jobEnv, _ uint) *SetExecutorRequest { return shared(e.platformKey("fleet-key", "svc"), 1) },
			kind: attachedAlert, params: map[string]string{"entry": "executor_rebind", "credential_name": "fleet-key"}},
		"更換為同一筆，平台產生": {before: func(e *jobEnv, _ uint) *SetExecutorRequest { return shared(e.platformKey("same", "svc"), 1) }},
		"更換為同一筆，自帶":   {before: func(e *jobEnv, _ uint) *SetExecutorRequest { return shared(e.sharedKey("same", "svc"), 1) }},
	} {
		for who, ctx := range map[string]context.Context{"token": tokenJobCtx(), "人": humanJobCtx()} {
			t.Run(name+"，"+who, func(t *testing.T) {
				e := secretAlertEnv(t)
				id := e.hosts("one", 1)[0]
				var current uint
				var again *SetExecutorRequest
				if tc.before != nil {
					again = tc.before(e, id)
					again.ExpectedAccountID = uptr(0)
					got, err := e.exec.Set(adminCtx(), id, again)
					require.NoError(t, err)
					current = got.AccountID
				}
				if tc.req != nil {
					again = tc.req(e, id)
				}
				req := *again
				req.ExpectedAccountID = &current
				_, err := e.exec.Set(ctx, id, &req)
				require.NoError(t, err)
				got := e.secretAlerts()
				if who == "人" || tc.kind == "" {
					assert.Empty(t, got)
					return
				}
				require.Len(t, got, 1)
				want := map[string]string{"asset_name": "one-0"}
				for k, v := range tc.params {
					want[k] = v
				}
				assert.Equal(t, want, got[0].params)
				assert.Equal(t, []string{tc.kind, fmt.Sprintf("asset %d", id)}, []string{got[0].kind, got[0].target})
				assert.Equal(t, map[string]string{attachedAlert: "medium", ownSecretAlert: "high"}[tc.kind], got[0].severity)
				var audits []model.AuditLog
				require.NoError(t, e.db.Where("details LIKE ?", `%"correlation_id":"`+got[0].corr+`"%`).Find(&audits).Error)
				require.Len(t, audits, 1, "由告警查得回那一筆設定")
				assert.Equal(t, jobToken[:2], strconv.FormatUint(uint64(*audits[0].APITokenID), 10))
			})
		}
	}
}

// 告警與設定同一交易：告警寫不進去時設定不成立，設定失敗時沒有告警。
func TestExecutorSetTokenAlertAtomic(t *testing.T) {
	e := secretAlertEnv(t)
	id := e.hosts("atom", 1)[0]
	cred := e.sharedKey("atom-key", "svc")
	before := e.state(t)
	_, err := e.exec.Set(tokenJobCtx(), id, &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: cred, AcknowledgedHostCount: iptr(9), ExpectedAccountID: uptr(0)})
	require.Error(t, err)
	assert.Empty(t, e.secretAlerts())
	broken := newFakeAlertSink()
	broken.err = errors.New("alert store down")
	e.accounts.WithSystemAlertSink(broken)
	_, err = e.exec.Set(tokenJobCtx(), id, &SetExecutorRequest{Source: ExecutorSourceInline, Username: "cx-exec", Password: "Own-Secret-1", ExpectedAccountID: uptr(0)})
	require.ErrorIs(t, err, broken.err)
	assert.Equal(t, before, e.state(t))

	req := provisionReq(id)
	req.KeySource, req.SharedCredentialID, req.ConfirmedTotal = model.ExecutorHostKeySourceShared, &cred, iptr(1)
	req.AccountName = ""
	_, err = e.jobs.SubmitJob(tokenJobCtx(), req)
	require.ErrorIs(t, err, broken.err)
	assert.Zero(t, e.jobCount())
}

func sharedJobReq(cred uint, ids ...uint) *ExecutorHostJobRequest {
	req := provisionReq(ids...)
	req.KeySource, req.SharedCredentialID, req.ConfirmedTotal, req.AccountName = model.ExecutorHostKeySourceShared, &cred, iptr(len(ids)), ""
	return req
}

func (e *jobEnv) submitAs(ctx context.Context, req *ExecutorHostJobRequest) uint {
	e.t.Helper()
	out, err := e.jobs.SubmitJob(ctx, req)
	require.NoError(e.t, err)
	return out.ID
}

func hostJobAlert(kind string, job uint, count int, cred string) secretAlert {
	id := strconv.FormatUint(uint64(job), 10)
	p := map[string]string{"job_id": id, "action": "provision", "asset_count": strconv.Itoa(count)}
	if kind == attachedAlert {
		p["entry"], p["credential_count"] = "host_job", "1"
		return secretAlert{kind: kind, target: "executor_host_job " + id, params: p, severity: "medium"}
	}
	p["scenario"], p["source"], p["secret_type"], p["credential_name"] = "host_job", "shared_credential", "private_key", cred
	return secretAlert{kind: kind, target: "executor_host_job " + id, params: p, severity: "high"}
}

func (e *jobEnv) requireSecretAlerts(want ...secretAlert) {
	e.t.Helper()
	got := e.secretAlerts()
	for i := range got {
		assert.NotEmpty(e.t, got[i].corr)
		got[i].corr = ""
	}
	assert.ElementsMatch(e.t, want, got)
}

func TestExecutorHostJobTokenSecretAlert(t *testing.T) {
	t.Run("平台產生的共用鑰，100 台一則", func(t *testing.T) {
		e := secretAlertEnv(t)
		job := e.submitAs(tokenJobCtx(), sharedJobReq(e.platformKey("fleet", "svc"), e.hosts("many", 100)...))
		e.requireSecretAlerts(hostJobAlert(attachedAlert, job, 100, ""))
		e.drain()
		assert.Len(t, e.secretAlerts(), 1, "逐台登錄時不另外產生")
	})
	t.Run("自建的私鑰，3 台一則", func(t *testing.T) {
		e := secretAlertEnv(t)
		job := e.submitAs(tokenJobCtx(), sharedJobReq(e.sharedKey("mine", "svc"), e.hosts("own", 3)...))
		e.drain()
		e.requireSecretAlerts(hostJobAlert(ownSecretAlert, job, 3, "mine"))
		var row model.AuditLog
		require.NoError(t, e.db.Where("details LIKE ?", `%"correlation_id":"`+e.secretAlerts()[0].corr+`"%`).First(&row).Error)
		assert.Equal(t, job, *row.ResourceID, "由告警查得回送出的那一筆")
	})
	t.Run("只計新掛的", func(t *testing.T) {
		e := secretAlertEnv(t)
		ids, cred := e.hosts("part", 3), e.sharedKey("part-key", "svc")
		e.pending(ids[0], cred)
		job := e.submitAs(tokenJobCtx(), sharedJobReq(cred, ids...))
		e.requireSecretAlerts(hostJobAlert(ownSecretAlert, job, 2, "part-key"))
	})
	t.Run("每台各自產生與由人送出都不產生", func(t *testing.T) {
		e := secretAlertEnv(t)
		e.submitAs(tokenJobCtx(), provisionReq(e.hosts("each", 2)...))
		e.submitAs(humanJobCtx(), sharedJobReq(e.sharedKey("by-human", "svc"), e.hosts("human", 2)...))
		e.drain()
		assert.Empty(t, e.secretAlerts())
	})
	t.Run("整批同一組密碼的改密批次所產生的憑證", func(t *testing.T) {
		f := setupBatchFixture(t)
		e := newJobEnv(t, f.db)
		ensureRealAlertTables(t, e.db)
		e.accounts.WithSystemAlertSink(audit.NewSystemAlertSink(nil))
		ids := e.hosts("batch", 2)
		batch := &model.ChangeSecretBatch{Username: "svc", PasswordMode: model.BatchPasswordShared, SharedCredentialName: "batch-key", RequestedBy: 1, RequestedByName: "admin"}
		cred, version, err := f.runner.createBatchSharedCredential(batch, ids, "Own-Secret-3")
		require.NoError(t, err)
		require.True(t, platformHeldVersion(version))
		// 工作只收私鑰型的共用憑證，這種憑證只能逐台設定
		_, err = e.exec.Set(tokenJobCtx(), ids[0], &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: cred.ID, AcknowledgedHostCount: iptr(1), ExpectedAccountID: uptr(0)})
		require.NoError(t, err)
		e.requireSecretAlerts(secretAlert{kind: attachedAlert, target: fmt.Sprintf("asset %d", ids[0]), severity: "medium",
			params: map[string]string{"entry": "executor_set", "credential_name": "batch-key", "asset_name": "batch-0"}})
	})
}

func TestExecutorHostRetryTokenSecretAlert(t *testing.T) {
	failing := func(e *jobEnv) {
		e.host = func(context.Context, uint, hostRequest) hostRunResult {
			return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
		}
	}
	retry := func(e *jobEnv, job uint) uint {
		e.t.Helper()
		e.host = func(context.Context, uint, hostRequest) hostRunResult {
			return hostOK(model.ExecutorHostOriginCreated, 1005)
		}
		e.check = func(uint) *ExecutorLoginCheckResult { return checkPassed() }
		var keys []ExecutorHostRetryKey
		for _, g := range e.summary(job).RetryGroups {
			keys = append(keys, ExecutorHostRetryKey{g.Category, g.ReasonCode})
		}
		out, err := e.jobs.Retry(tokenJobCtx(), job, pickGroups(keys...))
		require.NoError(e.t, err)
		e.drain()
		return out.ID
	}
	shared := func(e *jobEnv, n int) (job, cred uint) {
		req := provisionReq(e.hosts("batch", n)...)
		req.KeySource, req.SharedCredentialName, req.ConfirmedTotal = model.ExecutorHostKeySourceGenerateShared, "made", iptr(n)
		job = e.submitAs(tokenJobCtx(), req)
		e.drain()
		return job, *e.job(job).SharedCredentialID
	}
	for name, tc := range map[string]struct {
		reason string
		alerts bool
	}{"沒換過": {"", false}, "改密換過": {model.CredentialVersionReasonRotation, false}, "被人或 token 換過": {model.CredentialVersionReasonManual, true}} {
		t.Run("為這批產生的一把，"+name, func(t *testing.T) {
			e := secretAlertEnv(t)
			failing(e)
			job, cred := shared(e, 2)
			if tc.reason != "" {
				e.secretReason(cred, tc.reason)
			}
			again := retry(e, job)
			if !tc.alerts {
				assert.Empty(t, e.secretAlerts())
				return
			}
			e.requireSecretAlerts(hostJobAlert(ownSecretAlert, again, 2, "made"))
		})
	}
	t.Run("為這批產生的一把被換過，但沒有新掛的", func(t *testing.T) {
		e := secretAlertEnv(t)
		e.check = func(uint) *ExecutorLoginCheckResult {
			return &ExecutorLoginCheckResult{Code: model.ExecCheckConnectionFailed}
		}
		job, cred := shared(e, 2)
		e.secretReason(cred, model.CredentialVersionReasonManual)
		retry(e, job)
		assert.Empty(t, e.secretAlerts())
	})
	for source, kind := range map[string]string{"平台產生": attachedAlert, "自帶": ownSecretAlert} {
		t.Run("憑證庫的共用鑰，"+source, func(t *testing.T) {
			e := secretAlertEnv(t)
			cred := e.sharedKey("stock", "svc")
			if kind == attachedAlert {
				e.secretReason(cred, model.CredentialVersionReasonGenerated)
			}
			// 由人送出；兩台主機做完但測試登入沒過，三台沒連上
			ids := e.hosts("stock", 5)
			e.host = func(_ context.Context, id uint, _ hostRequest) hostRunResult {
				if id == ids[0] || id == ids[1] {
					return hostOK(model.ExecutorHostOriginCreated, 1005)
				}
				return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
			}
			e.check = func(uint) *ExecutorLoginCheckResult {
				return &ExecutorLoginCheckResult{Code: model.ExecCheckConnectionFailed}
			}
			job := e.submitAs(humanJobCtx(), sharedJobReq(cred, ids...))
			e.drain()
			_, err := e.jobs.Retry(tokenJobCtx(), job, pickGroups(ExecutorHostRetryKey{ExecutorHostRetryReady, model.ExecutorHostLoginCheckFailed}))
			require.NoError(t, err)
			e.drain()
			assert.Empty(t, e.secretAlerts(), "只重做測試登入")
			again := retry(e, job)
			e.requireSecretAlerts(hostJobAlert(kind, again, 3, "stock"))
		})
	}
}

// 以 token 送出的工作不限制鑰匙的取得方式。
func TestExecutorHostJobTokenKeySources(t *testing.T) {
	for source, edit := range map[string]func(e *jobEnv, req *ExecutorHostJobRequest){
		model.ExecutorHostKeySourceGenerate: func(*jobEnv, *ExecutorHostJobRequest) {},
		model.ExecutorHostKeySourceGenerateShared: func(_ *jobEnv, req *ExecutorHostJobRequest) {
			req.SharedCredentialName, req.ConfirmedTotal = "made", iptr(2)
		},
		model.ExecutorHostKeySourceShared: func(e *jobEnv, req *ExecutorHostJobRequest) {
			cred := e.sharedKey("mine", "svc")
			req.SharedCredentialID, req.ConfirmedTotal, req.AccountName = &cred, iptr(2), ""
		},
	} {
		t.Run(source, func(t *testing.T) {
			e := secretAlertEnv(t)
			req := provisionReq(e.hosts("src", 2)...)
			req.KeySource = source
			edit(e, req)
			job := e.submitAs(tokenJobCtx(), req)
			e.drain()
			assert.Equal(t, map[string]int{model.ExecutorHostItemSucceeded: 2}, countReasons(e.itemsOf(job)))
		})
	}
}
