package asset

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

// 單台的主機動作：替換撥號，逐一走每條結束路徑，核對平台側的狀態、步驟結果與稽核。

const itemTestSources = "192.0.2.10,2001:db8::/64"

type itemEnv struct {
	*executorFixture
	t         *testing.T
	svc       *ExecutorHostItemService
	asset     *model.Asset
	login     model.AssetAccount
	host      func(hostRequest) hostRunResult
	requests  []hostRequest
	dials     []HostKeyDialContext
	check     func() (*ExecutorLoginCheckResult, error)
	checks    int
	inventory func() (*model.HostAccountScan, error)
	scans     int
	actors    []InventoryActor
}

func (e *itemEnv) RunForJob(_ context.Context, _ uint, actor InventoryActor, jobID uint) (*ExecutorLoginCheckResult, error) {
	e.checks++
	assert.Equal(e.t, jobID, actor.HostJobID)
	e.actors = append(e.actors, actor)
	require.NoError(e.t, markHostItemDialing(e.db, actor.HostItemID))
	return e.check()
}

func (e *itemEnv) Initiate(_ uint, actor InventoryActor) (*model.HostAccountScan, error) {
	e.scans++
	e.actors = append(e.actors, actor)
	return e.inventory()
}

func hostOK(origin string, uid int64) hostRunResult {
	return hostRunResult{Phase: "write", Origin: origin, UID: &uid, Home: "/home/cx-exec", ScriptSent: true, EndReceived: true,
		Connected: true, Secret: model.ExecutorHostSecretPassword}
}

func hostEnded(phase, reason string) hostRunResult {
	return hostRunResult{Phase: phase, Step: "account", Reason: reason, ScriptSent: true, EndReceived: true, Connected: true,
		Secret: model.ExecutorHostSecretPassword}
}

func hostLost(phase, reason string) hostRunResult {
	return hostRunResult{Phase: phase, Reason: reason, ScriptSent: true, Unknown: true, Connected: true, Secret: model.ExecutorHostSecretPassword}
}

func newItemEnv(t *testing.T) *itemEnv {
	t.Helper()
	db := setupCredentialDB(t)
	e := &itemEnv{executorFixture: newExecutorFixture(t, db), t: t}
	require.NoError(t, db.AutoMigrate(&model.ExecutorHostJob{}, &model.ExecutorHostJobItem{}, &model.CredentialJobAuthorization{}))
	e.asset = e.executorFixture.host(t, "item-host", model.ProtocolSSH)
	require.NoError(t, db.Where("asset_id = ? AND purpose = ?", e.asset.ID, model.AccountPurposeLogin).First(&e.login).Error)
	e.host = func(hostRequest) hostRunResult { return hostOK(model.ExecutorHostOriginCreated, 1005) }
	e.check = func() (*ExecutorLoginCheckResult, error) {
		return &ExecutorLoginCheckResult{Success: true, Method: model.ExecutorCheckMethodSudoNopasswd,
			InventoryRead: model.ExecutorCheckInventoryOK, CheckedAt: time.Now(), CorrelationID: "check-1", Secret: model.ExecutorHostSecretKey}, nil
	}
	e.inventory = func() (*model.HostAccountScan, error) { return &model.HostAccountScan{ID: 77}, nil }
	e.svc = NewExecutorHostItemService(db, e.exec, e.assets, nil, e, e)
	e.svc.lockWait = 60 * time.Millisecond
	e.svc.runHost = func(_ context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult {
		e.requests, e.dials = append(e.requests, q), append(e.dials, dc)
		if q.dialing() != nil {
			return hostFailure(model.ExecutorHostUnexpected)
		}
		r := e.host(q)
		if r.Connected && q.connected != nil {
			q.connected()
		}
		return r
	}
	return e
}

// item 建一個已認領的項目；mutate 可改工作與項目。
func (e *itemEnv) item(action string, mutate func(*model.ExecutorHostJob, *model.ExecutorHostJobItem)) uint {
	e.t.Helper()
	auth := model.CredentialJobAuthorization{SchemaVersion: jobAuthSchemaVersion, SourceKind: model.JobAuthSourceExecutorHost,
		SourceID: 1, ActorID: 42, ActorName: "initiator", AuthSource: model.JobAuthViaRequest, ConfirmedAt: time.Now()}
	require.NoError(e.t, e.db.Create(&auth).Error)
	job := model.ExecutorHostJob{Action: action, ItemCount: 1, InitiatedBy: 42, InitiatedByName: "initiator",
		AuthorizationID: &auth.ID, Status: model.ExecutorHostJobRunning}
	if action == model.ExecutorHostActionProvision {
		job.KeySource, job.AccountName, job.SourceMode = model.ExecutorHostKeySourceGenerate, "cx-exec", model.ExecutorHostSourceNone
	}
	item := model.ExecutorHostJobItem{AssetID: e.asset.ID, SourceAccountID: &e.login.ID,
		SourceAccountOrigin: model.ExecutorHostAccountOriginSpecified, Status: model.ExecutorHostItemRunning, StepResults: "[]"}
	// 與送出時相同：記下當下的專用帳號，移除另記佈署紀錄
	if exec, err := findExecutor(e.db, e.asset.ID); err == nil && exec != nil {
		item.ExecutorAccountID, item.ProvisionRef = &exec.ID, executorRef(e.asset.ID, exec)
		if action == model.ExecutorHostActionRemove {
			item.ProvisionRef = ""
			if prov, err := findHostProvision(e.db, exec.ID); err == nil && prov != nil {
				item.ProvisionOrigin, item.ProvisionRef = prov.Origin, provisionRef(e.asset.ID, exec, prov)
			}
		}
	}
	if mutate != nil {
		mutate(&job, &item)
	}
	require.NoError(e.t, e.db.Create(&job).Error)
	item.JobID = job.ID
	require.NoError(e.t, e.db.Create(&item).Error)
	return item.ID
}

func (e *itemEnv) run(id uint) model.ExecutorHostJobItem {
	e.t.Helper()
	require.NoError(e.t, e.svc.Run(e.t.Context(), id))
	return e.reload(id)
}

func (e *itemEnv) reload(id uint) model.ExecutorHostJobItem {
	e.t.Helper()
	var item model.ExecutorHostJobItem
	require.NoError(e.t, e.db.First(&item, id).Error)
	return item
}

func (e *itemEnv) mount() *model.AssetAccount {
	e.t.Helper()
	exec, err := findExecutor(e.db, e.asset.ID)
	require.NoError(e.t, err)
	return exec
}

func (e *itemEnv) provision() *model.ExecutorHostProvision {
	e.t.Helper()
	exec := e.mount()
	if exec == nil {
		return nil
	}
	p, err := findHostProvision(e.db, exec.ID)
	require.NoError(e.t, err)
	return p
}

// preset 平台上已有專用帳號；p 非 nil 時另有佈署紀錄。
func (e *itemEnv) preset(p *model.ExecutorHostProvision) uint {
	e.t.Helper()
	got, err := e.exec.Set(adminCtx(), e.asset.ID, &SetExecutorRequest{Source: ExecutorSourceGenerate, Username: "cx-exec", ExpectedAccountID: uptr(0)})
	require.NoError(e.t, err)
	if p != nil {
		p.AssetAccountID = got.AccountID
		if p.Marker == "" {
			p.Marker = strings.Repeat("ab", 16)
		}
		require.NoError(e.t, e.db.Create(p).Error)
	}
	return got.AccountID
}

func (e *itemEnv) publicKey() string {
	e.t.Helper()
	key, err := effectivePublicKey(e.db, e.mount())
	require.NoError(e.t, err)
	require.NotEmpty(e.t, key)
	return key
}

func stepsOf(t *testing.T, item model.ExecutorHostJobItem) map[string]model.ExecutorHostStepResult {
	t.Helper()
	var list []model.ExecutorHostStepResult
	require.NoError(t, json.Unmarshal([]byte(item.StepResults), &list))
	out := map[string]model.ExecutorHostStepResult{}
	for _, v := range list {
		out[v.Step] = v
	}
	assert.Len(t, out, len(list), "同一步驟只有一筆結果")
	return out
}

type hostAuditRow struct {
	row     model.AuditLog
	details model.AssetAccountAuditDetails
}

func (e *itemEnv) hostAudits(op string) []hostAuditRow {
	e.t.Helper()
	var rows []model.AuditLog
	require.NoError(e.t, e.db.Where("details LIKE ?", `%"operation":"`+op+`"%`).Order("id").Find(&rows).Error)
	out := make([]hostAuditRow, len(rows))
	for i, r := range rows {
		out[i].row = r
		require.NoError(e.t, json.Unmarshal([]byte(r.Details), &out[i].details))
	}
	return out
}

// pair 恰有一筆開始與一筆結束，關聯識別相同且等於項目上的；回傳結束那一筆。
func (e *itemEnv) pair(item model.ExecutorHostJobItem) hostAuditRow {
	e.t.Helper()
	start, done := e.hostAudits(model.AccountOpExecutorHostStart), e.hostAudits(model.AccountOpExecutorHostDone)
	require.Len(e.t, start, 1, "開始稽核")
	require.Len(e.t, done, 1, "結束稽核")
	assert.NotEmpty(e.t, item.CorrelationID)
	assert.Equal(e.t, item.CorrelationID, start[0].details.CorrelationID)
	assert.Equal(e.t, item.CorrelationID, done[0].details.CorrelationID)
	assert.Less(e.t, start[0].row.ID, done[0].row.ID)
	assert.Equal(e.t, model.StatusSuccess, start[0].row.Status)
	return done[0]
}

func TestExecutorHostItemProvisionOutcomes(t *testing.T) {
	uid := int64(1005)
	partial := hostLost("write", model.ExecutorHostInterrupted)
	partial.UID, partial.Home = &uid, "/home/cx-exec"
	malformed := hostEnded("check", model.ExecutorHostOutputMalformed)
	malformed.Unknown = true
	badValue := hostEnded("write", model.ExecutorHostHostValueInvalid)
	headLost := hostLost("", model.ExecutorHostInterrupted)
	headLost.Flags = []string{model.ExecutorHostFlagScriptHeadLost}
	unsent := func(reason string, connected bool) hostRunResult {
		return hostRunResult{Reason: reason, Connected: connected, Secret: model.ExecutorHostSecretPassword}
	}
	for _, tc := range []struct {
		name     string
		host     hostRunResult
		step     string
		status   string
		audit    model.AuditStatus
		reverted bool
	}{
		{"沒連上", unsent(model.ExecutorHostConnectionFailed, false), model.ExecutorHostStepConnect, model.ExecutorHostItemFailed, model.StatusFailure, true},
		{"登入被拒", unsent(model.ExecutorHostLoginFailed, false), model.ExecutorHostStepConnect, model.ExecutorHostItemFailed, model.StatusFailure, true},
		{"主機金鑰不符", unsent(model.ExecutorHostHostKeyMismatch, false), model.ExecutorHostStepConnect, model.ExecutorHostItemFailed, model.StatusFailure, true},
		{"撥號逾時", unsent(model.ExecutorHostTimeout, false), model.ExecutorHostStepConnect, model.ExecutorHostItemFailed, model.StatusFailure, true},
		{"提權被拒", unsent(model.ExecutorHostEscalationDenied, true), model.ExecutorHostStepHost, model.ExecutorHostItemFailed, model.StatusFailure, true},
		{"沒有就緒", unsent(model.ExecutorHostRootNotReady, true), model.ExecutorHostStepHost, model.ExecutorHostItemFailed, model.StatusFailure, true},
		{"停在檢查段", hostEnded("check", model.ExecutorHostAccountExists), model.ExecutorHostStepHost, model.ExecutorHostItemFailed, model.StatusFailure, true},
		{"腳本時限停在檢查段", hostEnded("check", model.ExecutorHostScriptTimeout), model.ExecutorHostStepHost, model.ExecutorHostItemFailed, model.StatusFailure, true},
		{"停在寫入段", hostEnded("write", model.ExecutorHostKeyWriteFailed), model.ExecutorHostStepHost, model.ExecutorHostItemFailed, model.StatusFailure, false},
		{"主機值不合規", badValue, model.ExecutorHostStepHost, model.ExecutorHostItemFailed, model.StatusFailure, false},
		{"送出後沒有任何結果列", hostLost("", model.ExecutorHostInterrupted), model.ExecutorHostStepHost, model.ExecutorHostItemInterrupted, model.StatusUnknown, false},
		{"腳本開頭被讀走", headLost, model.ExecutorHostStepHost, model.ExecutorHostItemInterrupted, model.StatusUnknown, false},
		{"停在檢查段途中斷線", hostLost("check", model.ExecutorHostInterrupted), model.ExecutorHostStepHost, model.ExecutorHostItemInterrupted, model.StatusUnknown, false},
		{"寫入途中斷線", partial, model.ExecutorHostStepHost, model.ExecutorHostItemInterrupted, model.StatusUnknown, false},
		{"送出後逾時", hostLost("write", model.ExecutorHostTimeout), model.ExecutorHostStepHost, model.ExecutorHostItemInterrupted, model.StatusUnknown, false},
		{"輸出超過上限", hostLost("write", model.ExecutorHostOutputLimit), model.ExecutorHostStepHost, model.ExecutorHostItemInterrupted, model.StatusUnknown, false},
		{"輸出無法判讀", malformed, model.ExecutorHostStepHost, model.ExecutorHostItemInterrupted, model.StatusUnknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newItemEnv(t)
			before := e.state(t)
			e.host = func(hostRequest) hostRunResult { r := tc.host; r.Diagnostic = "useradd: diag"; return r }
			item := e.run(e.item(model.ExecutorHostActionProvision, nil))

			assert.Equal(t, tc.status, item.Status)
			assert.Equal(t, tc.step, item.FailedStep)
			assert.Equal(t, tc.host.Reason, item.ReasonCode)
			assert.Equal(t, "useradd: diag", item.Diagnostic)
			assert.NotNil(t, item.EndedAt)
			assert.Zero(t, e.checks+e.scans, "主機步驟沒有成功就不測試登入、不盤點")
			steps := stepsOf(t, item)
			assert.Equal(t, tc.host.Reason, steps[tc.step].Reason)
			assert.Equal(t, tc.host.Flags, steps[tc.step].Flags)
			assert.Equal(t, model.ExecutorHostSecretPassword, steps[model.ExecutorHostStepConnect].Secret)

			done := e.pair(item)
			assert.Equal(t, tc.audit, done.row.Status)
			assert.Equal(t, tc.step, done.details.HostAction.Step)
			assert.Equal(t, tc.host.Reason, done.details.HostAction.ReasonCode)

			if tc.reverted {
				assert.Equal(t, model.ExecutorHostStepResultReverted, steps[model.ExecutorHostStepRegister].Result)
				assert.Equal(t, before, e.state(t), "掛載與專用憑證都回到登錄之前")
				pin, err := readExecutorPin(e.db, e.asset.ID)
				require.NoError(t, err)
				assert.Nil(t, pin, "原有的改密與盤點不再改走專用帳號")
				var left int64
				require.NoError(t, e.db.Model(&model.ExecutorHostProvision{}).Count(&left).Error)
				assert.Zero(t, left)
				clears := e.hostAudits(model.AccountOpExecutorClear)
				require.Len(t, clears, 1)
				assert.Equal(t, item.JobID, clears[0].details.HostJobID)
				assert.Equal(t, item.CorrelationID, clears[0].details.CorrelationID)
				return
			}
			assert.Equal(t, model.ExecutorHostStepResultOK, steps[model.ExecutorHostStepRegister].Result)
			p := e.provision()
			require.NotNil(t, p, "專用帳號與佈署紀錄保留")
			assert.Equal(t, model.ExecutorHostStatePending, p.State)
			assert.Len(t, p.Marker, model.ExecutorHostMarkerHexLen)
			if tc.host.UID != nil {
				require.NotNil(t, p.HostUID)
				assert.Equal(t, *tc.host.UID, *p.HostUID)
				assert.Equal(t, tc.host.Home, *p.HostHome)
			}
		})
	}
}

func TestExecutorHostItemProvisionSuccess(t *testing.T) {
	e := newItemEnv(t)
	id := e.item(model.ExecutorHostActionProvision, func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) {
		i.SourceRestriction = itemTestSources
	})
	e.host = func(q hostRequest) hostRunResult {
		// 撥號當下，登錄、標記與開始稽核都已提交
		assert.Len(t, e.hostAudits(model.AccountOpExecutorHostStart), 1)
		assert.Empty(t, e.hostAudits(model.AccountOpExecutorHostDone))
		p := e.provision()
		require.NotNil(t, p)
		assert.Equal(t, model.ExecutorHostStatePending, p.State)
		assert.Equal(t, p.Marker, q.deploy.Marker)
		assert.True(t, p.SourceUncertain, "清單與紀錄不同，送出之前先標為不確定")
		assert.Equal(t, model.ExecutorHostStepConnect, e.reload(id).CurrentStep)
		q.connected()
		assert.Equal(t, model.ExecutorHostStepHost, e.reload(id).CurrentStep)
		r := hostOK(model.ExecutorHostOriginCreated, 1005)
		r.Flags = []string{model.ExecutorHostFlagExternalNameService}
		return r
	}
	item := e.run(id)

	require.Equal(t, model.ExecutorHostItemSucceeded, item.Status, item.ReasonCode)
	assert.Empty(t, item.FailedStep+item.ReasonCode+item.CurrentStep)
	require.NotNil(t, item.InventoryScanID)
	assert.EqualValues(t, 77, *item.InventoryScanID)
	steps := stepsOf(t, item)
	for _, s := range []string{model.ExecutorHostStepRegister, model.ExecutorHostStepConnect, model.ExecutorHostStepHost,
		model.ExecutorHostStepRecord, model.ExecutorHostStepLoginCheck, model.ExecutorHostStepInventory} {
		assert.Equal(t, model.ExecutorHostStepResultOK, steps[s].Result, s)
	}
	assert.Equal(t, []string{model.ExecutorHostFlagExternalNameService}, steps[model.ExecutorHostStepHost].Flags)
	check := steps[model.ExecutorHostStepLoginCheck]
	require.NotNil(t, check.LoginCheck)
	assert.Equal(t, "check-1", check.LoginCheck.CorrelationID)
	assert.Equal(t, model.ExecutorCheckMethodSudoNopasswd, check.LoginCheck.Method)
	assert.Equal(t, model.ExecutorCheckInventoryOK, check.LoginCheck.InventoryRead)
	assert.False(t, check.LoginCheck.CheckedAt.IsZero())
	assert.Equal(t, model.ExecutorHostSecretKey, check.Secret)

	p, exec := e.provision(), e.mount()
	assert.Equal(t, model.ExecutorHostStateDeployed, p.State)
	assert.Equal(t, model.ExecutorHostOriginCreated, p.Origin)
	assert.EqualValues(t, 1005, *p.HostUID)
	assert.Equal(t, "/home/cx-exec", *p.HostHome)
	assert.Equal(t, itemTestSources, p.SourceRestriction)
	assert.False(t, p.SourceUncertain)
	assert.Equal(t, e.publicKey(), p.DeployedPublicKey)
	assert.Equal(t, e.login.ID, *p.SourceAccountID)
	assert.NotNil(t, p.DeployedAt)
	assert.Equal(t, exec.ID, *item.ExecutorAccountID)

	// 主機金鑰核對的使用者是發起者，關聯識別與稽核相同
	require.Len(t, e.dials, 1)
	assert.Equal(t, HostKeyDialContext{AssetID: e.asset.ID, AccountID: e.login.ID, UserID: 42, Username: "initiator",
		ConnectionRef: "executor-host:" + item.CorrelationID, HostItemID: item.ID}, e.dials[0])
	for _, a := range e.actors {
		assert.Equal(t, InventoryActor{UserID: 42, Username: "initiator", HostJobID: item.JobID, HostItemID: item.ID,
			HostExecutorID: exec.ID, HostExecutorUsername: "cx-exec"}, a)
	}

	done := e.pair(item)
	assert.Equal(t, model.StatusSuccess, done.row.Status)
	for _, a := range []hostAuditRow{e.hostAudits(model.AccountOpExecutorHostStart)[0], done} {
		assert.EqualValues(t, 42, a.row.UserID)
		assert.Equal(t, "initiator", a.row.Username)
		assert.Equal(t, e.asset.ID, *a.row.AssetID)
		assert.Equal(t, exec.ID, a.details.AccountID)
		assert.Equal(t, "cx-exec", a.details.Username)
		assert.Equal(t, model.ExecutorHostKeySourceGenerate, a.details.Source)
		assert.Equal(t, item.JobID, a.details.HostJobID)
		h := a.details.HostAction
		assert.Equal(t, model.ExecutorHostActionProvision, h.Action)
		assert.Equal(t, e.login.ID, h.LoginAccountID)
		assert.Equal(t, "seed", h.LoginUsername)
		assert.False(t, h.Adopt)
		assert.True(t, *h.SourceRestricted)
		assert.Equal(t, 2, h.SourceCount)
	}
	sets := e.hostAudits(model.AccountOpExecutorSet)
	require.Len(t, sets, 1)
	assert.Equal(t, item.JobID, sets[0].details.HostJobID, "登錄專用帳號的稽核帶同一個工作")
}

// 稽核與項目的步驟結果都不含秘密、公鑰、標記、來源位址、主機回報值與診斷文字。
func TestExecutorHostItemAuditCarriesNoContent(t *testing.T) {
	e := newItemEnv(t)
	var forbidden []string
	e.host = func(q hostRequest) hostRunResult {
		forbidden = append(forbidden, strings.Fields(q.deploy.PublicKey)[1], q.deploy.Marker)
		r := hostEnded("write", model.ExecutorHostKeyWriteFailed)
		uid := int64(918273)
		r.UID, r.Home, r.Diagnostic = &uid, "/home/known-home", "known-diagnostic"
		return r
	}
	item := e.run(e.item(model.ExecutorHostActionProvision, func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) {
		i.SourceRestriction = itemTestSources
	}))
	assert.Equal(t, "known-diagnostic", item.Diagnostic, "診斷文字只在項目上")
	forbidden = append(forbidden, "seed-pw", "192.0.2.10", "2001:db8", "918273", "known-home", "known-diagnostic", "PRIVATE KEY")
	require.Len(t, forbidden, 9)
	var rows []model.AuditLog
	require.NoError(t, e.db.Find(&rows).Error)
	require.NotEmpty(t, rows)
	for _, row := range rows {
		raw, err := json.Marshal(row)
		require.NoError(t, err)
		for _, s := range forbidden {
			assert.NotContains(t, string(raw)+row.Details+row.RequestBody+row.ErrorMsg, s, "稽核 %s", row.Action)
		}
	}
	for _, s := range forbidden {
		assert.NotContains(t, item.StepResults, s)
	}
}

// 接續先前登錄的一律不撤回：主機上可能有上一次建到一半的帳號，撤回會丟掉標記。
func TestExecutorHostItemRetryKeepsRegistration(t *testing.T) {
	e := newItemEnv(t)
	e.host = func(hostRequest) hostRunResult { return hostEnded("write", model.ExecutorHostRuleWriteFailed) }
	first := e.run(e.item(model.ExecutorHostActionProvision, nil))
	require.Equal(t, model.ExecutorHostItemFailed, first.Status)
	exec, marker, state := e.mount(), e.provision().Marker, e.state(t)

	for name, r := range map[string]hostRunResult{
		"停在檢查段": hostEnded("check", model.ExecutorHostAccountToolLeftover),
		"沒連上":   {Reason: model.ExecutorHostConnectionFailed},
	} {
		e.host = func(q hostRequest) hostRunResult {
			assert.Equal(t, marker, q.deploy.Marker)
			return r
		}
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status, name)
		assert.Equal(t, model.ExecutorHostStepResultOK, stepsOf(t, item)[model.ExecutorHostStepRegister].Result, name)
		require.NotNil(t, e.mount(), name)
		assert.Equal(t, exec.ID, e.mount().ID, name)
		assert.Equal(t, marker, e.provision().Marker, name)
	}

	e.host = func(q hostRequest) hostRunResult {
		assert.Equal(t, marker, q.deploy.Marker)
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	last := e.run(e.item(model.ExecutorHostActionProvision, nil))
	assert.Equal(t, model.ExecutorHostItemSucceeded, last.Status)
	assert.Equal(t, exec.ID, e.mount().ID)
	assert.Equal(t, state, e.state(t), "沒有第二筆專用憑證")
	assert.Equal(t, model.ExecutorHostStateDeployed, e.provision().State)

	again := e.run(e.item(model.ExecutorHostActionProvision, nil))
	assert.Equal(t, model.ExecutorHostItemSkipped, again.Status)
	assert.Equal(t, model.ExecutorHostSkipExecutorExists, again.ReasonCode)
	assert.Len(t, e.requests, 4)
}

// opSink 指定的操作寫不進稽核。
type opSink struct {
	port.TxSink
	ops []string
}

func (s *opSink) matches(ev port.AuditEvent) bool {
	return slices.ContainsFunc(s.ops, func(op string) bool { return strings.Contains(ev.Details, `"operation":"`+op+`"`) })
}

func (s *opSink) WriteInTx(tx *gorm.DB, ev port.AuditEvent) error {
	if s.matches(ev) {
		return errors.New("injected audit failure")
	}
	return s.TxSink.WriteInTx(tx, ev)
}

func TestExecutorHostItemStartAuditRequired(t *testing.T) {
	for _, action := range []string{model.ExecutorHostActionProvision, model.ExecutorHostActionRedeploy, model.ExecutorHostActionRemove} {
		t.Run(action, func(t *testing.T) {
			e := newItemEnv(t)
			if action != model.ExecutorHostActionProvision {
				e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStatePending})
			}
			before := e.state(t)
			e.accounts.auditTx = &opSink{audit.NewTxSink(), []string{model.AccountOpExecutorHostStart}}
			item := e.run(e.item(action, nil))
			assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
			assert.Empty(t, e.requests, "開始稽核寫不進去就不撥號")
			assert.Equal(t, before, e.state(t), "登錄一併回滾")
			assert.Empty(t, item.CorrelationID)
			assert.Nil(t, item.DialStartedAt)
			done := e.hostAudits(model.AccountOpExecutorHostDone)
			require.Len(t, done, 1, "沒有開始稽核也沒有連線的，結束時記一筆沒有連線")
			assert.True(t, done[0].details.HostAction.NotConnected)
		})
	}
}

// 撤回、記錄與清除的交易失敗時，項目與結束稽核仍要收尾。
func TestExecutorHostItemEndsWhenPlatformWriteFails(t *testing.T) {
	t.Run("撤回失敗", func(t *testing.T) {
		e := newItemEnv(t)
		e.accounts.auditTx = &opSink{audit.NewTxSink(), []string{model.AccountOpExecutorClear}}
		e.host = func(hostRequest) hostRunResult { return hostRunResult{Reason: model.ExecutorHostConnectionFailed} }
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
		assert.Equal(t, model.ExecutorHostConnectionFailed, item.ReasonCode)
		assert.Equal(t, model.ExecutorHostStepResultOK, stepsOf(t, item)[model.ExecutorHostStepRegister].Result, "沒有撤回就不說撤回")
		assert.NotNil(t, e.provision())
		assert.Equal(t, model.StatusFailure, e.pair(item).row.Status)
	})
	t.Run("佈署紀錄已不在", func(t *testing.T) {
		e := newItemEnv(t)
		e.host = func(hostRequest) hostRunResult {
			require.NoError(t, e.exec.Clear(adminCtx(), e.asset.ID, nil))
			return hostOK(model.ExecutorHostOriginCreated, 1005)
		}
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
		assert.Equal(t, model.ExecutorHostStepRecord, item.FailedStep)
		assert.Zero(t, e.checks)
		assert.Equal(t, model.StatusFailure, e.pair(item).row.Status)
	})
	t.Run("執行途中非預期錯誤", func(t *testing.T) {
		e := newItemEnv(t)
		e.host = func(hostRequest) hostRunResult { panic("known-panic-value") }
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		assert.Equal(t, model.ExecutorHostItemInterrupted, item.Status)
		assert.Equal(t, model.ExecutorHostUnexpected, item.ReasonCode)
		assert.NotNil(t, e.provision(), "不能證明主機沒有被寫入，不撤回")
		assert.Equal(t, model.StatusUnknown, e.pair(item).row.Status)
	})
	t.Run("測試登入非預期錯誤", func(t *testing.T) {
		e := newItemEnv(t)
		e.check = func() (*ExecutorLoginCheckResult, error) { panic("x") }
		item := e.run(e.item(model.ExecutorHostActionProvision, nil))
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
		assert.Equal(t, model.ExecutorHostUnexpected, item.ReasonCode)
		assert.Equal(t, model.StatusSuccess, e.pair(item).row.Status, "主機動作本身已完成")
		assert.Equal(t, model.ExecutorHostStateDeployed, e.provision().State)
	})
}

// revocableScope 執行途中失去權限。
type revocableScope struct{ denied bool }

func (s *revocableScope) AuthorizeExecutorManage(context.Context, *gorm.DB, uint) error {
	if s.denied {
		return ErrAssetNotFound
	}
	return nil
}

func TestExecutorHostItemRevertsAfterRevocation(t *testing.T) {
	e := newItemEnv(t)
	scope := &revocableScope{}
	e.exec.scope = scope
	e.host = func(hostRequest) hostRunResult {
		scope.denied = true
		return hostRunResult{Reason: model.ExecutorHostConnectionFailed}
	}
	item := e.run(e.item(model.ExecutorHostActionProvision, nil))
	assert.Equal(t, model.ExecutorHostStepResultReverted, stepsOf(t, item)[model.ExecutorHostStepRegister].Result)
	assert.Nil(t, e.mount())
	e.pair(item)

	next := e.run(e.item(model.ExecutorHostActionProvision, nil))
	assert.Equal(t, model.ExecutorHostRegisterFailed, next.ReasonCode)
	assert.Len(t, e.requests, 1)
}

func TestExecutorHostItemLoginAccountState(t *testing.T) {
	rotating := func(e *itemEnv, accountID uint) {
		require.NoError(e.t, e.db.Create(&model.ChangeSecretCandidate{AccountID: accountID, AssetID: e.asset.ID, SecretType: model.ChangeSecretTypePassword}).Error)
	}
	for _, tc := range []struct {
		name, reason string
		arrange      func(*itemEnv) func()
	}{
		{"登入帳號正在改密", model.ExecutorHostLoginAccountRotating, func(e *itemEnv) func() { rotating(e, e.login.ID); return nil }},
		{"登入帳號的互斥被占用", model.ExecutorHostAccountBusy, func(e *itemEnv) func() { return lockRotationAccount(e.login.ID) }},
		{"登入帳號已不在", model.ExecutorHostLoginSecretUnavailable, func(e *itemEnv) func() {
			require.NoError(e.t, e.db.Delete(&model.AssetAccount{}, e.login.ID).Error)
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newItemEnv(t)
			if undo := tc.arrange(e); undo != nil {
				defer undo()
			}
			item := e.run(e.item(model.ExecutorHostActionProvision, nil))
			assert.Equal(t, tc.reason, item.ReasonCode)
			assert.Equal(t, model.ExecutorHostStepConnect, item.FailedStep)
			assert.Empty(t, e.requests, "不撥號")
			assert.Nil(t, e.mount(), "沒有撥號就撤回登錄")
			e.pair(item)
		})
	}
	t.Run("執行期間持有兩個帳號的互斥，結束後釋放", func(t *testing.T) {
		e := newItemEnv(t)
		held := func(id uint) bool {
			unlock, ok := tryLockRotationAccount(id)
			if ok {
				unlock()
			}
			return !ok
		}
		var exec uint
		e.host = func(hostRequest) hostRunResult {
			exec = e.mount().ID
			assert.True(t, held(e.login.ID) && held(exec))
			return hostOK(model.ExecutorHostOriginCreated, 1005)
		}
		check := e.check
		e.check = func() (*ExecutorLoginCheckResult, error) {
			assert.False(t, held(exec), "測試登入自己要取專用帳號的互斥")
			return check()
		}
		e.run(e.item(model.ExecutorHostActionProvision, nil))
		assert.Equal(t, 1, e.checks)
		assert.False(t, held(e.login.ID) || held(exec))
	})
}

func TestExecutorHostItemAfterHostSteps(t *testing.T) {
	failedCheck := func() (*ExecutorLoginCheckResult, error) {
		return &ExecutorLoginCheckResult{Code: model.ExecCheckLoginFailed, CheckedAt: time.Now(), CorrelationID: "check-2", Secret: model.ExecutorHostSecretPassword}, nil
	}
	for _, action := range []string{model.ExecutorHostActionProvision, model.ExecutorHostActionVerify} {
		t.Run(action, func(t *testing.T) {
			e := newItemEnv(t)
			if action == model.ExecutorHostActionVerify {
				e.preset(nil)
			}
			ok := e.check
			reset := func() {
				if action == model.ExecutorHostActionProvision && e.mount() != nil {
					require.NoError(t, e.exec.Clear(adminCtx(), e.asset.ID, nil))
				}
			}
			e.check = failedCheck
			item := e.run(e.item(action, nil))
			assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
			assert.Equal(t, model.ExecutorHostStepLoginCheck, item.FailedStep)
			assert.Equal(t, model.ExecutorHostLoginCheckFailed, item.ReasonCode)
			got := stepsOf(t, item)[model.ExecutorHostStepLoginCheck]
			assert.Equal(t, model.ExecCheckLoginFailed, got.LoginCheck.Code)
			assert.Equal(t, "check-2", got.LoginCheck.CorrelationID)
			assert.Equal(t, model.ExecutorHostSecretPassword, got.Secret)
			assert.Zero(t, e.scans)
			assert.NotNil(t, e.mount(), "主機上已完成的不回復")

			reset()
			e.check = func() (*ExecutorLoginCheckResult, error) { return nil, ErrExecutorCheckRateLimited }
			assert.Equal(t, model.ExecutorHostAccountBusy, e.run(e.item(action, nil)).ReasonCode)

			reset()
			e.check, e.inventory = ok, func() (*model.HostAccountScan, error) { return nil, ErrInventoryScanRunning }
			item = e.run(e.item(action, nil))
			assert.Equal(t, model.ExecutorHostItemFailed, item.Status)
			assert.Equal(t, model.ExecutorHostStepInventory, item.FailedStep)
			assert.Equal(t, model.ExecutorHostInventoryNotAccepted, item.ReasonCode)
			assert.Equal(t, model.ExecutorHostStepResultOK, stepsOf(t, item)[model.ExecutorHostStepLoginCheck].Result)

			reset()
			scans := e.scans
			item = e.run(e.item(action, func(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) { j.RunInventory = new(bool) }))
			assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status)
			assert.Equal(t, scans, e.scans, "取消盤點")
			if action == model.ExecutorHostActionVerify {
				assert.Empty(t, e.requests, "只做測試登入與盤點不執行主機腳本")
				assert.Empty(t, e.hostAudits(model.AccountOpExecutorHostStart))
			}
		})
	}
	t.Run("主機步驟之後期限已到", func(t *testing.T) {
		e := newItemEnv(t)
		ctx, cancel := context.WithCancel(t.Context())
		e.host = func(hostRequest) hostRunResult { cancel(); return hostOK(model.ExecutorHostOriginCreated, 1005) }
		id := e.item(model.ExecutorHostActionProvision, nil)
		require.NoError(t, e.svc.Run(ctx, id))
		item := e.reload(id)
		assert.Equal(t, model.ExecutorHostItemFailed, item.Status, "主機上的結果已知，不是中斷")
		assert.Equal(t, model.ExecutorHostTimeout, item.ReasonCode)
		assert.Equal(t, model.ExecutorHostStepLoginCheck, item.FailedStep)
		assert.Equal(t, model.ExecutorHostStateDeployed, e.provision().State)
		assert.Equal(t, model.StatusSuccess, e.pair(item).row.Status)
	})
}

// 帶入先前已完成的步驟時不重做。
func TestExecutorHostItemResumesFromSteps(t *testing.T) {
	e := newItemEnv(t)
	e.preset(&model.ExecutorHostProvision{Origin: model.ExecutorHostOriginCreated, State: model.ExecutorHostStateDeployed})
	with := func(steps ...string) func(*model.ExecutorHostJob, *model.ExecutorHostJobItem) {
		var list []model.ExecutorHostStepResult
		for _, s := range steps {
			list = append(list, model.ExecutorHostStepResult{Step: s, Result: model.ExecutorHostStepResultOK, At: time.Now()})
		}
		raw, err := json.Marshal(list)
		require.NoError(t, err)
		return func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) { i.StepResults = string(raw) }
	}
	hosted := []string{model.ExecutorHostStepRegister, model.ExecutorHostStepConnect, model.ExecutorHostStepHost, model.ExecutorHostStepRecord}
	item := e.run(e.item(model.ExecutorHostActionProvision, with(hosted...)))
	assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status)
	assert.Equal(t, []int{0, 1, 1}, []int{len(e.requests), e.checks, e.scans})

	e.run(e.item(model.ExecutorHostActionProvision, with(append(hosted, model.ExecutorHostStepLoginCheck)...)))
	assert.Equal(t, []int{0, 1, 2}, []int{len(e.requests), e.checks, e.scans}, "停在盤點的只重新發起盤點")

	// 佈署紀錄是已佈署，但這一次的主機步驟沒有完成過：要重做
	e.run(e.item(model.ExecutorHostActionRedeploy, with(model.ExecutorHostStepConnect)))
	assert.Len(t, e.requests, 1)

	// 移除的主機步驟只在這台之後沒有再動過主機時沿用；上面剛重新佈署過，要重做
	item = e.run(e.item(model.ExecutorHostActionRemove, with(model.ExecutorHostStepConnect, model.ExecutorHostStepHost)))
	assert.Equal(t, model.ExecutorHostItemSucceeded, item.Status)
	assert.Len(t, e.requests, 2)
	assert.Nil(t, e.mount())
}

func TestExecutorHostItemPreconditions(t *testing.T) {
	e := newItemEnv(t)
	for _, action := range []string{model.ExecutorHostActionRedeploy, model.ExecutorHostActionRemove, model.ExecutorHostActionVerify} {
		item := e.run(e.item(action, nil))
		assert.Equal(t, model.ExecutorHostItemSkipped, item.Status)
		assert.Equal(t, model.ExecutorHostSkipNoExecutor, item.ReasonCode)
	}
	id := e.preset(nil)
	assert.Equal(t, model.ExecutorHostSkipNoProvisionRecord, e.run(e.item(model.ExecutorHostActionRemove, nil)).ReasonCode)
	assert.Equal(t, model.ExecutorHostSkipExecutorExists, e.run(e.item(model.ExecutorHostActionProvision, nil)).ReasonCode)
	_, err := e.exec.Set(adminCtx(), e.asset.ID, &SetExecutorRequest{Source: ExecutorSourceInline, Username: "cx-exec", Password: "exec-pw", ExpectedAccountID: uptr(id)})
	require.NoError(t, err)
	assert.Equal(t, model.ExecutorHostSkipNotKeyExecutor, e.run(e.item(model.ExecutorHostActionRedeploy, nil)).ReasonCode)

	require.NoError(t, e.db.Model(&model.Asset{}).Where("id = ?", e.asset.ID).Update("protocol", model.ProtocolRDP).Error)
	assert.Equal(t, model.ExecutorHostSkipPlatformUnsupported, e.run(e.item(model.ExecutorHostActionProvision, nil)).ReasonCode)

	done := e.item(model.ExecutorHostActionVerify, func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) { i.Status = model.ExecutorHostItemQueued })
	assert.ErrorIs(t, e.svc.Run(t.Context(), done), ErrExecutorHostItemNotRunning)
	noAuth := e.run(e.item(model.ExecutorHostActionProvision, func(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) { j.AuthorizationID = nil }))
	assert.Equal(t, model.ExecutorHostItemCancelled, noAuth.Status)
	assert.Empty(t, e.requests)
	assert.Zero(t, e.checks)
}
