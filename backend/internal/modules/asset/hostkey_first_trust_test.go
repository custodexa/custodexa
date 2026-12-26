package asset

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/modules/policy"
)

const firstTrustHost, firstTrustAddr = "10.60.0.1", "10.60.0.1:22"

var firstTrustSetAt = time.Date(2026, 12, 20, 3, 4, 5, 0, time.UTC)

type firstTrustEnv struct {
	t      *testing.T
	db     *gorm.DB
	svc    *HostKeyService
	alerts *recordingAlertSink
}

func newFirstTrustEnv(t *testing.T) *firstTrustEnv {
	db := setupHostKeyDB(t)
	svc, alerts := newHostKeyTestService(db)
	return &firstTrustEnv{t: t, db: db, svc: svc, alerts: alerts}
}

// asset 建一台資產；setter 不為 0 時位址由那把 token 設定。
func (e *firstTrustEnv) asset(host string, setter uint) *model.Asset {
	e.t.Helper()
	a := &model.Asset{Name: fmt.Sprintf("asset-%s-%d", host, time.Now().UnixNano()), Protocol: model.ProtocolSSH, Host: host, Port: 22}
	if setter != 0 {
		name, at := fmt.Sprintf("setter-%d", setter), firstTrustSetAt
		a.AddressTokenID, a.AddressTokenName, a.AddressTokenAt = &setter, &name, &at
	}
	require.NoError(e.t, e.db.Create(a).Error)
	return a
}

func (e *firstTrustEnv) dial(a *model.Asset, token uint, item uint) HostKeyDialContext {
	dc := HostKeyDialContext{AssetID: a.ID, Path: HostKeyPathExecutorLoginCheck, UserID: hostKeyTestUserID, Username: hostKeyTestUsername,
		AccountID: 3, ClientIP: "203.0.113.9", ConnectionRef: "executor-check:x", AddressSetter: HostKeyAddressSetterOf(a), HostItemID: item}
	if token != 0 {
		dc.APIToken = model.APITokenRef{ID: token, Name: fmt.Sprintf("caller-%d", token)}
	}
	return dc
}

func (e *firstTrustEnv) connect(dc HostKeyDialContext, addr string, key ssh.PublicKey) error {
	cb, _ := e.svc.CallbackFor(dc)
	return cb(addr, nil, key)
}

type trustAudit struct {
	model.AuditLog
	d hostKeyTrustDetails
}

func trustAudits(t *testing.T, db *gorm.DB, action model.AuditAction) []trustAudit {
	t.Helper()
	var rows []model.AuditLog
	require.NoError(t, db.Where("action = ?", string(action)).Order("id").Find(&rows).Error)
	out := make([]trustAudit, len(rows))
	for i := range rows {
		out[i].AuditLog = rows[i]
		require.NoError(t, json.Unmarshal([]byte(rows[i].Details), &out[i].d))
	}
	return out
}

func (e *firstTrustEnv) keys() int64 {
	e.t.Helper()
	var n int64
	require.NoError(e.t, e.db.Model(&model.AssetHostKey{}).Count(&n).Error)
	return n
}

// TestHostKeyFirstTrustTrace 四種判定乘以四種觸發條件：首次記下留稽核與告警、沿用只留稽核、相符與不符都不走這條；
// 撥號不帶 token 且位址不是由 token 設定時一筆都不多。
func TestHostKeyFirstTrustTrace(t *testing.T) {
	const caller, setter = uint(11), uint(22)
	for _, trigger := range []struct {
		name           string
		caller, setter uint
	}{{"撥號由 token", caller, 0}, {"位址由 token 設定", 0, setter}, {"兩把不同的 token", caller, setter}, {"都不是", 0, 0}} {
		traced := trigger.caller != 0 || trigger.setter != 0
		for _, outcome := range []string{"first", "reset", "adopted", "matched", "mismatch"} {
			t.Run(trigger.name+"/"+outcome, func(t *testing.T) {
				e := newFirstTrustEnv(t)
				a, key := e.asset(firstTrustHost, trigger.setter), genHostKey(t)
				recorded := model.AssetHostKey{AssetID: a.ID, Algorithm: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), PublicKey: "x", Host: firstTrustHost, Port: 22, TrustGeneration: 1}
				switch outcome {
				case "reset":
					recorded.ResetPending, recorded.Fingerprint = true, "SHA256:old"
				case "adopted":
					recorded.AssetID = a.ID + 100
				case "mismatch":
					recorded.Fingerprint = "SHA256:other"
				}
				if outcome != "first" {
					require.NoError(t, e.db.Create(&recorded).Error)
				}
				err := e.connect(e.dial(a, trigger.caller, 0), firstTrustAddr, key)
				if outcome == "mismatch" {
					require.ErrorIs(t, err, ErrHostKeyChanged)
				} else {
					require.NoError(t, err)
				}

				first, reused := trustAudits(t, e.db, model.ActionHostKeyFirstTrust), trustAudits(t, e.db, model.ActionHostKeyReused)
				var alerts []port.SystemAlertEvent
				for _, ev := range e.alerts.events {
					if ev.Type == port.SystemAlertAPITokenHostKeyFirstTrust {
						alerts = append(alerts, ev)
					}
				}
				wantFirst, wantReused := 0, 0
				switch {
				case traced && (outcome == "first" || outcome == "reset"):
					wantFirst = 1
				case traced && outcome == "adopted":
					wantReused = 1
				}
				require.Len(t, first, wantFirst)
				require.Len(t, reused, wantReused)
				require.Len(t, alerts, wantFirst)
				if wantFirst+wantReused == 0 {
					return
				}
				row := append(first, reused...)[0]
				assert.EqualValues(t, hostKeyTestUserID, row.UserID, "操作者照這次連線的歸屬")
				assert.Equal(t, a.ID, *row.AssetID)
				assert.Equal(t, ssh.FingerprintSHA256(key), row.d.Fingerprint)
				assert.Equal(t, a.Name, row.d.AssetName, "首次記錄與沿用都帶當時的資產名稱")
				assert.Equal(t, firstTrustHost, row.d.Host)
				assert.Equal(t, 22, row.d.Port)
				assert.Equal(t, string(HostKeyPathExecutorLoginCheck), row.d.Path)
				if trigger.caller != 0 {
					require.NotNil(t, row.APITokenID)
					assert.Equal(t, caller, *row.APITokenID)
				} else {
					assert.Nil(t, row.APITokenID, "設定位址的 token 不填進稽核的 token 標示欄")
				}
				assert.Equal(t, trigger.setter, row.d.AddressTokenID)
				if trigger.setter != 0 {
					assert.Equal(t, "setter-22", row.d.AddressTokenName)
					assert.Equal(t, "owner-22", row.d.AddressTokenOwner)
					assert.Equal(t, firstTrustSetAt.Format(time.RFC3339), row.d.AddressSetAt)
				}
				if wantFirst == 0 {
					return
				}
				ev := alerts[0]
				assert.Equal(t, port.SystemAlertTarget{Kind: port.SystemAlertTargetAsset, ID: fmt.Sprint(a.ID)}, ev.Target)
				assert.Equal(t, row.d.CorrelationID, ev.CorrelationID)
				want := map[string]string{"path": string(HostKeyPathExecutorLoginCheck), "scenario": audit.HostKeyFirstTrustAddressSetter}
				if trigger.caller != 0 {
					want["scenario"], want["token_id"], want["token_name"] = audit.HostKeyFirstTrustTokenCall, "11", "caller-11"
				}
				if trigger.setter != 0 {
					want["address_token_id"], want["address_token_name"], want["address_token_owner"], want["address_set_at"] =
						"22", "setter-22", "owner-22", firstTrustSetAt.Format(time.RFC3339)
				}
				assert.Equal(t, want, ev.Params)
			})
		}
	}
}

// TestHostKeyFirstTrustSetterMoment 撥號時載入的設定者與寫入當下的設定者任一個成立就留痕：握手期間標記被清空仍有告警，
// 撥號時沒有而寫入時已由 token 改過的也有。
func TestHostKeyFirstTrustSetterMoment(t *testing.T) {
	clear := map[string]any{"address_token_id": nil, "address_token_name": nil, "address_token_at": nil}
	set := map[string]any{"address_token_id": 33, "address_token_name": "setter-33", "address_token_at": firstTrustSetAt}
	for _, tc := range []struct {
		name    string
		setter  uint
		changes map[string]any
		want    string
	}{{"撥號後被人清空", 22, clear, "22"}, {"撥號後由 token 改", 0, set, "33"}, {"撥號後換成另一把", 22, set, "22"}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newFirstTrustEnv(t)
			a := e.asset(firstTrustHost, tc.setter)
			e.svc.evalWriteBarrier = func() {
				require.NoError(t, e.db.Model(&model.Asset{}).Where("id = ?", a.ID).Updates(tc.changes).Error)
			}
			require.NoError(t, e.connect(e.dial(a, 0, 0), firstTrustAddr, genHostKey(t)))
			require.Len(t, e.alerts.events, 1)
			assert.Equal(t, tc.want, e.alerts.events[0].Params["address_token_id"])
			require.Len(t, trustAudits(t, e.db, model.ActionHostKeyFirstTrust), 1)
		})
	}
}

// TestHostKeyFirstTrustTraceFailure 稽核、告警、項目紀錄、所屬帳號任一個寫不進去或查不到：沒有信任紀錄、
// 工作的旗標不被占用，回呼在送出憑證之前回錯。
func TestHostKeyFirstTrustTraceFailure(t *testing.T) {
	boom := errors.New("boom")
	for name, breakIt := range map[string]func(e *firstTrustEnv){
		"稽核寫入失敗":  func(e *firstTrustEnv) { e.svc.SetAuditTxSink(failingTxSink{err: boom}) },
		"稽核未注入":   func(e *firstTrustEnv) { e.svc.SetAuditTxSink(nil) },
		"告警寫入失敗":  func(e *firstTrustEnv) { e.alerts.err = boom },
		"所屬帳號查不到": func(e *firstTrustEnv) { e.svc.SetAPITokenOwnerLookup(nil) },
		"項目寫入失敗": func(e *firstTrustEnv) {
			require.NoError(e.t, e.db.Exec(`CREATE TRIGGER no_first_trust BEFORE UPDATE OF first_trust_at ON executor_host_job_items BEGIN SELECT RAISE(ABORT, 'boom'); END`).Error)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newFirstTrustEnv(t)
			a := e.asset(firstTrustHost, 22)
			job, items := e.job(1, a)
			require.NoError(t, e.db.AutoMigrate(&model.AuditFailureEvent{}, &model.SecurityPolicy{}))
			audit.InitAuditFailure(e.db, policy.NewSecurityPolicyService(e.db))
			breakIt(e)
			require.ErrorIs(t, e.connect(e.dial(a, 11, items[0]), firstTrustAddr, genHostKey(t)), ErrHostKeyCheckFailed)
			var reported []model.AuditFailureEvent
			require.NoError(t, e.db.Find(&reported).Error)
			require.Len(t, reported, 1, "上報稽核失效")
			assert.Equal(t, model.MechanismAuditWrite, reported[0].Mechanism)
			assert.Equal(t, model.CauseHostKeyFirstTrustRecordFailed, reported[0].CauseCode)
			assert.Zero(t, e.keys(), "沒有信任紀錄")
			assert.Zero(t, countAudit(t, e.db, model.ActionHostKeyFirstTrust))
			assert.Empty(t, e.alerts.events)
			assert.Nil(t, e.reloadJob(job).FirstTrustAlerted, "旗標隨交易回滾")
			assert.Nil(t, e.item(items[0]).FirstTrustAt)
		})
	}
}

// job 建一個工作，first 是送出時就沒有紀錄的項目數，由前往後標記，其餘為送出時已有紀錄。
func (e *firstTrustEnv) job(first int, assets ...*model.Asset) (uint, []uint) {
	e.t.Helper()
	job := model.ExecutorHostJob{Action: model.ExecutorHostActionProvision, ItemCount: len(assets), InitiatedBy: hostKeyTestUserID,
		InitiatedByName: hostKeyTestUsername, Status: model.ExecutorHostJobRunning, FirstConnectionTotal: &first}
	require.NoError(e.t, e.db.Create(&job).Error)
	ids := make([]uint, len(assets))
	for i, a := range assets {
		isFirst := i < first
		item := model.ExecutorHostJobItem{JobID: job.ID, AssetID: a.ID, SourceAccountOrigin: model.ExecutorHostAccountOriginSpecified,
			Status: model.ExecutorHostItemRunning, StepResults: "[]", FirstConnection: &isFirst}
		require.NoError(e.t, e.db.Create(&item).Error)
		ids[i] = item.ID
	}
	return job.ID, ids
}

func (e *firstTrustEnv) reloadJob(id uint) (j model.ExecutorHostJob) {
	e.t.Helper()
	require.NoError(e.t, e.db.First(&j, id).Error)
	return j
}

func (e *firstTrustEnv) item(id uint) (i model.ExecutorHostJobItem) {
	e.t.Helper()
	require.NoError(e.t, e.db.First(&i, id).Error)
	return i
}

// TestHostKeyFirstTrustJobAlert 工作合成的告警：由誰送出、設定位址的有幾把、送出後才成為第一次連線各是哪一種；
// 指向工作、涵蓋很多台的那一則不帶任何一台的名稱；之後的只留稽核。
func TestHostKeyFirstTrustJobAlert(t *testing.T) {
	type want struct {
		scenario string
		params   map[string]string
	}
	for _, tc := range []struct {
		name    string
		token   uint
		setters []uint // 各台的位址設定者，0 為人
		first   int    // 前幾台送出時就沒有紀錄
		want    []want
	}{
		{"由 token 送出", 11, []uint{0, 0}, 2, []want{{audit.HostKeyFirstTrustTokenJob, map[string]string{"asset_count": "2"}}}},
		{"由 token 送出，位址由另一把設定", 11, []uint{22, 0}, 2, []want{{audit.HostKeyFirstTrustTokenJob, map[string]string{"asset_count": "2",
			"address_asset_count": "1", "address_token_count": "1", "address_token_id": "22", "address_token_name": "setter-22", "address_token_owner": "owner-22"}}}},
		{"由人送出，一把", 0, []uint{22, 22, 0}, 3, []want{{audit.HostKeyFirstTrustUserJob, map[string]string{"asset_count": "3",
			"address_asset_count": "2", "address_token_count": "1", "address_token_id": "22", "address_token_name": "setter-22", "address_token_owner": "owner-22"}}}},
		{"由人送出，兩把", 0, []uint{22, 33, 22, 33, 22}, 5, []want{{audit.HostKeyFirstTrustUserJobMany, map[string]string{"asset_count": "5",
			"address_asset_count": "5", "address_token_count": "2"}}}},
		{"由人送出，先遇到位址由人設定的", 0, []uint{0, 22}, 2, []want{{audit.HostKeyFirstTrustUserJob, map[string]string{"asset_count": "2",
			"address_asset_count": "1", "address_token_count": "1", "address_token_id": "22", "address_token_name": "setter-22", "address_token_owner": "owner-22"}}}},
		{"由人送出，位址都由人設定", 0, []uint{0, 0}, 2, nil},
		{"全部都是送出後才變", 11, []uint{0, 0}, 0, []want{{audit.HostKeyFirstTrustTokenJobLate, nil}}},
		{"兩種都有", 0, []uint{22, 22, 33}, 1, []want{{audit.HostKeyFirstTrustUserJob, map[string]string{"asset_count": "1",
			"address_asset_count": "1", "address_token_count": "1", "address_token_id": "22", "address_token_name": "setter-22", "address_token_owner": "owner-22"}},
			{audit.HostKeyFirstTrustUserJobLate, map[string]string{"address_token_id": "22", "address_token_name": "setter-22", "address_token_owner": "owner-22",
				"address_set_at": firstTrustSetAt.Format(time.RFC3339)}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newFirstTrustEnv(t)
			assets, traced := make([]*model.Asset, len(tc.setters)), 0
			for i, s := range tc.setters {
				assets[i] = e.asset(fmt.Sprintf("10.61.0.%d", i+1), s)
				if tc.token != 0 || s != 0 {
					traced++
				}
			}
			job, items := e.job(tc.first, assets...)
			// 送出與告警隔了一段時間：參數帶的是送出時間
			submitted := time.Date(2026, 3, 4, 5, 6, 7, 0, time.FixedZone("", 8*3600))
			require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id = ?", job).Update("created_at", submitted).Error)
			for i, a := range assets {
				require.NoError(t, e.connect(e.dial(a, tc.token, items[i]), a.Host+":22", genHostKey(t)))
				got := e.item(items[i])
				require.NotNil(t, got.FirstTrustAt, "不論由誰觸發都記在項目上")
				assert.Equal(t, a.Host, *got.FirstTrustHost)
				assert.Equal(t, HostKeyAddressSetterOf(a) == nil, got.FirstTrustAddressTokenID == nil)
			}
			assert.Len(t, trustAudits(t, e.db, model.ActionHostKeyFirstTrust), traced, "每一台各有一筆稽核")
			require.Len(t, e.alerts.events, len(tc.want))
			for i, w := range tc.want {
				ev := e.alerts.events[i]
				assert.Equal(t, port.SystemAlertTarget{Kind: port.SystemAlertTargetExecutorHostJob, ID: fmt.Sprint(job)}, ev.Target)
				assert.Nil(t, ev.AssetID, "帶資產識別會讓落地面補上那一台的名稱")
				late := w.scenario == audit.HostKeyFirstTrustTokenJobLate || w.scenario == audit.HostKeyFirstTrustUserJobLate
				want := map[string]string{"scenario": w.scenario, "job_id": fmt.Sprint(job), "action": model.ExecutorHostActionProvision,
					"item_count": fmt.Sprint(len(assets)), "after_submit": fmt.Sprint(late), "job_submitted_at": "2026-03-03T21:06:07Z"}
				if tc.token != 0 {
					want["token_id"], want["token_name"] = "11", "caller-11"
				}
				if late {
					want["asset_name"] = assets[tc.first].Name
				}
				for k, v := range w.params {
					want[k] = v
				}
				assert.Equal(t, want, ev.Params)
			}
		})
	}
}

// TestHostKeyFirstTrustItemKeepsFirst 項目只留第一次：之後判定為相符、重置後再次首次記錄，都不改原本的內容。
// 沒有首次記錄的項目記最近一次的判定；判定寫不進去時中止連線。
func TestHostKeyFirstTrustItemKeepsFirst(t *testing.T) {
	e := newFirstTrustEnv(t)
	a, b, key := e.asset(firstTrustHost, 0), e.asset(firstTrustHost, 0), genHostKey(t)
	_, items := e.job(2, a, b)
	require.NoError(t, e.connect(e.dial(a, 0, items[0]), firstTrustAddr, key))
	first := e.item(items[0])
	require.NoError(t, e.connect(e.dial(a, 0, items[0]), firstTrustAddr, key))
	_, err := e.svc.Reset(a.ID, hostKeyActorForTest())
	require.NoError(t, err)
	require.NoError(t, e.connect(e.dial(a, 0, items[0]), "10.60.0.9:22", genHostKey(t)))
	got := e.item(items[0])
	assert.Equal(t, *first.FirstTrustFingerprint, *got.FirstTrustFingerprint)
	assert.Equal(t, firstTrustHost, *got.FirstTrustHost)
	assert.Nil(t, got.HostKeyDecision)

	// 同位址的第二台：a 重置過，改由另一筆既有紀錄提供
	require.NoError(t, e.db.Create(&model.AssetHostKey{AssetID: 900, Algorithm: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), Host: firstTrustHost, Port: 22, TrustGeneration: 1}).Error)
	for _, step := range []struct {
		key  ssh.PublicKey
		want string
		err  error
	}{{key, model.ExecutorHostKeyDecisionAdopted, nil}, {key, model.ExecutorHostKeyDecisionMatched, nil}, {genHostKey(t), model.ExecutorHostKeyDecisionMismatch, ErrHostKeyChanged}} {
		require.ErrorIs(t, e.connect(e.dial(b, 0, items[1]), firstTrustAddr, step.key), step.err)
		require.NotNil(t, e.item(items[1]).HostKeyDecision)
		assert.Equal(t, step.want, *e.item(items[1]).HostKeyDecision)
	}
	// 先判定過、金鑰在工作途中被重置，之後的連線才首次記錄：摘要算首次記錄
	require.NoError(t, e.db.Model(&model.AssetHostKey{}).Where("asset_id = ?", b.ID).Update("reset_pending", true).Error)
	require.NoError(t, e.connect(e.dial(b, 0, items[1]), firstTrustAddr, key))
	row, sum := hostJobItem{ExecutorHostJobItem: e.item(items[1])}, ExecutorHostFirstTrustSummary{}
	sum.add(&row)
	require.NotNil(t, row.HostKeyDecision)
	assert.Equal(t, [7]int{1}, sixClasses(&sum))
	require.NoError(t, e.db.Model(&model.ExecutorHostJobItem{}).Where("id = ?", items[1]).Update("first_trust_at", nil).Error)

	require.NoError(t, e.db.Exec(`CREATE TRIGGER no_decision BEFORE UPDATE OF host_key_decision ON executor_host_job_items BEGIN SELECT RAISE(ABORT, 'boom'); END`).Error)
	require.ErrorIs(t, e.connect(e.dial(b, 0, items[1]), firstTrustAddr, key), ErrHostKeyCheckFailed)
	require.ErrorIs(t, e.connect(e.dial(b, 0, items[1]), firstTrustAddr, genHostKey(t)), ErrHostKeyCheckFailed)
}
