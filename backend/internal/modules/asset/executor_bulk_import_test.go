package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func eboEnv(t *testing.T) *jobEnv {
	e := newJobEnv(t, setupJobPG(t))
	e.assets.SetTopologyPermissionPort(&pgTopologyPort{})
	e.assets.SetImportExecutor(e.exec)
	return e
}
func eboID(v uint) *int64 { n := int64(v); return &n }

func TestImportExecutorErrorsPG(t *testing.T) {
	e := eboEnv(t)
	ctx := WithSystemCaller(adminCtx())
	c := e.sharedKey("key", "svc")
	other := e.sharedKey("other", "svc")
	for _, tc := range []struct {
		name, col string
		value     any
		code      string
	}{
		{"dedicated", "scope", model.CredentialScopeDedicated, "NOTFOUND_CREDENTIAL"},
		{"family", "protocol_family", model.ProtocolFamilyWindows, "RULE_CREDENTIAL_PROTOCOL_MISMATCH"},
		{"type", "secret_type", "unsupported", "RULE_EXECUTOR_SECRET_TYPE_UNSUPPORTED"},
		{"active", "active_rotation_id", 123, "RULE_CREDENTIAL_ROTATION_ACTIVE"},
		{"pending", "pending_version_id", 123, "RULE_CREDENTIAL_OUT_OF_SYNC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := e.sharedKey("bad-"+tc.name, "other")
			require.NoError(t, e.db.Model(&model.Credential{}).Where("id=?", id).Update(tc.col, tc.value).Error)
			p, err := e.assets.PreviewImport(ctx, eboBatch(t, id, 1))
			require.NoError(t, err)
			require.Len(t, p.Rows[0].Errors, 1)
			require.Equal(t, tc.code, string(p.Rows[0].Errors[0].Code))
			require.Equal(t, importFieldExecutor, p.Rows[0].Errors[0].Field)
			require.Nil(t, p.Rows[0].Resolved.Executor)
			require.Empty(t, p.ExecutorTotals)
		})
	}
	for _, tc := range []struct {
		protocol  string
		id, login uint
		code      string
	}{
		{"rdp", 99999, 0, "VALIDATION_ASSET_IMPORT_FIELD_NOT_APPLICABLE"},
		{"ssh", 99999, 0, "NOTFOUND_CREDENTIAL"}, {"ssh", 0, 0, "VALIDATION_ASSET_IMPORT_FIELD_FORMAT"},
		{"ssh", c, c, "CONFLICT_ACCOUNT_USERNAME"}, {"ssh", c, other, "CONFLICT_ACCOUNT_USERNAME"},
	} {
		b := eboBatch(t, tc.id, 1)
		b.Rows[0].Protocol = tc.protocol
		if tc.login != 0 {
			b.Rows[0].CredentialID = eboID(tc.login)
		}
		p, err := e.assets.PreviewImport(ctx, b)
		require.NoError(t, err)
		require.Len(t, p.Rows[0].Errors, 1)
		fe := p.Rows[0].Errors[0]
		require.Equal(t, tc.code, string(fe.Code))
		require.Equal(t, importFieldExecutor, fe.Field)
		if tc.login != 0 {
			require.Equal(t, "svc", fe.Params["account"])
		}
	}
	for i := range 2 {
		b := eboBatch(t, c, 2)
		b.Rows[i].ExecutorCredentialID = nil
		b.Rows[i].CredentialID = eboID(c)
		p, err := e.assets.PreviewImport(ctx, b)
		require.NoError(t, err)
		require.False(t, p.OK)
		require.Empty(t, p.Rows[i].Errors)
		require.Len(t, p.Rows[1-i].Errors, 1)
		require.Equal(t, "RULE_CREDENTIAL_PURPOSE_MISMATCH", string(p.Rows[1-i].Errors[0].Code))
	}
	b, err := ParseImportCSV([]byte("name,protocol,host,executor_credential_id\na,ssh,a,bad\n"))
	require.NoError(t, err)
	p, err := e.assets.PreviewImport(ctx, b)
	require.NoError(t, err)
	require.Len(t, p.Rows[0].Errors, 1)
	require.Equal(t, "bad", p.Rows[0].Raw[importFieldExecutor])
	login := eboBatch(t, c, 1)
	login.Rows[0].CredentialID = eboID(c)
	login.Rows[0].ExecutorCredentialID = nil
	login.ConfirmedExecutorTotals = nil
	_, err = e.assets.ImportAssets(ctx, login, 1, "admin")
	require.NoError(t, err)
	name := "key"
	list, err := e.creds.List(adminCtx(), CredentialFilter{ExactName: &name})
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Nil(t, list[0].ExecutorDeployment)
	used := eboBatch(t, c, 1)
	used.Rows[0].Name = "another"
	p, err = e.assets.PreviewImport(ctx, used)
	require.NoError(t, err)
	require.Len(t, p.Rows[0].Errors, 1)
	require.Equal(t, "RULE_CREDENTIAL_PURPOSE_MISMATCH", string(p.Rows[0].Errors[0].Code))
}

func TestImportExecutorAlertsPG(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		login, generated, human, mixed bool
		medium, high                   int
	}{
		{"both", true, true, false, false, 2, 0}, {"separate", true, false, false, false, 1, 1}, {"own", false, false, false, false, 0, 1}, {"human", true, false, true, false, 0, 0}, {"mixed", false, false, false, true, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := eboEnv(t)
			s := newFakeAlertSink()
			e.assets.WithSystemAlertSink(s)
			e.accounts.WithSystemAlertSink(s)
			c := e.sharedKey("self", "svc")
			login := e.sharedKey("seed", "login")
			if tc.generated {
				require.NoError(t, e.db.Model(&model.CredentialSecretVersion{}).Where("credential_id IN ?", []uint{c, login}).Update("created_reason", model.CredentialVersionReasonGenerated).Error)
			}
			b := eboBatch(t, c, 2)
			if tc.login {
				for i := range b.Rows {
					b.Rows[i].CredentialID = eboID(login)
				}
			}
			if tc.mixed {
				pw, err := e.creds.Create(adminCtx(), &CreateCredentialRequest{Name: "pw", Username: "pwd", Password: "fixture", ProtocolFamily: model.ProtocolFamilySSH})
				require.NoError(t, err)
				b.Rows[1].ExecutorCredentialID = eboID(pw.ID)
				b.ConfirmedExecutorTotals = map[uint]int{pw.ID: 1, c: 1}
			}
			ctx := tokenJobCtx()
			if tc.human {
				ctx = humanJobCtx()
			}
			_, err := e.assets.ImportAssets(WithSystemCaller(ctx), b, 1, "admin")
			require.NoError(t, err)
			got := s.snapshot()
			for _, ev := range got {
				require.Equal(t, port.SystemAlertTargetUser, ev.Target.Kind)
				require.Equal(t, "1", ev.Target.ID)
				require.Equal(t, "2", ev.Params["asset_count"])
				require.NotEmpty(t, ev.CorrelationID)
				for _, k := range []string{"secret_type", "asset_name", "credential_name", "password", "private_key"} {
					require.NotContains(t, ev.Params, k)
				}
				switch ev.Type {
				case port.SystemAlertAPITokenCredentialAttached:
					require.Positive(t, tc.medium)
					require.Equal(t, fmt.Sprint(tc.medium), ev.Params["credential_count"])
					tc.medium = 0
				case port.SystemAlertAPITokenExecutorOwnSecret:
					require.Positive(t, tc.high)
					require.Equal(t, fmt.Sprint(tc.high), ev.Params["credential_count"])
					require.Equal(t, "import", ev.Params["scenario"])
					require.Equal(t, "shared_credential", ev.Params["source"])
					tc.high = 0
				default:
					t.Fatal("unexpected alert")
				}
			}
			require.Zero(t, tc.medium+tc.high)
		})
	}
}

func TestImportExecutorOrderPG(t *testing.T) {
	e := eboEnv(t)
	a, b := e.sharedKey("a", "a"), e.sharedKey("b", "b")
	batch, err := ParseImportCSV([]byte(fmt.Sprintf("name,protocol,host,executor_credential_id\nfirst,ssh,h,%d\n\n,,,\nmiddle,ssh,h,\nlast,ssh,h,%d\n", a, b)))
	require.NoError(t, err)
	ctx := WithSystemCaller(adminCtx())
	p, err := e.assets.PreviewImport(ctx, batch)
	require.NoError(t, err)
	require.Equal(t, map[uint]int{a: 1, b: 1}, p.ExecutorTotals)
	require.Equal(t, 6, *p.Rows[2].Line)
	for _, bad := range []map[uint]int{nil, {a: 1}, {a: 2, b: 1}, {a: 1, b: 1, 999: 1}} {
		batch.ConfirmedExecutorTotals = bad
		_, err = e.assets.ImportAssets(ctx, batch, 1, "admin")
		var changed *ImportStateChangedError
		require.ErrorAs(t, err, &changed)
		require.Equal(t, p.ExecutorTotals, changed.ExecutorTotals)
	}
	batch.ConfirmedExecutorTotals = p.ExecutorTotals
	r, err := e.assets.ImportAssets(ctx, batch, 1, "admin")
	require.NoError(t, err)
	require.Len(t, r.Executors, 3)
	require.Equal(t, a, r.Executors[0].CredentialID)
	require.Nil(t, r.Executors[1])
	require.Equal(t, b, r.Executors[2].CredentialID)
	require.Equal(t, 3, r.CredentialPending)
	for i, id := range r.AssetIDs {
		var row model.Asset
		require.NoError(t, e.db.First(&row, id).Error)
		require.Equal(t, batch.Rows[i].Name, row.Name)
	}
}

func TestExecutorSetOuterRollbackPG(t *testing.T) {
	e := eboEnv(t)
	id := e.hosts("outer", 1)[0]
	c := e.sharedKey("outer", "svc")
	stop := errors.New("rollback")
	count := func(db *gorm.DB) int64 {
		var n int64
		require.NoError(t, db.Model(&model.AuditLog{}).Count(&n).Error)
		return n
	}
	before := count(e.db)
	err := e.db.Transaction(func(tx *gorm.DB) error {
		_, err := e.exec.setTx(adminCtx(), tx, id, &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: c, ExpectedAccountID: uptr(0), AcknowledgedHostCount: iptr(1)}, preparedSecret{}, nil, credentialAttachRequest{})
		if err != nil {
			return err
		}
		require.Equal(t, before+1, count(tx))
		return stop
	})
	require.ErrorIs(t, err, stop)
	require.Equal(t, before, count(e.db))
	a, err := findExecutor(e.db, id)
	require.NoError(t, err)
	require.Nil(t, a)
}

func TestImportExecutorRollbackPG(t *testing.T) {
	e := eboEnv(t)
	c := e.sharedKey("roll", "svc")
	b := eboBatch(t, c, 4)
	count := func() []int64 {
		var out []int64
		for _, m := range []any{&model.Asset{}, &model.AssetAccount{}, &model.AuditLog{}} {
			var n int64
			require.NoError(t, e.db.Model(m).Count(&n).Error)
			out = append(out, n)
		}
		return out
	}
	before := count()
	require.NoError(t, e.db.Exec("ALTER TABLE assets ADD CONSTRAINT fail_third CHECK (name <> 'imp-2')").Error)
	_, err := e.assets.ImportAssets(WithSystemCaller(adminCtx()), b, 1, "admin")
	require.ErrorContains(t, err, "fail_third")
	require.Equal(t, before, count())
}

func TestImportExecutor500PG(t *testing.T) {
	e := eboEnv(t)
	c := e.sharedKey("load", "svc")
	b := eboBatch(t, c, 500)
	ctx, cancel := context.WithTimeout(WithSystemCaller(adminCtx()), 10*time.Second)
	defer cancel()
	start := time.Now()
	r, err := e.assets.ImportAssets(ctx, b, 1, "admin")
	elapsed := time.Since(start)
	t.Logf("500 rows took %v, deadline 10s", elapsed)
	require.NoError(t, err)
	require.Less(t, elapsed, 10*time.Second)
	require.Len(t, r.Executors, 500)
	for _, x := range r.Executors {
		require.Equal(t, c, x.CredentialID)
	}
}

func TestImportExecutorAuditPG(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{{"human", humanJobCtx()}, {"token", tokenJobCtx()}} {
		t.Run(tc.name, func(t *testing.T) {
			e := eboEnv(t)
			sink := newFakeAlertSink()
			e.assets.WithSystemAlertSink(sink)
			e.accounts.WithSystemAlertSink(sink)
			a, b := e.sharedKey("a", "first"), e.sharedKey("b", "last")
			batch := eboBatch(t, a, 3)
			batch.Rows[1].ExecutorCredentialID = nil
			batch.Rows[2].ExecutorCredentialID = eboID(b)
			batch.ConfirmedExecutorTotals = map[uint]int{a: 1, b: 1}
			result, err := e.assets.ImportAssets(WithSystemCaller(tc.ctx), batch, 1, "admin")
			require.NoError(t, err)
			e.executor(result.AssetIDs[1], nil)
			var logs []model.AuditLog
			require.NoError(t, e.db.Where("details LIKE ?", "%executor_set%").Order("id").Find(&logs).Error)
			require.Len(t, logs, 3)
			var batchID string
			for i, row := range logs {
				var d map[string]any
				require.NoError(t, json.Unmarshal([]byte(row.Details), &d))
				require.Equal(t, "executor_set", d["operation"])
				require.NotNil(t, row.AssetID)
				if i == 2 {
					require.Equal(t, result.AssetIDs[1], *row.AssetID)
					for _, field := range []string{"executor_source", "import_id", "import_count"} {
						require.NotContains(t, d, field)
					}
					continue
				}
				require.Equal(t, result.AssetIDs[i*2], *row.AssetID)
				require.Equal(t, "shared", d["source"])
				require.Equal(t, "import", d["executor_source"])
				require.Equal(t, 2.0, d["import_count"])
				require.Equal(t, 1.0, d["host_count"])
				require.NotEmpty(t, d["correlation_id"])
				require.Equal(t, d["correlation_id"], d["import_id"])
				if i == 0 {
					batchID = d["import_id"].(string)
				}
				require.Equal(t, batchID, d["import_id"])
			}
			if tc.name == "token" {
				alerts := sink.snapshot()
				require.NotEmpty(t, alerts)
				for _, a := range alerts {
					require.Equal(t, batchID, a.CorrelationID)
				}
			}
		})
	}
}

func TestImportExecutorPurposePG(t *testing.T) {
	e := eboEnv(t)
	id := e.hosts("mounted", 1)[0]
	c := e.sharedKey("existing", "svc")
	_, err := e.exec.Set(adminCtx(), id, &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: c, ExpectedAccountID: uptr(0), AcknowledgedHostCount: iptr(1)})
	require.NoError(t, err)
	for i := range 2 {
		b := eboBatch(t, c, 2)
		b.Rows[i].ExecutorCredentialID = nil
		b.Rows[i].CredentialID = eboID(c)
		pre, err := e.assets.PreviewImport(WithSystemCaller(adminCtx()), b)
		require.NoError(t, err)
		require.False(t, pre.OK)
		require.Len(t, pre.Rows[i].Errors, 1)
		require.Equal(t, importFieldCredentialID, pre.Rows[i].Errors[0].Field)
		require.Equal(t, "RULE_CREDENTIAL_PURPOSE_MISMATCH", string(pre.Rows[i].Errors[0].Code))
		require.Empty(t, pre.Rows[1-i].Errors)
		require.NotNil(t, pre.Rows[1-i].Resolved.Executor)
	}
}

func TestExecutorTotalOccupiedPG(t *testing.T) {
	e := eboEnv(t)
	ids := e.hosts("queued", 2)
	c := e.sharedKey("queued", "svc")
	e.submit(eboProvision(c, 1, ids[0]))
	e.executor(ids[0], nil)
	_, err := e.exec.Set(adminCtx(), ids[1], &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: c, ExpectedAccountID: uptr(0)})
	var mismatch *ExecutorSharedHostCountError
	require.ErrorAs(t, err, &mismatch)
	require.Equal(t, 1, mismatch.Count)
	pre, err := e.assets.PreviewImport(WithSystemCaller(adminCtx()), eboBatch(t, c, 1))
	require.NoError(t, err)
	require.Equal(t, 1, pre.ExecutorTotals[c])
}

func TestImportExecutorCSVMalformedLine(t *testing.T) {
	for _, data := range []string{"srv,ssh,h,ok\n\n", "srv,ssh,h,\"a\nb\"\r\n\r\n"} {
		_, err := ParseImportCSV([]byte("name,protocol,host,description\n" + data + "bad,ssh,h,\"unclosed\nmore"))
		var malformed *ImportFileError
		require.ErrorAs(t, err, &malformed)
		require.Equal(t, 4, malformed.Params["line"])
	}
}

func TestImportExecutorCSVCapability(t *testing.T) {
	batch, err := ParseImportCSV([]byte("name,protocol,host,executor_credential_id\nsrv,ssh,h,bad\n"))
	require.NoError(t, err)
	ctx := WithFieldCapability(adminCtx(), func(field string) FieldCapGrant {
		if field == importFieldCredentialID {
			return FieldCapDenied
		}
		return FieldCapViaPerm
	})
	require.ErrorIs(t, requireImportFields(ctx, batch), ErrFieldCapabilityDenied)
}
