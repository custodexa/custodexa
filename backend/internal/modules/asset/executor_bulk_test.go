package asset

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/custodexa/backend/internal/model"
	"github.com/stretchr/testify/require"
)

func TestImportExecutorColumn(t *testing.T) {
	for _, col := range []string{"executor_credential_id", "*EXECUTOR_CREDENTIAL_ID"} {
		b, err := ParseImportCSV([]byte("name,protocol,host," + col + "\nserver,ssh,localhost, #41 \n"))
		require.NoError(t, err)
		raw, err := json.Marshal(b.Rows)
		require.NoError(t, err)
		require.Contains(t, string(raw), `"executor_credential_id":41`)
	}
	_, err := ParseImportCSV([]byte("name,protocol,host\nserver,ssh,localhost\n"))
	require.NoError(t, err)
}

func eboProvision(cred uint, total int, ids ...uint) *ExecutorHostJobRequest {
	req := provisionReq(ids...)
	req.KeySource, req.AccountName, req.SharedCredentialID, req.ConfirmedTotal = model.ExecutorHostKeySourceShared, "", &cred, &total
	return req
}
func TestExecutorTotalUnionPG(t *testing.T) {
	e := newJobEnv(t, setupJobPG(t))
	e.assets.SetImportExecutor(e.exec)
	ids := e.hosts("union", 10)
	c := e.sharedKey("union", "svc")
	set := func(id, old uint, total int) (*AssetExecutorDTO, error) {
		return e.exec.Set(adminCtx(), id, &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: c, AcknowledgedHostCount: &total, ExpectedAccountID: &old})
	}
	for i, id := range ids[:6] {
		_, err := set(id, 0, i+1)
		require.NoError(t, err)
	}
	j := e.submit(eboProvision(c, 9, ids[6:9]...))
	require.Equal(t, 9, *e.job(j.ID).ConfirmedTotal)
	var logged int64
	require.NoError(t, e.db.Model(&model.AuditLog{}).Where("details LIKE ?", `%"confirmed_total":9%`).Count(&logged).Error)
	require.Positive(t, logged)
	require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id=?", j.ID).Update("action", "attach").Error)
	n, err := executorTotal(e.db, c, 0, map[uint]bool{}, 0)
	require.NoError(t, err)
	require.Equal(t, 9, n)
	require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id=?", j.ID).Update("action", model.ExecutorHostActionProvision).Error)
	_, err = set(ids[9], 0, 7)
	var mismatch *ExecutorSharedHostCountError
	require.ErrorAs(t, err, &mismatch)
	require.Equal(t, 10, mismatch.Count)
	a, err := set(ids[9], 0, 10)
	require.NoError(t, err)
	_, err = set(ids[9], a.AccountID, 10)
	require.NoError(t, err)
	_, err = set(ids[6], 0, 10)
	require.NoError(t, err)
	_, err = e.jobs.Cancel(adminCtx(), j.ID)
	require.NoError(t, err)
	_, err = set(ids[7], 0, 9)
	require.NoError(t, err)
	var logs []model.AuditLog
	require.NoError(t, e.db.Where("details LIKE ? OR details LIKE ?", `%"operation":"`+model.AccountOpExecutorSet+`"%`, `%"operation":"`+model.AccountOpExecutorReplace+`"%`).Order("id").Find(&logs).Error)
	var counts []int
	for _, l := range logs {
		var d model.AssetAccountAuditDetails
		require.NoError(t, json.Unmarshal([]byte(l.Details), &d))
		counts = append(counts, d.HostCount)
	}
	require.Equal(t, []int{1, 2, 3, 4, 5, 6, 10, 10, 10, 9}, counts)
}

func eboBatch(t *testing.T, c uint, n int) *ImportBatch {
	t.Helper()
	var rows []map[string]any
	for i := 0; i < n; i++ {
		rows = append(rows, map[string]any{"name": fmt.Sprintf("imp-%d", i), "host": "localhost", "protocol": "ssh", "executor_credential_id": c})
	}
	data, err := json.Marshal(map[string]any{"rows": rows, "confirmed_executor_totals": map[uint]int{c: n}})
	require.NoError(t, err)
	b, err := DecodeImportJSON(data)
	require.NoError(t, err)
	return b
}
func TestImportExecutorBatchAuditPG(t *testing.T) {
	e := newJobEnv(t, setupJobPG(t))
	e.assets.SetImportExecutor(e.exec)
	c := e.sharedKey("import", "svc")
	b := eboBatch(t, c, 3)
	p, err := e.assets.PreviewImport(WithSystemCaller(adminCtx()), b)
	require.NoError(t, err)
	require.True(t, p.OK)
	r, err := e.assets.ImportAssets(WithSystemCaller(adminCtx()), b, 1, "admin")
	require.NoError(t, err)
	require.Equal(t, 3, r.Created)
	var logs []model.AuditLog
	require.NoError(t, e.db.Where("details LIKE ?", `%"operation":"`+model.AccountOpExecutorSet+`"%`).Find(&logs).Error)
	require.Len(t, logs, 3)
	var corr string
	for _, l := range logs {
		var d model.AssetAccountAuditDetails
		require.NoError(t, json.Unmarshal([]byte(l.Details), &d))
		require.Equal(t, 3, d.HostCount)
		require.NotEmpty(t, d.CorrelationID)
		if corr == "" {
			corr = d.CorrelationID
		}
		require.Equal(t, corr, d.CorrelationID)
	}
}

func TestExecutorDeployabilitySurfacesPG(t *testing.T) {
	e := newJobEnv(t, setupJobPG(t))
	e.assets.SetImportExecutor(e.exec)
	for n, tc := range []struct {
		name, reason      string
		password, missing bool
	}{
		{"svc", "password", true, true}, {"svc", "missing_public_key", false, true}, {"Upper", "missing_public_key", false, true}, {"Upper", "invalid_account_name", false, false}, {"abcdefghijklmnopqrstuvwxyz1234567", "invalid_account_name", false, false}, {"svc", "", false, false},
	} {
		name := fmt.Sprintf("deploy-%d", n)
		var c uint
		if tc.password {
			dto, err := e.creds.Create(adminCtx(), &CreateCredentialRequest{Name: name, Username: tc.name, ProtocolFamily: model.ProtocolFamilySSH, Password: "fixture"})
			require.NoError(t, err)
			c = dto.ID
		} else {
			c = e.sharedKey(name, tc.name)
		}
		if tc.missing {
			require.NoError(t, e.db.Model(&model.CredentialSecretVersion{}).Where("credential_id = ?", c).Update("public_key", "").Error)
		}
		list, err := e.creds.List(adminCtx(), CredentialFilter{ExactName: &name})
		require.NoError(t, err)
		require.Len(t, list, 1)
		check := func(v any) {
			raw, err := json.Marshal(v)
			require.NoError(t, err)
			require.Contains(t, string(raw), fmt.Sprintf(`"deployable":%t`, tc.reason == ""))
			expected := "null"
			if tc.reason != "" {
				expected = fmt.Sprintf("%q", tc.reason)
			}
			require.Contains(t, string(raw), `"deploy_block_reason":`+expected)
		}
		check(list[0])
		b := eboBatch(t, c, 1)
		b.Rows[0].Name = name
		p, err := e.assets.PreviewImport(WithSystemCaller(adminCtx()), b)
		require.NoError(t, err)
		require.True(t, p.OK)
		check(p)
		r, err := e.assets.ImportAssets(WithSystemCaller(adminCtx()), b, 1, "admin")
		require.NoError(t, err)
		check(r)
		j := e.submit(&ExecutorHostJobRequest{Action: model.ExecutorHostActionVerify, AssetIDs: r.AssetIDs})
		e.drain()
		require.Equal(t, model.ExecutorHostItemSucceeded, e.itemsOf(j.ID)[r.AssetIDs[0]].Status)
		// 接附工作送出在第二段，這裡用已結案的項目驗摘要投影與可見性。
		require.NoError(t, e.db.Model(&model.ExecutorHostJob{}).Where("id=?", j.ID).Updates(map[string]any{"action": "attach", "shared_credential_id": c}).Error)
		visible := sharedVisible{map[uint]bool{c: true}}
		e.exec.credVisibility = visible
		summary, err := e.jobs.Get(adminCtx(), j.ID)
		require.NoError(t, err)
		check(summary)
		kind := "private_key"
		if tc.password {
			kind = "password"
		}
		require.Equal(t, kind, summary.AttachCredential.SecretType)
		visible.ids[c] = false
		hidden, err := e.jobs.Get(adminCtx(), j.ID)
		require.NoError(t, err)
		require.True(t, hidden.SharedCredentialHidden)
		data, err := json.Marshal(hidden)
		require.NoError(t, err)
		require.NotContains(t, string(data), "deploy_block_reason")
	}
}
