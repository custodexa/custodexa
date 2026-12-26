package main

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/stretchr/testify/require"
)

const importCommitPath = "/api/v1/assets/import"
const importPreviewPath = importCommitPath + "/preview"

func TestImportExecutorScopeMatrixPG(t *testing.T) {
	e := newExecutorImportEnv(t, "ebo_fields_matrix")
	creds := map[string]uint{"global": e.cred("global", nil), "n1": e.cred("one", e.nodeID("n1")), "n2": e.cred("two", e.nodeID("n2"))}
	base := e.role(authz.PermAssetView, authz.PermAssetCreate)
	manage, bind := e.role(authz.PermAssetExecutorManage), e.role(authz.PermCredentialBind)
	n := 0
	for _, m := range []string{"global", "n1"} {
		for _, b := range []string{"global", "n1"} {
			uid := e.user("operator-" + m + "-" + b)
			e.grantGlobal(uid, base)
			for role, scope := range map[uint]string{manage: m, bind: b} {
				if scope == "global" {
					e.grantGlobal(uid, role)
				} else {
					e.grantNodes(uid, role, scope)
				}
			}
			who := pgRefSubject{userID: uid}
			for owner, c := range creds {
				for _, dest := range []string{"", "n1", "n2", "n1+n2"} {
					n++
					t.Run(m+"/"+b+"/"+owner+"/"+dest, func(t *testing.T) {
						nodes := map[string][]uint{"": {}, "n1": {e.nodes["n1"]}, "n2": {e.nodes["n2"]}, "n1+n2": {e.nodes["n1"], e.nodes["n2"]}}
						row := map[string]any{"name": fmt.Sprintf("matrix-%d", n), "host": "h", "protocol": "ssh", "node_ids": nodes[dest], "executor_credential_id": c}
						body := map[string]any{"rows": []any{row}}
						pc, pre := e.call(who, "POST", importPreviewPath, body)
						body["confirmed_executor_totals"] = pre["executor_totals"]
						cc, out := e.call(who, "POST", importCommitPath, body)
						outside := dest == "" || dest == "n2"
						switch {
						case outside && (m == "n1" || b == "n1"):
							require.Equal(t, 403, pc)
							require.Equal(t, 403, cc)
							require.Equal(t, pre, out)
							require.Equal(t, "AUTH_PERMISSION_DENIED", out["code"])
							if m == "n1" {
								require.Equal(t, "executor_credential_id", out["field"])
							} else {
								require.NotContains(t, out, "field")
							}
							for _, k := range []string{"rows", "line", "executor_totals", "credential_id", "params"} {
								require.NotContains(t, out, k)
							}
						case b == "n1" && owner != "n1":
							require.Equal(t, 200, pc)
							require.Equal(t, false, pre["ok"])
							require.Equal(t, 400, cc)
							require.Equal(t, pre["rows"], out["rows"])
						default:
							require.Equal(t, 200, pc)
							require.Equal(t, true, pre["ok"])
							require.Equal(t, 201, cc)
						}
					})
				}
			}
		}
	}
	require.Equal(t, 48, n)
}

func TestImportExecutorGatePG(t *testing.T) {
	e := newExecutorImportEnv(t, "ebo_fields_gate")
	uid := e.user("limited")
	e.grantGlobal(uid, e.role(authz.PermAssetView, authz.PermAssetCreate))
	e.grantNodes(uid, e.role(authz.PermAssetExecutorManage, authz.PermCredentialBind), "n1")
	who := pgRefSubject{userID: uid}
	c := e.cred("one", e.nodeID("n1"))
	row := map[string]any{"name": "entry", "protocol": "ssh", "host": "h", "node_paths": []string{"unknown"}, "executor_credential_id": c}
	body := map[string]any{"rows": []any{row}, "confirmed_executor_totals": map[uint]int{c: 1}}
	before := e.count("assets", "")
	for _, path := range []string{importPreviewPath, importCommitPath} {
		code, out := e.call(who, "POST", path, body)
		if path == importPreviewPath {
			require.Equal(t, 200, code)
		} else {
			require.Equal(t, 400, code)
		}
		require.Contains(t, fmt.Sprint(out["rows"]), "NOTFOUND_ASSET_IMPORT_NODE_PATH")
	}
	delete(row, "node_paths")
	row["node_ids"] = []uint{e.nodes["n1"]}
	for _, tc := range []struct {
		column string
		value  any
		code   string
	}{
		{"active_rotation_id", 77, "RULE_CREDENTIAL_ROTATION_ACTIVE"},
		{"owner_node_id", e.nodes["n2"], "NOTFOUND_CREDENTIAL"},
	} {
		t.Run(tc.column, func(t *testing.T) {
			e.assets.SetImportPreTxHookForTest(func() {
				require.NoError(t, e.db.Model(&model.Credential{}).Where("id=?", c).Update(tc.column, tc.value).Error)
			})
			defer e.assets.SetImportPreTxHookForTest(nil)
			code, out := e.call(who, "POST", importCommitPath, body)
			require.NoError(t, e.db.Exec("UPDATE credentials SET active_rotation_id=NULL, owner_node_id=? WHERE id=?", e.nodes["n1"], c).Error)
			require.Equal(t, 409, code)
			fields := out["rows"].([]any)[0].(map[string]any)["errors"].([]any)
			require.Len(t, fields, 1)
			require.Equal(t, "executor_credential_id", fields[0].(map[string]any)["field"])
			require.Equal(t, tc.code, fields[0].(map[string]any)["code"])
		})
	}
	require.Equal(t, before, e.count("assets", ""))
}

func TestImportExecutorCSVBadValuePG(t *testing.T) {
	e := newExecutorImportEnv(t, "ebo_fields_csv")
	uid := e.user("no-bind")
	e.grantGlobal(uid, e.role(authz.PermAssetView, authz.PermAssetCreate, authz.PermAssetExecutorManage))
	req := httptest.NewRequest("POST", importPreviewPath, strings.NewReader("name,protocol,host,executor_credential_id\nsrv,ssh,h,bad\n"))
	req.Header.Set("Content-Type", "text/csv")
	w := httptest.NewRecorder()
	e.router(pgRefSubject{userID: uid}).ServeHTTP(w, req)
	require.Equal(t, 403, w.Code)
	require.Contains(t, w.Body.String(), "AUTH_PERMISSION_DENIED")
	require.NotContains(t, w.Body.String(), "executor_credential_id")
}

func TestImportExecutorListScopePG(t *testing.T) {
	e := newExecutorImportEnv(t, "ebo_fields_list")
	uid := e.user("viewer")
	e.grantNodes(uid, e.role(authz.PermCredentialView), "n1")
	id := e.cred("visible", e.nodeID("n1"))
	row := e.scEnv.list(uid, "").row(id)
	require.NotNil(t, row)
	require.Equal(t, false, row["actions"].(map[string]any)["bind"].(map[string]any)["allowed"])
	require.NotContains(t, row, "deployable")
	require.NotContains(t, row, "deploy_block_reason")
}

func TestImportExecutorScopeRecheckPG(t *testing.T) {
	e := newExecutorImportEnv(t, "ebo_fields_recheck")
	uid := e.user("limited")
	e.grantGlobal(uid, e.role(authz.PermAssetView, authz.PermAssetCreate, authz.PermAssetExecutorManage))
	bind := e.role(authz.PermCredentialBind)
	e.grantNodes(uid, bind, "n1", "n2")
	who := pgRefSubject{userID: uid}
	c := e.cred("one", e.nodeID("n1"))
	row := map[string]any{"name": "outside", "protocol": "ssh", "host": "h", "node_ids": []uint{e.nodes["n2"]}, "executor_credential_id": c}
	body := map[string]any{"rows": []any{row}, "confirmed_executor_totals": map[uint]int{c: 1}}
	before := e.count("assets", "")
	code, out := e.call(who, "POST", importPreviewPath, body)
	require.Equal(t, 200, code)
	require.Equal(t, true, out["ok"])
	// 故意不帶台數，驗證交易內拒絕早於比對台數，不會回 409 透露目前總數。
	delete(body, "confirmed_executor_totals")
	e.assets.SetImportPreTxHookForTest(func() {
		require.NoError(t, e.db.Where("role_id=? AND node_id=?", bind, e.nodes["n2"]).Delete(&model.RoleBindingNode{}).Error)
	})
	code, out = e.call(who, "POST", importCommitPath, body)
	e.assets.SetImportPreTxHookForTest(nil)
	require.Equal(t, 403, code)
	require.Equal(t, "AUTH_PERMISSION_DENIED", out["code"])
	require.NotContains(t, out, "field")
	require.NotContains(t, out, "rows")
	require.NotContains(t, out, "executor_totals")
	require.Equal(t, before, e.count("assets", ""))
	delete(row, "executor_credential_id")
	row["credential_id"] = c
	code, out = e.call(who, "POST", importCommitPath, body)
	require.Equal(t, 201, code, out)
}
