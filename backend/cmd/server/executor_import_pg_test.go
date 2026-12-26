package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/middleware"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
)

func newExecutorImportEnv(t *testing.T, schema string) *pgRefEnv {
	t.Helper()
	e := &pgRefEnv{scEnv: newSCEnvPG(t, schema)}
	scope := authz.NewAssetWriteScope(e.eval)
	e.assets.SetAssetWriteScopePort(scope)
	sink := audit.NewSystemAlertSink(nil)
	e.assets.WithSystemAlertSink(sink)
	e.accounts = asset.NewAssetAccountService(e.assets, e.codec, audit.NewTxSink()).WithAuthorization(e.authzSvc).WithManagementAuthorizer(e.adapter).WithSystemAlertSink(sink).WithAccountWriteScope(scope)
	e.assets.SetImportExecutor(asset.NewAssetExecutorService(e.accounts, scope))
	e.node("n1", "")
	e.node("n2", "")
	return e
}

// 以人員工作階段走實際的角色、欄位、交易內授權與 HTTP 編解碼。
func TestImportExecutorHTTP500PG(t *testing.T) {
	e := newExecutorImportEnv(t, "ebo_import_load")
	uid := e.user("batch-operator")
	e.grantGlobal(uid, e.role(authz.PermAssetView, authz.PermAssetCreate, authz.PermAssetExecutorManage, authz.PermCredentialBind))
	who := pgRefSubject{userID: uid}
	id := e.cred("batch", nil)
	rows := make([]map[string]any, 500)
	for i := range rows {
		rows[i] = map[string]any{"name": fmt.Sprintf("host-%03d", i), "host": "192.0.2.33", "protocol": "ssh", "executor_credential_id": id}
	}
	body := map[string]any{"rows": rows, "confirmed_executor_totals": map[uint]int{id: 500}}
	start := time.Now()
	code, out := e.call(who, "POST", "/api/v1/assets/import", body)
	elapsed := time.Since(start)
	t.Logf("HTTP 500 rows took %v, deadline 10s", elapsed)
	require.Equal(t, 201, code, out["code"])
	require.Len(t, out["executors"], 500)
	require.Less(t, elapsed, 10*time.Second)
}

// 真實的角色限定、節點範圍、交易中重判與 HTTP 回應。
func TestImportExecutorOpaqueRoutesPG(t *testing.T) {
	e := newExecutorImportEnv(t, "ebo_import_gate")
	x := e.targets()
	dedicated := e.dedicated(e.asset("ded", "n1"))
	uid := e.user("import-operator")
	create := e.role(authz.PermAssetView, authz.PermAssetCreate)
	scoped := e.role(authz.PermAssetExecutorManage, authz.PermCredentialBind)
	e.grantGlobal(uid, create)
	e.grantNodes(uid, scoped, "n1")
	full := e.role(authz.PermAssetExecutorManage, authz.PermCredentialBind)
	e.grantGlobal(uid, full)
	const commit = "/api/v1/assets/import"
	const preview = commit + "/preview"
	who := pgRefSubject{userID: uid, tokenID: uid, filter: authz.NewRoleFilter([]uint{create, scoped})}
	ro := identity.APITokenIdentity{GrantedRoles: []identity.APITokenGrantedRole{{RoleID: create, Level: model.APITokenLevelRead}, {RoleID: scoped, Level: model.APITokenLevelRead}}}
	require.False(t, ro.HasReadWriteRole())
	read := who
	read.filter = authz.NewRoleFilter(ro.RoleIDsCounted(middleware.LookupAPITokenRoute("POST", preview).CountsAllGrantedRoles()))
	row := map[string]any{"name": "import-target", "host": "192.0.2.12", "protocol": "ssh", "node_ids": []uint{e.nodes["n1"]}}
	body := map[string]any{"rows": []any{row}}
	for _, path := range []string{preview, commit} {
		var expected map[string]any
		for _, id := range []uint{999999, dedicated, x.credOut} {
			row["executor_credential_id"] = id
			code, out := e.call(who, "POST", path, body)
			if path == preview {
				require.Equal(t, 200, code, out)
				require.Equal(t, false, out["ok"])
				s, resp := e.call(read, "POST", path, body)
				require.Equal(t, code, s)
				require.Equal(t, out, resp)
			} else {
				require.Equal(t, 400, code, out)
			}
			require.NotContains(t, out, "executor_totals")
			r := out["rows"].([]any)[0].(map[string]any)
			require.Nil(t, r["resolved"].(map[string]any)["executor"])
			require.Equal(t, "NOTFOUND_CREDENTIAL", r["errors"].([]any)[0].(map[string]any)["code"])
			delete(r["values"].(map[string]any), "executor_credential_id")
			if expected == nil {
				expected = out
			} else {
				require.Equal(t, expected, out)
			}
		}
		row["executor_credential_id"] = x.credNode1
		for _, nodes := range [][]uint{nil, {e.nodes["n2"]}} {
			row["node_ids"] = nodes
			code, out := e.call(who, "POST", path, body)
			require.Equal(t, 403, code, out)
			require.Equal(t, "executor_credential_id", out["field"])
			require.NotContains(t, out, "rows")
		}
		row["node_ids"] = []uint{e.nodes["n1"]}
	}
	before := e.count("assets", "")
	code, p := e.call(who, "POST", preview, body)
	require.Equal(t, 200, code, p)
	require.Equal(t, true, p["ok"], p)
	code, res := e.call(who, "POST", commit, body)
	require.Equal(t, 409, code, res)
	require.Equal(t, p["executor_totals"], res["executor_totals"])
	body["confirmed_executor_totals"] = p["executor_totals"]
	e.assets.SetImportPreTxHookForTest(func() {
		require.NoError(t, e.db.Model(&model.Credential{}).Where("id=?", x.credNode1).Update("owner_node_id", e.nodes["n2"]).Error)
	})
	code, res = e.call(who, "POST", commit, body)
	require.Equal(t, 409, code, res)
	require.NotContains(t, res, "executor_totals")
	require.Nil(t, res["rows"].([]any)[0].(map[string]any)["resolved"].(map[string]any)["executor"])
	require.NoError(t, e.db.Model(&model.Credential{}).Where("id=?", x.credNode1).Update("owner_node_id", e.nodes["n1"]).Error)
	e.assets.SetImportPreTxHookForTest(func() {
		require.NoError(t, e.db.Where("role_id=? AND permission_key=?", scoped, string(authz.PermAssetExecutorManage)).Delete(&model.RolePermission{}).Error)
	})
	code, res = e.call(who, "POST", commit, body)
	require.Equal(t, 403, code, res)
	require.Equal(t, "executor_credential_id", res["field"])
	require.Equal(t, before, e.count("assets", ""))
	e.assets.SetImportPreTxHookForTest(nil)
	// 恢復範圍內的管理能力，驗證有歸屬與無歸屬的兩條成功路徑。
	permitted := e.role(authz.PermAssetExecutorManage)
	e.grantNodes(uid, permitted, "n1")
	who.filter = authz.NewRoleFilter([]uint{create, scoped, permitted})
	code, res = e.call(who, "POST", commit, body)
	require.Equal(t, 201, code, res)
	row["name"] = "global-target"
	row["node_ids"] = []uint{}
	who.filter = authz.NewRoleFilter([]uint{create, full})
	code, p = e.call(who, "POST", preview, body)
	require.Equal(t, 200, code, p)
	body["confirmed_executor_totals"] = p["executor_totals"]
	code, res = e.call(who, "POST", commit, body)
	require.Equal(t, 201, code, res)
	require.Len(t, res["executors"], 1)
}
