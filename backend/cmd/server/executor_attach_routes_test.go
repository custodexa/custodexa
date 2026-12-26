package main

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz"
)

func TestAttachRoutes(t *testing.T) {
	h := newHostJobRoutes(t)
	id := h.seed.assetID
	h.node("attach-in", "")
	require.NoError(t, h.db.Create(&model.AssetNode{AssetID: id, NodeID: h.nodes["attach-in"]}).Error)
	user, limited := h.user("attach-full"), h.user("attach-limited")
	h.grantGlobal(user, h.role(authz.PermAssetView, authz.PermAssetExecutorManage, authz.PermCredentialBind, authz.PermCredentialView))
	h.grantGlobal(limited, h.role(authz.PermAssetView, authz.PermAssetExecutorManage))
	h.grantNodes(user, h.role(authz.PermAssetView), "attach-in")
	h.grantNodes(limited, h.role(authz.PermAssetView), "attach-in")
	name := "fixture"
	c := model.Credential{Name: &name, Scope: model.CredentialScopeShared, Username: "svc", SecretType: model.ChangeSecretTypePassword, ProtocolFamily: model.ProtocolFamilySSH}
	require.NoError(t, h.db.Create(&c).Error)
	const base = "/executor-host-jobs"
	body := func(key uint, extra string) string {
		return fmt.Sprintf(`{"action":"attach","asset_ids":[%d],"shared_credential_id":%d%s}`, id, key, extra)
	}
	for _, path := range []string{base, base + "/precheck"} {
		denied := h.do(limited, "POST", path, body(c.ID, ""))
		require.Equal(t, http.StatusForbidden, denied.code, denied.body)
		require.Equal(t, denied.body, h.do(limited, "POST", path, body(999999, "")).body)
		require.NotContains(t, denied.body, "count")
		for field, value := range map[string]string{"run_inventory": "false", "login_account_id": "null", "key_source": `""`, "adopt": "false", "source_mode": `"none"`, "run_login_check": "null"} {
			bad := h.do(user, "POST", path, body(c.ID, `,"`+field+`":`+value))
			require.Equal(t, http.StatusBadRequest, bad.code, bad.body)
			require.Equal(t, map[string]any{"field": field}, bad.json["params"])
		}
	}
	pre := h.do(user, "POST", base+"/precheck", body(c.ID, ""))
	require.Equal(t, http.StatusOK, pre.code, pre.body)
	require.Equal(t, pre.json, h.do(user, "POST", base+"/precheck", body(c.ID, `,"run_login_check":true`)).json)
	require.Equal(t, 1.0, pre.data("shared_key_total"), pre.body)
	require.Equal(t, 1.0, pre.data("first_contact_count"))
	mismatch := h.do(user, "POST", base, body(c.ID, ""))
	require.Equal(t, http.StatusConflict, mismatch.code, mismatch.body)
	require.Equal(t, map[string]any{"count": 1.0}, mismatch.json["params"])
	created := h.do(user, "POST", base, body(c.ID, `,"run_login_check":false,"confirmed_total":1`))
	require.Equal(t, http.StatusAccepted, created.code, created.body)
	path := fmt.Sprintf("%s/%.0f", base, created.data("id"))
	detail := h.do(user, "GET", path, "")
	require.Equal(t, http.StatusOK, detail.code, detail.body)
	require.Equal(t, false, detail.data("run_login_check"))
	require.Equal(t, false, detail.data("run_inventory"))
	require.Nil(t, detail.data("first_trust"))
	require.Equal(t, 1.0, detail.data("attach_counts").(map[string]any)["pending"])
	require.Equal(t, "password", detail.data("attach_credential").(map[string]any)["deploy_block_reason"])
}
