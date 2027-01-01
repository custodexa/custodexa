package api

import (
	"net/http"
	"testing"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
)

// 自動查詢原因的開關：沒有存過值時為開啟，每次變更恰有一筆設定稽核，不合法的值不寫。
func TestExecutorFailureProbeChangeAudit(t *testing.T) {
	env := newPolicyUpdateEnv(t, nil)
	if got := policy.NewSecurityPolicyService(env.db).Get(policy.PolicyExecutorFailureProbe); got != "true" {
		t.Fatalf("沒有存過值 = %q，want true", got)
	}
	put := func(value string) int {
		return env.do(t, http.MethodPut, "/api/v1/security-policies", model.RoleAdmin,
			map[string]any{"policies": map[string]string{policy.PolicyExecutorFailureProbe: value}}).Code
	}
	if code := put("maybe"); code != http.StatusBadRequest {
		t.Fatalf("不合法的值 = %d，want 400", code)
	}
	if code := put("false"); code != http.StatusOK {
		t.Fatalf("關閉 = %d，want 200", code)
	}
	if got := policy.NewSecurityPolicyService(env.db).Get(policy.PolicyExecutorFailureProbe); got != "false" {
		t.Fatalf("關閉後 = %q", got)
	}
	rows := policyAuditRows(t, env.db)
	if len(rows) != 1 || rows[0].ErrorMsg != "policy="+policy.PolicyExecutorFailureProbe+" old=true new=false" {
		t.Fatalf("設定稽核 = %+v，want 恰一筆", rows)
	}
}
