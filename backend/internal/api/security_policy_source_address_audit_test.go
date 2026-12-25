package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
)

// 平台連到主機時的來源位址清單：變更寫入既有的政策變更稽核，詳情另記前後項數；
// 稽核列只有鍵名、前後清單與項數，不帶清單以外的內容。
func TestExecutorSourceAddressesChangeAudit(t *testing.T) {
	env := newPolicyUpdateEnv(t, nil)
	put := func(value string) int {
		w := env.do(t, http.MethodPut, "/api/v1/security-policies", model.RoleAdmin,
			map[string]any{"policies": map[string]string{policy.PolicyExecutorSourceAddresses: value}})
		return w.Code
	}

	if code := put("192.0.2.10, 10.20.0.0/16 ,2001:DB8::1"); code != http.StatusOK {
		t.Fatalf("設定清單 = %d，want 200", code)
	}
	if code := put("10.20.0.0/16"); code != http.StatusOK {
		t.Fatalf("縮短清單 = %d，want 200", code)
	}
	if code := put("10.20.0.1/16"); code != http.StatusBadRequest {
		t.Fatalf("主機位元不為零的網段 = %d，want 400", code)
	}

	rows := policyAuditRows(t, env.db)
	if len(rows) != 2 {
		t.Fatalf("政策審計 %d 列，want 2（被拒的一次不留變更列）：%+v", len(rows), rows)
	}
	want := []struct {
		old, new           string
		oldCount, newCount int
	}{
		{"", "192.0.2.10,10.20.0.0/16,2001:db8::1", 0, 3},
		{"192.0.2.10,10.20.0.0/16,2001:db8::1", "10.20.0.0/16", 3, 1},
	}
	for i, row := range rows {
		if row.ErrorMsg != "policy="+policy.PolicyExecutorSourceAddresses {
			t.Errorf("第 %d 列訊息 = %q，want 只有鍵名", i+1, row.ErrorMsg)
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal([]byte(row.Details), &payload); err != nil {
			t.Fatalf("第 %d 列詳情不是 JSON：%v（%q）", i+1, err, row.Details)
		}
		keys := make([]string, 0, len(payload))
		for k := range payload {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "changes,new_count,old_count" {
			t.Errorf("第 %d 列詳情的欄位 = %v，want 只有 changes、new_count、old_count", i+1, keys)
		}
		var decoded struct {
			Changes []struct {
				Field string `json:"field"`
				Old   string `json:"old"`
				New   string `json:"new"`
			} `json:"changes"`
			OldCount int `json:"old_count"`
			NewCount int `json:"new_count"`
		}
		if err := json.Unmarshal([]byte(row.Details), &decoded); err != nil {
			t.Fatal(err)
		}
		if len(decoded.Changes) != 1 || decoded.Changes[0].Field != policy.PolicyExecutorSourceAddresses ||
			decoded.Changes[0].Old != want[i].old || decoded.Changes[0].New != want[i].new {
			t.Errorf("第 %d 列 changes = %+v，want 一筆 %s：%q → %q", i+1, decoded.Changes,
				policy.PolicyExecutorSourceAddresses, want[i].old, want[i].new)
		}
		if decoded.OldCount != want[i].oldCount || decoded.NewCount != want[i].newCount {
			t.Errorf("第 %d 列項數 = %d → %d，want %d → %d", i+1,
				decoded.OldCount, decoded.NewCount, want[i].oldCount, want[i].newCount)
		}
		// 稽核列的每個文字欄位都只能出現鍵名、位址字元與 JSON 結構字元
		for _, field := range []string{row.ErrorMsg, row.Details, row.RequestBody} {
			rest := strings.NewReplacer("policy=", "", policy.PolicyExecutorSourceAddresses, "",
				"changes", "", "field", "", "old_count", "", "new_count", "", "old", "", "new", "").Replace(field)
			if strings.Trim(rest, "0123456789abcdef.:/,{}[]\" ") != "" {
				t.Errorf("第 %d 列含清單以外的內容：%q", i+1, field)
			}
		}
	}
	if got := env.service.Get(policy.PolicyExecutorSourceAddresses); got != "10.20.0.0/16" {
		t.Errorf("政策現值 = %q，want 10.20.0.0/16", got)
	}
}
