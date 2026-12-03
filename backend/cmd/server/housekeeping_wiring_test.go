package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"testing"
)

// TestAssemblyRegistersAuthFlowHousekeeping 組裝根把週期性工作登記到排程：兩個認證流程短效資料的清除
// （外部單一登入的流程狀態與交棒憑證、passkey 挑戰值）與只有 passkey 的管理者告警檢查。另驗各自確實呼叫對應的函式。
func TestAssemblyRegistersAuthFlowHousekeeping(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "stage2.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "AddHousekeeping" || len(call.Args) != 2 {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok {
			return true
		}
		name, _ := strconv.Unquote(lit.Value)
		callee := ""
		ast.Inspect(call.Args[1], func(m ast.Node) bool {
			if c, ok := m.(*ast.CallExpr); ok {
				if s, ok := c.Fun.(*ast.SelectorExpr); ok {
					callee = s.Sel.Name
					return false
				}
			}
			return true
		})
		got[name] = callee
		return true
	})
	want := map[string]string{"oidc_flow_state": "CleanupExpired", "webauthn_challenges": "CleanupExpiredChallenges",
		"passkey_only_admin_alert": "ScanPasskeyOnlyAdmins"}
	names := make([]string, 0, len(got))
	for k := range got {
		names = append(names, k)
	}
	sort.Strings(names)
	if len(got) != len(want) {
		t.Fatalf("組裝根應登記 %d 個清除工作，got %v", len(want), names)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("清除工作 %s 應呼叫 %s，got %q", k, v, got[k])
		}
	}
}
