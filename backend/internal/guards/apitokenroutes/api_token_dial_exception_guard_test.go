package apitokenroutes

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/custodexa/backend/internal/middleware"
	"github.com/custodexa/backend/internal/modules/asset"
)

// 守衛：例外清單內每一條會連到資產的路由，它走到的每一個撥號點都是「主機金鑰不符即拒絕」的一類。
// 這是例外成立的條件之一；撥號點改用放行的路徑、或路徑改列為放行，這裡都會失敗。

// hostDial 一個撥號點：檔案、函式，以及它填入的撥號路徑。
type hostDial struct {
	file, fn, constant string
	path               asset.HostKeyPath
}

var (
	dialLoginCheck = hostDial{"executor_login_check.go", "dialAndCheck", "HostKeyPathExecutorLoginCheck", asset.HostKeyPathExecutorLoginCheck}
	dialInventory  = hostDial{"host_inventory_service.go", "run", "HostKeyPathAccountInventory", asset.HostKeyPathAccountInventory}
	dialHostAction = hostDial{"executor_host_runner.go", "execute", "HostKeyPathExecutorHostProvision", asset.HostKeyPathExecutorHostProvision}
)

// dialsOfException 每一條例外走到的撥號點。值為空的是不連資產的例外。
var dialsOfException = map[string][]hostDial{
	"GET /api/v1/offsite-storage/status":              {},
	"POST /api/v1/assets/:id/executor/login-check":    {dialLoginCheck},
	"POST /api/v1/assets/:id/account-inventory/scans": {dialInventory},
	"POST /api/v1/executor-host-jobs":                 {dialHostAction, dialLoginCheck, dialInventory},
	"POST /api/v1/executor-host-jobs/:id/retry":       {dialHostAction, dialLoginCheck, dialInventory},
}

// dialExceptionViolations exceptions 為例外清單，set 回傳某函式填入撥號路徑的常數名，refuses 為路徑是否不符即拒絕。
func dialExceptionViolations(exceptions map[string]string, set func(hostDial) []string, refuses func(asset.HostKeyPath) bool) []string {
	var out []string
	for key := range exceptions {
		dials, ok := dialsOfException[key]
		if !ok {
			out = append(out, key+"：沒有登記它走到的撥號點")
		}
		for _, d := range dials {
			if got := set(d); len(got) != 1 || got[0] != d.constant {
				out = append(out, fmt.Sprintf("%s：%s 的 %s 填入的撥號路徑為 %v，應恰為 %s", key, d.file, d.fn, got, d.constant))
			}
			if !refuses(d.path) {
				out = append(out, fmt.Sprintf("%s：撥號路徑 %s 在主機金鑰不符時放行", key, d.path))
			}
		}
	}
	for key := range dialsOfException {
		if _, ok := exceptions[key]; !ok {
			out = append(out, key+"：登記了撥號點卻不在例外清單")
		}
	}
	sort.Strings(out)
	return out
}

// hostKeyPathsSetIn 函式內填入 HostKeyDialContext.Path 的常數名（結構字面值的 Path 欄位，或對 Path 欄位賦值）。
func hostKeyPathsSetIn(t *testing.T, d hostDial) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "modules", "asset", d.file), nil, 0)
	if err != nil {
		t.Fatalf("解析 %s：%v", d.file, err)
	}
	var out []string
	add := func(field, value ast.Expr) {
		name := ""
		switch f := field.(type) {
		case *ast.Ident:
			name = f.Name
		case *ast.SelectorExpr:
			name = f.Sel.Name
		}
		if name != "Path" {
			return
		}
		if id, ok := value.(*ast.Ident); ok {
			out = append(out, id.Name)
		} else {
			out = append(out, "不是具名常數")
		}
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != d.fn || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				add(x.Key, x.Value)
			case *ast.AssignStmt:
				if len(x.Lhs) == len(x.Rhs) {
					for i := range x.Lhs {
						add(x.Lhs[i], x.Rhs[i])
					}
				}
			}
			return true
		})
	}
	return out
}

func TestAPITokenDialExceptionsRefuseHostKeyMismatch(t *testing.T) {
	exceptions := middleware.APITokenImmediateOutboundExceptions()
	set := func(d hostDial) []string { return hostKeyPathsSetIn(t, d) }
	refuses := func(p asset.HostKeyPath) bool { return !p.Interactive() }
	if v := dialExceptionViolations(exceptions, set, refuses); len(v) > 0 {
		t.Fatalf("會連到資產的例外不符條件：\n  %s", strings.Join(v, "\n  "))
	}

	// 自檢：三種改法都要抓得到
	for name, v := range map[string][]string{
		"路徑改列為放行": dialExceptionViolations(exceptions, set, func(p asset.HostKeyPath) bool {
			return refuses(p) && p != asset.HostKeyPathAccountInventory
		}),
		"撥號點改填別的路徑": dialExceptionViolations(exceptions, func(d hostDial) []string {
			if d == dialHostAction {
				return []string{"HostKeyPathConnectionTest"}
			}
			return set(d)
		}, refuses),
		"例外清單多一條": dialExceptionViolations(map[string]string{"POST /api/v1/assets/:id/test-connection": "x"}, set, refuses),
	} {
		if len(v) == 0 {
			t.Errorf("%s：守衛沒有反應", name)
		}
	}
}
