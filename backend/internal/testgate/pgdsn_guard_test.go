package testgate

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// rawPGDSNReads 列出直接以 os.Getenv／os.LookupEnv 讀 PostgreSQL 連線設定的位置。
func rawPGDSNReads(name string, src any) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		return nil, err
	}
	var hits []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		fn, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (fn.Sel.Name != "Getenv" && fn.Sel.Name != "LookupEnv") {
			return true
		}
		switch arg := call.Args[0].(type) {
		case *ast.BasicLit:
			if v, err := strconv.Unquote(arg.Value); err != nil || v != EnvPGDSN {
				return true
			}
		case *ast.SelectorExpr:
			if arg.Sel.Name != "EnvPGDSN" {
				return true
			}
		default:
			return true
		}
		hits = append(hits, fset.Position(call.Pos()).String())
		return true
	})
	return hits, nil
}

// TestPGDSNReadsGoThroughGate 測試取 PostgreSQL 連線設定只能經 Value 或 OptionalPGDSN。
// 直接讀環境變數來選資料庫的測試不會被記錄，全量執行時就少跑 SQLite 那一輪。
func TestPGDSNReadsGoThroughGate(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	self, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	scanned := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == self || d.Name() == "testdata" || d.Name() == "tmp" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		scanned++
		hits, err := rawPGDSNReads(path, nil)
		for _, h := range hits {
			t.Errorf("%s 直接讀 %s：只在 PostgreSQL 跑的用 testgate.Value，兩種資料庫都能跑的用 testgate.OptionalPGDSN", h, EnvPGDSN)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 500 {
		t.Fatalf("只掃到 %d 個測試檔，掃描範圍不對", scanned)
	}
}

func TestRawPGDSNReadsDetects(t *testing.T) {
	for src, want := range map[string]int{
		`os.Getenv(testgate.EnvPGDSN)`:       1,
		`os.Getenv("TEST_PG_DSN")`:           1,
		`os.LookupEnv(testgate.EnvPGDSN)`:    1,
		`testgate.Value(t, "TEST_PG_DSN")`:   0,
		`testgate.OptionalPGDSN(t)`:          0,
		`os.Getenv(testgate.EnvKMSEndpoint)`: 0,
	} {
		hits, err := rawPGDSNReads("x_test.go", "package x\nfunc f() { "+src+" }\n")
		if err != nil {
			t.Fatal(err)
		}
		if len(hits) != want {
			t.Errorf("%s：命中 %d，應為 %d", src, len(hits), want)
		}
	}
}
