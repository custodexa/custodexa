package proxy

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/pkg/guacamole"
	"github.com/stretchr/testify/require"
)

// 路徑欄放不下的名稱要縮短，縮短後仍是合法編碼、看得到檔名，完整的路徑另寫在細節。
// 稽核寫入失敗時不中斷連線，所以寫不進資料庫的值會讓那筆紀錄消失，不只是顯示不完整。

// 縮短的結果恆為合法編碼、不超過路徑欄；放得下時照寫
func TestAuditNameFitsTheColumn(t *testing.T) {
	limit := model.AuditLogRuneLimit("Path")
	require.Equal(t, 500, limit)
	for name, value := range map[string]string{
		"中文過長":     strings.Repeat("測試報告", 151),
		"中文剛好放得下":  strings.Repeat("測", limit),
		"中文多一個字":   strings.Repeat("測", limit+1),
		"中英混合過長":   strings.Repeat("報告abc", 200),
		"四位元組字元過長": strings.Repeat("\U0001F600", 600),
		"英文過長":     strings.Repeat("a", 1000),
		"一般檔名":     "報告,最終版;測試.txt",
		"空字串":      "",
	} {
		t.Run(name, func(t *testing.T) {
			got := newAuditName(value)
			require.True(t, utf8.ValidString(got.path))
			if utf8.RuneCountInString(value) <= limit {
				require.Equal(t, auditName{path: value}, got)
				return
			}
			require.Equal(t, limit, utf8.RuneCountInString(got.path), "用滿路徑欄")
			require.Equal(t, value, got.full)
		})
	}
}

// 開頭相同的兩個檔案，被拒、開始、完成、未完成與被擋的下載都分得開，也都看得到檔名
func TestLongNamesStayDistinct(t *testing.T) {
	dir := "/" + strings.Repeat("資料夾/", 200)
	for _, kind := range []string{"put", "file", "get"} {
		for _, file := range []string{`月結 "A".xlsx`, `月結 "B".xlsx`} {
			t.Run(kind+"/"+file, func(t *testing.T) {
				db := setupFileTapDB(t)
				allow := true
				tap := NewFileTap(db, audit.NewDirectSink(db), 1, 1, nil, "vnc")
				tap.SetAssetName("主機")
				tap.SetDecider(func(string) bool { return allow })
				var phases []any
				if kind == "get" {
					tap.Observe(gi("get", "0", dir+file))
					phases = []any{nil}
				} else {
					send := func(stream string) *guacamole.Instruction { return openStream(kind, stream, dir+file) }
					tap.Observe(send("1"))
					tap.Observe(gi("end", "1"))
					tap.Observe(send("2"))
					allow = false
					tap.Observe(send("3"))
					tap.FinishOpenStreams()
					phases = []any{"started", "completed", "started", "incomplete", nil}
				}
				var rows []model.AuditLog
				require.Eventually(t, func() bool {
					rows = nil
					return db.Find(&rows).Error == nil && len(rows) == len(phases)
				}, 5*time.Second, 10*time.Millisecond)
				var got []any
				for _, row := range rows {
					d := detailOf(t, row)
					require.Equal(t, dir+file, d["full_path"])
					require.Equal(t, "主機", d["asset_name"])
					require.True(t, strings.HasSuffix(row.Path, "…/"+file), row.Path)
					got = append(got, d["phase"])
				}
				require.ElementsMatch(t, phases, got)
			})
		}
	}
}

// 名稱長度由客戶端決定，所以完整的路徑也有上限；超過時一樣留得住檔名
func TestAuditNameIsBounded(t *testing.T) {
	got := newAuditName("/" + strings.Repeat("a/", 1<<19) + "報表.xlsx")
	require.Equal(t, 500, utf8.RuneCountInString(got.path))
	require.Equal(t, 4096, utf8.RuneCountInString(got.full))
	require.True(t, strings.HasSuffix(got.path, "…/報表.xlsx"))
	require.True(t, strings.HasSuffix(got.full, "…/報表.xlsx"))
}
