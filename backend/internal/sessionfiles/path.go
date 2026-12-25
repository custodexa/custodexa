package sessionfiles

import (
	"strings"
	"unicode/utf8"
)

// maxPathBytes 相對路徑的長度上限。
const maxPathBytes = 4096

// CheckPath 只看字面檢查相對路徑；空字串代表根目錄。
// 絕對路徑、空段、「.」、「..」、空字元與不是 UTF-8 的內容一律拒絕，不做整理或猜測。
//
// 含替代字元的名稱也拒絕：清單裡無法辨識的名稱是以替代字元顯示的，
// 照顯示的名稱回來要求，可能拿到剛好同名的另一個檔案。
func CheckPath(rel string) error {
	if rel == "" {
		return nil
	}
	if len(rel) > maxPathBytes || strings.ContainsRune(rel, 0) || !utf8.ValidString(rel) {
		return fail(KindInvalidPath, "path")
	}
	if strings.ContainsRune(rel, utf8.RuneError) {
		return fail(KindNotFound, "unrecognised name")
	}
	for _, c := range strings.Split(rel, "/") {
		if c == "" || c == "." || c == ".." {
			return fail(KindInvalidPath, "component")
		}
	}
	return nil
}

// baseName 路徑的最後一段。
func baseName(rel string) string { return rel[strings.LastIndexByte(rel, '/')+1:] }

// 操作日誌路徑欄的上限，以及縮短時留給結尾的上限；單位為字元。
const (
	auditPathLimit = 500
	auditPathTail  = 300
)

// AuditPath 操作日誌的路徑。放不下時省略中間，保留開頭與最後一段；最後一段也過長時只留它的尾端，
// 副檔名仍在。full 是完整的路徑，只在縮短時有值，寫進細節；它自己也超過 4096 字元時以同樣方式縮短。
func AuditPath(p string) (short, full string) {
	short = elide(p, auditPathLimit)
	if short == p {
		return p, ""
	}
	return short, elide(p, maxPathBytes)
}

func elide(p string, limit int) string {
	r := []rune(p)
	if len(r) <= limit {
		return p
	}
	tail := []rune(p[max(0, strings.LastIndexByte(p, '/')):])
	if len(tail) > auditPathTail {
		tail = tail[len(tail)-auditPathTail:]
	}
	return string(r[:limit-1-len(tail)]) + "…" + string(tail)
}

// displayName 清單顯示用的名稱，以及能不能照這個名稱要求。不是合法編碼的位元組換成替代字元；
// 換掉之後可能與別的檔案同名，所以含替代字元的一律不能下載。
func displayName(raw string) (name string, unusable bool) {
	name = strings.ToValidUTF8(raw, string(utf8.RuneError))
	return name, strings.ContainsRune(name, utf8.RuneError)
}
