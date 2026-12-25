package shareddrive

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// dirPrefix 每次連線的目錄名前綴；完整名稱為前綴加上「rdp-」與十進位數字。
const dirPrefix = "guacdrive-"

var dirNamePattern = regexp.MustCompile(`^guacdrive-rdp-[0-9]{1,20}$`)

// ValidDirName 是否為平台建立的連線目錄名。列出、讀取與刪除都只認這個格式。
func ValidDirName(name string) bool { return dirNamePattern.MatchString(name) }

// maxPathBytes 相對路徑的長度上限（與檔案系統的路徑上限相同）。
const maxPathBytes = 4096

// splitPath 只看字面檢查相對路徑，回傳逐層的名稱；空字串代表連線目錄本身。
// 絕對路徑、空段、「.」、「..」、空字元與不是 UTF-8 的內容一律拒絕，不做整理或猜測。
func splitPath(p string) ([]string, error) {
	if p == "" {
		return nil, nil
	}
	if len(p) > maxPathBytes || strings.ContainsRune(p, 0) || !utf8.ValidString(p) {
		return nil, newError(CodeInvalidPath, "path")
	}
	parts := strings.Split(p, "/")
	for _, c := range parts {
		if !plainName(c) {
			return nil, newError(CodeInvalidPath, "component")
		}
	}
	return parts, nil
}

// plainName 是否為單一層的名稱（不含分隔字元，也不是目前目錄或上層目錄）。
func plainName(c string) bool {
	return c != "" && c != "." && c != ".." && !strings.ContainsAny(c, "/\x00")
}
