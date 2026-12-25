package sessionfiles

import (
	"strings"
	"unicode"
)

// visibleName 控制字元與雙向文字控制字元換成底線，避免檔名改變顯示的次序或偽裝成別的副檔名。
// 規則與畫面相同，由前後端讀同一份案例的測試對照。
func visibleName(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r), r == 0x061C, r == 0x200E, r == 0x200F, r == 0x2028, r == 0x2029,
			r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			return '_'
		}
		return r
	}, name)
}

// contentDisposition 附件標頭：以 RFC 5987 帶存檔的名稱，另附只含可見 ASCII 的替代名。
// 兩個名稱都先換掉控制字元與雙向文字控制字元；引號與反斜線不會原樣進入標頭。
func contentDisposition(name string) string {
	name = visibleName(name)
	var plain, encoded strings.Builder
	for _, r := range name {
		switch {
		case r == '"' || r == '\\' || r == '%' || r == ';' || r > unicode.MaxASCII:
			plain.WriteByte('_')
		default:
			plain.WriteRune(r)
		}
	}
	const hexDigits = "0123456789ABCDEF"
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			encoded.WriteByte(c)
			continue
		}
		encoded.WriteByte('%')
		encoded.WriteByte(hexDigits[c>>4])
		encoded.WriteByte(hexDigits[c&15])
	}
	return `attachment; filename="` + plain.String() + `"; filename*=UTF-8''` + encoded.String()
}
