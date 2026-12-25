package sessionfiles

import (
	"encoding/json"
	"mime"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/require"
)

// nameCases 前後端共用的案例：畫面的顯示名稱與附件的存檔名稱必須用同一套替換規則。
func nameCases(t *testing.T) (replaced func(rune) bool, cases []struct{ Raw, Shown string }) {
	t.Helper()
	path := "../../testdata/frontend-constants/__tests__/display-name-cases.json" // 容器內的掛載點
	if _, err := os.Stat(path); err != nil {
		path = "../../../frontend/src/constants/__tests__/display-name-cases.json"
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err, "缺檔時不跳過")
	var data struct {
		Replaced [][2]string
		Cases    []struct{ Raw, Shown string }
	}
	require.NoError(t, json.Unmarshal(raw, &data))
	require.NotEmpty(t, data.Replaced)
	require.NotEmpty(t, data.Cases)
	var ranges [][2]rune
	for _, r := range data.Replaced {
		from, err := strconv.ParseUint(r[0], 16, 32)
		require.NoError(t, err)
		to, err := strconv.ParseUint(r[1], 16, 32)
		require.NoError(t, err)
		ranges = append(ranges, [2]rune{rune(from), rune(to)})
	}
	return func(c rune) bool {
		for _, r := range ranges {
			if c >= r[0] && c <= r[1] {
				return true
			}
		}
		return false
	}, data.Cases
}

// 存檔名稱與畫面顯示的名稱相同，解碼後不含控制字元與雙向文字控制字元。
func TestAttachmentNameMatchesDisplay(t *testing.T) {
	replaced, cases := nameCases(t)
	for _, c := range cases {
		require.Equal(t, c.Shown, visibleName(c.Raw))
		head := contentDisposition(c.Raw)
		kind, params, err := mime.ParseMediaType(head)
		require.NoError(t, err, head)
		require.Equal(t, "attachment", kind)
		require.Equal(t, c.Shown, params["filename"], "瀏覽器採用的 filename*")

		plain, _, ok := strings.Cut(strings.TrimPrefix(head, `attachment; filename="`), `"; filename*=`)
		require.True(t, ok, head)
		for _, b := range []byte(plain) {
			require.True(t, b >= 0x20 && b < 0x7f, "替代名只含可見的 ASCII：%q", plain)
		}
	}
	for c := rune(0); c <= 0xFFFF; c++ {
		if utf16.IsSurrogate(c) {
			continue
		}
		require.Equal(t, replaced(c), visibleName(string(c)) != string(c), "U+%04X", c)
	}
}
