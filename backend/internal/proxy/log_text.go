package proxy

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gorilla/websocket"
)

// logTextMaxBytes 單一段外來文字寫進日誌的長度上限（跳脫之後）
const logTextMaxBytes = 128

// logText 把不是平台自己產生的文字轉成可以寫進日誌的形式：瀏覽器與圖形閘道送來的，
// 以及使用者填的網址參數與資產設定。一般文字（含中文）原樣輸出。
//
// 換行與其他不可見字元一律跳脫，否則一段文字就能偽造出另一行紀錄。方括號也跳脫：
// 日誌以「[名稱]」標示來源並以此搜尋，不換行也可能被當成該來源的紀錄。
func logText(s string) string {
	var b strings.Builder
	for _, r := range s {
		var piece string
		switch r {
		case '[':
			piece = `\x5b`
		case ']':
			piece = `\x5d`
		default:
			q := strconv.Quote(string(r))
			piece = q[1 : len(q)-1]
		}
		if b.Len()+len(piece) > logTextMaxBytes {
			fmt.Fprintf(&b, "...(%d bytes)", len(s))
			return b.String()
		}
		b.WriteString(piece)
	}
	return b.String()
}

// logSafeCloseError 瀏覽器關閉連線時附的文字會出現在錯誤訊息裡，換成可以寫進日誌的版本；
// 型別與關閉代碼不變。其他錯誤原樣回傳。
func logSafeCloseError(err error) error {
	var closed *websocket.CloseError
	if !errors.As(err, &closed) {
		return err
	}
	return &websocket.CloseError{Code: closed.Code, Text: logText(closed.Text)}
}
