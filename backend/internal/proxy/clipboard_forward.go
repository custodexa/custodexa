package proxy

import (
	"encoding/base64"
	"log"
	"sync"

	"github.com/custodexa/backend/pkg/guacamole"
)

// clipboardForwardLog 單方向的剪貼簿轉送紀錄：每筆串流結束時在服務日誌記一行，
// 讓維運人員判斷內容有沒有通過平台。
//
// 與 ClipboardTap 分開：後者在轉送之前觀察，只收文字且會截斷，用途是稽核留存。
// 這裡在寫入下一段之後才觀察，所以知道寫入結果，大小也是完整的。
//
// 日誌只有編號、方向、大小與結果。用戶端給的文字（MIME、檔名、串流編號）一律不寫。
type clipboardForwardLog struct {
	// mu 轉送在泵上，收線結算在 Close 的呼叫者上，兩者並行
	mu        sync.Mutex
	sessionID uint
	direction string // send / recv
	logf      func(format string, args ...any)
	// streams 尚未結束的剪貼簿串流：編號對應已轉送的位元組數
	streams map[string]int
	closed  bool
}

func newClipboardForwardLog(sessionID uint, direction string) *clipboardForwardLog {
	return &clipboardForwardLog{
		sessionID: sessionID,
		direction: direction,
		logf:      log.Printf,
		streams:   make(map[string]int),
	}
}

// openedStream 開啟串流的指令所用的編號；不是這類指令時 ok 為 false。
func openedStream(inst *guacamole.Instruction) (index string, ok bool) {
	pos := 0
	switch inst.Opcode {
	case "clipboard", "file", "pipe", "argv", "audio", "video", "img":
	case "put", "body": // 第一個參數是物件編號
		pos = 1
	default:
		return "", false
	}
	if len(inst.Args) <= pos {
		return "", false
	}
	return inst.Args[pos], true
}

// Observe 在指令寫入下一段之後呼叫。forwarded 為 false 代表寫入失敗，或平台決定不轉送：
// 不轉送的檔案指令也要經過這裡，因為它同樣會佔用串流編號。
func (l *clipboardForwardLog) Observe(inst *guacamole.Instruction, forwarded bool) {
	if l == nil || inst == nil {
		return
	}
	defer l.recoverPanic()
	l.mu.Lock()
	defer l.mu.Unlock()

	if index, ok := openedStream(inst); ok {
		// 編號改給新的串流用，舊的不會再有結束指令
		l.finish(index, false)
		if inst.Opcode != "clipboard" {
			return
		}
		l.streams[index] = 0
		// 收線結算之後才到的開啟指令沒有人會再結算，當場記完
		if !forwarded || l.closed {
			l.finish(index, false)
		}
		return
	}
	if len(inst.Args) == 0 {
		return
	}
	index := inst.Args[0]
	switch inst.Opcode {
	case "blob":
		size, open := l.streams[index]
		if !open {
			return
		}
		if !forwarded {
			l.finish(index, false)
			return
		}
		if len(inst.Args) > 1 {
			// 無法解碼時仍計入已解出的部分
			data, _ := base64.StdEncoding.DecodeString(inst.Args[1])
			l.streams[index] = size + len(data)
		}
	case "end":
		l.finish(index, forwarded)
	}
}

// FinishOpen 收線結算：還沒結束的串流各記一行未成功。之後到達的寫入結果不再重複記。
func (l *clipboardForwardLog) FinishOpen() {
	if l == nil {
		return
	}
	defer l.recoverPanic()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for index := range l.streams {
		l.finish(index, false)
	}
}

// finish 結束一筆串流並記一行；編號不是進行中的剪貼簿串流時不做事。呼叫端已持有 l.mu。
func (l *clipboardForwardLog) finish(index string, forwarded bool) {
	size, open := l.streams[index]
	if !open {
		return
	}
	delete(l.streams, index)
	l.logf("[Clipboard] session=%d direction=%s bytes=%d forwarded=%t", l.sessionID, l.direction, size, forwarded)
}

// recoverPanic 紀錄只供診斷，出錯時不得中斷轉送或收線。
func (l *clipboardForwardLog) recoverPanic() {
	if r := recover(); r != nil {
		log.Printf("[Tunnel] 剪貼簿轉送紀錄失敗，會話不受影響: session=%d direction=%s", l.sessionID, l.direction)
	}
}
