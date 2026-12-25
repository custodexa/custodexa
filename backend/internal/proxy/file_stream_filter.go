package proxy

import (
	"errors"

	"github.com/custodexa/backend/pkg/guacamole"
)

// guacAckUnsupported guacamole status UNSUPPORTED（0x0100=256）：
// 向圖形閘道回報這個串流沒有人接收，閘道收到後會自行結束串流並關檔。
const guacAckUnsupported = "256"

// maxBlockedFileStreams 同時記住的檔案串流數。閘道一條連線最多開 64 個串流，
// 超過表示對端行為不正常，結束連線，不讓記錄無限增加。
const maxBlockedFileStreams = 128

var errTooManyFileStreams = errors.New("圖形閘道開啟的檔案串流超過上限")

// fileStreamFilter 不讓檔案內容經圖形通道送往客戶端。下載一律由後端另外提供，
// 與政策允不允許無關，所以這裡不查政策，也不依賴稽核旁路有沒有掛上。
//
// 串流編號會重複使用：同一個編號先後可能是檔案、剪貼簿或聲音，因此以開啟串流的
// 指令決定這個編號目前屬於哪一種。只由讀取圖形閘道的那個 goroutine 使用，不加鎖。
type fileStreamFilter struct {
	blocked map[string]bool
}

// check 判斷一條由圖形閘道送來的指令能不能轉送；ack 非 nil 時 SHALL 送回圖形閘道，
// 讓它結束串流，不會一直等待。
func (f *fileStreamFilter) check(inst *guacamole.Instruction) (forward bool, ack *guacamole.Instruction, err error) {
	switch inst.Opcode {
	case "file": // [stream, mimetype, name]
		return f.block(inst, 0)
	case "body": // [object, stream, mimetype, name]
		return f.block(inst, 1)
	case "audio", "video", "img", "clipboard", "pipe", "argv":
		if len(inst.Args) > 0 {
			delete(f.blocked, inst.Args[0])
		}
	case "blob":
		if len(inst.Args) > 0 && f.blocked[inst.Args[0]] {
			return false, nil, nil
		}
	case "end":
		if len(inst.Args) > 0 && f.blocked[inst.Args[0]] {
			delete(f.blocked, inst.Args[0])
			return false, nil, nil
		}
	}
	return true, nil, nil
}

func (f *fileStreamFilter) block(inst *guacamole.Instruction, streamArg int) (bool, *guacamole.Instruction, error) {
	if len(inst.Args) <= streamArg {
		return false, nil, nil
	}
	stream := inst.Args[streamArg]
	if f.blocked == nil {
		f.blocked = make(map[string]bool)
	}
	if len(f.blocked) >= maxBlockedFileStreams && !f.blocked[stream] {
		return false, nil, errTooManyFileStreams
	}
	f.blocked[stream] = true
	return false, guacamole.NewInstruction("ack", stream, "file transfer unavailable", guacAckUnsupported), nil
}
