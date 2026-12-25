package shareddrive

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// DefaultMinFree 可用空間的預設門檻。
const DefaultMinFree uint64 = 5 << 30

// ParseSize 解析空間大小：整數，可帶 K、M、G、T 與可省略的 B 或 iB（1024 進位，不分大小寫）。
func ParseSize(s string) (uint64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	digits := strings.TrimRight(t, "KMGTIB ")
	unit := strings.TrimSpace(t[len(digits):])
	shift, ok := map[string]uint{
		"": 0, "B": 0,
		"K": 10, "KB": 10, "KIB": 10,
		"M": 20, "MB": 20, "MIB": 20,
		"G": 30, "GB": 30, "GIB": 30,
		"T": 40, "TB": 40, "TIB": 40,
	}[unit]
	n, err := strconv.ParseUint(digits, 10, 64)
	// 上限留出計算恢復值的餘裕
	if !ok || err != nil || n > (math.MaxUint64/2)>>shift {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n << shift, nil
}

// space 一次查得的可用空間。
type space struct {
	free uint64
	// memory 放在記憶體檔案系統：大小已由掛載限制，不套用門檻
	memory bool
}

// spaceGate 可用空間的兩段判斷：低於門檻就進入，回到門檻的 1.2 倍以上才離開，避免來回切換。
type spaceGate struct {
	min uint64
	low bool
}

// resume 恢復的界線。不能整除時往上取，才不會在還差一點的時候就恢復。
func (g *spaceGate) resume() uint64 { return g.min + (g.min+4)/5 }

// update 依新的可用空間更新狀態，回傳狀態有沒有改變。
func (g *spaceGate) update(s space) bool {
	was := g.low
	switch {
	case g.min == 0 || s.memory:
		g.low = false
	case g.low:
		g.low = s.free < g.resume()
	default:
		g.low = s.free < g.min
	}
	return g.low != was
}

// LowSpace 進入空間不足狀態時的數字（位元組）。
type LowSpace struct {
	Free   uint64
	Min    uint64
	Resume uint64
}
