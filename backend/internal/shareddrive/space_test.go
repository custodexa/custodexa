package shareddrive

import "testing"

// 低於門檻進入，回到門檻的 1.2 倍才離開；門檻為 0 與放在記憶體時不套用
func TestSpaceGate(t *testing.T) {
	const min = 1000
	for _, tc := range []struct {
		name string
		min  uint64
		mem  bool
		free []uint64
		want []bool
	}{
		{"進入、維持、恢復、再進入", min, false,
			[]uint64{5000, 1000, 999, 0, 1000, 1199, 1200, 1000, 999}, []bool{false, false, true, true, true, true, false, false, true}},
		{"門檻的 1.2 倍不是整數", 1001, false, []uint64{1000, 1201, 1202}, []bool{true, true, false}},
		// 檔案系統以區塊回報可用空間：1,000 個 4 KiB 區塊低於 3,413,334 的 1.2 倍（4,096,000.8）
		{"整區塊的可用空間略低於 1.2 倍", 3413334, false, []uint64{3413333, 1000 * 4096, 1000*4096 + 1}, []bool{true, true, false}},
		{"關閉", 0, false, []uint64{0, 1}, []bool{false, false}},
		{"記憶體", min, true, []uint64{0, 999}, []bool{false, false}},
	} {
		g := spaceGate{min: tc.min}
		for i, free := range tc.free {
			was := g.low
			changed := g.update(space{free: free, memory: tc.mem})
			if g.low != tc.want[i] || changed != (was != g.low) {
				t.Errorf("%s：第 %d 次可用 %d，不足 = %v（改變 %v），want %v", tc.name, i+1, free, g.low, changed, tc.want[i])
			}
		}
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]uint64{
		"0": 0, "5G": 5 << 30, "5g": 5 << 30, " 5 GB ": 5 << 30, "512MiB": 512 << 20, "1024": 1024, "2T": 2 << 40, "8K": 8 << 10,
	} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("%q = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "G", "-1", "1.5G", "5 X", "5GG", "20%", "99999999999T", "18446744073709551615"} {
		if got, err := ParseSize(in); err == nil {
			t.Errorf("%q 應該無效，得到 %d", in, got)
		}
	}
}
