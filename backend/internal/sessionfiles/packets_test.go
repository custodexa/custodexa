package sessionfiles

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

func num(v uint32) []byte  { return binary.BigEndian.AppendUint32(nil, v) }
func text(s string) []byte { return append(num(uint32(len(s))), s...) }

func packet(kind byte, parts ...[]byte) []byte {
	body := slices.Concat(parts...)
	return slices.Concat(num(uint32(len(body)+1)), []byte{kind}, body)
}

// modeAttrs 只有權限的屬性
func modeAttrs(mode uint32) []byte { return slices.Concat(num(attrMode), num(mode)) }

const (
	modeDir  = 0o040755
	modeFile = 0o100644
	modeLink = 0o120777
	modePipe = 0o010644
)

type remoteName struct {
	name string
	mode uint32
}

func namePacket(id []byte, names []remoteName) []byte {
	parts := [][]byte{id, num(uint32(len(names)))}
	for _, n := range names {
		parts = append(parts, text(n.name), text("-rw-r--r-- "+n.name), modeAttrs(n.mode))
	}
	return packet(packetName, parts...)
}

// scriptedFolder 每次讀目錄都呼叫 next 取一批；next 回 nil 時結束。stat 回應連結指到的狀態。
type scriptedFolder struct {
	next   func(call int) []remoteName
	stat   func(id []byte) []byte
	reads  atomic.Int64
	closed atomic.Int64
}

func (s *scriptedFolder) serve(ch io.ReadWriter) {
	for calls, stats := 0, 0; ; {
		head := make([]byte, 5)
		if _, err := io.ReadFull(ch, head); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(head)-1)
		if _, err := io.ReadFull(ch, body); err != nil {
			return
		}
		var out []byte
		switch id := body[:4]; head[4] {
		case 1: // 交換版本
			out = packet(2, num(3))
		case 17: // 查狀態；第一次是資料夾本身
			if stats++; stats == 1 || s.stat == nil {
				out = packet(packetAttrs, id, modeAttrs(modeDir))
			} else {
				out = s.stat(id)
			}
		case 11: // 開啟資料夾
			out = packet(packetHandle, id, text("h"))
		case 12: // 讀目錄
			s.reads.Add(1)
			names := s.next(calls)
			if calls++; names == nil {
				out = packet(packetStatus, id, num(statusEOF), text(""), text(""))
			} else {
				out = namePacket(id, names)
			}
		case 4: // 關閉
			s.closed.Add(1)
			out = packet(packetStatus, id, num(0), text(""), text(""))
		default:
			return
		}
		if _, err := ch.Write(out); err != nil {
			return
		}
	}
}

func newScriptedRig(t *testing.T, s *scriptedFolder) *vncRig {
	v := newVNCRig(t)
	v.host.script = s.serve
	return v
}

// batches 把名稱切成每批 size 項，讀完後結束
func batches(names []remoteName, size int) func(int) []remoteName {
	return func(call int) []remoteName {
		if call*size >= len(names) {
			return nil
		}
		return names[call*size : min(len(names), (call+1)*size)]
	}
}

func shuffled(n int) []remoteName {
	out := make([]remoteName, n)
	for i := range out {
		out[i] = remoteName{fmt.Sprintf("%06d", i), modeFile}
	}
	rand.Shuffle(n, func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// 上限以內的資料夾整個讀完：不論主機以什麼順序回，都列出全部裡面排在最前的 5,000 項。
func TestVNCFolderWithinScanLimit(t *testing.T) {
	for _, n := range []int{maxEntries, maxEntries + 1, 20000, maxScan} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s := &scriptedFolder{next: batches(shuffled(n), 100)}
			out, err := newScriptedRig(t, s).list("")
			require.NoError(t, err)
			require.Equal(t, n, out.Total)
			require.Equal(t, n > maxEntries, out.Truncated)
			require.Len(t, out.Entries, maxEntries)
			for i, e := range out.Entries {
				require.Equal(t, fmt.Sprintf("%06d", i), e.Name)
			}
		})
	}
}

// 主機一直有下一批時，讀到上限就停，照樣列出 5,000 項，不等到逾時。
func TestVNCEndlessFolderStopsAtLimit(t *testing.T) {
	const batch = 100
	for name, c := range map[string]struct {
		long  string
		reads int64
	}{
		"筆數":  {"", maxScan/batch + 1},
		"位元組": {strings.Repeat("長", 200), maxScanBytes/(batch*2*600) + 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := &scriptedFolder{next: func(call int) []remoteName {
				out := make([]remoteName, batch)
				for i := range out {
					out[i] = remoteName{fmt.Sprintf("%09d%s", call*batch+i, c.long), modeFile}
				}
				return out
			}}
			out, err := newScriptedRig(t, s).list("")
			require.NoError(t, err)
			require.True(t, out.Truncated)
			require.Len(t, out.Entries, maxEntries)
			require.LessOrEqual(t, out.Total, maxScan)
			require.LessOrEqual(t, s.reads.Load(), c.reads)
			require.EqualValues(t, 1, s.closed.Load(), "停止讀取後正常關閉資料夾")
		})
	}
}

// 停在上限之後，連線仍可查詢已讀到的連結；連結的類型以指到的檔案為準。
func TestVNCLinksResolvedAfterLimit(t *testing.T) {
	s := &scriptedFolder{
		next: func(call int) []remoteName {
			out := make([]remoteName, 1000)
			for i := range out {
				out[i] = remoteName{fmt.Sprintf("%09d", call*1000+i), modeFile}
			}
			if call == 0 {
				out[0].mode = modeLink
			}
			return out
		},
		stat: func(id []byte) []byte { return packet(packetAttrs, id, modeAttrs(modeDir)) },
	}
	out, err := newScriptedRig(t, s).list("")
	require.NoError(t, err)
	require.True(t, out.Truncated)
	require.Equal(t, "000000000", out.Entries[0].Name)
	require.True(t, out.Entries[0].Dir)
	require.False(t, out.Entries[1].Dir)
}

// 讀到上限而可列的不足一份清單：回錯誤，不說成只列出前 5,000 項，也不說成空的。
func TestVNCEndlessUnlistableFolder(t *testing.T) {
	s := &scriptedFolder{next: func(call int) []remoteName {
		out := slices.Repeat([]remoteName{{"p", modePipe}}, 1000)
		if call == 0 {
			out[0] = remoteName{"a", modeFile}
		}
		return out
	}}
	_, err := newScriptedRig(t, s).list("")
	require.Equal(t, KindRead, KindOf(err))
}

// 查詢連結時收到不完整的回應：略過那一項，其餘照列，後端照常執行。
func TestVNCMalformedLinkStatus(t *testing.T) {
	s := &scriptedFolder{
		next: batches([]remoteName{{"a", modeLink}, {"b", modeFile}}, 2),
		stat: func(id []byte) []byte { return packet(packetStatus, id) },
	}
	out, err := newScriptedRig(t, s).list("")
	require.NoError(t, err)
	require.Equal(t, 1, out.Skipped)
	require.Len(t, out.Entries, 1)
}

func TestPacketReaderPassesValidPackets(t *testing.T) {
	id := num(7)
	full := slices.Concat(num(attrSize|attrOwner|attrMode|attrTime|attrExtended), make([]byte, 28), num(2), text("a"), text("b"), text(""), text("c"))
	in := slices.Concat(
		packet(2, num(3), text("ext"), text("1")),
		packet(packetHandle, id, text("h")),
		packet(packetAttrs, id, full),
		packet(packetName, id, num(2), text("a"), text("long a"), full, text("b"), text("long b"), num(0)),
		packet(packetData, id, text(strings.Repeat("內容", 30000))),
		packet(packetData, id, text("")),
		packet(packetStatus, id, num(0), text("ok"), text("")),
		packet(packetStatus, id, num(4)), // 舊的實作可能不附說明
	)
	for name, src := range map[string]io.Reader{"整塊": bytes.NewReader(in), "逐位元組": iotest.OneByteReader(bytes.NewReader(in))} {
		r := &packetReader{src: src}
		got, err := io.ReadAll(r)
		require.NoError(t, err, name)
		require.True(t, bytes.Equal(in, got), name)
		require.False(t, r.cut.Load(), name)
	}
}

// 宣稱的數量或長度超出封包時不交給程式庫：它會照宣稱的數量配置記憶體。
func TestPacketReaderRejectsMalformed(t *testing.T) {
	id := num(7)
	const huge = 0xffffffff
	for name, in := range map[string][]byte{
		"延伸屬性數量":    packet(packetAttrs, id, num(attrExtended), num(huge)),
		"目錄項目的延伸屬性": packet(packetName, id, num(1), text("a"), text("a"), num(attrExtended), num(huge)),
		"目錄項目數量":    packet(packetName, id, num(huge), text("a"), text("a"), num(0)),
		"檔名長度":      packet(packetName, id, num(1), num(huge)),
		"屬性不完整":     packet(packetAttrs, id, num(attrSize), num(1)),
		"狀態不完整":     packet(packetStatus, id),
		"把手不完整":     packet(packetHandle, id, num(9), []byte("h")),
		"沒有內容":      num(0),
		"封包過長":      append(num(maxPacket+1), packetAttrs),
		"封包中途結束":    packet(packetHandle, id, text("handle"))[:12],
	} {
		got, err := io.ReadAll(&packetReader{src: bytes.NewReader(in)})
		require.Error(t, err, name)
		require.Empty(t, got, name)
	}
}

// 大量延伸屬性以配置後的大小計入上限，不只算傳來的位元組。
func TestPacketReaderCountsExtendedAttributes(t *testing.T) {
	const each = 20000
	item := slices.Concat(num(1), text("a"), text("a"), num(attrExtended), num(each), make([]byte, each*8))
	r := &packetReader{src: bytes.NewReader(slices.Repeat(packet(packetName, num(7), item), 60))}
	got, err := io.ReadAll(r)
	require.NoError(t, err)
	require.True(t, r.cut.Load())
	require.Less(t, len(got), maxScanBytes/4, "依配置量約為傳輸量的五倍計算")
	require.True(t, bytes.HasSuffix(got, packet(packetStatus, num(7), num(statusEOF), num(0), num(0))))
}
