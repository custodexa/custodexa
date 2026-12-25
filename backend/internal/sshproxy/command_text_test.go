package sshproxy

import (
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// 任意位元組經過正常的還原與輸入解碼後，得到的指令都存得下。
func TestReconstructedCommandsAreStorable(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	pieces := []string{"a", " ", "ls -l", "測試", "\xe6\xb8", "\xff", "\xc0\x80", "\xed\xa0\x80", "\x00", "\x1b[D", "\x1b[K", "\x1b[2;5H", "\x1b", "\x08", "\t", "\r", "\u0301", "\x9b", "\x7f"}
	junk := func() string {
		var b strings.Builder
		for n := rnd.Intn(12); n >= 0; n-- {
			b.WriteString(pieces[rnd.Intn(len(pieces))])
		}
		return b.String()
	}
	ok := func(s string) bool { return utf8.ValidString(s) && !strings.Contains(s, "\x00") }
	var commands, lines int
	for _, protocol := range []string{"ssh", "mssql", "postgres"} {
		p := NewCommandParser(func(cmd string, _ time.Time) {
			commands++
			require.Truef(t, ok(cmd), "%q", cmd)
		}, protocol)
		for range 5000 {
			p.WriteOutput([]byte(junk() + "$ "))
			typeCommand(p, junk())
		}
	}
	buf := NewInputLineBuffer()
	for range 5000 {
		raw, err := json.Marshal(junk())
		require.NoError(t, err)
		msg, err := DecodeMessage([]byte(`{"type":"data","data":` + string(raw) + `}`))
		require.NoError(t, err)
		direct, err := DecodeMessage([]byte("{\"type\":\"data\",\"data\":\"x\xff\xe6\xb8y\\u0000z\"}"))
		require.NoError(t, err)
		for _, l := range buf.Feed([]byte(msg.Data + "\r" + direct.Data + "\r")) {
			if l.Trusted {
				lines++
				require.Truef(t, ok(l.Text), "%q", l.Text)
			}
		}
	}
	t.Logf("核對 %d 筆還原的指令、%d 行輸入", commands, lines)
	require.NotZero(t, commands)
	require.NotZero(t, lines)
}
