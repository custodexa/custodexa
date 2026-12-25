//go:build linux

package shareddrive

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func lockThread() { runtime.LockOSThread() }

// selfReport 第一項是環境變數，其餘是每個描述子指向的對象。
func selfReport() []string {
	out := []string{strings.Join(os.Environ(), "\n")}
	entries, _ := os.ReadDir("/proc/self/fd")
	for _, e := range entries {
		if target, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil {
			out = append(out, e.Name()+" "+target)
		}
	}
	return out
}

// parentMain 測試中的父程序：開一個檔案不關，印出子程序的編號，等著被強制結束。
func parentMain(root string) int {
	m := NewManager(Config{Dir: root})
	s := m.Acquire(context.Background(), "rdp-9999")
	s.name = "guacdrive-rdp-1001"
	f, err := s.Open(context.Background(), "f.txt")
	if err != nil {
		fmt.Println("error", err)
		return 1
	}
	fmt.Println(f.p.pid)
	time.Sleep(time.Minute)
	return 0
}

func startParent(t *testing.T, root string) (pid int, kill func()) {
	t.Helper()
	cmd := exec.Command("/proc/self/exe", testArgParent, root)
	out, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	kill = func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	t.Cleanup(kill)
	line, err := bufio.NewReader(out).ReadString('\n')
	must(t, err)
	pid, err = strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatalf("父程序回報 %q", line)
	}
	return pid, kill
}

// alive 程序是否還在執行（已結束而未回收的不算）。
func alive(pid int) bool {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	_, rest, _ := strings.Cut(string(b), ") ")
	return !strings.HasPrefix(rest, "Z")
}
