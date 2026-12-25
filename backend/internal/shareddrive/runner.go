package shareddrive

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// maxReplyBytes 一列回覆的上限；5,000 項、每項名稱最長時仍遠低於此值。
const maxReplyBytes = 32 << 20

// stopWait 強制結束子程序之後，等它真正離開的時間。
const stopWait = 5 * time.Second

// runner 啟動子程序。欄位只在測試中改成別的進入點。
type runner struct {
	exe string
	arg string
	// uncheckedPath 不在父程序先檢查路徑字面
	uncheckedPath bool
}

func defaultRunner() runner { return runner{exe: "/proc/self/exe", arg: ChildArg} }

// process 一個執行中的子程序。
type process struct {
	pid     int
	kill    func()
	stdin   *os.File
	reply   *os.File
	lines   *bufio.Reader
	content *os.File
	stderr  *boundedBuffer
	done    chan struct{}
	unwatch func() bool
}

// start 啟動子程序並送出要求。lifetime 結束時子程序一併結束。
func (r runner) start(lifetime context.Context, root *os.File, req request) (*process, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	replyR, replyW, err := os.Pipe()
	if err != nil {
		closeAll(inR, inW)
		return nil, err
	}
	contentR, contentW, err := os.Pipe()
	if err != nil {
		closeAll(inR, inW, replyR, replyW)
		return nil, err
	}
	p := &process{stdin: inW, reply: replyR, lines: bufio.NewReader(replyR), content: contentR,
		stderr: &boundedBuffer{max: 4 << 10}, done: make(chan struct{})}

	cmd := exec.Command(r.exe, r.arg)
	// 非 nil 的空集合才會真的清空；nil 會繼承後端的環境，其中有金鑰與資料庫密碼
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin = inR
	cmd.Stdout, cmd.Stderr = p.stderr, p.stderr
	cmd.WaitDelay = stopWait
	cmd.ExtraFiles = []*os.File{root, replyW, contentW} // 依序為 3、4、5
	cmd.SysProcAttr = helperProcAttr()

	started := make(chan error, 1)
	go func() {
		// 「父程序結束時一併結束」跟著啟動它的執行緒，所以這條執行緒要留到子程序離開
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		started <- nil
		_ = cmd.Wait()
		close(p.done)
	}()
	err = <-started
	closeAll(inR, replyW, contentW)
	if err != nil {
		closeAll(inW, replyR, contentR)
		return nil, err
	}
	p.pid = cmd.Process.Pid
	p.kill = sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		// 子程序卡在核心裡時不會立刻離開；關掉讀取端讓等待中的呼叫端先返回
		closeAll(p.stdin, p.reply, p.content)
	})
	p.unwatch = context.AfterFunc(lifetime, p.kill)
	if err := p.send(req); err != nil {
		p.stop()
		return nil, err
	}
	return p, nil
}

// stop 結束子程序並等它離開（有上限）。可重複呼叫。
func (p *process) stop() {
	p.unwatch()
	p.kill()
	select {
	case <-p.done:
	case <-time.After(stopWait):
	}
}

func (p *process) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = p.stdin.Write(append(b, '\n'))
	return err
}

// receive 讀一列回覆；子程序回報的錯誤轉成 *Error。
func (p *process) receive() (*reply, error) {
	var line []byte
	for {
		part, err := p.lines.ReadSlice('\n')
		line = append(line, part...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
		if len(line) > maxReplyBytes {
			return nil, newError(CodeRead, "reply too long")
		}
	}
	var r reply
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, err
	}
	if r.Err != "" {
		return nil, newError(r.Err, r.Detail)
	}
	return &r, nil
}

// exchange 在 ctx 期限內完成一次往返；逾期或取消時結束子程序，之後不能再用。
func (p *process) exchange(ctx context.Context, fn func() (*reply, error)) (*reply, error) {
	stopWatch := context.AfterFunc(ctx, p.kill)
	defer stopWatch()
	r, err := fn()
	if err == nil {
		return r, nil
	}
	var known *Error
	if errors.As(err, &known) {
		return nil, known
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, newError(CodeTimeout, "deadline")
	case ctx.Err() != nil:
		return nil, newError(CodeClosed, "cancelled")
	}
	return nil, newError(CodeRead, "helper stopped")
}

// once 執行一次就結束的動作。
func (r runner) once(ctx context.Context, root *os.File, req request) (*reply, error) {
	if err := ctx.Err(); err != nil {
		return nil, newError(CodeClosed, "cancelled")
	}
	p, err := r.start(ctx, root, req)
	if err != nil {
		log.Printf("[SharedDrive] 檔案動作無法啟動: op=%s err=%v", req.Op, err)
		return nil, newError(CodeRead, "helper not started")
	}
	defer p.stop()
	rep, err := p.exchange(ctx, p.receive)
	if err != nil && ctx.Err() == nil {
		p.logDiagnostics(req.Op)
	}
	return rep, err
}

// logDiagnostics 子程序有診斷輸出時記一列；內容跳脫，不會變成多列。
func (p *process) logDiagnostics(op string) {
	p.stop()
	if s := strings.TrimSpace(p.stderr.String()); s != "" {
		log.Printf("[SharedDrive] 檔案動作的診斷: op=%s %q", op, s)
	}
}

func closeAll(files ...*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}

// boundedBuffer 只留前 max 個位元組，其餘丟棄。
type boundedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// File 一個已檢查並開啟的檔案。讀到的一定是檢查過的那一個，名稱之後被刪除、改名或換掉都不影響。
// 不可同時由多個 goroutine 使用；用完 SHALL 呼叫 Close。
type File struct {
	s         *Session
	p         *process
	info      FileInfo
	remaining int64
}

// Info 開檔時的狀態。
func (f *File) Info() FileInfo { return f.info }

// Inspect 再查一次同一個檔案的狀態，含有沒有程式以可寫入的方式開著。
func (f *File) Inspect(ctx context.Context) (FileInfo, error) {
	r, err := f.p.exchange(ctx, func() (*reply, error) {
		if err := f.p.send(command{Stat: true}); err != nil {
			return nil, err
		}
		return f.p.receive()
	})
	if err != nil {
		return FileInfo{}, f.s.closedOr(err)
	}
	if r.Info == nil {
		return FileInfo{}, newError(CodeRead, "reply")
	}
	return *r.Info, nil
}

// ReadChunk 讀下一段到 buf（一次最多 ChunkSize），總量不超過開檔時的大小。
// 讀完回 io.EOF；檔案變短而提早讀到結尾時回 io.ErrUnexpectedEOF。
// ctx 逾期或取消後這個 File 不能再用。
func (f *File) ReadChunk(ctx context.Context, buf []byte) (int, error) {
	if f.remaining <= 0 {
		return 0, io.EOF
	}
	want := int(min(f.remaining, int64(len(buf)), ChunkSize))
	n := 0
	_, err := f.p.exchange(ctx, func() (*reply, error) {
		if err := f.p.send(command{Read: want}); err != nil {
			return nil, err
		}
		r, err := f.p.receive()
		if err != nil {
			return nil, err
		}
		if r.N < 0 || r.N > want {
			return nil, newError(CodeRead, "reply")
		}
		n, err = io.ReadFull(f.p.content, buf[:r.N])
		return r, err
	})
	if err != nil {
		return 0, f.s.closedOr(err)
	}
	if n == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	f.remaining -= int64(n)
	return n, nil
}

// Close 結束讀取。可重複呼叫。
func (f *File) Close() error {
	f.p.stop()
	return nil
}
