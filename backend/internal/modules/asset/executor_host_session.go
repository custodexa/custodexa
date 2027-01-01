package asset

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/custodexa/backend/internal/model"
	"golang.org/x/crypto/ssh"
)

type hostCommand string

const (
	hostReady                    = "CXP_ROOT_READY"
	hostPrompt                   = "CXP_root_PASSWORD>"
	hostRoot         hostCommand = `sh -c 'sh -c "echo; echo ` + hostReady + `" || exit 1; while IFS= read -r l; do [ "$l" = CXP_BEGIN ] && exec sh -s; done'`
	hostNoPassword   hostCommand = "env LC_ALL=C sudo -n " + hostRoot
	hostPassword     hostCommand = "env LC_ALL=C sudo -k -S -p 'CXP_%U_PASSWORD>' " + hostRoot
	hostValidate     hostCommand = "env LC_ALL=C sudo -n -v"
	hostReadyTimeout             = 30 * time.Second
	hostOutputLimit              = 1 << 20
	hostCloseGrace               = time.Second
	// 一條連線從底層收到的總量，含交握與加密的額外位元組。內容另有 hostOutputLimit，
	// 這個上限管的是不進輸出串流的部分：全域請求、開通道、通道請求與 ping。
	// 必須遠低於程式庫主動重新交換金鑰的門檻（最低 1 GiB）：主動發起而對端不回應時，
	// 關閉連線也叫不醒程式庫的讀取迴圈。
	hostReceiveLimit = 8 << 20
)

var errHostReceiveLimit = errors.New("主機送來的資料超過上限")

// 在底層讀取時計數，超過上限就關閉連線。
type hostSocket struct {
	net.Conn
	close    context.CancelFunc
	received atomic.Int64
}

func (s *hostSocket) wrap(conn net.Conn) net.Conn { s.Conn = conn; return s }
func (s *hostSocket) over() bool                  { return s.received.Load() > hostReceiveLimit }
func (s *hostSocket) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if s.received.Add(int64(n)) > hostReceiveLimit {
		s.close()
		return 0, errHostReceiveLimit
	}
	return n, err
}

// ctx 在總期限或呼叫 close 時結束，連線隨之關閉；所有主動關閉都走 close。
type hostConnection struct {
	client       *ssh.Client
	socket       *hostSocket
	ctx          context.Context
	close        context.CancelFunc
	readyTimeout time.Duration
	// ready 收到 root 就緒字串之後、送出腳本之前呼叫；可為 nil
	ready  func()
	output atomic.Int64
	// settle 失敗定案之後、偵錯查詢之前呼叫，見 hostRequest；為 nil 時不產生偵錯資訊，也不查詢
	settle func(hostRunResult) (proceed bool, skip string)
	names  hostNames
	// dialed 連線並登入的耗時；began 開始取得 root 的時刻
	dialed time.Duration
	began  time.Time
	// probeTimeout 與 probeWith 測試接縫：查詢的時限，以及代替查詢的函式
	probeTimeout time.Duration
	probeWith    func(rules bool) hostProbeResult
}

type hostSession struct {
	exit, prompts                                  int
	needsPassword, denied, notAllowed, tty         bool
	ready                                          func()
	mu                                             sync.Mutex
	timer                                          *time.Timer
	deadline                                       time.Time
	ctx                                            context.Context
	timeout                                        time.Duration
	in                                             io.WriteCloser
	cmd                                            hostCommand
	sent, rejected, passwordSent, incorrect, ended bool
	began, exited                                  atomic.Bool
	lingering                                      sync.Once
	finish                                         *time.Timer
	prefix                                         string
	scanned                                        int
	pending                                        []byte
	stdout                                         bytes.Buffer
	reason                                         string
	// passwordBegun 已開始寫出密碼，可能只寫出一部分；passwordSent 是整段都寫出
	passwordBegun bool
	// raw 主機在標準錯誤的開頭一段，只在記憶體中供分類與取片段；overflow 表示後面還有
	raw      []byte
	overflow bool
	// reached 收到過就緒字串；validated 為確認原因時另外執行的 hostValidate
	reached   bool
	validated *hostSession
}

// 兩條輸出串流與同一次連線的所有步驟共用上限。超量時關閉連線，解除可能阻塞的輸入。
type hostStream struct {
	conn  *hostConnection
	write func([]byte)
}

func (w hostStream) Write(p []byte) (int, error) {
	if w.conn.output.Add(int64(len(p))) > hostOutputLimit {
		w.conn.close()
		return 0, io.ErrShortBuffer
	}
	w.write(p)
	return len(p), nil
}

// 僅留下一次比對所需的尾段，跨封包的提示也只算一次。
func (s *hostSession) stderr(password []byte) func([]byte) {
	const tty = "must have a tty to run sudo"
	const need = "a password is required"
	const deny = "may not run sudo on"
	const notAllowed = "is not allowed to execute"
	const incorrect = "incorrect password attempt"
	const keep = max(len(incorrect), len(tty), len(need), len(deny), len(notAllowed), len(hostPrompt)) - 1
	var tail []byte
	return func(p []byte) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.sent || s.rejected {
			return
		}
		n := min(len(p), hostMessageKeep-len(s.raw))
		s.raw, s.overflow = append(s.raw, p[:n]...), s.overflow || n < len(p)
		data := append(tail, p...)
		s.incorrect = s.incorrect || bytes.Contains(data, []byte(incorrect))
		s.tty = s.tty || bytes.Contains(data, []byte(tty))
		s.needsPassword = s.needsPassword || bytes.Contains(data, []byte(need))
		s.denied = s.denied || bytes.Contains(data, []byte(deny))
		s.notAllowed = s.notAllowed || bytes.Contains(data, []byte(notAllowed))
		start := max(0, len(tail)-len(hostPrompt)+1)
		s.prompts += bytes.Count(data[start:], []byte(hostPrompt))
		if s.cmd == hostPassword && s.prompts > 0 && s.active() {
			if s.prompts >= 2 {
				s.rejected = true
				s.finishSoon()
				s.in.Close()
			} else if password != nil && !s.ended {
				line := append(bytes.Clone(password), '\n')
				s.passwordBegun = true
				_, err := s.in.Write(line)
				clear(line)
				password = nil
				if err != nil {
					s.reason = model.ExecutorHostRootNotReady
					return
				}
				s.passwordSent = true
				if s.timer.Stop() {
					s.arm()
				} else {
					s.reason = model.ExecutorHostRootNotReady
				}
			}
		}
		tail = bytes.Clone(data[max(0, len(data)-keep):])
	}
}

// 即使計時器回呼尚未獲得排程，超時後也不得寫入。
func (s *hostSession) active() bool {
	return s.reason == "" && s.ctx.Err() == nil && time.Now().Before(s.deadline)
}
func (s *hostSession) arm() {
	s.deadline = time.Now().Add(s.timeout)
	s.timer.Reset(s.timeout)
}

// 標準輸出與錯誤各由一條串流送達，送出決策及輸入共用同一把鎖。
func (s *hostSession) receive(p, script []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd == hostValidate || s.rejected || (s.ended && !s.sent) {
		return
	}
	if s.sent {
		s.collect(p)
		return
	}
	// 上一段未換行且已過長時，不必反覆掃描完整的啟動文字。
	offset := len(s.pending)
	s.pending = append(s.pending, p...)
	for {
		n := bytes.IndexByte(s.pending[offset:], '\n')
		if n < 0 {
			return
		}
		line, rest := s.pending[:offset+n], s.pending[offset+n+1:]
		offset = 0
		s.pending = rest
		if string(line) != hostReady {
			continue
		}
		if !s.active() || !s.timer.Stop() {
			return
		}
		s.reached = true
		if s.ready != nil {
			s.ready()
		}
		// 通知要寫資料庫，期間連線可能已關閉、指令可能已結束。結束通知的處理在等這把鎖，所以看 exited 而不是 ended
		if s.ctx.Err() != nil || s.exited.Load() {
			s.reason = model.ExecutorHostRootNotReady
			return
		}
		s.began.Store(true)
		n, err := s.in.Write(append([]byte("CXP_BEGIN\n"), script...))
		s.sent = n > 0
		s.began.Store(s.sent)
		if n == 0 {
			s.reason = model.ExecutorHostRootNotReady
		} else if err != nil {
			s.reason = model.ExecutorHostInterrupted
		}
		s.in.Close()
		s.collect(rest)
		s.pending = nil
		return
	}
}

func (c *hostConnection) run(ctx context.Context, cmd hostCommand, password, script []byte, prefix string) *hostSession {
	r := &hostSession{raw: make([]byte, 0, hostMessageKeep), prefix: prefix, exit: -1, ctx: c.ctx, cmd: cmd, timeout: c.readyTimeout, ready: c.ready}
	switch cmd {
	case hostRoot, hostPassword, hostNoPassword, hostValidate:
	default:
		r.reason = model.ExecutorHostParamInvalid
		return r
	}
	r.deadline = time.Now().Add(r.timeout)
	var expired atomic.Bool
	r.timer = time.AfterFunc(r.timeout, func() { expired.Store(true); c.close() })
	r.finish = time.AfterFunc(time.Hour, c.close)
	r.finish.Stop()
	done := make(chan struct{})
	go func(s *hostSession) { defer close(done); s.exchange(c, password, script) }(r)
	if !c.settled(done) {
		// 原物件仍可能被寫入，另以是否動手送過腳本判定；送過就是結果未知。
		r = &hostSession{cmd: cmd, exit: -1, sent: r.began.Load()}
	}
	switch {
	case r.rejected:
		if r.passwordSent {
			r.reason = model.ExecutorHostEscalationPasswordRejected
		} else {
			r.reason = model.ExecutorHostRootNotReady
		}
	case c.output.Load() > hostOutputLimit || c.socket.over():
		r.reason = model.ExecutorHostOutputLimit
	case !r.sent && r.exit < 0:
		r.reason = model.ExecutorHostRootNotReady
	case !r.sent && (expired.Load() || ctx.Err() != nil) && !r.ended:
		r.reason = model.ExecutorHostRootNotReady
	case r.sent && errors.Is(ctx.Err(), context.DeadlineExceeded):
		r.reason = model.ExecutorHostTimeout
	case r.sent && r.exit < 0:
		r.reason = model.ExecutorHostInterrupted
	}
	return r
}

// 連線關閉後程式庫通常立即放行。個別情況下它不會放行，仍要準時回傳，不占住工作者。
func (c *hostConnection) settled(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	case <-c.ctx.Done():
	}
	select {
	case <-done:
		return true
	case <-time.After(hostCloseGrace):
		return false
	}
}

type hostStdin struct{ ssh.Channel }

func (in hostStdin) Close() error { return in.CloseWrite() }

// 只關寫入端，保留讀取結束列和延遲輸出的時間。
func (s *hostSession) finishSoon() {
	s.timer.Stop()
	s.linger()
}

// 不取鎖。寫入可能正握著鎖等對端，收尾計時不能跟著等。
func (s *hostSession) linger() {
	s.lingering.Do(func() { s.finish.Reset(5 * time.Second) })
}

func (s *hostSession) collect(p []byte) {
	old := s.stdout.Len()
	s.stdout.Write(p)
	out := s.stdout.Bytes()
	for s.scanned < len(out) {
		n := bytes.IndexByte(out[old:], '\n')
		if n < 0 {
			return
		}
		line := out[s.scanned : old+n]
		old += n + 1
		s.scanned = old
		if bytes.HasPrefix(line, []byte(s.prefix+" end ")) {
			var check hostRunResult
			check.Phase = "write"
			if bytes.HasPrefix(line, []byte(s.prefix+" end fail check ")) {
				check.Phase = "check"
			}
			if check.consume(string(line[len(s.prefix)+1:]), new([]string)) && check.EndReceived {
				s.finishSoon()
			}
		}
	}
}

// ssh.Session.Wait 要等通道關閉才能看到結束碼，因此直接處理工作階段的請求。
func (s *hostSession) exchange(c *hostConnection, password, script []byte) {
	defer s.finish.Stop()
	defer s.timer.Stop()
	if s.cmd == hostValidate {
		// 前一個通道可能是因為斷線才結束。先確認連線還在，否則開通道的等待可能沒有人喚醒。
		if _, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
			s.reason = model.ExecutorHostRootNotReady
			return
		}
	}
	ch, requests, err := c.client.OpenChannel("session", nil)
	if err != nil {
		s.reason = model.ExecutorHostRootNotReady
		return
	}
	defer ch.Close()
	exits := s.serve(requests)
	s.in = hostStdin{ch}
	ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{string(s.cmd)}))
	if err != nil || !ok {
		s.reason = model.ExecutorHostRootNotReady
		return
	}
	if s.cmd == hostValidate {
		s.in.Close()
	}
	var wg sync.WaitGroup
	wg.Go(func() { io.Copy(hostStream{c, s.stderr(password)}, ch.Stderr()) })
	wg.Go(func() { io.Copy(hostStream{c, func(p []byte) { s.receive(p, script) }}, ch) })
	for code := range exits {
		s.mu.Lock()
		if !s.ended {
			s.exit, s.ended = code, true
			s.finishSoon()
		}
		s.mu.Unlock()
	}
	wg.Wait()
}

// 從開通道起持續取走請求，不等任何共用的鎖。請求沒有取走時，程式庫會停止讀取整條連線，
// 連「連線已關閉」都收不到。只轉交第一個結束通知，以訊號結束時為 -1。
func (s *hostSession) serve(requests <-chan *ssh.Request) <-chan int {
	exits := make(chan int, 1)
	go func() {
		defer close(exits)
		for req := range requests {
			code := -1
			switch {
			case req.Type == "exit-status" && len(req.Payload) == 4:
				code = int(binary.BigEndian.Uint32(req.Payload))
			case req.Type != "exit-signal":
				req.Reply(false, nil)
				continue
			}
			s.exited.Store(true)
			s.linger()
			select {
			case exits <- code:
			default:
			}
		}
	}()
	return exits
}

func (c *hostConnection) notReady(ctx context.Context, s *hostSession) string {
	switch {
	case s.reason != "":
		return s.reason
	case s.cmd == hostRoot || s.exit == 0:
		return model.ExecutorHostRootNotReady
	case s.passwordSent && s.incorrect:
		return model.ExecutorHostEscalationPasswordRejected
	case s.passwordSent:
		return model.ExecutorHostEscalationDenied
	case s.exit == 127:
		return model.ExecutorHostSudoMissing
	case s.cmd == hostPassword && s.notAllowed:
		return model.ExecutorHostEscalationDenied
	case s.cmd == hostNoPassword:
		v := c.run(ctx, hostValidate, nil, nil, "")
		s.validated = v
		switch {
		case v.reason != "":
			return v.reason
		case v.exit == 0 && (s.needsPassword || s.notAllowed):
			// 有免密碼的規則，但不含平台要執行的指令
			return model.ExecutorHostEscalationDenied
		case v.needsPassword:
			return model.ExecutorHostEscalationNeedsPassword
		case v.denied:
			return model.ExecutorHostEscalationDenied
		case v.tty:
			return model.ExecutorHostSudoRequiresTTY
		}
	}
	if s.tty {
		return model.ExecutorHostSudoRequiresTTY
	}
	return model.ExecutorHostEscalationUnavailable
}
