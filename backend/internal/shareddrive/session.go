package shareddrive

import (
	"context"
	"log"
	"sync"
	"time"
)

// Session 一條 RDP 連線的共用磁碟。讀取以連線目錄為範圍，目錄名不接受客戶端指定。
type Session struct {
	m         *Manager
	name      string
	drivePath string
	status    Status

	// ctx 在連線結束時取消，進行中的列目錄與讀檔隨之中止
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	id      uint
	closed  bool
	ops     sync.WaitGroup
	endOnce sync.Once
	ended   chan struct{}
}

// Status 建立連線時決定的狀態。
func (s *Session) Status() Status { return s.status }

// DrivePath 交給圖形閘道的磁碟目錄；空字串代表這次連線沒有共用磁碟。
func (s *Session) DrivePath() string { return s.drivePath }

// Bind 記下會話編號，之後可以用 Lookup 找到。連線已結束時不登記。
func (s *Session) Bind(sessionID uint) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || sessionID == 0 {
		return
	}
	s.id = sessionID
	s.m.byID[sessionID] = s
}

// UploadBlock 目前擋下新上傳的原因碼；空字串代表不擋。只決定新的上傳，進行中的不受影響。
func (s *Session) UploadBlock() string {
	switch s.status {
	case StatusLowSpace:
		return ReasonLowSpace
	case StatusUnavailable:
		return ReasonUnavailable
	case StatusAvailable:
		if s.m.lowSpace() {
			return ReasonLowSpace
		}
	}
	return ""
}

// begin 登記一個進行中的動作；連線已結束或沒有共用磁碟時回錯。
func (s *Session) begin() error {
	if s.status != StatusAvailable {
		return newError(CodeUnavailable, string(s.status))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return newError(CodeClosed, "session ended")
	}
	s.ops.Add(1)
	return nil
}

// List 列出目錄內的一個資料夾；relPath 是相對路徑，空字串為最上層。
func (s *Session) List(ctx context.Context, relPath string) (*Listing, error) {
	if err := s.checkPath(relPath); err != nil {
		return nil, err
	}
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.ops.Done()
	ctx, cancel := context.WithTimeout(ctx, s.m.time.listTimeout)
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()
	r, err := s.m.run.once(ctx, s.m.rootFile(), request{Op: opList, Dir: s.name, Path: relPath, Limit: MaxEntries})
	if err != nil {
		return nil, s.closedOr(err)
	}
	if r.Listing == nil {
		return nil, newError(CodeRead, "reply")
	}
	return r.Listing, nil
}

// Open 檢查並開啟一個檔案。連線結束時檔案隨之關閉；ctx 只管開檔這一步。
func (s *Session) Open(ctx context.Context, relPath string) (*File, error) {
	if relPath == "" {
		return nil, newError(CodeInvalidPath, "path")
	}
	if err := s.checkPath(relPath); err != nil {
		return nil, err
	}
	if err := s.begin(); err != nil {
		return nil, err
	}
	p, err := s.m.run.start(s.ctx, s.m.rootFile(), request{Op: opRead, Dir: s.name, Path: relPath})
	if err != nil {
		s.ops.Done()
		log.Printf("[SharedDrive] 檔案動作無法啟動: op=%s err=%v", opRead, err)
		return nil, s.closedOr(newError(CodeRead, "helper not started"))
	}
	go func() { // 動作跟著子程序結束，不依賴呼叫端記得關檔
		<-p.done
		s.ops.Done()
	}()
	ctx, cancel := context.WithTimeout(ctx, s.m.time.openTimeout)
	defer cancel()
	r, err := p.exchange(ctx, p.receive)
	if err == nil && r.Info == nil {
		err = newError(CodeRead, "reply")
	}
	if err != nil {
		if CodeOf(err) == CodeRead {
			p.logDiagnostics(opRead)
		}
		p.stop()
		return nil, s.closedOr(err)
	}
	return &File{s: s, p: p, info: *r.Info, remaining: r.Info.Size}, nil
}

func (s *Session) checkPath(relPath string) error {
	if s.m.run.uncheckedPath {
		return nil
	}
	_, err := splitPath(relPath)
	return err
}

// closedOr 連線在動作期間結束時，一律回連線已結束，不回子程序被中止的細節。
func (s *Session) closedOr(err error) error {
	if s.ctx.Err() != nil {
		return newError(CodeClosed, "session ended")
	}
	return err
}

// Stop 連線已結束：立即中止進行中的讀取，不再接受新的動作，也不再能以會話編號找到。
// 不等待也不刪除，之後仍 SHALL 呼叫 End。可重複呼叫。
func (s *Session) Stop() {
	s.mu.Lock()
	s.closed = true
	id := s.id
	s.mu.Unlock()
	s.m.mu.Lock()
	if id != 0 && s.m.byID[id] == s {
		delete(s.m.byID, id)
	}
	s.m.mu.Unlock()
	s.cancel()
}

// End 結束這次連線：先中止進行中的讀取並等它們停下，再刪除目錄。可重複呼叫，也可同時呼叫；
// 返回時已經刪除，或已記下稍後重試。
func (s *Session) End() { s.end(context.Background()) }

func (s *Session) end(ctx context.Context) {
	s.endOnce.Do(func() {
		defer close(s.ended)
		s.Stop()
		if s.status != StatusAvailable {
			return
		}
		s.waitOps()
		// 換成「自己待刪」之後才離開進行中的登記，清除殘留的工作不會插進來
		s.m.mu.Lock()
		s.m.leftover[s.name] = time.Now()
		delete(s.m.sessions, s.name)
		s.m.mu.Unlock()
		s.m.removeOwn(ctx, s.name)
	})
	<-s.ended
}

// waitOps 等進行中的動作停下；子程序已被強制結束，超過上限仍沒離開的不再等。
func (s *Session) waitOps() {
	idle := make(chan struct{})
	go func() {
		s.ops.Wait()
		close(idle)
	}()
	select {
	case <-idle:
	case <-time.After(stopWait):
	}
}
