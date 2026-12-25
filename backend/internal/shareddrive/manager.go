package shareddrive

import (
	"context"
	"errors"
	"log"
	"os"
	"path"
	"sort"
	"sync"
	"time"
)

// Status 一次連線能不能使用共用磁碟。建立連線時決定，連線期間不變。
type Status string

const (
	StatusAvailable     Status = "available"
	StatusLowSpace      Status = "low_space"
	StatusUnavailable   Status = "unavailable"
	StatusNotConfigured Status = "not_configured"
)

// 上傳被平台擋下的固定原因碼：回給客戶端，也寫進操作日誌。
const (
	ReasonLowSpace    = "shared_low_space"
	ReasonUnavailable = "shared_unavailable"
)

// fallbackDir 沒有設定共用目錄時，圖形閘道自己的暫存目錄。後端讀不到它，也不清除。
const fallbackDir = "/tmp"

// ExclusiveCheck 目前能不能確認沒有別的實例使用同一個目錄。不能時 reason 說明原因（供日誌使用）。
type ExclusiveCheck func(ctx context.Context) (ok bool, reason string)

// Config 共用磁碟的部署設定。
type Config struct {
	// Dir 後端與圖形閘道共用的目錄；空字串代表部署沒有提供
	Dir string
	// MinFree 可用空間的門檻（位元組）；0 為關閉
	MinFree uint64
	// Exclusive 清除不屬於自己的目錄之前的判斷；nil 時一律不清除別人的目錄
	Exclusive ExclusiveCheck
}

// timing 各項週期與期限；只有測試會改。
type timing struct {
	tick         time.Duration // 有連線時查空間的週期，也是背景工作的節拍
	idleCheck    time.Duration // 沒有連線時查空間與目錄狀態的週期
	recheck      time.Duration // 距上次確認目錄可寫超過此值，建立連線時重新確認
	reap         time.Duration // 清除殘留目錄的週期
	reapRetry    time.Duration // 因故沒有清完時，下一次清除的間隔
	retry        time.Duration // 自己結束的連線沒有刪成時的重試間隔
	listTimeout  time.Duration
	openTimeout  time.Duration
	probeTimeout time.Duration
	dirsTimeout  time.Duration
	removeLimit  time.Duration
	notifyLimit  time.Duration
}

func defaultTiming() timing {
	return timing{
		tick: 2 * time.Second, idleCheck: time.Minute, recheck: 2 * time.Second,
		reap: 10 * time.Minute, reapRetry: time.Minute, retry: 10 * time.Second,
		listTimeout: 10 * time.Second, openTimeout: 10 * time.Second, probeTimeout: 5 * time.Second,
		dirsTimeout: 30 * time.Second, removeLimit: 2 * time.Minute, notifyLimit: 10 * time.Second,
	}
}

// Manager 管理共用根目錄與其中每次連線的目錄。
type Manager struct {
	cfg    Config
	run    runner
	time   timing
	statFS func(*os.File) (space, error)

	// rootMu 保護根目錄的準備與確認；同時只有一個在做
	rootMu    sync.Mutex
	root      *os.File
	rootOK    bool
	rootErr   string
	rootCheck time.Time

	// spaceMu 保護空間狀態
	spaceMu     sync.Mutex
	gate        spaceGate
	spaceFailed bool
	alert       *LowSpace // 進入空間不足而還沒送出的通知
	notify      func(context.Context, LowSpace) error

	mu       sync.Mutex
	sessions map[string]*Session // 進行中的連線，以目錄名為鍵
	byID     map[uint]*Session
	leftover map[string]time.Time // 自己結束的連線還沒刪成的目錄；值為上次嘗試的時間
	closing  bool
	// reapWarned 上次警告過的、不能清除殘留目錄的原因
	reapWarned string

	stopLoops context.CancelFunc
	loops     sync.WaitGroup
}

// NewManager 建立管理器；Start 之前不碰目錄。
func NewManager(cfg Config) *Manager {
	return &Manager{
		cfg: cfg, run: defaultRunner(), time: defaultTiming(), statFS: diskSpace,
		gate:     spaceGate{min: cfg.MinFree},
		sessions: map[string]*Session{}, byID: map[uint]*Session{}, leftover: map[string]time.Time{},
		stopLoops: func() {},
	}
}

// Configured 部署有沒有提供共用目錄。
func (m *Manager) Configured() bool { return m.cfg.Dir != "" }

// SetLowSpaceNotifier 設定進入空間不足狀態時的通知。每次進入呼叫到成功為止，恢復後不再補送；
// 由背景工作呼叫，不影響建立連線。須在 Start 之前設定。
func (m *Manager) SetLowSpaceNotifier(fn func(context.Context, LowSpace) error) { m.notify = fn }

// Start 準備目錄、查一次空間，並啟動背景的空間檢查與清除。目錄不能用時照常返回，之後會重試。
func (m *Manager) Start(ctx context.Context) {
	if !m.Configured() {
		log.Println("[SharedDrive] 沒有設定 RDP_SHARED_DIR：RDP 的檔案放在圖形閘道的暫存目錄，連線結束後不會清除，也不提供下載")
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	m.stopLoops = cancel
	if m.ensureRoot(loopCtx, true) {
		m.checkSpace()
	}
	m.loops.Add(3)
	go m.watch(loopCtx)
	go m.retryLoop(loopCtx)
	go m.reapLoop(loopCtx)
}

// Shutdown 停止背景工作，結束仍在進行的連線並刪除它們的目錄。SHALL 在對圖形閘道的連線都關閉之後呼叫。
// 期限內做不完的留給下次啟動時清除。
func (m *Manager) Shutdown(ctx context.Context) error {
	m.stopLoops()
	m.mu.Lock()
	m.closing = true
	open := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		open = append(open, s)
	}
	m.mu.Unlock()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		var wg sync.WaitGroup
		slots := make(chan struct{}, 4)
		for _, s := range open {
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				s.end(ctx)
			})
		}
		wg.Wait()
		m.loops.Wait()
	}()
	select {
	case <-finished:
	case <-ctx.Done():
	}
	m.mu.Lock()
	left := len(m.sessions) + len(m.leftover)
	m.mu.Unlock()
	if left > 0 {
		log.Printf("[SharedDrive] 關機時有 %d 個連線目錄沒有刪除，留待下次啟動", left)
	}
	return nil
}

// ensureRoot 確認根目錄的權限正確而且寫得進去。force 為 false 時，剛確認過就沿用結果。
func (m *Manager) ensureRoot(ctx context.Context, force bool) bool {
	m.rootMu.Lock()
	defer m.rootMu.Unlock()
	if !force && !m.rootCheck.IsZero() && time.Since(m.rootCheck) < m.time.recheck {
		return m.rootOK
	}
	err := m.prepare(ctx)
	m.rootCheck = time.Now()
	if err != nil {
		if ctx.Err() != nil {
			return m.rootOK // 呼叫端取消，不代表目錄壞了
		}
		if msg := err.Error(); m.rootOK || m.rootErr != msg {
			m.rootErr = msg
			log.Printf("[SharedDrive] 錯誤：共用目錄無法使用，RDP 連線不提供共用磁碟: dir=%q err=%v", m.cfg.Dir, err)
		}
		m.rootOK = false
		return false
	}
	if !m.rootOK && m.rootErr != "" {
		log.Printf("[SharedDrive] 共用目錄已恢復: dir=%q", m.cfg.Dir)
	}
	m.rootOK, m.rootErr = true, ""
	return true
}

func (m *Manager) prepare(ctx context.Context) error {
	if m.root == nil {
		if !path.IsAbs(m.cfg.Dir) {
			return errors.New("path must be absolute")
		}
		f, err := openRoot(m.cfg.Dir)
		if err != nil {
			return err
		}
		m.root = f
	}
	if err := prepareRoot(m.root); err != nil {
		return err
	}
	probeCtx, cancel := context.WithTimeout(ctx, m.time.probeTimeout)
	defer cancel()
	_, err := m.run.once(probeCtx, m.root, request{Op: opProbe})
	return err
}

// rootFile 已準備好的根目錄描述子；還沒準備好時為 nil。描述子在行程期間不關閉。
func (m *Manager) rootFile() *os.File {
	m.rootMu.Lock()
	defer m.rootMu.Unlock()
	return m.root
}

// checkSpace 查一次可用空間並更新狀態，回傳目前是否空間不足。
func (m *Manager) checkSpace() bool {
	root := m.rootFile()
	m.spaceMu.Lock()
	defer m.spaceMu.Unlock()
	if m.gate.min == 0 || root == nil {
		return false
	}
	s, err := m.statFS(root)
	if err != nil {
		if !m.spaceFailed {
			log.Printf("[SharedDrive] 警告：查不到共用目錄的可用空間，視為充足: err=%v", err)
		}
		m.spaceFailed = true
		s = space{free: m.gate.resume()}
	} else {
		m.spaceFailed = false
	}
	if m.gate.update(s) {
		if m.gate.low {
			m.alert = &LowSpace{Free: s.free, Min: m.gate.min, Resume: m.gate.resume()}
			log.Printf("[SharedDrive] 可用空間低於設定值，暫停新的檔案傳輸: free=%d min=%d resume=%d", s.free, m.gate.min, m.gate.resume())
		} else {
			m.alert = nil
			log.Printf("[SharedDrive] 可用空間已恢復，重新開放檔案傳輸: free=%d resume=%d", s.free, m.gate.resume())
		}
	}
	return m.gate.low
}

// lowSpace 最近一次檢查的結果。
func (m *Manager) lowSpace() bool {
	m.spaceMu.Lock()
	defer m.spaceMu.Unlock()
	return m.gate.low
}

// deliverAlert 送出還沒送成的空間不足通知；失敗時留著，下一次檢查再送。
func (m *Manager) deliverAlert(ctx context.Context) {
	m.spaceMu.Lock()
	pending, notify := m.alert, m.notify
	m.spaceMu.Unlock()
	if pending == nil || notify == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, m.time.notifyLimit)
	defer cancel()
	if err := notify(ctx, *pending); err != nil {
		log.Printf("[SharedDrive] 空間不足的通知沒有送出，稍後重試: err=%v", err)
		return
	}
	m.spaceMu.Lock()
	if m.alert == pending {
		m.alert = nil
	}
	m.spaceMu.Unlock()
}

// watch 週期檢查：有連線時每個節拍查一次空間，沒有時照較長的週期；沒有連線時仍會查。
func (m *Manager) watch(ctx context.Context) {
	defer m.loops.Done()
	m.deliverAlert(ctx)
	ticker := time.NewTicker(m.time.tick)
	defer ticker.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if idle := time.Since(last) >= m.time.idleCheck; idle || m.active() > 0 {
			if idle {
				last = time.Now()
				m.ensureRoot(ctx, true)
			}
			m.checkSpace()
		}
		m.deliverAlert(ctx)
	}
}

// retryLoop 與查空間分開跑：刪除大目錄可能要很久，不能讓空間狀態停在舊的結果。
func (m *Manager) retryLoop(ctx context.Context) {
	defer m.loops.Done()
	ticker := time.NewTicker(m.time.tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.retryLeftovers(ctx)
		}
	}
}

func (m *Manager) active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

func (m *Manager) reapLoop(ctx context.Context) {
	defer m.loops.Done()
	for {
		wait := m.time.reap
		if !m.reap(ctx) {
			wait = min(wait, m.time.reapRetry)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// reap 刪除不屬於進行中連線的目錄。先列目錄、再逐一核對，所以列完之後才建立的連線不會被列入；
// 每刪一個之前都重新確認沒有別的實例，因為本機查不到連線不代表沒有人在用。
// 回傳有沒有清完；升級時前一個程序的資料庫連線可能還沒消失，這種情形要早一點再試。
func (m *Manager) reap(ctx context.Context) (done bool) {
	root := m.rootFile()
	if root == nil {
		return false
	}
	dirsCtx, cancel := context.WithTimeout(ctx, m.time.dirsTimeout)
	defer cancel()
	r, err := m.run.once(dirsCtx, root, request{Op: opDirs})
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[SharedDrive] 警告：無法列出共用目錄，這次不清除: err=%v", err)
		}
		return false
	}
	done = true
	removed := 0
	for _, name := range r.Names {
		if ctx.Err() != nil {
			return false
		}
		if !ValidDirName(name) || m.owned(name) {
			continue
		}
		if ok, reason := m.exclusive(ctx); !ok {
			if m.reapBlocked(reason) {
				log.Printf("[SharedDrive] 警告：無法確認沒有其他實例使用共用目錄，停止清除不屬於本實例的連線目錄: reason=%s", reason)
			}
			return false
		}
		m.reapBlocked("")
		if err := m.remove(ctx, name); err != nil {
			log.Printf("[SharedDrive] 殘留的連線目錄刪除失敗，稍後重試: dir=%s err=%v", name, err)
			done = false
			continue
		}
		removed++
	}
	if removed > 0 {
		log.Printf("[SharedDrive] 已清除殘留的連線目錄: count=%d", removed)
	}
	return done
}

// reapBlocked 記下不能清除的原因（空字串＝可以清除），回傳原因是否與上次不同；同一個原因只警告一次。
func (m *Manager) reapBlocked(reason string) (changed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed = m.reapWarned != reason
	m.reapWarned = reason
	return changed
}

func (m *Manager) exclusive(ctx context.Context) (bool, string) {
	if m.cfg.Exclusive == nil {
		return false, "no_check"
	}
	return m.cfg.Exclusive(ctx)
}

// owned 是否為本實例進行中，或已結束而由自己重試刪除的連線目錄。
func (m *Manager) owned(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, active := m.sessions[name]
	_, mine := m.leftover[name]
	return active || mine
}

func (m *Manager) remove(ctx context.Context, name string) error {
	root := m.rootFile()
	if root == nil {
		return newError(CodeUnavailable, "root")
	}
	rctx, cancel := context.WithTimeout(ctx, m.time.removeLimit)
	defer cancel()
	_, err := m.run.once(rctx, root, request{Op: opRemove, Dir: name})
	return err
}

// removeOwn 刪除自己結束的連線目錄。不必確認有沒有別的實例：目錄名是自己產生的。
func (m *Manager) removeOwn(ctx context.Context, name string) {
	err := m.remove(ctx, name)
	m.mu.Lock()
	if err != nil {
		m.leftover[name] = time.Now()
	} else {
		delete(m.leftover, name)
	}
	m.mu.Unlock()
	if err != nil {
		log.Printf("[SharedDrive] 連線目錄刪除失敗，稍後重試: dir=%s err=%v", name, err)
	}
}

func (m *Manager) retryLeftovers(ctx context.Context) {
	m.mu.Lock()
	var due []string
	for name, at := range m.leftover {
		if time.Since(at) >= m.time.retry {
			due = append(due, name)
		}
	}
	m.mu.Unlock()
	sort.Strings(due)
	for _, name := range due {
		if ctx.Err() != nil {
			return
		}
		m.removeOwn(ctx, name)
	}
}

// Acquire 為一條 RDP 連線決定共用磁碟的狀態並登記目錄。name 是目錄名去掉前綴的部分，
// SHALL 由後端產生。SHALL 在連線圖形閘道之前呼叫，讓清除不會把剛建立的目錄當成殘留；
// 呼叫端在連線結束、對圖形閘道的連線關閉之後 SHALL 呼叫 End，不論連線有沒有建立成功。
func (m *Manager) Acquire(ctx context.Context, name string) *Session {
	s := &Session{m: m, name: dirPrefix + name, status: StatusUnavailable, ended: make(chan struct{})}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	switch {
	case !m.Configured():
		s.status, s.drivePath = StatusNotConfigured, path.Join(fallbackDir, s.name)
		return s
	case !ValidDirName(s.name):
		log.Printf("[SharedDrive] 連線目錄名不符格式，不提供共用磁碟: %q", s.name)
		return s
	case !m.ensureRoot(ctx, false):
		return s
	case m.checkSpace():
		s.status = StatusLowSpace
		return s
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return s
	}
	if _, dup := m.sessions[s.name]; dup {
		log.Printf("[SharedDrive] 連線目錄名重複，不提供共用磁碟: dir=%s", s.name)
		return s
	}
	s.status, s.drivePath = StatusAvailable, path.Join(m.cfg.Dir, s.name)
	m.sessions[s.name] = s
	return s
}

// Lookup 以會話編號取得進行中的 RDP 連線；不是 RDP、已結束或不在這個實例時回 false。
func (m *Manager) Lookup(sessionID uint) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byID[sessionID]
	return s, ok
}
