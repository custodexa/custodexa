package scheduler

import (
	"github.com/custodexa/backend/internal/modules/identity"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/robfig/cron/v3"
)

// InactivityCleanupScheduler 閒置帳號自動停用排程器（PCI 8.2.6）：
// 每日固定時刻掃描＋啟動時補跑一次（補伺服器在排程時刻停機的漏掃）
//
// 同一個排程器另承載認證流程短效資料的定期清除（housekeeping）：外部單一登入的流程狀態與交棒憑證、
// passkey 的挑戰值。這些資料各自在取用時檢查到期，定期清除只為了讓表的大小有上界。
// 同一個週期也承載以當下狀態判定的輕量檢查（只有 passkey 的管理者告警），由組裝根登記。
type InactivityCleanupScheduler struct {
	cron    *cron.Cron
	service *identity.InactivityService

	mu           sync.Mutex
	housekeeping map[string]func(now time.Time)
}

// housekeepingSpec 認證流程短效資料的清除頻率（每 10 分鐘；短效資料的存活時間在 5 到 15 分鐘之間）。
const housekeepingSpec = "0 */10 * * * *"

// AddHousekeeping 登記一個定期清除工作（Start 之前呼叫）。同名重複登記時以後者為準。
func (s *InactivityCleanupScheduler) AddHousekeeping(name string, fn func(now time.Time)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.housekeeping == nil {
		s.housekeeping = map[string]func(time.Time){}
	}
	s.housekeeping[name] = fn
}

// HousekeepingJobs 已登記的清除工作名稱（排序後）。
func (s *InactivityCleanupScheduler) HousekeepingJobs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.housekeeping))
	for n := range s.housekeeping {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// RunHousekeeping 執行一次全部清除工作（排程與測試共用）。單一工作 panic 不影響其他工作與行程。
func (s *InactivityCleanupScheduler) RunHousekeeping(now time.Time) {
	s.mu.Lock()
	jobs := make(map[string]func(time.Time), len(s.housekeeping))
	for n, fn := range s.housekeeping {
		jobs[n] = fn
	}
	s.mu.Unlock()
	for name, fn := range jobs {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[Housekeeping] 清除工作 %s 異常: %v", name, r)
				}
			}()
			fn(now)
		}()
	}
}

// NewInactivityCleanupScheduler 建立閒置停用排程器
func NewInactivityCleanupScheduler(svc *identity.InactivityService) *InactivityCleanupScheduler {
	return &InactivityCleanupScheduler{
		cron:    cron.New(cron.WithSeconds()),
		service: svc,
	}
}

// Start 啟動排程器：每天凌晨 3:00 掃描（避開 2:00 的錄製清理），並於啟動時補跑一次。
// 政策 inactive_disable_days=0 時 DisableInactive 直接返回，排程空轉無副作用
func (s *InactivityCleanupScheduler) Start() error {
	if _, err := s.cron.AddFunc("0 0 3 * * *", func() { s.run() }); err != nil {
		return err
	}
	if _, err := s.cron.AddFunc(housekeepingSpec, func() { s.RunHousekeeping(time.Now()) }); err != nil {
		return err
	}
	s.cron.Start()
	log.Println("[Inactivity] 閒置帳號停用排程器已啟動（每日 3:00＋啟動補跑）")
	// 啟動補跑：非阻塞，避免拖慢開服
	go s.run()
	return nil
}

// Stop 停止排程器
func (s *InactivityCleanupScheduler) Stop() {
	ctx := s.cron.Stop()
	<-ctx.Done()
}

func (s *InactivityCleanupScheduler) run() {
	start := time.Now()
	n, err := s.service.DisableInactive()
	if err != nil {
		log.Printf("[Inactivity] 閒置帳號掃描失敗: %v", err)
		return
	}
	if n > 0 {
		log.Printf("[Inactivity] 掃描完成：停用 %d 個閒置帳號，耗時 %v", n, time.Since(start))
	}
}
