package asset

import (
	"context"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
)

// ExternalHostRunner 外部測試套件（asset_test）用的主機替身：一律成功，只記撥號的資產。
type ExternalHostRunner struct {
	Dialed []uint
	// Diagnostic 有設時主機步驟失敗，並帶這段主機回報的訊息。
	Diagnostic string
	// AfterHost 主機步驟做完、回到平台之前要發生的事。
	AfterHost func()
	// BeforeRegister 認領之後、執行這一台之前要發生的事。
	BeforeRegister func()
	// OnCheck 測試登入執行中要發生的事。
	OnCheck func()
	// Adopted 為真時移除的回報是接管的帳號（只移除寫入的那一行）；RemovedKeys 每次移除連線要移除的公鑰。
	Adopted     bool
	RemovedKeys []string
	// Inventory 有設就把盤點交給真的服務。
	Inventory *HostAccountInventoryService
	db        *gorm.DB
}

// RunForJob 測試登入一律通過。
func (r *ExternalHostRunner) RunForJob(_ context.Context, _ uint, actor InventoryActor, _ uint) (*ExecutorLoginCheckResult, error) {
	if r.OnCheck != nil {
		r.OnCheck()
	}
	return checkPassed(), markHostItemDialing(r.db, actor.HostItemID)
}

// Initiate 盤點一律成立。
func (r *ExternalHostRunner) Initiate(id uint, actor InventoryActor) (*model.HostAccountScan, error) {
	if r.Inventory != nil {
		return r.Inventory.Initiate(id, actor)
	}
	return &model.HostAccountScan{ID: 1}, nil
}

// NewExecutorHostJobsForExternalTest 建立不撥號的工作服務；範圍與憑證判定由呼叫端給真的。
func NewExecutorHostJobsForExternalTest(db *gorm.DB, d ExecutorHostJobDeps, r *ExternalHostRunner) *ExecutorHostJobService {
	r.db = db
	d.Items = NewExecutorHostItemService(db, d.Executors, nil, nil, r, r)
	d.Items.runHost = func(_ context.Context, q hostRequest, dc HostKeyDialContext) hostRunResult {
		r.Dialed = append(r.Dialed, dc.AssetID)
		if q.dialing() != nil {
			return hostFailure(model.ExecutorHostUnexpected)
		}
		if q.remove != nil {
			r.RemovedKeys = append(r.RemovedKeys, q.remove.DeployedPublicKey)
		}
		if r.AfterHost != nil {
			r.AfterHost()
		}
		if r.Diagnostic != "" {
			failed := hostEnded("check", model.ExecutorHostSudoersInvalid)
			failed.Diagnostic = r.Diagnostic
			return failed
		}
		if r.Adopted && q.remove != nil {
			return hostOK(model.ExecutorHostOriginAdopted, 1005)
		}
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	s := NewExecutorHostJobService(db, d)
	s.workers.items = beforeRun{s.workers.items, r}
	return s
}

// beforeRun 認領提交之後、單台流程開始之前插入一段。
type beforeRun struct {
	hostItemRunner
	r *ExternalHostRunner
}

func (b beforeRun) Run(ctx context.Context, itemID uint) error {
	if b.r.BeforeRegister != nil {
		b.r.BeforeRegister()
	}
	return b.hostItemRunner.Run(ctx, itemID)
}

// ExternalInventory 外部測試套件用的盤點：身分判定、重驗、狀態與稽核都是真的，只有連到主機的那一段是替身。
type ExternalInventory struct {
	*HostAccountInventoryService
	mu     sync.Mutex
	dialed []string
	// OnDial 連線中要發生的事。
	OnDial func()
	// BeforeLock 身分判定之後、取得專用帳號的互斥之前。
	BeforeLock func()
}

// Dialed 連過的「位址 登入帳號」。
func (i *ExternalInventory) Dialed() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return slices.Clone(i.dialed)
}

// Hold 佔住全部的執行名額，讓已受理的盤點留在排隊；回傳放開的函式。
func (i *ExternalInventory) Hold() func() {
	for range cap(i.slots) {
		i.slots <- struct{}{}
	}
	return func() {
		for range cap(i.slots) {
			<-i.slots
		}
	}
}

// NewInventoryForExternalTest 建立不連線的盤點服務；專用帳號與登入帳號的憑證由 assets 取得。
func NewInventoryForExternalTest(db *gorm.DB, assets *AssetService) *ExternalInventory {
	i := &ExternalInventory{HostAccountInventoryService: NewHostAccountInventoryService(db, assets, nil, noPolicies{}, audit.NewTxSink(), nil)}
	i.UseExecutorIdentity(assets, nil)
	i.hostKeyFor = func(HostKeyDialContext) ssh.HostKeyCallback { return nil }
	i.beforeExecutorLock = func() {
		if i.BeforeLock != nil {
			i.BeforeLock()
		}
	}
	i.collect = func(_ context.Context, _ uint, addr string, c *AssetCredentials, _ ssh.HostKeyCallback, _ string) (*invScanResult, *inventoryError) {
		i.mu.Lock()
		i.dialed = append(i.dialed, addr+" "+c.Username)
		i.mu.Unlock()
		if i.OnDial != nil {
			i.OnDial()
		}
		return &invScanResult{Status: model.HostAccountScanSucceeded}, nil
	}
	return i
}

type noPolicies struct{}

func (noPolicies) Get(string) string { return "" }

// LockAccountForExternalTest 佔住一筆掛載的互斥，回傳放開的函式。
func LockAccountForExternalTest(ctx context.Context, accountID uint) (func(), error) {
	return waitRotationAccountLock(ctx, accountID, time.Second)
}

// StepForExternalTest 認領並執行一個項目。
func (s *ExecutorHostJobService) StepForExternalTest() (bool, error) { return s.step(false) }
