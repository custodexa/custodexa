package asset

import (
	"context"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// ExternalHostRunner 外部測試套件（asset_test）用的主機替身：一律成功，只記撥號的資產。
type ExternalHostRunner struct{ Dialed []uint }

// RunForJob 測試登入一律通過。
func (r *ExternalHostRunner) RunForJob(context.Context, uint, InventoryActor, uint) (*ExecutorLoginCheckResult, error) {
	return checkPassed(), nil
}

// Initiate 盤點一律成立。
func (r *ExternalHostRunner) Initiate(uint, InventoryActor) (*model.HostAccountScan, error) {
	return &model.HostAccountScan{ID: 1}, nil
}

// NewExecutorHostJobsForExternalTest 建立不撥號的工作服務；範圍與憑證判定由呼叫端給真的。
func NewExecutorHostJobsForExternalTest(db *gorm.DB, d ExecutorHostJobDeps, r *ExternalHostRunner) *ExecutorHostJobService {
	d.Items = NewExecutorHostItemService(db, d.Executors, nil, nil, r, r)
	d.Items.runHost = func(_ context.Context, _ hostRequest, dc HostKeyDialContext) hostRunResult {
		r.Dialed = append(r.Dialed, dc.AssetID)
		return hostOK(model.ExecutorHostOriginCreated, 1005)
	}
	return NewExecutorHostJobService(db, d)
}

// StepForExternalTest 認領並執行一個項目。
func (s *ExecutorHostJobService) StepForExternalTest() (bool, error) { return s.step(false) }
