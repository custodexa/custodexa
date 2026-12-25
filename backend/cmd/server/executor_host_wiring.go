package main

import (
	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/authz"
)

// newExecutorHostJobs 專用帳號主機動作的工作服務。與路由共用同一個專用帳號服務、測試登入與盤點服務：
// 每個資產的次數限制與每帳號互斥才會算在一起。工作者由段 2 的啟動迴圈啟動。
func newExecutorHostJobs(s routeServices, executors *asset.AssetExecutorService) *asset.ExecutorHostJobService {
	items := asset.NewExecutorHostItemService(database.DB, executors, s.assetService, s.hostKeyService, s.executorLoginCheck, s.hostAccountInventory)
	return asset.NewExecutorHostJobService(database.DB, asset.ExecutorHostJobDeps{Executors: executors, Items: items,
		Scope:    authz.NewExecutorHostJobScope(s.scopeEvaluator, database.DB, s.authorizationService),
		Policies: s.policyService, Ownership: authz.NewCredentialOwnershipScope(s.scopeEvaluator)})
}
