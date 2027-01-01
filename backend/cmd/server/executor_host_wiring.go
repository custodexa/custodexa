package main

import (
	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/modules/asset"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/internal/modules/identity"
)

// newExecutorHostJobs 專用帳號主機動作的工作服務。與路由共用同一個專用帳號服務、測試登入與盤點服務：
// 每個資產的次數限制與每帳號互斥才會算在一起。工作者由段 2 的啟動迴圈啟動。
func newExecutorHostJobs(s routeServices, executors *asset.AssetExecutorService) *asset.ExecutorHostJobService {
	// 由 API token 發起的工作、盤點與測試登入以同一個重驗；工作與盤點逐台過濾，測試登入判定單台，出自同一個判定器
	tokens := identity.NewAPITokenRechecker(authz.RestoreGeneration)
	scope := authz.NewExecutorHostJobScope(s.scopeEvaluator, database.DB, s.authorizationService)
	s.hostAccountInventory.UseAPITokenRecheck(tokens, scope)
	s.executorLoginCheck.UseInitiatorRecheck(tokens, authz.NewAssetWriteScope(s.scopeEvaluator))
	items := asset.NewExecutorHostItemService(database.DB, executors, s.assetService, s.hostKeyService, s.executorLoginCheck, s.hostAccountInventory)
	return asset.NewExecutorHostJobService(database.DB, asset.ExecutorHostJobDeps{Executors: executors, Items: items,
		Scope: scope, Tokens: tokens, Policies: s.policyService, Version: Version, Ownership: authz.NewCredentialOwnershipScope(s.scopeEvaluator)})
}
