package authz

import (
	"context"
	"strings"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
)

// 主機動作工作的範圍判定，實作 asset 的消費者側窄介面。一次可能有幾百台，所以以範圍集合過濾，不逐台判定；
// 集合與單筆判定出自同一份來源，結論相同。

var _ asset.ExecutorHostScopePort = (*ExecutorHostJobScope)(nil)

// ExecutorHostJobScope 主機動作工作的範圍判定。
type ExecutorHostJobScope struct {
	e     *ScopeEvaluator
	db    *gorm.DB
	auths *AssetAuthorizationService
}

// NewExecutorHostJobScope 以判定器、讀取連線與資產授權服務建立。
func NewExecutorHostJobScope(e *ScopeEvaluator, db *gorm.DB, auths *AssetAuthorizationService) *ExecutorHostJobScope {
	return &ExecutorHostJobScope{e: e, db: db, auths: auths}
}

// ManageableAssets ids 中存在、且主體對它持有全部 capabilities 的資產。
func (w *ExecutorHostJobScope) ManageableAssets(ctx context.Context, db *gorm.DB, capabilities []string, ids []uint) (map[uint]bool, error) {
	if w == nil || w.e == nil || w.e.topo == nil || len(capabilities) == 0 {
		return nil, errAssetWriteScopeUnwired
	}
	p, err := w.e.resolveInTx(db, executorManagePrincipal(ctx))
	if err != nil {
		return nil, err
	}
	q := db.Model(&model.Asset{}).Where("assets.id IN ?", ids)
	for _, c := range capabilities {
		if q, err = w.e.ApplyScopeSet(db, q, scopeSetOn(p, Permission(c), sourcesAll), ScopeQueryAsset); err != nil {
			return nil, err
		}
	}
	return pluckAssetSet(q)
}

// AccountVisibleAssets ids 中主體可以檢視其帳號的資產，與帳號列表的守門同一口徑：持有資產檢視，而且連線可視
// 或管理可視涵蓋這一台。
func (w *ExecutorHostJobScope) AccountVisibleAssets(ctx context.Context, ids []uint) (map[uint]bool, error) {
	if w == nil || w.e == nil || w.db == nil || w.auths == nil {
		return nil, errAssetWriteScopeUnwired
	}
	principal := PrincipalFromContext(ctx)
	p, err := w.e.resolveInTx(w.db, principal)
	if err != nil {
		return nil, err
	}
	if !p.Has(PermAssetView) {
		return map[uint]bool{}, nil
	}
	q, err := w.e.ApplyManagementVisible(w.db, w.db.Model(&model.Asset{}).Where("assets.id IN ?", ids), managementVisibleOn(p))
	if err != nil {
		return nil, err
	}
	out, err := pluckAssetSet(q)
	if err != nil || p.ViewShortcut() {
		return out, err
	}
	granted, err := w.auths.GetAuthorizedAssets(ctx, p.UserID, model.PermissionView)
	if err != nil {
		return nil, err
	}
	connectable := make(map[uint]bool, len(granted))
	for _, a := range granted {
		connectable[a.ID] = true
	}
	for _, id := range ids {
		if connectable[id] {
			out[id] = true
		}
	}
	return out, nil
}

// ManagementReach 請求主體持有 asset:executor-manage 的資產集合。
func (w *ExecutorHostJobScope) ManagementReach(ctx context.Context, db *gorm.DB) (asset.ExecutorHostReach, error) {
	if w == nil || w.e == nil || w.e.topo == nil {
		return asset.ExecutorHostReach{}, errAssetWriteScopeUnwired
	}
	p, err := w.e.resolveInTx(db, PrincipalFromContext(ctx))
	if err != nil {
		return asset.ExecutorHostReach{}, err
	}
	set := scopeSetOn(p, PermAssetExecutorManage, sourcesAll)
	if set.State() == ScopeSetUnlimited {
		return asset.ExecutorHostReach{All: true}, nil
	}
	q, err := w.e.ApplyScopeSet(db, db.Model(&model.Asset{}).Select("assets.id"), set, ScopeQueryAsset)
	return asset.ExecutorHostReach{AssetIDs: q}, err
}

// Username 使用者的帳號名，含已停用與已刪除的。
func (w *ExecutorHostJobScope) Username(ctx context.Context, userID uint) (string, error) {
	if w == nil || w.db == nil {
		return "", errAssetWriteScopeUnwired
	}
	var names []string
	if err := w.db.WithContext(ctx).Unscoped().Model(&model.User{}).Where("id = ?", userID).Limit(1).Pluck("username", &names).Error; err != nil {
		return "", err
	}
	return strings.Join(names, ""), nil
}

func pluckAssetSet(q *gorm.DB) (map[uint]bool, error) {
	var found []uint
	if err := q.Distinct("assets.id").Pluck("assets.id", &found).Error; err != nil {
		return nil, err
	}
	out := make(map[uint]bool, len(found))
	for _, id := range found {
		out[id] = true
	}
	return out, nil
}
