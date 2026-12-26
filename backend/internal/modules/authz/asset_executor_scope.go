package authz

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/asset"
)

// 堡壘機專用帳號管理的範圍判定，實作 asset 的消費者側窄介面。
//
// 讀取、設定、更換、清除與公鑰匯出都以資產為目標判定 asset:executor-manage：
// 範圍外的拒絕值由判定器對資產目標判出（對外與資產不存在同碼、同出口），
// 不持該能力回單一形狀的能力拒絕。寫入時呼叫方已在同一交易取拓撲序列化鎖，主體在交易內重解。

var _ asset.ExecutorScopePort = (*AssetWriteScope)(nil)

// errExecutorDecisionInconsistent 判定結果與拒絕值的組合不合法，不放行。
var errExecutorDecisionInconsistent = errors.New("authz: inconsistent executor manage decision")

// executorManagePrincipal 判定該用的主體：請求路徑取請求主體；背景工作（主機動作的工作）只在帶背景發起者標示時判定，
// 由 API token 發起的取 ctx 內帶角色限定的主體，其餘以該帳號當下的完整身分。兩者皆無回 nil，判定器據此拒絕。
//
// 背景的身分沒有經過認證，所以先以 db 確認帳號存在而且啟用，ctx 內的主體就是這個發起者時也一樣；不成立時 active 為
// false，呼叫端照沒有這項能力處理。查詢失敗回錯誤，不當成停用。請求主體在認證時已經查過，不重查。
func executorManagePrincipal(ctx context.Context, db *gorm.DB) (p *Principal, active bool, err error) {
	bound := PrincipalFromContext(ctx)
	id, background := model.BackgroundInitiatorFrom(ctx)
	if !background || bound != nil && bound.UserID != id {
		return bound, true, nil
	}
	if db == nil {
		return nil, false, errScopeNilTx
	}
	var n int64
	if err := db.Model(&model.User{}).Where("id = ? AND active = ?", id, true).Count(&n).Error; err != nil {
		return nil, false, fmt.Errorf("讀取背景發起者的帳號狀態失敗: %w", err)
	}
	if n == 0 {
		return nil, false, nil
	}
	if bound != nil {
		return bound, true, nil
	}
	p, _ = CredentialActorPrincipal(ctx, id)
	return p, true, nil
}

// AuthorizeExecutorManage 對 assetID 判定 asset:executor-manage。背景發起者的帳號已停用或刪除時，
// 回與沒有這項能力相同的拒絕。
func (w *AssetWriteScope) AuthorizeExecutorManage(ctx context.Context, db *gorm.DB, assetID uint) error {
	if w == nil || w.e == nil || w.e.topo == nil {
		return errAssetWriteScopeUnwired
	}
	principal, active, err := executorManagePrincipal(ctx, db)
	if err != nil {
		return err
	}
	if !active {
		return &AssetWriteCapabilityError{Perm: PermAssetExecutorManage}
	}
	res, denied, err := w.e.DecideWithDenial(db, principal, PermAssetExecutorManage, AssetTarget(assetID))
	if err != nil {
		return err
	}
	switch {
	case res.Outcome == ScopeAllow && denied == nil:
		return nil
	case res.Outcome == ScopeDenyCapability && denied == nil:
		return &AssetWriteCapabilityError{Perm: PermAssetExecutorManage}
	case res.Outcome == ScopeDenyScope && denied != nil:
		return denied
	}
	return errExecutorDecisionInconsistent
}

var _ asset.ExecutorCredentialVisibility = (*CredentialScopeReader)(nil)

// SharedCredentialVisible 共用憑證是否在主體的憑證可見集合內：與帳號列的憑證投影同一判定
// （欄位能力不成立＝不可見；非範圍化檢視者＝可見；範圍化檢視者看憑證檢視集合）。
func (r *CredentialScopeReader) SharedCredentialVisible(ctx context.Context, credentialID uint) (bool, error) {
	shape, inView, err := r.AccountCredentialProjection(ctx, []uint{credentialID})
	if err != nil {
		return false, err
	}
	switch shape {
	case AccountCredentialFull:
		return true, nil
	case AccountCredentialScoped:
		return inView[credentialID], nil
	}
	return false, nil
}
