package asset

import (
	"context"
	"errors"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// 由 API token 發起、在請求結束之後才執行的工作與盤點：開始之前重驗那把 token。

// APITokenRecheckPort 以識別重驗一把 API token（消費者側窄介面，身分模組實作）。
//
// 回傳的 ctx 是在傳入的 ctx 上放入帶角色限定的主體：帳號取自傳入 ctx 的操作者，角色為這把 token 當下授權、層級為
// 讀寫的那些。不論 token 是否仍有效都會放入；token 不存在或不屬於這個操作者時限定為無，之後的判定一律不成立。
//
// stopReason 為 token 不能再使用時的原因碼（model.ExecutorHostTokenStopReasons），仍有效時為空字串。
// 讀不到與失效分開：讀取失敗時回 err，不回原因碼。不看來源位址，也不更新最近使用時間。
type APITokenRecheckPort interface {
	RecheckAPIToken(ctx context.Context, db *gorm.DB, tokenID uint) (bound context.Context, stopReason string, err error)
}

// errAPITokenRecheckMissing 沒有注入重驗：無從判定，不當成有效。
var errAPITokenRecheckMissing = errors.New("asset: api token recheck port not injected")

// recheckAPIToken 見 APITokenRecheckPort。tokenID 為 nil 表示由人發起：原樣回傳 ctx。
func recheckAPIToken(ctx context.Context, port APITokenRecheckPort, db *gorm.DB, tokenID *uint) (context.Context, string, error) {
	if tokenID == nil {
		return ctx, "", nil
	}
	if port == nil {
		return nil, "", errAPITokenRecheckMissing
	}
	return port.RecheckAPIToken(ctx, db, *tokenID)
}

// executorManageDenied authz 對沒有專用帳號管理能力的拒絕值（窄介面，不 import authz）。
type executorManageDenied interface {
	error
	AssetCapabilityDenied() string
}

// authorizationDenied 錯誤是不是「主體不具備所需的能力或範圍」。讀取失敗與其他檢查的拒絕不算。
func authorizationDenied(err error) bool {
	var manage executorManageDenied
	return errors.As(err, &manage) || revalidationReason(err) == model.ChangeSecretReasonAuthzRevoked
}
