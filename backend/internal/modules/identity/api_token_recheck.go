package identity

import (
	"context"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz"
	"gorm.io/gorm"
)

// APITokenRechecker 供其他模組的背景工作重驗發起它的 API token：回失效的原因碼，並在脈絡放入這把 token 當下的主體。
type APITokenRechecker struct{ restoreGen RestoreGenerationSource }

// NewAPITokenRechecker 以還原世代的讀取函式建立（組裝根注入 authz.RestoreGeneration）。
func NewAPITokenRechecker(src RestoreGenerationSource) *APITokenRechecker {
	return &APITokenRechecker{restoreGen: src}
}

// apiTokenStopReasons 失效原因對應到工作與盤點的原因碼。
var apiTokenStopReasons = map[string]string{
	APITokenReasonNotFound:           model.ExecutorHostTokenRevoked,
	APITokenReasonRevoked:            model.ExecutorHostTokenRevoked,
	APITokenReasonExpired:            model.ExecutorHostTokenExpired,
	APITokenReasonRestoreInvalidated: model.ExecutorHostTokenRestored,
	APITokenReasonAccountDeleted:     model.ExecutorHostTokenOwnerDisabled,
	APITokenReasonAccountNotHuman:    model.ExecutorHostTokenOwnerDisabled,
	APITokenReasonAccountDisabled:    model.ExecutorHostTokenOwnerDisabled,
}

// RecheckAPIToken 重驗 tokenID，並回傳放入主體的 ctx。主體是 ctx 的操作者，只計這把 token 當下授權、層級為讀寫的角色；
// token 不存在或不屬於這個操作者時限定為無，不退回帳號的完整身分。
//
// 這個主體沒有經過認證，只表示「以這把 token 的授權判定」：帳號是否啟用由各判定處另外查。讀取失敗時回 err，不回原因碼。
func (r *APITokenRechecker) RecheckAPIToken(ctx context.Context, db *gorm.DB, tokenID uint) (context.Context, string, error) {
	res, err := CheckAPITokenByID(db, r.restoreGen, tokenID)
	if err != nil {
		return nil, "", err
	}
	reason := ""
	if res.InvalidReason != "" {
		if reason = apiTokenStopReasons[res.InvalidReason]; reason == "" {
			reason = model.ExecutorHostTokenRevoked
		}
	}
	owner, _ := model.UserFromContext(ctx)
	roles := []uint{}
	if res.Identity != nil && res.Identity.UserID == owner {
		roles = res.Identity.RoleIDsCounted(false)
	}
	return authz.ContextWithPrincipal(ctx, &authz.Principal{UserID: owner, Facts: authz.TokenFacts{
		SubjectKind: model.KindHuman, AuthMethod: APITokenAuthMethod, RoleFilter: authz.NewRoleFilter(roles)}}), reason, nil
}
