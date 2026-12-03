package identity

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

// 帳號身分操作的控制權與告警（置於服務邊界，各路由與日後的詳情頁共用）。
//
// 受控的四項操作：管理端設定密碼、管理端停用 MFA、綁定外部身分、解綁外部身分（含解綁並停用）。
//   - 目標帳號持有內建超管身分（直接、群組、映射任一來源）而操作者不是超管：
//     設定密碼、停 MFA、綁定一律拒絕；解綁不在受控清單，照現行規則。
//   - 目標帳號持有系統安全管理員身分而操作者不是超管：操作照常成功，同交易寫一筆服務審計
//     與一筆系統告警事件；任一寫入失敗整筆回滾。超管操作不產生事件。
//
// 事件內容只含操作者、目標帳號識別與動作類別，不含密碼、MFA 秘密或外部 subject。
//
// 停用、刪除（含解綁並停用）與啟用帳號另成一類：前兩者等於收回該帳號的全部角色、啟用等於讓
// 該帳號重新取得全部角色，與「取得或失去保護角色限超管」同一界線——目標帳號持有內建超管或
// 系統安全管理員身分（任一來源）而操作者不是超管時一律拒絕；目標不持保護角色時照現行規則，
// 不產生事件。

// AccountOperation 帳號身分操作類別；同時是告警參數 action 的值。
type AccountOperation string

const (
	AccountOpPasswordChange  AccountOperation = "password_change"
	AccountOpMFADisabled     AccountOperation = "mfa_disabled"
	AccountOpExternalBound   AccountOperation = "external_bound"
	AccountOpExternalUnbound AccountOperation = "external_unbound"
	// AccountOpDisable 停用帳號（含解綁並停用的停用部分）
	AccountOpDisable AccountOperation = "account_disabled"
	// AccountOpDelete 刪除帳號
	AccountOpDelete AccountOperation = "account_deleted"
	// AccountOpEnable 啟用帳號（重新啟用已停用的帳號）
	AccountOpEnable AccountOperation = "account_enabled"
)

// togglesAllRoles 停用、刪除與啟用：帳號的全部角色隨之失效或恢復，保護角色的持有者限超管處置。
func (a AccountOperation) togglesAllRoles() bool {
	return a == AccountOpDisable || a == AccountOpDelete || a == AccountOpEnable
}

// ProtectedAccountOps 帳號身分操作的關卡與留痕。無狀態，可共用。
// 兩個落地面都由組裝根注入；未注入時需要留痕的操作以錯誤失敗（fail-close），
// 不需要留痕的路徑（目標不是系統安全管理員）不受影響。
type ProtectedAccountOps struct {
	auditTx port.TxSink
	alerts  port.SystemAlertSink
}

// NewProtectedAccountOps 建立帳號身分操作關卡。
func NewProtectedAccountOps(auditTx port.TxSink, alerts port.SystemAlertSink) *ProtectedAccountOps {
	return &ProtectedAccountOps{auditTx: auditTx, alerts: alerts}
}

// accountOpsOrDefault nil 時回只有控制權、沒有落地面的關卡。
func accountOpsOrDefault(o *ProtectedAccountOps) *ProtectedAccountOps {
	if o == nil {
		return &ProtectedAccountOps{}
	}
	return o
}

// Gate 裁決一次帳號身分操作；notify 為 true 表示操作成功後 SHALL 呼叫 Record。
// 判定以 db 讀到的現值為準：呼叫端在寫入交易內呼叫即為交易內重讀。
func (o *ProtectedAccountOps) Gate(db *gorm.DB, op Operator, targetID uint, action AccountOperation) (notify bool, err error) {
	if op.UserID == 0 {
		return false, ErrProtectedAccountOperation
	}
	// 以 API token 改動所屬帳號本人：先於超級管理者的豁免判定，授權了超級管理者角色的 token 同樣受限
	if accountOpAlwaysChanges(action) {
		if err := apiTokenSelfChange(op, targetID, true); err != nil {
			return false, err
		}
	}
	var operator model.User
	if err := db.First(&operator, op.UserID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, ErrProtectedAccountOperation
		}
		return false, fmt.Errorf("查詢操作者失敗: %w", err)
	}
	// 操作者帶請求主體的事實重解；目標的重解在下方維持帳號完整身分
	facts, ok := op.RequestFacts(operator.Kind)
	if !ok {
		return false, ErrProtectedAccountOperation
	}
	opPrincipal, err := authz.ResolveUserOn(db, op.UserID, facts)
	if err != nil {
		return false, err
	}
	if opPrincipal.IsSuperAdmin() {
		return false, nil
	}
	var target model.User
	if err := db.First(&target, targetID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, ErrUserNotFound
		}
		return false, fmt.Errorf("查詢目標帳號失敗: %w", err)
	}
	tp, err := authz.ResolveUserOn(db, targetID, authz.TokenFacts{SubjectKind: target.Kind})
	if err != nil {
		return false, err
	}
	notify, refused := classifyAccountOp(false, tp, action)
	if refused {
		return false, ErrProtectedAccountOperation
	}
	return notify, nil
}

// classifyAccountOp 保護身分這一層的純分類：操作者是否超管、目標的有效主體、操作類別。
// Gate 與唯讀投影共用，兩邊不會各自長出不同的口徑。
// refused 為真是只有超管能做；notify 為真是照常執行並通知安全人員。
func classifyAccountOp(operatorSuper bool, tp *authz.Principal, action AccountOperation) (notify, refused bool) {
	if operatorSuper {
		return false, false
	}
	if action.togglesAllRoles() {
		return false, tp.IsSuperAdmin() || tp.HasBuiltin(model.BuiltinSecurityAdmin)
	}
	if tp.IsSuperAdmin() && action != AccountOpExternalUnbound {
		return false, true
	}
	return tp.HasBuiltin(model.BuiltinSecurityAdmin), false
}

// Record 在操作交易內寫服務審計與系統告警事件。回錯即讓呼叫端回滾。
func (o *ProtectedAccountOps) Record(tx *gorm.DB, op Operator, targetID uint, action AccountOperation) error {
	var target model.User
	if err := tx.Select("id", "username").First(&target, targetID).Error; err != nil {
		return fmt.Errorf("查詢目標帳號失敗: %w", err)
	}
	corr, err := newCorrelationID()
	if err != nil {
		return err
	}
	tid := targetID
	details := mustJSON(map[string]any{
		"event": "security_admin_account_operated", "action": string(action),
		"target_user_id": targetID, "target_username": target.Username, "correlation_id": corr,
	})
	if err := port.WriteInTx(o.auditTx, tx, port.AuditEvent{
		Action: string(auditActionOf(action)), Resource: string(model.ResourceUser), ResourceID: &tid,
		Status: string(model.StatusSuccess), Actor: gatewayapi.Actor{UserID: op.UserID, Username: op.Username},
		Request: op.AttributedMeta(gatewayapi.RequestMeta{ClientIP: op.ClientIP}), Details: details,
	}); err != nil {
		return fmt.Errorf("稽核留痕失敗: %w", err)
	}
	if _, err := port.RaiseInTx(o.alerts, tx, port.SystemAlertEvent{
		Type:          port.SystemAlertSecurityAdminAccountOperated,
		Actor:         port.SystemAlertActor{UserID: op.UserID, Username: op.Username},
		ClientIP:      op.ClientIP,
		Target:        port.SystemAlertTarget{Kind: port.SystemAlertTargetUser, ID: fmt.Sprint(targetID)},
		CorrelationID: corr,
		Params:        map[string]string{"action": string(action)},
	}); err != nil {
		return fmt.Errorf("系統告警事件寫入失敗: %w", err)
	}
	return nil
}

func auditActionOf(a AccountOperation) model.AuditAction {
	switch a {
	case AccountOpExternalBound:
		return model.ActionCreate
	case AccountOpExternalUnbound:
		return model.ActionDelete
	default:
		return model.ActionUpdate
	}
}

func newCorrelationID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("產生關聯編號失敗: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// gateAndRecord 在交易內裁決並登記後續留痕：回傳的 record 在操作成功寫入之後呼叫（可為 nil）。
func (o *ProtectedAccountOps) gateAndRecord(tx *gorm.DB, op Operator, targetID uint, action AccountOperation) (func() error, error) {
	notify, err := o.Gate(tx, op, targetID, action)
	if err != nil {
		return nil, err
	}
	if !notify {
		return func() error { return nil }, nil
	}
	return func() error { return o.Record(tx, op, targetID, action) }, nil
}

// gateLifecycle 停用、刪除與啟用帳號的關卡：系統操作者（systemOperator，只由受列管的系統專用入口建立）
// 不經關卡；請求操作者時持保護角色的目標只有超管能處置；nil 一律拒絕（不把空操作者當成系統）。
// 這三類操作不產生系統安全管理員操作事件。
//
// 呼叫端 SHALL 已持目標的使用者憑證鎖並在寫入交易內呼叫：判定讀的是鎖內的現行角色，而所有
// 會改變該使用者有效角色集的寫入都持同一把鎖，判定與寫入之間不會有角色變動插隊。
func (s *UserService) gateLifecycle(db *gorm.DB, op *Operator, targetID uint, action AccountOperation) error {
	if op == nil {
		return ErrProtectedAccountOperation
	}
	if op.IsSystem() {
		return nil
	}
	_, err := accountOpsOrDefault(s.acctOps).Gate(db, *op, targetID, action)
	return err
}

// SetProtectedAccountOps 注入帳號身分操作關卡（組裝根）。
func (s *UserService) SetProtectedAccountOps(o *ProtectedAccountOps) { s.acctOps = o }

// SetProtectedAccountOps 注入帳號身分操作關卡（組裝根）。
func (s *AuthService) SetProtectedAccountOps(o *ProtectedAccountOps) { s.acctOps = o }

// ChangePasswordBy 帶操作者的管理端設定密碼：經帳號身分操作關卡。
func (s *UserService) ChangePasswordBy(op Operator, userID uint, newPassword string) error {
	// 受保護目標先於政策驗證拒絕，避免以密碼政策錯誤探測目標身分
	if _, err := accountOpsOrDefault(s.acctOps).Gate(s.db, op, userID, AccountOpPasswordChange); err != nil {
		return err
	}
	return s.setPasswordOp(userID, newPassword, s.forceChangeOnReset(), &op)
}

// AdminDisableMFABy 帶操作者的管理端停用 MFA：關卡與清除在同一交易（見 AdminDisableMFAByCount）。
func (s *AuthService) AdminDisableMFABy(op Operator, targetUserID uint) error {
	_, err := s.AdminDisableMFAByCount(op, targetUserID)
	return err
}

// AdminDisableMFAByCount 帶操作者的管理端停用多因素驗證：清除驗證器 App、全部 passkey 與未用完的挑戰值，
// 回傳實際移除的數量。
//
// 「是否實際變更」看驗證器 App 已啟用、留有未啟用的密鑰，或有 passkey。以個人 API token 對本人帳號操作時
// 只有「不是實際變更」才放行，且不寫入：那條路徑不取使用者級鎖，讀取之後才完成的註冊不會被清掉。
// 其餘路徑在使用者級鎖內重讀、判定並清除。
//
// 實際變更時在同一交易推進目標帳號的憑證世代，提交後撤銷其 refresh 憑證：停用之後帳號沒有任何第二因子，
// 停用前簽出的會話若仍有效，持有者不經確認就能加上自己的因子。做法與管理端重設密碼相同
// （不切斷進行中的協議會話）。不是實際變更時不推進。
func (s *AuthService) AdminDisableMFAByCount(op Operator, targetUserID uint) (SecondFactorClearResult, error) {
	db := s.epochDB()
	ops := accountOpsOrDefault(s.acctOps)
	var out SecondFactorClearResult
	sessionsEnded := false
	body := func(tx *gorm.DB) error {
		user, err := loadUserTx(tx, targetUserID)
		if err != nil {
			return err
		}
		n, err := CountPasskeys(tx, targetUserID)
		if err != nil {
			return err
		}
		enrolled := user.TOTPEnabled || user.TOTPSecretEnc != "" || n > 0
		if err := apiTokenSelfChange(op, targetUserID, enrolled); err != nil {
			return err
		}
		tokenSelf := op.ViaAPIToken() && targetUserID == op.UserID
		if tokenSelf {
			if h := loadLockOrderHook(); h != nil {
				h("mfa_disable_token_self_checked", tx, targetUserID)
			}
		}
		record, err := ops.gateAndRecord(tx, op, targetUserID, AccountOpMFADisabled)
		if err != nil {
			return err
		}
		if tokenSelf && !enrolled {
			// 不是實際變更就不寫入：清除語句會把讀取之後才完成的註冊一併清掉
			out.TargetUsername = user.Username
			return record()
		}
		preWrite()
		out, err = clearAllSecondFactorsTx(tx, user)
		if err != nil {
			return err
		}
		out.TargetUsername = user.Username
		if enrolled {
			if err := bumpCredentialEpochTx(tx, targetUserID, "mfa_disabled_by_admin"); err != nil {
				return err
			}
			sessionsEnded = true
		}
		return record()
	}
	var err error
	if op.ViaAPIToken() && targetUserID == op.UserID {
		// 本人以 token 操作：只可能放行「不是實際變更」，不寫入，不取使用者級鎖
		err = db.Transaction(body)
	} else {
		err = WithUserCredentialLock(db, targetUserID, body)
	}
	if err != nil {
		return SecondFactorClearResult{}, err
	}
	if sessionsEnded {
		s.finishSessionsEnded(db, targetUserID)
	}
	return out, nil
}
