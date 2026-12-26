package asset

import (
	"context"
	"fmt"
	"strconv"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

const whereID = "id = ?"

// 以 API token 設定專用帳號的系統告警。
//
// 判準是這把秘密是不是只有平台持有：平台當場產生的不產生告警；引用平台產生的共用憑證，與掛載既有憑證同一類；
// 呼叫端直接提供、由登入帳號轉換，或引用不是平台產生的共用憑證，產生 api_token_executor_own_secret。
// 兩類不重複。告警與寫入同一交易，參數不含秘密與公鑰。

// 告警裡的秘密類型與變更
const (
	ownSecretPrivateKey = "private_key"
	ownSecretPassword   = "password"
	ownSecretSet        = "set"
	ownSecretReplace    = "replace"
)

// platformHeldVersion 這個版本的秘密是不是平台產生的。改密只換其中一種秘密，另一種從前一版原樣帶過來、來源不明，
// 所以兩種都有的不算；其他來源與分不出來的一律不算。
func platformHeldVersion(v *model.CredentialSecretVersion) bool {
	switch v.CreatedReason {
	case model.CredentialVersionReasonGenerated:
		return true
	case model.CredentialVersionReasonRotation:
		return (v.PasswordEnc == "") != (v.PrivateKeyEnc == "")
	}
	return false
}

// versionSecretKind 秘密類型。兩種都有時以私鑰計。
func versionSecretKind(v *model.CredentialSecretVersion) string {
	if v.PrivateKeyEnc != "" {
		return ownSecretPrivateKey
	}
	return ownSecretPassword
}

// credentialVersion 讀一個密文版本；沒有指定或讀不到列時回零值，判定上不算平台產生。
func credentialVersion(tx *gorm.DB, id *uint) (*model.CredentialSecretVersion, error) {
	var rows []model.CredentialSecretVersion
	if id != nil {
		if err := tx.Where(whereID, *id).Limit(1).Find(&rows).Error; err != nil {
			return nil, fmt.Errorf("查詢憑證版本失敗: %w", err)
		}
	}
	if len(rows) == 0 {
		return &model.CredentialSecretVersion{}, nil
	}
	return &rows[0], nil
}

// raiseOwnSecret 產生 api_token_executor_own_secret。
func (r credentialAttachRequest) raiseOwnSecret(sink port.SystemAlertSink, tx *gorm.DB, userID uint, username string,
	target port.SystemAlertTarget, assetID *uint, params map[string]string) error {

	params["token_name"] = r.tokenName
	if _, err := port.RaiseInTx(sink, tx, port.SystemAlertEvent{Type: port.SystemAlertAPITokenExecutorOwnSecret,
		Actor: port.SystemAlertActor{UserID: userID, Username: username}, Target: target, AssetID: assetID,
		CorrelationID: r.correlationID, Params: params}); err != nil {
		return fmt.Errorf("產生 API token 設定專用帳號秘密的告警失敗: %w", err)
	}
	return nil
}

// raiseExecutorSet 直接設定或更換一台的專用帳號，掛載已寫入。更換成同一筆共用憑證不產生。
func (r credentialAttachRequest) raiseExecutorSet(sink port.SystemAlertSink, tx *gorm.DB, userID uint, username string,
	w *executorWrite, result *model.AssetAccount) error {

	if !r.active || w.req.Source == ExecutorSourceGenerate {
		return nil
	}
	params := map[string]string{"scenario": w.req.Source, "source": w.req.Source, "change": ownSecretSet, "asset_name": w.asset.Name}
	entry := audit.CredentialAttachEntryExecutorSet
	if w.previous != nil {
		params["change"], entry = ownSecretReplace, audit.CredentialAttachEntryExecutorRebind
	}
	version, err := credentialVersion(tx, result.EffectiveVersionID)
	if err != nil {
		return err
	}
	params["secret_type"] = versionSecretKind(version)
	switch w.req.Source {
	case ExecutorSourceConvert:
		params["account_name"] = result.Username
	case ExecutorSourceShared:
		if w.previous != nil && w.previous.CredentialID == result.CredentialID {
			return nil
		}
		var cred model.Credential
		if err := tx.Select("id", "name").Where(whereID, result.CredentialID).First(&cred).Error; err != nil {
			return fmt.Errorf("查詢專用帳號的憑證失敗: %w", err)
		}
		if platformHeldVersion(version) {
			return r.raiseSingle(sink, tx, entry, userID, username, w.asset.ID, w.asset.Name, &cred)
		}
		params["scenario"], params["source"] = audit.ExecutorOwnSecretSharedCredential, audit.ExecutorOwnSecretSharedCredential
		params["credential_name"] = credentialDisplayName(&cred)
	}
	id := w.asset.ID
	return r.raiseOwnSecret(sink, tx, userID, username,
		port.SystemAlertTarget{Kind: port.SystemAlertTargetAsset, ID: strconv.FormatUint(uint64(id), 10)}, &id, params)
}

// raiseHostJob 以 token 送出的工作引用已存在的共用憑證，而且這次有新掛的台數：一個工作一則。沿用平台為原工作產生的
// 那一把時不產生，除非它之後被換過秘密。
func (r credentialAttachRequest) raiseHostJob(sink port.SystemAlertSink, tx *gorm.DB, job *model.ExecutorHostJob, mounts int) error {
	if !r.active || mounts == 0 || job.SharedCredentialID == nil {
		return nil
	}
	var cred model.Credential
	if err := tx.Select("id", "name", "current_version_id").Where(whereID, *job.SharedCredentialID).First(&cred).Error; err != nil {
		return fmt.Errorf("查詢工作的共用憑證失敗: %w", err)
	}
	version, err := credentialVersion(tx, cred.CurrentVersionID)
	if err != nil {
		return err
	}
	jobID := strconv.FormatUint(uint64(job.ID), 10)
	target := port.SystemAlertTarget{Kind: port.SystemAlertTargetExecutorHostJob, ID: jobID}
	if !platformHeldVersion(version) {
		return r.raiseOwnSecret(sink, tx, job.InitiatedBy, job.InitiatedByName, target, nil, map[string]string{
			"scenario": audit.ExecutorOwnSecretHostJob, "source": audit.ExecutorOwnSecretSharedCredential,
			"secret_type": versionSecretKind(version), "credential_name": credentialDisplayName(&cred),
			"job_id": jobID, "action": job.Action, "asset_count": strconv.Itoa(mounts)})
	}
	if job.KeySource == model.ExecutorHostKeySourceGenerateShared {
		return nil
	}
	if _, err := port.RaiseInTx(sink, tx, port.SystemAlertEvent{Type: port.SystemAlertAPITokenCredentialAttached,
		Actor: port.SystemAlertActor{UserID: job.InitiatedBy, Username: job.InitiatedByName}, Target: target, CorrelationID: r.correlationID,
		Params: map[string]string{"token_name": r.tokenName, "entry": audit.CredentialAttachEntryHostJob, "job_id": jobID,
			"action": job.Action, "asset_count": strconv.Itoa(mounts), "credential_count": "1"}}); err != nil {
		return fmt.Errorf("產生 API token 以工作掛載既有憑證的告警失敗: %w", err)
	}
	return nil
}

// newExecutorSetAlert 只有直接的請求才產生單台的告警；由工作登錄的，已在送出時合成一則。
func newExecutorSetAlert(ctx context.Context, job *executorJobRef) (credentialAttachRequest, error) {
	if job != nil {
		return credentialAttachRequest{}, nil
	}
	return newCredentialAttachRequest(ctx)
}
