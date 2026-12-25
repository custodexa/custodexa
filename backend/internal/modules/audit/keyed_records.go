package audit

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
)

// KeyedRecords 帶固定鍵的同步稽核寫入：同一個鍵至多一列，由資料庫的唯一索引保證。
//
// 用在「先留下紀錄才放行」與「開始和結果成對」的動作：寫入結果不明時，可以用同一個鍵重寫或查詢，
// 不會多出一列。與交易內落地面相同，不受稽核開關管制，錯誤原樣回傳；差別是它自己成一筆交易。
//
// 重複的鍵以錯誤回報，不使用「衝突時略過」：略過時資料列沒有建立，建立後的轉發卻仍會執行，
// 外部會收到一筆資料庫裡沒有的紀錄。
type KeyedRecords struct{ db *gorm.DB }

// NewKeyedRecords 建立寫入面。
func NewKeyedRecords(db *gorm.DB) *KeyedRecords { return &KeyedRecords{db: db} }

const maxRecordKey = 64

// KeyedRecord 一筆帶固定鍵的稽核紀錄。時刻由寫入當下決定。
type KeyedRecord struct {
	Key        string
	UserID     uint
	Username   string
	Action     model.AuditAction
	Resource   model.AuditResource
	ResourceID *uint
	AssetID    *uint
	Status     model.AuditStatus
	Path       string
	ClientIP   string
	Details    string
}

// Write 寫入一列。
func (k *KeyedRecords) Write(ctx context.Context, r KeyedRecord) error {
	if r.Key == "" || len(r.Key) > maxRecordKey {
		return fmt.Errorf("稽核紀錄的鍵長度不合: %d", len(r.Key))
	}
	return k.db.WithContext(ctx).Create(&model.AuditLog{
		IdempotencyUUID: &r.Key,
		UserID:          r.UserID, Username: r.Username,
		Action: r.Action, Resource: r.Resource, ResourceID: r.ResourceID, AssetID: r.AssetID,
		Status: r.Status, Path: r.Path, ClientIP: r.ClientIP, Details: r.Details,
	}).Error
}

// Has 這個鍵的紀錄是否已經存在。
func (k *KeyedRecords) Has(ctx context.Context, key string) (bool, error) {
	var n int64
	err := k.db.WithContext(ctx).Model(&model.AuditLog{}).Where("idempotency_uuid = ?", key).Limit(1).Count(&n).Error
	return n > 0, err
}

// Open 找出 action 之下，鍵以 prefix 開頭、以 startSuffix 結尾，而沒有對應結果的紀錄。
// 對應結果的鍵是把結尾換成 resultSuffix。
func (k *KeyedRecords) Open(ctx context.Context, action model.AuditAction, prefix, startSuffix, resultSuffix string) ([]KeyedRecord, error) {
	if strings.ContainsAny(prefix+startSuffix+resultSuffix, "%_") || startSuffix == "" {
		return nil, errors.New("稽核紀錄的鍵格式不合")
	}
	var rows []model.AuditLog
	err := k.db.WithContext(ctx).
		Where("action = ? AND status = ? AND idempotency_uuid LIKE ?", action, model.StatusSuccess, prefix+"%"+startSuffix).
		Where(`NOT EXISTS (SELECT 1 FROM audit_logs AS done
			WHERE done.idempotency_uuid = REPLACE(audit_logs.idempotency_uuid, ?, ?))`, startSuffix, resultSuffix).
		Order("id").Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]KeyedRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, KeyedRecord{Key: *r.IdempotencyUUID, UserID: r.UserID, Username: r.Username,
			Action: r.Action, Resource: r.Resource, ResourceID: r.ResourceID, AssetID: r.AssetID,
			Status: r.Status, Path: r.Path, ClientIP: r.ClientIP, Details: r.Details})
	}
	return out, nil
}
