package audit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/custodexa/backend/internal/model"
)

func keyedRecord(key, details string) KeyedRecord {
	asset := uint(9)
	return KeyedRecord{Key: key, UserID: 5, Username: "op", Action: model.ActionFileDownload,
		Resource: model.ResourceFile, ResourceID: &asset, AssetID: &asset, Status: model.StatusSuccess,
		Path: "/報表.txt", ClientIP: "198.51.100.7", Details: details}
}

// 同一把鍵至多一列；兩個不同的結果同時寫入，恰有一個成立。
func checkKeyedRecords(t *testing.T, db *gorm.DB) {
	ctx := context.Background()
	k := NewKeyedRecords(db)
	has := func(key string) bool {
		ok, err := k.Has(ctx, key)
		require.NoError(t, err)
		return ok
	}
	require.False(t, has("dl:1:1:start"))
	require.NoError(t, k.Write(ctx, keyedRecord("dl:1:1:start", `{"phase":"started"}`)))
	require.True(t, has("dl:1:1:start"))
	require.Error(t, k.Write(ctx, keyedRecord("dl:1:1:start", `{}`)), "重複的鍵要回錯，不靜默略過")
	require.Error(t, k.Write(ctx, keyedRecord("", `{}`)))

	var wg sync.WaitGroup
	var won atomic.Int64
	for _, d := range []string{`{"phase":"completed"}`, `{"phase":"incomplete"}`, `{"phase":"unknown"}`} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if k.Write(ctx, keyedRecord("dl:1:1:result", d)) == nil {
				won.Add(1)
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, won.Load())
	var n int64
	require.NoError(t, db.Model(&model.AuditLog{}).Where("idempotency_uuid = ?", "dl:1:1:result").Count(&n).Error)
	require.EqualValues(t, 1, n)

	// 只有開始的才列出；別的前綴、有結果的與不是開始的都不列
	require.NoError(t, k.Write(ctx, keyedRecord("dl:1:2:start", `{"phase":"started","stream":"download:2"}`)))
	require.NoError(t, k.Write(ctx, keyedRecord("other:1:3:start", `{}`)))
	open, err := k.Open(ctx, model.ActionFileDownload, "dl:", ":start", ":result")
	require.NoError(t, err)
	require.Len(t, open, 1)
	require.Equal(t, keyedRecord("dl:1:2:start", `{"phase":"started","stream":"download:2"}`), open[0])
	_, err = k.Open(ctx, model.ActionFileDownload, "d%", ":start", ":result")
	require.Error(t, err)
	open, err = k.Open(ctx, model.ActionFileUpload, "dl:", ":start", ":result")
	require.NoError(t, err)
	require.Empty(t, open)
}

func TestKeyedRecords(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	pool.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&model.AuditLog{}))
	checkKeyedRecords(t, db)
}

// 同時寫入由資料庫的唯一索引決定，要在正式使用的資料庫上成立。
func TestKeyedRecordsPG(t *testing.T) { checkKeyedRecords(t, openBulkReviewPG(t)) }
