package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/testgate"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// newFileTapPG 在獨立 schema 建稽核表；欄位長度與編碼的限制只有真的資料庫會檢查。
func newFileTapPG(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	open := func(dsn string) *gorm.DB {
		db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
		require.NoError(t, err)
		t.Cleanup(func() {
			if s, err := db.DB(); err == nil {
				_ = s.Close()
			}
		})
		return db
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	schema := "ftap_" + hex.EncodeToString(b[:])
	admin := open(dsn)
	require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() { _ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE") })
	db := open(dsn + " search_path=" + schema)
	require.NoError(t, db.AutoMigrate(&model.AuditLog{}))
	require.NoError(t, db.Exec("CREATE TABLE users (id BIGINT PRIMARY KEY, username TEXT NOT NULL DEFAULT '', deleted_at TIMESTAMPTZ)").Error)
	return db
}

// 名稱再長、含資料庫存不下的字元，上傳與被拒的下載都要留下紀錄
func TestFileRecordsReachPostgres(t *testing.T) {
	db := newFileTapPG(t)
	names := []struct{ name, value string }{
		{"500 字元", strings.Repeat("a", 500)},
		{"501 字元", strings.Repeat("a", 501)},
		{"512 字元", strings.Repeat("a", 512)},
		{"513 字元", strings.Repeat("a", 513)},
		{"700 字元", strings.Repeat("a", 700)},
		{"中文 171 字", strings.Repeat("測", 171)},
		{"中文 600 字", strings.Repeat("測", 600)},
		{"含空字元", "報表\x00.csv"},
	}
	for i, n := range names {
		for j, kind := range []string{"put", "file", "get"} {
			t.Run(n.name+"/"+kind, func(t *testing.T) {
				user := uint(1000 + i*10 + j)
				tap := NewFileTap(db, audit.NewDirectSink(db), 1, user, nil, "vnc")
				want := int64(2) // 開始與完成
				if kind == "get" {
					want = 1
					tap.Observe(gi("get", "0", n.value))
				} else {
					require.True(t, tap.Observe(openStream(kind, "1", n.value)).Forward)
					tap.Observe(gi("end", "1"))
				}
				var got int64
				for end := time.Now().Add(3 * time.Second); got < want && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
					require.NoError(t, db.Model(&model.AuditLog{}).Where("user_id = ?", user).Count(&got).Error)
				}
				require.Equal(t, want, got, "每一筆都要寫進資料庫")
				var row model.AuditLog
				require.NoError(t, db.Where("user_id = ?", user).First(&row).Error)
				t.Log(fmt.Sprintf("path 長度 %d 字元，結尾 %q", len([]rune(row.Path)), tailOf(row.Path, 48)))
			})
		}
	}
}

func tailOf(s string, n int) string {
	r := []rune(s)
	return string(r[max(0, len(r)-n):])
}
