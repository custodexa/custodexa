package audit

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/testgate"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// 欄位含空字元或不合法的 UTF-8 時，紀錄要寫得進資料庫、同批的其他紀錄不受影響，
// 寫入的值與完整性驗證碼相符。
func TestUnstorableTextIsRecordedPG(t *testing.T) {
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
	schema := "atext_" + hex.EncodeToString(b[:])
	admin := open(dsn)
	require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() { _ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE") })
	db := open(dsn + " search_path=" + schema)
	require.NoError(t, db.AutoMigrate(&model.AuditLog{}, &model.IntegrityBaseline{}))
	integrity := newIntegrityService(t, db)
	model.SetAuditCreateHooks(integrity.StampOne, nil)
	t.Cleanup(func() { model.SetAuditCreateHooks(nil, nil) })

	fields := map[string]func(*model.AuditLog) *string{
		"路徑":    func(l *model.AuditLog) *string { return &l.Path },
		"使用者名稱": func(l *model.AuditLog) *string { return &l.Username },
		"請求編號":  func(l *model.AuditLog) *string { return &l.RequestID },
		"請求內容":  func(l *model.AuditLog) *string { return &l.RequestBody },
		"錯誤訊息":  func(l *model.AuditLog) *string { return &l.ErrorMsg },
		"明細":    func(l *model.AuditLog) *string { return &l.Details },
		"憑證名稱": func(l *model.AuditLog) *string {
			if l.APITokenName == nil {
				l.APITokenID, l.APITokenName = new(uint), new(string)
				*l.APITokenID = 1
			}
			return l.APITokenName
		},
	}
	values := map[string]struct{ in, want string }{
		"空字元":    {"{\"name\":\"甲\x00乙\"}", "{\"name\":\"甲\uFFFD乙\"}"},
		"不合法的編碼": {"{\"name\":\"甲\xff乙\"}", "{\"name\":\"甲\uFFFD乙\"}"},
		"切斷的字元":  {"{\"name\":\"甲\xe6\xb8\"}", "{\"name\":\"甲\uFFFD\"}"},
		// 已經跳脫的空字元只是六個一般字元，存得下，照原樣留
		"跳脫的空字元": {`{"name":"甲\u0000乙"}`, `{"name":"甲\u0000乙"}`},
	}
	newRow := func() *model.AuditLog {
		return &model.AuditLog{CreatedAt: time.Now(), UserID: 1, Username: "u1", Path: "/p",
			Action: model.ActionUpdate, Resource: model.ResourceFile, Status: model.StatusSuccess}
	}
	for field, at := range fields {
		for name, v := range values {
			t.Run(field+"/"+name, func(t *testing.T) {
				bad, good := newRow(), newRow()
				*at(bad) = v.in
				require.NoError(t, db.CreateInBatches([]*model.AuditLog{good, bad}, 100).Error)
				var got model.AuditLog
				require.NoError(t, db.First(&got, bad.ID).Error)
				require.Equal(t, v.want, *at(&got))
				require.NoError(t, db.First(&model.AuditLog{}, good.ID).Error, "同批的其他紀錄")
				rep, err := integrity.VerifyIDRange(db, good.ID, bad.ID)
				require.NoError(t, err)
				require.EqualValues(t, 2, rep.Checked)
				require.EqualValues(t, 2, rep.Passed, "寫入的值與驗證碼相符")
			})
		}
	}
}
