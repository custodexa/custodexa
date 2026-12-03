package database

import (
	"fmt"

	"gorm.io/gorm"
)

// 只有 passkey 的管理者告警的去重標記。
//
// 內容：users 加一欄 passkey_admin_alerted_at（可空）。帳號進入「具帳號管理權限、有 passkey、
// 未啟用驗證器 App」的狀態並發出系統告警時寫入告警時刻；週期性檢查看到帳號已離開這個狀態時清空。
// 同一次進入只發一則，離開後再次進入會再發。
//
// 為什麼要新欄位：告警與稽核紀錄只記得「發過」，記不得「之後離開過」；離開的路徑（啟用驗證器 App、
// 失去權限、不再有 passkey）多數是成批或間接的，沒有逐帳號留下可據以判斷的紀錄。
//
// 純加法，無資料步驟：既有帳號的值為空，升級後第一次檢查對處於該狀態的帳號各發一則。
//
// # Down 契約
//
// 刪欄（有損：遺失「已發過」的標記，之後的檢查會對仍處於該狀態的帳號再發一則；只供 parity 守衛與開發環境）。
func passkeyAdminAlertMarkDDL() []string {
	return []string{
		`ALTER TABLE users ADD COLUMN passkey_admin_alerted_at timestamp with time zone`,
	}
}

func applyPasskeyAdminAlertMark(db *gorm.DB) error {
	for _, stmt := range passkeyAdminAlertMarkDDL() {
		if err := db.Exec(stmt).Error; err != nil {
			return fmt.Errorf("執行 passkey_admin_alert_mark DDL 失敗（%.80s…）: %w", stmt, err)
		}
	}
	return nil
}

func rollbackPasskeyAdminAlertMark(db *gorm.DB) error {
	if err := db.Exec(`ALTER TABLE users DROP COLUMN passkey_admin_alerted_at`).Error; err != nil {
		return fmt.Errorf("回滾 passkey_admin_alert_mark 失敗: %w", err)
	}
	return nil
}
