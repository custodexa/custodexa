package database

import (
	"fmt"

	"gorm.io/gorm"
)

// executorHostItemDebugInfoDDL 主機動作的項目加偵錯資訊：登入主機之後、取得 root 之前就失敗時保存的 JSON 文字。
//
// 既有列留空字串，讀取時視為沒有偵錯資訊，不是已清除。
//
// # Down 契約
//
// 不提供回滾：回退只走還原升級前備份。
const executorHostItemDebugInfoDDL = `ALTER TABLE executor_host_job_items ADD COLUMN debug_info text DEFAULT ''::text NOT NULL`

func applyExecutorHostItemDebugInfo(db *gorm.DB) error {
	if err := db.Exec(executorHostItemDebugInfoDDL).Error; err != nil {
		return fmt.Errorf("執行 executor_host_item_debug_info 失敗: %w", err)
	}
	return nil
}

// rollbackExecutorHostItemDebugInfo 不提供回滾；見檔頭 Down 契約。
func rollbackExecutorHostItemDebugInfo(_ *gorm.DB) error {
	return fmt.Errorf("executor host item debug info has no down migration; restore the pre-upgrade backup instead")
}
