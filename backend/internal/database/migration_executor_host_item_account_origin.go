package database

import (
	"fmt"

	"gorm.io/gorm"
)

// 主機動作的項目記登入帳號從哪裡來。
//
// executor_host_job_items 加 source_account_origin：default 為送出當下資產的預設登入帳號，
// specified 為操作者指定。預設登入帳號在排隊期間改變時，只有取自預設的項目要因此失敗；重試時
// 前者重新取當下的預設，後者沿用原來那一個。
//
// 既有列不知道來源，補為 specified：那一種不受預設登入帳號改變影響，不會誤擋。補完就移除欄位
// 預設值，之後寫入時漏填會被擋下，不會默默當成操作者指定。
//
// # Down 契約
//
// 不提供回滾：回退只走還原升級前備份。
func executorHostItemAccountOriginDDL() []string {
	return []string{
		`ALTER TABLE executor_host_job_items ADD COLUMN source_account_origin character varying(16) DEFAULT 'specified'::character varying NOT NULL`,
		`ALTER TABLE executor_host_job_items ALTER COLUMN source_account_origin DROP DEFAULT`,
		`ALTER TABLE executor_host_job_items ADD CONSTRAINT executor_host_job_items_source_account_origin_check CHECK (source_account_origin IN ('default','specified'))`,
	}
}

func applyExecutorHostItemAccountOrigin(db *gorm.DB) error {
	for _, stmt := range executorHostItemAccountOriginDDL() {
		if err := db.Exec(stmt).Error; err != nil {
			return fmt.Errorf("執行 executor_host_item_account_origin 失敗（%.80s…）: %w", stmt, err)
		}
	}
	return nil
}

// rollbackExecutorHostItemAccountOrigin 不提供回滾；見檔頭 Down 契約。
func rollbackExecutorHostItemAccountOrigin(_ *gorm.DB) error {
	return fmt.Errorf("executor host item account origin has no down migration; restore the pre-upgrade backup instead")
}
