package database

import (
	"fmt"

	"gorm.io/gorm"
)

// 主機動作的項目記送出時佈署紀錄的來源。
//
// executor_host_job_items 加 provision_origin：created 為平台建立的帳號、adopted 為接管的帳號，
// 只在移除、而且主機上會執行移除的項目有值，其餘為空字串。兩種來源移除的內容不同，操作者確認過的
// 是送出時的那一種；執行前與當下的紀錄比對，不同就不動主機。
//
// 既有列不知道送出時的來源，留空字串：升級時還在排隊的移除會停下，重試時重新確認。
//
// # Down 契約
//
// 不提供回滾：回退只走還原升級前備份。
func executorHostItemProvisionOriginDDL() []string {
	return []string{
		`ALTER TABLE executor_host_job_items ADD COLUMN provision_origin character varying(16) DEFAULT ''::character varying NOT NULL`,
		`ALTER TABLE executor_host_job_items ADD CONSTRAINT executor_host_job_items_provision_origin_check CHECK (provision_origin IN ('','created','adopted'))`,
	}
}

func applyExecutorHostItemProvisionOrigin(db *gorm.DB) error {
	for _, stmt := range executorHostItemProvisionOriginDDL() {
		if err := db.Exec(stmt).Error; err != nil {
			return fmt.Errorf("執行 executor_host_item_provision_origin 失敗（%.80s…）: %w", stmt, err)
		}
	}
	return nil
}

// rollbackExecutorHostItemProvisionOrigin 不提供回滾；見檔頭 Down 契約。
func rollbackExecutorHostItemProvisionOrigin(_ *gorm.DB) error {
	return fmt.Errorf("executor host item provision origin has no down migration; restore the pre-upgrade backup instead")
}
