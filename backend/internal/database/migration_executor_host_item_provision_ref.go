package database

import (
	"fmt"

	"gorm.io/gorm"
)

// executorHostItemProvisionRefDDL 主機動作的項目記送出移除時是哪一份佈署紀錄。
//
// provision_ref 是資產、專用帳號名與佈署標記的雜湊，有值與否同 provision_origin。只比來源時，同一台移除後
// 又重新建立會看成沒有變；加上這一欄，執行前就能分辨操作者確認的是不是現在這一份。
//
// 既有列留空字串：升級時還在排隊的移除會停下，重試時重新確認。
//
// # Down 契約
//
// 不提供回滾：回退只走還原升級前備份。
const executorHostItemProvisionRefDDL = `ALTER TABLE executor_host_job_items ADD COLUMN provision_ref character varying(64) DEFAULT ''::character varying NOT NULL`

func applyExecutorHostItemProvisionRef(db *gorm.DB) error {
	if err := db.Exec(executorHostItemProvisionRefDDL).Error; err != nil {
		return fmt.Errorf("執行 executor_host_item_provision_ref 失敗: %w", err)
	}
	return nil
}

// rollbackExecutorHostItemProvisionRef 不提供回滾；見檔頭 Down 契約。
func rollbackExecutorHostItemProvisionRef(_ *gorm.DB) error {
	return fmt.Errorf("executor host item provision ref has no down migration; restore the pre-upgrade backup instead")
}
