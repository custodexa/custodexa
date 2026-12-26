package database

import (
	"fmt"

	"gorm.io/gorm"
)

// 保留既有工作與其選項。run_login_check 只在 attach 送出時指定。
func executorBulkOperationsDDL() []string {
	return []string{
		`ALTER TABLE executor_host_jobs ADD COLUMN run_login_check boolean`,
		`ALTER TABLE executor_host_jobs DROP CONSTRAINT executor_host_jobs_action_check`,
		`ALTER TABLE executor_host_jobs ADD CONSTRAINT executor_host_jobs_action_check CHECK (action IN ('provision','redeploy','remove','verify','attach'))`,
	}
}

func applyExecutorBulkOperations(db *gorm.DB) error {
	for _, stmt := range executorBulkOperationsDDL() {
		if err := db.Exec(stmt).Error; err != nil {
			return fmt.Errorf("升級批次掛載工作: %w", err)
		}
	}
	return nil
}

func rollbackExecutorBulkOperations(*gorm.DB) error {
	return fmt.Errorf("executor bulk operations has no down migration; restore the pre-upgrade backup instead")
}
