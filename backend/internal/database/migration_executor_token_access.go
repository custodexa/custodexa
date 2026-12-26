package database

import (
	"fmt"

	"gorm.io/gorm"
)

// executorTokenAccessDDL 以 API token 使用專用帳號能力所需的欄位。
//
//   - host_account_scans：發起這次盤點的 token（識別與名稱快照）；狀態值域加入 cancelled（已結束的一種，
//     所以未結束盤點的部分唯一索引不變）。
//   - assets：連線位址最近一次由哪一把 token 設定（識別、名稱快照與時間）。
//   - executor_host_jobs：送出工作的 token、送出時沒有主機金鑰紀錄的資產數，以及首次信任告警的兩個旗標
//     （送出時已知的、送出後才成為第一次連線的）。
//   - executor_host_job_items：送出時是否算作第一次連線、第一次撥號的時刻、最近的主機金鑰判定，
//     以及首次信任的紀錄（連線位址、演算法、指紋、時間、當時設定位址的 token）。
//
// 新欄位都可為空、沒有預設值，也不回填：升級前的工作與項目沒有這些內容，空值與 0 台、否要分得開。
// token 的識別不設外鍵：token 之後被清除，紀錄仍要讀得出當時是哪一把。
//
// # Down 契約
//
// 不提供回滾：回退只走還原升級前備份。
func executorTokenAccessDDL() []string {
	return []string{
		`ALTER TABLE host_account_scans ADD COLUMN api_token_id bigint`,
		`ALTER TABLE host_account_scans ADD COLUMN api_token_name character varying(100)`,
		`ALTER TABLE host_account_scans DROP CONSTRAINT host_account_scans_status_check`,
		`ALTER TABLE host_account_scans ADD CONSTRAINT host_account_scans_status_check CHECK (status IN ('queued','running','succeeded','partial','failed','interrupted','cancelled'))`,

		`ALTER TABLE assets ADD COLUMN address_token_id bigint`,
		`ALTER TABLE assets ADD COLUMN address_token_name character varying(100)`,
		`ALTER TABLE assets ADD COLUMN address_token_at timestamp with time zone`,

		`ALTER TABLE executor_host_jobs ADD COLUMN api_token_id bigint`,
		`ALTER TABLE executor_host_jobs ADD COLUMN api_token_name character varying(100)`,
		`ALTER TABLE executor_host_jobs ADD COLUMN first_connection_total bigint`,
		`ALTER TABLE executor_host_jobs ADD COLUMN first_trust_alerted boolean`,
		`ALTER TABLE executor_host_jobs ADD COLUMN late_first_trust_alerted boolean`,

		`ALTER TABLE executor_host_job_items ADD COLUMN first_connection boolean`,
		`ALTER TABLE executor_host_job_items ADD COLUMN dial_started_at timestamp with time zone`,
		`ALTER TABLE executor_host_job_items ADD COLUMN host_key_decision character varying(16)`,
		`ALTER TABLE executor_host_job_items ADD COLUMN first_trust_host character varying(255)`,
		`ALTER TABLE executor_host_job_items ADD COLUMN first_trust_port bigint`,
		`ALTER TABLE executor_host_job_items ADD COLUMN first_trust_algorithm character varying(64)`,
		`ALTER TABLE executor_host_job_items ADD COLUMN first_trust_fingerprint character varying(128)`,
		`ALTER TABLE executor_host_job_items ADD COLUMN first_trust_at timestamp with time zone`,
		`ALTER TABLE executor_host_job_items ADD COLUMN first_trust_address_token_id bigint`,
		`ALTER TABLE executor_host_job_items ADD COLUMN first_trust_address_token_name character varying(100)`,
		`ALTER TABLE executor_host_job_items ADD CONSTRAINT executor_host_job_items_host_key_decision_check CHECK (host_key_decision IN ('matched','adopted','mismatch'))`,
	}
}

func applyExecutorTokenAccess(db *gorm.DB) error {
	for _, stmt := range executorTokenAccessDDL() {
		if err := db.Exec(stmt).Error; err != nil {
			return fmt.Errorf("執行 executor_token_access DDL 失敗（%.80s…）: %w", stmt, err)
		}
	}
	return nil
}

// rollbackExecutorTokenAccess 不提供回滾；見檔頭 Down 契約。
func rollbackExecutorTokenAccess(_ *gorm.DB) error {
	return fmt.Errorf("executor token access has no down migration; restore the pre-upgrade backup instead")
}
