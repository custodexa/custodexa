package database

import (
	"fmt"

	"gorm.io/gorm"
)

// 主機動作的來源限定改為三選一。
//
// 原本工作上只有「要不要限定」一個布林值，重新佈署整批主機時沒注意這一格，原有的限制就會被拿掉。
//   - executor_host_jobs：restrict_source 換成 source_mode（keep 維持各台目前的設定、apply 套用
//     安全政策現在的清單、none 不限定；remove 與 verify 不寫公鑰行，為空字串），另加
//     source_unknown_mode（keep 遇到不知道目前設定的主機時怎麼做：skip、apply、none；不適用為空字串）。
//   - executor_host_job_items：加 source_restriction，這一台實際要寫的清單，送出時算好。
//   - executor_host_provisions：加 source_uncertain，主機上是舊清單還是新清單不確定。
//
// 資料步驟：建立與重新佈署的既有工作依原布林值換成 apply 或 none（沒有任何既有工作會是 keep），
// 選 apply 的工作其項目補上工作的清單快照。
//
// # Down 契約
//
// 不提供回滾：回退只走還原升級前備份。
func executorHostSourceModeAddDDL() []string {
	return []string{
		`ALTER TABLE executor_host_jobs ADD COLUMN source_mode character varying(16) DEFAULT ''::character varying NOT NULL`,
		`ALTER TABLE executor_host_jobs ADD COLUMN source_unknown_mode character varying(16) DEFAULT ''::character varying NOT NULL`,
		`ALTER TABLE executor_host_jobs ADD CONSTRAINT executor_host_jobs_source_mode_check CHECK (source_mode IN ('','keep','apply','none'))`,
		`ALTER TABLE executor_host_jobs ADD CONSTRAINT executor_host_jobs_source_unknown_mode_check CHECK (source_unknown_mode IN ('','skip','apply','none'))`,
		`ALTER TABLE executor_host_job_items ADD COLUMN source_restriction text DEFAULT ''::text NOT NULL`,
		`ALTER TABLE executor_host_provisions ADD COLUMN source_uncertain boolean DEFAULT false NOT NULL`,
	}
}

func executorHostSourceModeBackfill() []string {
	return []string{
		`UPDATE executor_host_jobs SET source_mode = CASE WHEN restrict_source THEN 'apply' ELSE 'none' END
		WHERE action IN ('provision','redeploy')`,
		`UPDATE executor_host_job_items i SET source_restriction = j.source_restriction
		FROM executor_host_jobs j WHERE j.id = i.job_id AND j.source_mode = 'apply'`,
	}
}

const executorHostRestrictSourceDropDDL = `ALTER TABLE executor_host_jobs DROP COLUMN restrict_source`

// executorHostSourceModeDDL 本增量的全部結構變更，不含資料步驟。
func executorHostSourceModeDDL() []string {
	return append(executorHostSourceModeAddDDL(), executorHostRestrictSourceDropDDL)
}

func applyExecutorHostSourceMode(db *gorm.DB) error {
	stmts := append(executorHostSourceModeAddDDL(), executorHostSourceModeBackfill()...)
	for _, stmt := range append(stmts, executorHostRestrictSourceDropDDL) {
		if err := db.Exec(stmt).Error; err != nil {
			return fmt.Errorf("執行 executor_host_source_mode 失敗（%.80s…）: %w", stmt, err)
		}
	}
	return nil
}

// rollbackExecutorHostSourceMode 不提供回滾；見檔頭 Down 契約。
func rollbackExecutorHostSourceMode(_ *gorm.DB) error {
	return fmt.Errorf("executor host source mode has no down migration; restore the pre-upgrade backup instead")
}
