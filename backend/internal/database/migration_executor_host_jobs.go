package database

import (
	"fmt"

	"gorm.io/gorm"
)

// 專用帳號主機動作的資料層。
//
// 內容：三張新表與一條約束的放寬。
//   - executor_host_provisions：每個專用帳號掛載至多一列的佈署紀錄（以掛載識別為主鍵）。
//     外鍵指向 asset_accounts 並設連帶刪除；標記限定為 32 個小寫十六進位字元；來源與狀態有值域。
//   - executor_host_jobs：一次送出的工作（動作、選項、發起者與授權脈絡、狀態、取消與結束時刻）。
//     動作、鑰匙取得方式、狀態有值域；台數限定 1 到 500。
//   - executor_host_job_items：工作中每個資產一列。工作刪除時連帶刪除；狀態有值域；
//     同一資產至多一列未結束（queued、running）的部分唯一索引；另有（工作, 狀態）與
//     （狀態, 識別）兩條索引，分別供逐台讀取與工作者依序認領。
//   - credential_job_authorizations 的來源種類值域加入 executor_host：工作的背景授權脈絡
//     沿用這張表。
//
// 純新增加約束重建，不動既有資料，無資料步驟。
//
// # Down 契約
//
// 不提供回滾：回退只走還原升級前備份。新表被舊版忽略；放寬後的來源種類值域對舊版無影響。
func executorHostJobsDDL() []string {
	return []string{
		`CREATE TABLE executor_host_provisions (
		asset_account_id bigint NOT NULL,
		origin character varying(16) NOT NULL,
		marker character varying(32) NOT NULL,
		state character varying(16) NOT NULL,
		host_uid bigint,
		host_home character varying(255),
		source_restriction text DEFAULT ''::text NOT NULL,
		deployed_public_key text DEFAULT ''::text NOT NULL,
		source_account_id bigint,
		deployed_at timestamp with time zone,
		CONSTRAINT executor_host_provisions_pkey PRIMARY KEY (asset_account_id),
		CONSTRAINT executor_host_provisions_origin_check CHECK (origin IN ('created','adopted')),
		CONSTRAINT executor_host_provisions_state_check CHECK (state IN ('pending','deployed')),
		CONSTRAINT executor_host_provisions_marker_check CHECK (marker ~ '^[0-9a-f]{32}$'),
		CONSTRAINT fk_executor_host_provisions_account FOREIGN KEY (asset_account_id) REFERENCES asset_accounts(id) ON DELETE CASCADE
	)`,
		`CREATE TABLE executor_host_jobs (
		id bigserial,
		action character varying(16) NOT NULL,
		key_source character varying(16) DEFAULT ''::character varying NOT NULL,
		shared_credential_id bigint,
		account_name character varying(32) DEFAULT ''::character varying NOT NULL,
		adopt boolean DEFAULT false NOT NULL,
		restrict_source boolean DEFAULT false NOT NULL,
		source_restriction text DEFAULT ''::text NOT NULL,
		run_inventory boolean DEFAULT true NOT NULL,
		confirmed_total bigint,
		item_count bigint NOT NULL,
		initiated_by bigint NOT NULL,
		initiated_by_name character varying(100) DEFAULT ''::character varying NOT NULL,
		authorization_id bigint,
		status character varying(16) NOT NULL,
		retry_of_job_id bigint,
		cancelled_by bigint,
		cancelled_at timestamp with time zone,
		created_at timestamp with time zone,
		ended_at timestamp with time zone,
		CONSTRAINT executor_host_jobs_pkey PRIMARY KEY (id),
		CONSTRAINT executor_host_jobs_action_check CHECK (action IN ('provision','redeploy','remove','verify')),
		CONSTRAINT executor_host_jobs_key_source_check CHECK (key_source IN ('','generate','generate_shared','shared')),
		CONSTRAINT executor_host_jobs_status_check CHECK (status IN ('running','completed','cancelled')),
		CONSTRAINT executor_host_jobs_item_count_check CHECK (item_count BETWEEN 1 AND 500)
	)`,
		`CREATE INDEX idx_executor_host_jobs_initiated_by ON executor_host_jobs USING btree (initiated_by)`,
		`CREATE TABLE executor_host_job_items (
		id bigserial,
		job_id bigint NOT NULL,
		asset_id bigint NOT NULL,
		source_account_id bigint,
		executor_account_id bigint,
		status character varying(16) NOT NULL,
		current_step character varying(16) DEFAULT ''::character varying NOT NULL,
		failed_step character varying(16) DEFAULT ''::character varying NOT NULL,
		reason_code character varying(64) DEFAULT ''::character varying NOT NULL,
		diagnostic text DEFAULT ''::text NOT NULL,
		step_results text DEFAULT '[]'::text NOT NULL,
		inventory_scan_id bigint,
		retry_of_item_id bigint,
		correlation_id character varying(64) DEFAULT ''::character varying NOT NULL,
		claimed_at timestamp with time zone,
		started_at timestamp with time zone,
		ended_at timestamp with time zone,
		created_at timestamp with time zone,
		updated_at timestamp with time zone,
		CONSTRAINT executor_host_job_items_pkey PRIMARY KEY (id),
		CONSTRAINT executor_host_job_items_status_check CHECK (status IN ('queued','running','succeeded','failed','skipped','cancelled','interrupted')),
		CONSTRAINT fk_executor_host_job_items_job FOREIGN KEY (job_id) REFERENCES executor_host_jobs(id) ON DELETE CASCADE
	)`,
		`CREATE UNIQUE INDEX uniq_executor_host_job_items_active ON executor_host_job_items USING btree (asset_id) WHERE status IN ('queued','running')`,
		`CREATE INDEX idx_executor_host_job_items_job_status ON executor_host_job_items USING btree (job_id, status)`,
		`CREATE INDEX idx_executor_host_job_items_status ON executor_host_job_items USING btree (status, id)`,
		`ALTER TABLE credential_job_authorizations DROP CONSTRAINT credential_job_authorizations_source_kind_check`,
		`ALTER TABLE credential_job_authorizations ADD CONSTRAINT credential_job_authorizations_source_kind_check CHECK (source_kind IN ('plan','batch','rotation','executor_host'))`,
	}
}

func applyExecutorHostJobs(db *gorm.DB) error {
	for _, stmt := range executorHostJobsDDL() {
		if err := db.Exec(stmt).Error; err != nil {
			return fmt.Errorf("執行 executor_host_jobs DDL 失敗（%.80s…）: %w", stmt, err)
		}
	}
	return nil
}

// rollbackExecutorHostJobs 不提供回滾；見檔頭 Down 契約。
func rollbackExecutorHostJobs(_ *gorm.DB) error {
	return fmt.Errorf("executor host jobs has no down migration; restore the pre-upgrade backup instead")
}
