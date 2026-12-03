package database

import (
	"fmt"

	"gorm.io/gorm"
)

// passkey（WebAuthn）的資料層。
//
// 內容：兩張新表。
//   - webauthn_credentials：帳號登錄的 passkey，一個帳號多列。憑證識別碼全域唯一；
//     公鑰明文保存（不是機密）；記登錄當下的網域；帳號刪除時一併刪除。
//   - webauthn_challenges：passkey 儀式的短效挑戰值。挑戰值只存雜湊（唯一）；同一帳號、
//     同一枚發起憑證、同一用途至多一列；到期時間有索引供清除；帳號刪除時一併刪除；
//     「為了刪除某一把」的確認所指的那一把被刪除時一併刪除。
//
// 純新增，不動 users，無資料步驟：沒有 passkey 的帳號，「有第二因子」的結果與升級前相同。
//
// # Down 契約
//
// 不提供回滾：回退只走還原升級前備份。舊版不認得 passkey，直接降版會讓只綁 passkey 的
// 帳號失去第二因子，故發行清單不宣告可直接降回前一版。
func webauthnDDL() []string {
	return []string{
		`CREATE TABLE webauthn_credentials (
		id bigserial,
		user_id bigint NOT NULL,
		name character varying(64) NOT NULL,
		credential_id bytea NOT NULL,
		public_key bytea NOT NULL,
		sign_count bigint DEFAULT 0 NOT NULL,
		rp_id character varying(253) NOT NULL,
		transports character varying(255) DEFAULT ''::character varying NOT NULL,
		aaguid bytea,
		backup_eligible boolean DEFAULT false NOT NULL,
		backup_state boolean DEFAULT false NOT NULL,
		user_verified boolean DEFAULT false NOT NULL,
		created_at timestamp with time zone NOT NULL,
		last_used_at timestamp with time zone,
		CONSTRAINT webauthn_credentials_pkey PRIMARY KEY (id),
		CONSTRAINT fk_webauthn_credentials_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	)`,
		`CREATE UNIQUE INDEX idx_webauthn_credentials_credential_id ON webauthn_credentials USING btree (credential_id)`,
		`CREATE INDEX idx_webauthn_credentials_user_id ON webauthn_credentials USING btree (user_id)`,
		`CREATE TABLE webauthn_challenges (
		id bigserial,
		challenge_hash character varying(64) NOT NULL,
		user_id bigint NOT NULL,
		flow_binding character varying(64) NOT NULL,
		purpose character varying(32) NOT NULL,
		target_credential_id bigint,
		session_data text NOT NULL,
		rp_id character varying(253) NOT NULL,
		expires_at timestamp with time zone NOT NULL,
		created_at timestamp with time zone NOT NULL,
		CONSTRAINT webauthn_challenges_pkey PRIMARY KEY (id),
		CONSTRAINT webauthn_challenges_purpose_check CHECK (purpose IN ('login','register','enroll_register','confirm_register','confirm_totp','confirm_delete')),
		CONSTRAINT fk_webauthn_challenges_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
		CONSTRAINT fk_webauthn_challenges_target FOREIGN KEY (target_credential_id) REFERENCES webauthn_credentials(id) ON DELETE CASCADE
	)`,
		`CREATE UNIQUE INDEX idx_webauthn_challenges_challenge_hash ON webauthn_challenges USING btree (challenge_hash)`,
		`CREATE UNIQUE INDEX idx_webauthn_challenges_flow ON webauthn_challenges USING btree (user_id, flow_binding, purpose)`,
		`CREATE INDEX idx_webauthn_challenges_expires_at ON webauthn_challenges USING btree (expires_at)`,
	}
}

func applyWebAuthn(db *gorm.DB) error {
	for _, stmt := range webauthnDDL() {
		if err := db.Exec(stmt).Error; err != nil {
			return fmt.Errorf("執行 webauthn DDL 失敗（%.80s…）: %w", stmt, err)
		}
	}
	return nil
}

// rollbackWebAuthn 不提供回滾；見檔頭 Down 契約。
func rollbackWebAuthn(_ *gorm.DB) error {
	return fmt.Errorf("webauthn has no down migration; restore the pre-upgrade backup instead")
}
