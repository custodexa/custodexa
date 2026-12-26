package database

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/testgate"
	"gorm.io/gorm"
)

// baseline 的執行語義（PG-gated：未設 TEST_PG_DSN 即 skip；REQUIRE_INTEGRATION=1 時 skip 轉 fail）。
//
// 跑法（compose 內）：
//
//	docker compose exec -T backend sh -c \
//	  'TEST_PG_DSN="host=postgres user=postgres password=postgres dbname=postgres port=5432 sslmode=disable" \
//	   REQUIRE_INTEGRATION=1 go test ./internal/database -run Baseline -count=1 -v'

// schemaObjectCounts 一個 pg schema 的物件計數快照（fail-close 的「零寫入」斷言用）。
type schemaObjectCounts struct {
	Tables   int64
	Indexes  int64
	Checks   int64
	Versions int64
}

func countSchemaObjects(t *testing.T, db *gorm.DB, pgSchema string) schemaObjectCounts {
	t.Helper()
	var c schemaObjectCounts
	scan := func(sql string, dst *int64) {
		if err := db.Raw(sql, pgSchema).Scan(dst).Error; err != nil {
			t.Fatalf("計數失敗（%s）: %v", sql, err)
		}
	}
	scan(`SELECT count(*) FROM information_schema.tables
	      WHERE table_schema = ? AND table_type = 'BASE TABLE'`, &c.Tables)
	scan(`SELECT count(*) FROM pg_indexes WHERE schemaname = ?`, &c.Indexes)
	scan(`SELECT count(*) FROM pg_constraint con
	      JOIN pg_namespace n ON n.oid = con.connamespace
	      WHERE n.nspname = ? AND con.contype = 'c'`, &c.Checks)
	// schema_migrations 可能還不存在（fail-close 的前置狀態除外，此處容錯）
	var exists int64
	scan(`SELECT count(*) FROM information_schema.tables
	      WHERE table_schema = ? AND table_name = 'schema_migrations'`, &exists)
	if exists > 0 {
		if err := db.Raw(`SELECT count(*) FROM schema_migrations`).Scan(&c.Versions).Error; err != nil {
			t.Fatalf("讀取 schema_migrations 列數失敗: %v", err)
		}
	}
	return c
}

// withGlobalDB 暫時把套件全域 DB 指向測試連線（RunMigrations 走全域）。
func withGlobalDB(t *testing.T, db *gorm.DB) {
	t.Helper()
	prev := DB
	DB = db
	t.Cleanup(func() { DB = prev })
}

// legacyVersionsSample 壓縮前那 49 條 migration 的版本值（用於 fail-close 的前置狀態）。
//
// 逐字列出而非「隨便塞幾個字串」：fail-close 要擋的正是這一組實際存在於既有部署的值，
// 訊息裡列出的也是它們。
var legacyVersionsSample = []string{
	"v6.1-rdp-ssh-working", "v7.5", "v7.6", "v7.7", "v7.8", "v7.9", "v7.10",
	"20260612_add_alert_rule_action", "20260613_add_k8s_fields", "20260613_add_session_end_reason",
	"20260613_add_asset_connectivity", "20260619_add_k8s_tls_fields", "20260619_add_session_k8s_snapshot",
	"20260619_add_session_command_k8s", "20260620_alert_rules_protocols", "20260620_add_asset_dbname",
	"20260620_add_asset_db_tls", "20260702_channel_type_slack", "20260702_auth_hardening_r1",
	"20260702_auth_hardening_r2_totp_step", "20260703_auth_hardening_r3_inactivity_exempt",
	"20260703_audit_workflows_alert_review", "20260703_vnc_sftp_sidecar", "20260715_key_mgmt_envelope",
	"20260715_integrity_baseline_max_log_id", "20260717_user_group_authorization",
	"20260718_access_policy_approval", "20260719_break_glass_revocation", "20260720_asset_level_access_policy",
	"20260721_asset_node_tree", "20260722_normalize_asset_tags", "20260723_approval_routing_quorum",
	"20260724_approver_group_side", "20260724_profile_display_name", "20260724_kek_switch_state_guard",
	"20260801_kek_soft_retire", "20260802_kek_id_widen_255", "20260801_failure_event_single_open",
	"20260801_i18n_unification_schema", "20260802_asset_accounts", "20260802_asset_accounts_catchup",
	"20260802_session_account_snapshot", "20260802_authorization_account_scope",
	"20260803_oidc_identity_and_auth_context", "20260804_ldap_directories",
	"20260805_break_glass_overdue_renotify", "20260812_auditor_workbench", "20260813_mssql_web_cli",
	"20260814_audit_pivot_index_convergence",
}

// TestBaselineOnEmptySchemaPostgres 全新安裝的產物與冪等。
func TestBaselineOnEmptySchemaPostgres(t *testing.T) {
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	const pgSchema = "baseline_empty_test"
	db := freshSchema(t, dsn, pgSchema)
	withGlobalDB(t, db)

	if err := RunMigrations(); err != nil {
		t.Fatalf("空 schema 跑 baseline 失敗: %v", err)
	}

	got := countSchemaObjects(t, db, pgSchema)
	// 空庫實測基準（對照組 manifest 第 5 節）：47 表／162 索引／13 CHECK
	// （manifest 寫 10 是漏數了 command_alerts 的兩條與 session_commands 的一條，
	// 具名清單見 baseline_parity_pg_test.go）；baseline 另加 alert_rules.name 唯一索引 → 163。
	// 全新安裝＝baseline＋增量：
	// audit_export_jobs 增 1 表、4 索引（pkey＋兩具名＋pending/running 部分唯一）。
	// 來源限定功能 再增 1 表（user_source_ips：pkey＋1 具名）與 sessions 的 1 條
	// 索引；command_alerts_kind_check 重建（名稱不變、數量不變）。
	// evidence-offsite-storage 再增 2 表（offsite_profiles、offsite_objects）、
	// 9 索引（兩張 pkey ＋ 現行世代 partial unique ＋ 帳冊三條 ＋ 帳冊唯一鍵 ＋
	// sessions 的回填與保留兩條）與 2 條 CHECK（singleton、credential_mode）。
	// 查詢主控台 純加欄，不增表；增 3 條 partial 索引（事件 ID 唯一、結果狀態、
	// 目標資料庫）與 3 條 CHECK（結果狀態值域、交易態值域、事件 ID 長度形狀）。
	// 輪替證據報告 增 1 表（rotation_report_schedules）、4 索引（該表 pkey 與名稱
	// 唯一索引、asset_accounts 的憑證群組、audit_export_jobs 的種類＋狀態），無 CHECK。
	// 批次改密 增 1 表（change_secret_batches）、3 索引（該表 pkey 與帳號名、
	// change_secret_records 的批次），無 CHECK。
	// 帳號憑證庫 增 4 表（credentials、credential_secret_versions、
	// credential_rotations、credential_rotation_members）、12 索引：四張 pkey ＋
	// credentials 的三條（deleted_at 單欄、username 單欄、(scope, deleted_at) 複合）
	// ＋ 共用名 partial unique ＋ 版本 (credential_id, version_no) 唯一 ＋
	// credential_rotations 的 credential_id ＋ 成員 (rotation_id, account_id) 唯一 ＋
	// asset_accounts 的 (asset_id, credential_id) partial unique，無 CHECK。
	// **credentials.deleted_at 與 credential_rotations.credential_id 兩條**是實作時
	// 依既有慣例補上的（軟刪欄一律有索引；輪替史以憑證為軸查詢），
	// 故本 change 的索引增量是 12 而非提案列舉的 10。
	// 憑證庫收縮 純刪欄，不減表；卸下 idx_asset_accounts_credential_group 一條索引
	// （群組機制退場，該欄只剩存量轉換一個讀者，已無查詢走索引）→ 淨增 11。
	// 外部群組對角色映射 增 2 表（group_role_mappings、user_role_mappings）、
	// 5 索引（兩張 pkey ＋ 規則表的 deleted_at 單欄 ＋ 兩條來源別的部分唯一索引）
	// 與 1 條 CHECK（規則的來源恰一）。角色指派關聯表與提供者設定表為純加欄。
	// 政策組 增 4 表（policy_groups、policy_clauses、policy_clause_controls、
	// policy_clause_annotations）、5 索引（四張 pkey ＋ 條文控制的組代號＋設定鍵唯一索引），
	// 無 CHECK、無外鍵（掛靠關係由資料存取層維持）。
	// 委託拓撲增 1 表、2 索引、1 CHECK；輸出規則增量再增 1 CHECK。
	// Agent 前置兩表＋agent 通道三表；前置增 14 索引／2 CHECK，agent 通道增 8 索引／9 CHECK。
	// 每日簽核改版增 1 表（security_policy_history）、2 索引（pkey ＋ (policy_key, changed_at)），無 CHECK。
	// 憑證主機身分承接紀錄增 1 表（credential_host_identity_confirmations）、3 索引（pkey、唯一索引、消耗索引），無 CHECK、無外鍵。
	// 使用者版本說明關閉狀態增 1 表（user_release_guidance）、1 索引（複合 pkey），無 CHECK；外鍵隨帳號刪除。
	// 資產帳號用途純加欄，增 1 索引（每資產至多一筆執行身分的部分唯一索引），無 CHECK。
	// 憑證管理歸屬增 1 表（credential_impact_confirmations）、3 索引（該表 pkey 與（操作者、憑證、動作）唯一索引、credentials 的 (owner_kind, owner_node_id)）、1 CHECK（動作值域）。
	// 堡壘機專用帳號測試登入結果增 1 表（executor_login_checks）、2 索引（pkey、資產索引），無 CHECK、無外鍵。
	// 主機帳號盤點增 2 表（host_account_scans、host_account_findings）、6 索引（兩張 pkey、
	// 盤點的資產索引與未結束部分唯一索引、結果的（資產, 帳號名）唯一索引與全域清單部分索引）、4 CHECK。
	// 鍵盤紀錄增 1 表（keystroke_records）、4 索引（pkey、record_uuid 唯一、session_id 唯一、status），無 CHECK、無外鍵。
	// 個人 API token 增 2 表（api_tokens、api_token_roles）、5 索引（兩張 pkey、摘要唯一、(user_id, revoked_at)、
	// audit_logs 的 (api_token_id, created_at)），無 CHECK。
	// 通知投遞層增 1 表（notification_messages）、6 索引（該表 pkey、待分派部分索引、(state, created_at)、
	// alert_id；system_alert_outbox 的 (source_channel_id, created_at) 與 message_id；到期索引重建不增減）、
	// 10 CHECK（內容表 5 條、待投遞表新增 5 條；既有的狀態、型別、語系與通道型別約束重建不增減）。
	// 定向通知增 2 索引（通道的「至多一列開啟對個人派送」、待投遞表的（內容, 收件人）部分唯一；到期索引重建不增減）、
	// 3 CHECK（通道的對個人派送限型別、待投遞表的收件對象值域與收件人對應；終態原因約束重建不增減）。
	// passkey 增 2 表（webauthn_credentials、webauthn_challenges）、7 索引（兩張 pkey、憑證識別碼唯一、憑證的 user_id、
	// 挑戰值雜湊唯一、（帳號, 發起憑證, 用途）唯一、挑戰值到期時間）、1 CHECK（挑戰值用途的值域）。
	// 專用帳號主機動作增 3 表（executor_host_provisions、executor_host_jobs、executor_host_job_items）、
	// 7 索引（三張 pkey、工作的發起者、項目的未結束部分唯一、（工作, 狀態）、（狀態, 識別））、
	// 8 CHECK（佈署紀錄的來源、狀態、標記形狀，工作的動作、鑰匙取得方式、狀態、台數，項目的狀態；
	// 憑證工作授權來源種類的約束重建不增減）；來源限定三選一再增 2 CHECK（工作的選擇、不知道時的處理）；
	// 項目的登入帳號來源再增 1 CHECK；項目送出移除時的佈署來源再增 1 CHECK；
	// 項目最近的主機金鑰判定再增 1 CHECK（盤點狀態的約束重建不增減）。
	if got.Tables != 102 {
		t.Errorf("表數 = %d, want 102（專用帳號主機動作 3 表 ＋ passkey 2 表 ＋ 通知投遞層 1 表 ＋ 個人 API token 2 表 ＋ 鍵盤紀錄 1 表 ＋ 堡壘機專用帳號測試登入結果 1 表 ＋ 主機帳號盤點 2 表 ＋ 憑證影響確認 1 表 ＋ 憑證主機身分承接紀錄 1 表 ＋ 使用者版本說明關閉狀態 1 表 ＋ 保留下限抬升紀錄 1 表 ＋ 主機金鑰不符觀察 1 表 ＋ 憑證工作授權表 ＋ 系統安全告警 3 表、通道觀測時間 1 表 ＋ 既有 70 ＋ 外部群組字典、使用者群組規則、兩張逐規則支持表 ＋ 政策變更歷史 ＋ 權限模型三表 ＋ 權限狀態事件 ＋ 角色權限）", got.Tables)
	}
	if got.Indexes != 320 {
		t.Errorf("索引數 = %d, want 320（專用帳號主機動作 7 ＋ passkey 7 ＋ 定向通知 2 ＋ 通知投遞層 6 ＋ 個人 API token 5 ＋ 鍵盤紀錄 pkey、record_uuid 唯一、session_id 唯一與 status 4 ＋ 測試登入結果 pkey 與資產索引 2 ＋ 資產帳號執行身分部分唯一索引 1 ＋ 主機帳號盤點 6 ＋ 憑證影響確認 pkey 與唯一索引、憑證歸屬複合索引 3、憑證主機身分承接紀錄 pkey、唯一索引與消耗索引 3、使用者版本說明關閉狀態 pkey 1、保留下限抬升紀錄 pkey 1、主機金鑰不符觀察 pkey 與唯一索引 2、系統告警投遞識別唯一索引 1、檢查點附證痕跡部分索引 1、憑證工作授權表 pkey 與來源索引 ＋ 系統安全告警 7、通道觀測時間 pkey 1、資產主機指紋撥號位址 1 ＋ 角色權限表主鍵 ＋ 權限狀態事件 pkey 與 seq 唯一索引 ＋ 既有 235 ＋ 外部群組字典 3、使用者群組規則 3、角色支持 3、群組支持 4 ＋ 政策變更歷史 2）", got.Indexes)
	}
	if got.Checks != 80 {
		t.Errorf("CHECK 約束數 = %d, want 80（主機金鑰判定 1 ＋ 專用帳號主機動作 8、來源限定的選擇 2、登入帳號來源 1、移除的佈署來源 1 ＋ passkey 挑戰值用途 1 ＋ 定向通知 3 ＋ 通知投遞層 10 ＋ 主機帳號盤點 4 ＋ 憑證影響確認動作值域 ＋ 憑證工作授權來源種類 ＋ 系統安全告警 4 ＋ 權限狀態事件種類 ＋ 既有 34 ＋ 外部群組來源、備註長度、使用者群組規則來源）", got.Checks)
	}

	// schema_migrations 恰好為「baseline＋全部增量」，且**不含** LDAP 執行期 marker。
	// 預插 marker 會讓 LDAP env seed 永遠不執行——表建好了、設定沒進去、無錯誤可查。
	var versions []string
	if err := db.Raw(`SELECT version FROM schema_migrations ORDER BY version`).Scan(&versions).Error; err != nil {
		t.Fatalf("讀取 schema_migrations 失敗: %v", err)
	}
	wantVersions := make([]string, 0, len(migrations))
	for _, m := range migrations {
		wantVersions = append(wantVersions, m.Version)
	}
	sort.Strings(wantVersions)
	if strings.Join(versions, ",") != strings.Join(wantVersions, ",") {
		t.Fatalf("schema_migrations = %v, want 恰好 %v。"+
			"若含 %s，LDAP env seed 會被誤判為已完成而永不執行",
			versions, wantVersions, LDAPSeedMarkerVersion)
	}

	// 16 條種子＝12 條歷史 input ＋ 2 條增量 output ＋ 2 條 agent/input/block（逐欄核對）
	assertBuiltinAlertRules(t, db)

	// 原兩階段種子路徑重跑仍是 16 列（agent 增量另由 TestAgentSubjectRulesPostgres 驗）（唯一索引＋ON CONFLICT DO NOTHING）
	if err := seedBuiltinAlertRules(db); err != nil {
		t.Fatalf("重跑種子失敗（冪等性不成立）: %v", err)
	}
	if err := seedBuiltinAlertRulesForDirection(db, "output"); err != nil {
		t.Fatalf("重跑輸出種子失敗（冪等性不成立）: %v", err)
	}
	assertBuiltinAlertRules(t, db)

	// RunMigrations 重跑：baseline 已在已套用集合內 → 整條略過
	if err := RunMigrations(); err != nil {
		t.Fatalf("第二次 RunMigrations 失敗: %v", err)
	}
	assertBuiltinAlertRules(t, db)
	after := countSchemaObjects(t, db, pgSchema)
	if after != got {
		t.Fatalf("第二次 RunMigrations 改變了 schema：%+v → %+v", got, after)
	}
}

// assertBuiltinAlertRules 16 條種子的逐條核對。
//
// **protocols 分佈是本檔最重要的一條斷言**：它是唯一能抓到「三段疊加只做了前兩段」
// 的檢查。schema 等價比對（pg_dump --schema-only）完全看不到種子資料，
// 而漏掉第三段（20260813 把 3 條 SQL 規則擴為含 mssql）的後果是
// MSSQL 會話的危險 SQL 無規則覆蓋，且沒有任何其他測試會紅。
func assertBuiltinAlertRules(t *testing.T, db *gorm.DB) {
	t.Helper()
	var total int64
	if err := db.Raw(`SELECT count(*) FROM alert_rules`).Scan(&total).Error; err != nil {
		t.Fatalf("讀取 alert_rules 失敗: %v", err)
	}
	if total != 16 {
		t.Fatalf("alert_rules = %d 列, want 16", total)
	}

	type row struct {
		Name        string
		Pattern     string
		Severity    string
		Action      string
		Enabled     bool
		Protocols   string
		Direction   string
		SubjectKind string
	}
	var rows []row
	if err := db.Raw(`SELECT name, pattern, severity, action, enabled, protocols, direction, subject_kind
		FROM alert_rules ORDER BY name`).Scan(&rows).Error; err != nil {
		t.Fatalf("讀取 alert_rules 明細失敗: %v", err)
	}
	byName := map[string]row{}
	for _, r := range rows {
		byName[r.Name] = r
	}
	dist := map[string]int{}
	for _, want := range builtinAlertRules {
		got, ok := byName[want.Name]
		if !ok {
			t.Errorf("內建規則 %q 不在 DB 內", want.Name)
			continue
		}
		if got.Pattern != want.Pattern {
			t.Errorf("%q 的 pattern = %q, want %q", want.Name, got.Pattern, want.Pattern)
		}
		if got.Severity != want.Severity {
			t.Errorf("%q 的 severity = %q, want %q", want.Name, got.Severity, want.Severity)
		}
		if got.Protocols != want.Protocols {
			t.Errorf("%q 的 protocols = %q, want %q", want.Name, got.Protocols, want.Protocols)
		}
		if got.Direction != want.Direction {
			t.Errorf("%q 的 direction = %q, want %q", want.Name, got.Direction, want.Direction)
		}
		if got.SubjectKind != want.SubjectKind {
			t.Errorf("%q subject_kind=%q want %q", want.Name, got.SubjectKind, want.SubjectKind)
		}
		if got.Action != want.Action || !got.Enabled {
			t.Errorf("%q 的 action/enabled = %q/%v, want %s/true", want.Name, got.Action, got.Enabled, want.Action)
		}
		dist[got.Protocols]++
	}
	want := map[string]int{"ssh,k8s": 10, "mysql,postgres,mssql": 3, "redis": 1, "ssh,k8s,mysql,postgres,mssql,redis": 2}
	for proto, n := range want {
		if dist[proto] != n {
			t.Errorf("protocols=%q 的規則數 = %d, want %d。"+
				"終態是 input：ssh,k8s×10 / mysql,postgres,mssql×3 / redis×1；output：文字協議集×2；"+
				"mysql,postgres（無 mssql）代表漏了 20260813 那一段",
				proto, dist[proto], n)
		}
	}
}

// TestBaselineRefusesLegacyDatabasePostgres fail-close 正向實走。
//
// 斷言的是**拒絕啟動本身**與**零寫入**，不是「規則仍是 16 列」——後者在一個
// 根本還沒建表的資料庫上恆真，證明不了任何東西。
func TestBaselineRefusesLegacyDatabasePostgres(t *testing.T) {
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	const pgSchema = "baseline_legacy_test"
	db := freshSchema(t, dsn, pgSchema)
	withGlobalDB(t, db)

	// 前置：壓縮前的資料庫＝49 條 migration 版本 ＋ LDAP 執行期 marker
	if err := db.Exec(schemaMigrationsBootstrapDDL).Error; err != nil {
		t.Fatalf("建立 schema_migrations 失敗: %v", err)
	}
	for _, v := range legacyVersionsSample {
		if err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			v, time.Now()).Error; err != nil {
			t.Fatalf("塞入舊版本 %s 失敗: %v", v, err)
		}
	}
	if err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		LDAPSeedMarkerVersion, time.Now()).Error; err != nil {
		t.Fatalf("塞入 LDAP marker 失敗: %v", err)
	}
	before := countSchemaObjects(t, db, pgSchema)
	if before.Versions != int64(len(legacyVersionsSample)+1) {
		t.Fatalf("前置條件不成立：schema_migrations 只有 %d 列", before.Versions)
	}

	err := RunMigrations()
	if err == nil {
		t.Fatal("既有資料庫未被擋下：baseline 會在既有 schema 上執行，" +
			"最好的結果是建表衝突中止，最壞的結果是種子重複寫入而告警靜默翻倍")
	}
	msg := err.Error()
	for _, want := range []string{"拒絕啟動", "49", BaselineVersion, "不提供", "不是資料庫損毀", "不要手動刪除"} {
		if !strings.Contains(msg, want) {
			t.Errorf("fail-close 訊息缺少 %q：\n%s", want, msg)
		}
	}
	// 訊息不得洩漏連線資訊
	for _, forbidden := range []string{"password=", "sslmode=", "host="} {
		if strings.Contains(msg, forbidden) {
			t.Errorf("fail-close 訊息含連線資訊 %q：\n%s", forbidden, msg)
		}
	}

	// 零寫入：判定發生在任何 Up 之前
	after := countSchemaObjects(t, db, pgSchema)
	if after != before {
		t.Fatalf("拒絕啟動時仍動了資料庫：%+v → %+v", before, after)
	}
	var alertRulesExists int64
	if err := db.Raw(`SELECT count(*) FROM information_schema.tables
		WHERE table_schema = ? AND table_name = 'alert_rules'`, pgSchema).Scan(&alertRulesExists).Error; err != nil {
		t.Fatalf("查表失敗: %v", err)
	}
	if alertRulesExists != 0 {
		t.Fatal("拒絕啟動卻建出了 alert_rules：判定沒有排在 Up 之前")
	}
}

// TestBaselineAllowsRuntimeMarkerOnlyPostgres fail-close 反向實走。
//
// **這條漏了會擋住每一個正常安裝**：LDAP env seed 的 marker 是第一次啟動後才寫入的，
// 若 fail-close 不扣掉執行期 marker，第二次啟動就會被自己擋下。
// 第一次啟動完全正常，所以缺陷的顯現時機是「昨天還好好的，今天起不來」。
func TestBaselineAllowsRuntimeMarkerOnlyPostgres(t *testing.T) {
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	const pgSchema = "baseline_marker_test"
	db := freshSchema(t, dsn, pgSchema)
	withGlobalDB(t, db)

	if err := RunMigrations(); err != nil {
		t.Fatalf("首次啟動失敗: %v", err)
	}
	// 模擬 post-unseal 佇列的 LDAP env seed 寫入 marker（identity 的實際行為）
	if err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		LDAPSeedMarkerVersion, time.Now()).Error; err != nil {
		t.Fatalf("寫入 LDAP marker 失敗: %v", err)
	}

	if err := RunMigrations(); err != nil {
		t.Fatalf("第二次啟動被 fail-close 誤擋：%v\n"+
			"執行期 marker 永遠不在 migrations 陣列內，必須登記於 runtimeMarkerVersions", err)
	}
	assertBuiltinAlertRules(t, db)
}

// TestBaselineIgnoresUnknownVersionAfterBaselinePostgres 降版情境不擋。
//
// baseline 已在已套用集合內時，其餘未知版本屬「這個庫被較新版本的程式碼跑過」，
// 沿既有的單向比對語義忽略（proposal 的 Non-goal）。
func TestBaselineIgnoresUnknownVersionAfterBaselinePostgres(t *testing.T) {
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	const pgSchema = "baseline_downgrade_test"
	db := freshSchema(t, dsn, pgSchema)
	withGlobalDB(t, db)

	if err := RunMigrations(); err != nil {
		t.Fatalf("首次啟動失敗: %v", err)
	}
	if err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
		"20270101_future_migration", time.Now()).Error; err != nil {
		t.Fatalf("塞入未來版本失敗: %v", err)
	}
	if err := RunMigrations(); err != nil {
		t.Fatalf("已套用 baseline 的資料庫遇到未知版本不應被擋（降版情境）: %v", err)
	}
}

// TestBaselineRollbackIsRefusedPostgres baseline 的 Down 一律拒絕。
func TestBaselineRollbackIsRefusedPostgres(t *testing.T) {
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	const pgSchema = "baseline_rollback_test"
	db := freshSchema(t, dsn, pgSchema)
	withGlobalDB(t, db)

	if err := RunMigrations(); err != nil {
		t.Fatalf("baseline 失敗: %v", err)
	}
	before := countSchemaObjects(t, db, pgSchema)

	err := RollbackMigration(BaselineVersion)
	if err == nil {
		t.Fatal("baseline 的回滾被接受：那等同丟棄整個資料庫，" +
			"一個看起來像回滾入口、實際是資料庫毀滅按鈕的東西比沒有入口更危險")
	}
	if !strings.Contains(err.Error(), "還原") || !strings.Contains(err.Error(), "備份") {
		t.Errorf("拒絕訊息未指出退路是還原備份：%v", err)
	}

	after := countSchemaObjects(t, db, pgSchema)
	if after != before {
		t.Fatalf("拒絕回滾卻動了資料庫：%+v → %+v", before, after)
	}
}
