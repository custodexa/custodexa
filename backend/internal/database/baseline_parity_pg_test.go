package database

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/custodexa/backend/internal/testgate"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// model ↔ baseline 的**第 2 層** parity 守衛。
//
// 第 1 層（schema_parity_test.go）只比對欄位名，且不碰資料庫。本層補上型別、長度、
// 可空與預設，以及一組**具名的結構斷言**——那些是壓縮前散落在各 migration 測試裡、
// 對象隨 migration 一併退場但不變式本身沒有消失的東西。
//
// **比對基準是 GORM 自己的產物**，不是手寫的型別對照表：同一組 model 在另一個臨時
// schema 上跑 `AutoMigrate`，兩邊的 information_schema 逐欄比。這樣「model 宣告的型別」
// 不需要在測試裡重新實作一次 gorm 的 dialect 映射——重新實作一次就是製造第三份會漂移的規則。
//
// PG-gated：未設 TEST_PG_DSN 即 skip；REQUIRE_INTEGRATION=1 時 skip 轉 fail。

type columnShape struct {
	Table    string
	Column   string
	DataType string
	Length   int64
	Nullable string
	Default  string
}

var nextvalSchemaRe = regexp.MustCompile(`nextval\('[^.']*\.`)

// baselineShapeExceptions baseline 與「GORM 依 model 建出的形狀」之間**刻意保留**的差異。
//
// 鍵為 `表.欄|面向`（面向 ∈ type／nullable／default）。**燒盡制**：每一列都是
// 「baseline 與 model tag 在這一格上不同，而 baseline 是對的」的具名宣告。
//
// 這三格全部是壓縮前既有的事實，baseline 逐欄複製舊鏈的最終形狀而來，
// **不是本 change 引入的**。把它們改成與 model tag 一致，等於偷偷改變全新部署的
// schema 而繞過等價驗證——那是獨立的裁決，不在壓縮的射程內。
var baselineShapeExceptions = map[string]string{
	"access_requests.accounts|nullable": "將既有 AccessRequest 納入 parity；baseline 原本即 NOT NULL，而 model AccountScope nil 的相容語義為 @ALL，tag 未宣告 not null。保留原 schema 的嚴格寫入界線，不因新增任務項放寬既有欄位。",
	"access_requests.accounts|default":  "同上；baseline 原本即 DEFAULT '[\"@ALL\"]'::text，model 的 AccountScope Valuer 自行輸出全帳號而未設 default tag。新舊部署既有語義相同，不改歷史欄位。",
	"audit_logs.key_version|nullable": "舊鏈的 20260715_key_mgmt_envelope 以 " +
		"`ADD COLUMN ... NOT NULL DEFAULT 0` 補欄，而 model tag 未宣告 not null/default。" +
		"**空庫（嚴格）才是全新部署拿到的形狀**：既有部署因 GORM 對已存在的表新增欄位時" +
		"不補 NOT NULL/DEFAULT，永久停在寬鬆定義（對照組 manifest 第 6 節實測）。" +
		"baseline 取嚴格版本，故此處與 model tag 不同。",
	"audit_logs.key_version|default":            "同上（DEFAULT 0）",
	"integrity_baselines.max_log_id|nullable":   "同 audit_logs.key_version（20260715_integrity_baseline_max_log_id）",
	"integrity_baselines.max_log_id|default":    "同上（DEFAULT 0）",
	"notification_channels.created_at|nullable": "baseline 原本即 `created_at timestamp with time zone DEFAULT now() NOT NULL`（壓縮前既有）；model 的 CreatedAt 由 GORM 自動填值、未宣告 not null/default。通知投遞層把本 model 納入 parity 時照實登記，不改既有欄位；在 tag 加 default:now() 會讓 sqlite 測試的 AutoMigrate 無法建表。",
	"notification_channels.created_at|default":  "同上（DEFAULT now()）",
	"notification_channels.updated_at|nullable": "同 notification_channels.created_at（baseline 為 DEFAULT now() NOT NULL）",
	"notification_channels.updated_at|default":  "同上（DEFAULT now()）",
	"ldap_directories.singleton|type":           "舊鏈由 20260804_ldap_directories 的原生 SQL 建為 `INTEGER`，而 `model.LDAPDirectory.Singleton` 是 Go `int` → GORM 在 pg 上映射為 `bigint`。兩者語義等價（值恆為 1，由 CHECK 約束釘住），差異自壓縮前即存在。改型別會使等價驗證出現預期外差異，屬獨立裁決。",
}

func columnShapes(t *testing.T, db *gorm.DB, pgSchema string) map[string]columnShape {
	t.Helper()
	var rows []columnShape
	err := db.Raw(`
		SELECT table_name AS table, column_name AS column, data_type,
		       COALESCE(character_maximum_length, -1) AS length,
		       is_nullable AS nullable,
		       COALESCE(column_default, '') AS default
		FROM information_schema.columns
		WHERE table_schema = ?`, pgSchema).Scan(&rows).Error
	if err != nil {
		t.Fatalf("讀取 information_schema.columns 失敗: %v", err)
	}
	out := map[string]columnShape{}
	for _, r := range rows {
		// 序列的預設值帶 schema 名（nextval('<schema>.x_id_seq'::regclass)），
		// 兩個臨時 schema 必然不同 → 抹除 schema 前綴，但保留「這一欄是自增的」。
		r.Default = nextvalSchemaRe.ReplaceAllString(r.Default, "nextval('")
		out[r.Table+"."+r.Column] = r
	}
	return out
}

// TestBaselineMatchesModelSchemaPostgres 逐欄比對 baseline 與 GORM 依 model 建出的形狀。
func TestBaselineMatchesModelSchemaPostgres(t *testing.T) {
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	const modelSchema = "parity_model_test"
	const baseSchema = "parity_baseline_test"

	modelDB := freshSchema(t, dsn, modelSchema)
	if err := modelDB.AutoMigrate(schemaParityModels...); err != nil {
		t.Fatalf("以 model 建對照 schema 失敗: %v", err)
	}
	baseDB := freshSchema(t, dsn, baseSchema)
	if err := applyBaseline(baseDB); err != nil {
		t.Fatalf("baseline 失敗: %v", err)
	}
	if err := applyMigrationsAfterBaseline(baseDB); err != nil { // 增量表同受本層比對
		t.Fatalf("增量 migration 失敗: %v", err)
	}

	want := columnShapes(t, modelDB, modelSchema)
	got := columnShapes(t, baseDB, baseSchema)
	if len(want) < 300 {
		t.Fatalf("model 對照 schema 只有 %d 欄（下界 300）：AutoMigrate 對照組已失真", len(want))
	}
	if len(got) < 450 {
		t.Fatalf("baseline schema 只有 %d 欄（下界 450）：baseline 未完整建立", len(got))
	}

	// 只比對「有 model 對應」的表——baseline 另含 migration 原生建表（alert_rules、
	// command_alerts 等），它們沒有 AutoMigrate 對照物，由第 1 層與等價驗證負責。
	cache := &sync.Map{}
	modelTables := map[string]bool{}
	for _, m := range schemaParityModels {
		sch, err := schema.Parse(m, cache, modelDB.NamingStrategy)
		if err != nil {
			t.Fatalf("解析 model %T 失敗: %v", m, err)
		}
		modelTables[sch.Table] = true
	}

	var problems []string
	compared := 0
	usedExceptions := map[string]bool{}
	for key, w := range want {
		if !modelTables[strings.SplitN(key, ".", 2)[0]] {
			continue
		}
		g, ok := got[key]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s：model 宣告了此欄，baseline 沒有", key))
			continue
		}
		compared++
		excused := func(aspect string) bool {
			_, ok := baselineShapeExceptions[key+"|"+aspect]
			if ok {
				usedExceptions[key+"|"+aspect] = true
			}
			return ok
		}
		if (g.DataType != w.DataType || g.Length != w.Length) && !excused("type") {
			problems = append(problems, fmt.Sprintf(
				"%s 型別不符：model 建出 %s(%d)，baseline 建出 %s(%d)",
				key, w.DataType, w.Length, g.DataType, g.Length))
		}
		if g.Nullable != w.Nullable && !excused("nullable") {
			problems = append(problems, fmt.Sprintf(
				"%s 可空性不符：model 建出 nullable=%s，baseline 建出 nullable=%s",
				key, w.Nullable, g.Nullable))
		}
		if g.Default != w.Default && !excused("default") {
			problems = append(problems, fmt.Sprintf(
				"%s 預設值不符：model 建出 %q，baseline 建出 %q", key, w.Default, g.Default))
		}
	}

	// 反向：例外表不得留下已無對應差異的列。殘留列會讓「例外表＝實際差異集合」
	// 這個前提悄悄失效——差異被修好之後例外仍在，下一次同樣的漂移就會被靜默放行。
	for key := range baselineShapeExceptions {
		if !usedExceptions[key] {
			problems = append(problems, fmt.Sprintf(
				"baselineShapeExceptions 的 %s 已無對應差異：SHALL 移除該列，"+
					"殘留的例外會讓下一次同格的漂移被靜默放行", key))
		}
	}
	if compared < 300 {
		t.Fatalf("只實際比對到 %d 欄（下界 300）：表名對照已失真，比對迴圈由空集合假綠", compared)
	}

	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("baseline 與 model 宣告的欄位形狀不符（共 %d 條）：\n  %s\n\n"+
			"開機 AutoMigrate 已移除，baseline 是 schema 的唯一事實源——"+
			"兩者分岔的症狀是執行期的型別錯誤或靜默截斷，沒有其他測試會紅。\n"+
			"刻意保留的差異 SHALL 登記於 baselineShapeExceptions 並寫明「為何 baseline 才是對的」。",
			len(problems), strings.Join(problems, "\n  "))
	}
	t.Logf("已逐欄比對 %d 欄（model 對照 %d 欄 / baseline %d 欄）", compared, len(want), len(got))
}

// baselineStructuralAssertions 具名的結構不變式。
//
// **每一條都是壓縮前某個 migration 測試守的東西**，其對象（migration 函式）隨壓縮
// 退場，但不變式本身沒有：
//
//	idx_asset_accounts_default 一資產至多一個預設帳號
//	idx_asset_accounts_username       一資產內帳號名唯一（軟刪列不佔名）
//	idx_data_keys_purpose_version_kek 同 slot 至多一列帶材料（重包狀態機／AAD 完備性）
//	idx_failure_events_single_open    一機制至多一個未結案失敗區間（PCI 10.7）
//	idx_ldap_directories_singleton    LDAP 設定單列
//	uniq_alert_rules_name             種子冪等的衝突目標（本 change 新增）
//
// 比對的是 `pg_get_indexdef` 的**完整定義**而非只看名字：partial 條件被拿掉、
// UNIQUE 被拿掉、欄序被換，三者都不會改變索引數量，卻都會讓不變式失效。
var baselineStructuralAssertions = map[string]string{
	"idx_asset_accounts_default": "CREATE UNIQUE INDEX idx_asset_accounts_default ON %s.asset_accounts " +
		"USING btree (asset_id) WHERE ((is_default = true) AND (deleted_at IS NULL))",
	"idx_asset_accounts_username": "CREATE UNIQUE INDEX idx_asset_accounts_username ON %s.asset_accounts " +
		"USING btree (asset_id, username) WHERE (deleted_at IS NULL)",
	"idx_data_keys_purpose_version_kek": "CREATE UNIQUE INDEX idx_data_keys_purpose_version_kek ON %s.data_keys " +
		"USING btree (purpose, version, kek_id) WHERE (kek_retired_at IS NULL)",
	"idx_failure_events_single_open": "CREATE UNIQUE INDEX idx_failure_events_single_open ON %s.audit_failure_events " +
		"USING btree (mechanism) WHERE ((ended_at IS NULL) AND ((mechanism)::text <> 'principal_state_integrity'::text))",
	"idx_failure_events_principal_open": "CREATE UNIQUE INDEX idx_failure_events_principal_open ON %s.audit_failure_events " +
		"USING btree ((((cause_params)::jsonb ->> 'table'::text))) WHERE ((ended_at IS NULL) AND ((mechanism)::text = 'principal_state_integrity'::text))",
	"idx_ldap_directories_singleton": "CREATE UNIQUE INDEX idx_ldap_directories_singleton ON %s.ldap_directories " +
		"USING btree (singleton) WHERE (deleted_at IS NULL)",
	"uniq_alert_rules_name": "CREATE UNIQUE INDEX uniq_alert_rules_name ON %s.alert_rules USING btree (name)",
	// 離機儲存的現行世代唯一性。
	// 語義是**至多一列（0 或 1）**而非「恰一列」：零現行世代＝已停用（歷史世代
	// 仍可取回）。partial 條件被拿掉會讓已退役世代一併佔位而使停用後無法重新設定；
	// UNIQUE 被拿掉則兩列現行世代並存，取回與上傳各自取到不同世代
	"idx_offsite_profiles_current": "CREATE UNIQUE INDEX idx_offsite_profiles_current ON %s.offsite_profiles " +
		"USING btree (singleton) WHERE (retired_at IS NULL)",
	// 帳冊的冪等衝突目標：同一擁有者在同一設定世代只追蹤一個物件。
	// **世代含在鍵內**——拿掉它，切換世代後 EnqueueTx 會撞既有列而不建新物件，
	// 新世代的錄影永遠不會上傳
	"uniq_offsite_objects_owner_generation": "CREATE UNIQUE INDEX uniq_offsite_objects_owner_generation " +
		"ON %s.offsite_objects USING btree (kind, owner_id, storage_generation_id)",
	// 查詢主控台的事件 ID 唯一性。partial 條件承載的是「只有主控台列有事件 ID」
	// 這件事：拿掉 WHERE，第二筆命令列的空 ID 就撞唯一衝突而寫不進去；
	// 拿掉 UNIQUE 則兩筆列可共用同一個 ID，而匯出、轉錄、詳情錨點全部以它定址
	"idx_session_commands_event_id": "CREATE UNIQUE INDEX idx_session_commands_event_id " +
		"ON %s.session_commands USING btree (event_id) WHERE ((event_id)::text <> ''::text)",
	// 使用者群組名稱只在未刪除列之間唯一（增量 migration 換成部分唯一）。partial 條件被拿掉
	// 會讓已刪除的群組永久佔用名稱而無法同名重建；UNIQUE 被拿掉則現存群組可以重名
	"idx_user_groups_name": "CREATE UNIQUE INDEX idx_user_groups_name ON %s.user_groups " +
		"USING btree (name) WHERE (deleted_at IS NULL)",
	// 定向通知：對個人派送至多開在一個通道。部分條件被拿掉時所有通道（含關閉的）互相衝突、
	// 第二個通道建不出來；UNIQUE 被拿掉時兩個通道同時開啟，同一位審核者收到兩則相同的私訊
	"idx_notification_channels_direct_message": "CREATE UNIQUE INDEX idx_notification_channels_direct_message " +
		"ON %s.notification_channels USING btree ((1)) WHERE direct_message_enabled",
	// 同一則內容對同一位收件人至多一筆個人訊息紀錄。部分條件被拿掉時頻道紀錄（收件人皆為空）不受影響
	// 但語義變成全表；UNIQUE 被拿掉時重複分派會讓同一人收到兩則
	"idx_system_alert_outbox_message_recipient": "CREATE UNIQUE INDEX idx_system_alert_outbox_message_recipient " +
		"ON %s.system_alert_outbox USING btree (message_id, recipient_user_id) WHERE ((audience)::text = 'user'::text)",
	// 同一資產至多一個未結束的主機動作項目。部分條件被拿掉時已結束的項目永久佔住資產、
	// 第二個工作排不進來；UNIQUE 被拿掉時兩個工作會同時對同一台主機執行
	"uniq_executor_host_job_items_active": "CREATE UNIQUE INDEX uniq_executor_host_job_items_active " +
		"ON %s.executor_host_job_items USING btree (asset_id) " +
		"WHERE ((status)::text = ANY ((ARRAY['queued'::character varying, 'running'::character varying])::text[]))",
	// 到期部分索引含收件對象：投遞程序以（通道, 目的地版本, 收件對象）分組輪流取件
	"idx_system_alert_outbox_due": "CREATE INDEX idx_system_alert_outbox_due ON %s.system_alert_outbox " +
		"USING btree (source_channel_id, dest_version, audience, next_attempt_at) " +
		"WHERE ((state)::text = ANY ((ARRAY['pending'::character varying, 'retrying'::character varying])::text[]))",
}

// baselineCheckConstraints CHECK 約束的具名清單與所在表（現況 21 條）。
//
// `ldap_directories_singleton_check` 是其中最需要具名的一條：壓縮前它由
// migration 的 inline CHECK 建立，且靠一條 AST 守衛（TestLDAPDirectoryNotInAutoMigrateList）
// 擋住「有人把 model 加進 AutoMigrate 清單」——因為 GORM 不產出 inline CHECK，
// 先被 AutoMigrate 建出的表會讓 CHECK 在生產完全不存在而無外顯症狀。
// AutoMigrate 移除後那條守衛失去對象，保護責任落到這裡：**總量斷言不夠**
// （少一條 CHECK 而多一條別的仍然是 13），故逐條比對定義文字。
//
// 2026-08-25 訂正：清單原列 10 條而 baseline 實建 13 條（漏了 command_alerts 的
// kind 值域與 kind↔rule_id 對應兩條、session_commands 的降級無文字一條），
// 本測試因而長期紅——平時 PG-gated skip 故無人看見。三條補列，且 command_alerts_kind_check
// 的值域自增量 migration 起含 new_source_ip，由下方專屬斷言釘住。
var baselineCheckConstraints = map[string]string{
	"sessions_actor_kind_check":          "sessions",
	"permission_state_events_kind_check": "permission_state_events",
	"alert_rules_subject_kind_check":     "alert_rules",
	"agent_tool_calls_seq_check":         "agent_tool_calls",
	"agent_tool_calls_request_check":     "agent_tool_calls",
	"agent_tool_calls_decision_check":    "agent_tool_calls",
	"agent_tool_calls_excerpt_check":     "agent_tool_calls",
	"agent_tool_calls_counts_check":      "agent_tool_calls",
	"agent_task_reports_version_check":   "agent_task_reports",
	"agent_probe_events_class_check":     "agent_probe_events",

	"alert_rules_direction_check":                     "alert_rules",
	"alert_rules_action_check":                        "alert_rules",
	"alert_rules_severity_check":                      "alert_rules",
	"chk_approver_scope_actor":                        "approver_scopes",
	"chk_approver_scope_target":                       "approver_scopes",
	"chk_auth_target":                                 "asset_authorizations",
	"chk_authz_subject_xor":                           "asset_authorizations",
	"command_alerts_severity_check":                   "command_alerts",
	"command_alerts_kind_check":                       "command_alerts",
	"command_alerts_kind_rule_ref":                    "command_alerts",
	"command_alerts_session_ref":                      "command_alerts",
	"system_alert_outbox_state_check":                 "system_alert_outbox",
	"system_alert_outbox_dest_type_check":             "system_alert_outbox",
	"system_alert_outbox_language_check":              "system_alert_outbox",
	"credential_job_authorizations_source_kind_check": "credential_job_authorizations",
	"credential_impact_confirmations_operation_check": "credential_impact_confirmations",
	"host_account_scans_platform_check":               "host_account_scans",
	"host_account_scans_identity_mode_check":          "host_account_scans",
	"host_account_scans_status_check":                 "host_account_scans",
	"host_account_findings_status_check":              "host_account_findings",
	"system_alert_severity_overrides_severity_check":  "system_alert_severity_overrides",
	"session_commands_degraded_no_text":               "session_commands",
	"ldap_directories_singleton_check":                "ldap_directories",
	"notification_channels_language_check":            "notification_channels",
	"notification_channels_type_check":                "notification_channels",
	// 通知通道推送門檻三值（增量 migration 加入）
	"notification_channels_min_severity_check": "notification_channels",
	// 權限模型增量：內建範本識別值域、指派範圍種類、節點範圍主體種類、單列表
	"roles_builtin_key_check":               "roles",
	"user_roles_scope_kind_check":           "user_roles",
	"user_group_roles_scope_kind_check":     "user_group_roles",
	"role_binding_nodes_subject_kind_check": "role_binding_nodes",
	"authz_state_single_row_check":          "authz_state",
	// evidence-offsite-storage：現行世代唯一性的常數載體，
	// 以及 credential_mode 三值與密文空否的等價約束。後者是安全審查的阻斷點——
	// 「空密文」若同時代表「用預設鏈」與「已撤銷」，撤銷後仍可能靜默走預設鏈取回
	"offsite_profiles_singleton_check":       "offsite_profiles",
	"offsite_profiles_credential_mode_check": "offsite_profiles",
	// 查詢主控台：結果狀態與交易態的值域，以及事件 ID 的長度形狀。
	// 前兩者擋的是值域漂移（新增狀態卻沒同步匯出與呈現，症狀是稽核報表出現
	// 無人認得的字串）；後者擋的是 ID 產生器換實作而長度變了，
	// 而匯出 URL、轉錄行與詳情錨點都假設同一形狀
	"session_commands_result_status_domain": "session_commands",
	"session_commands_tx_state_domain":      "session_commands",
	"session_commands_event_id_shape":       "session_commands",
	// 外部群組對角色映射：一條規則掛在目錄或身分提供者上，恰一。
	// 被放寬時兩欄可同時為空（規則指不到任何來源，永遠不會被重算讀到）
	// 或同時非空（同一條規則被兩條途徑各自認領，重算互相覆蓋）
	"users_kind_check":                    "users",
	"users_owner_check":                   "users",
	"chk_group_role_mapping_source":       "group_role_mappings",
	"chk_external_group_source":           "external_groups",
	"chk_external_group_note_length":      "external_groups",
	"chk_group_user_group_mapping_source": "group_user_group_mappings",
	// 委託拓撲的單列常數載體：拓撲是「上鎖的資料金鑰送去哪裡解」的唯一事實源，
	// 兩列並存時讀取順序決定目的地，而那是一個沒有訊號的錯誤
	"kek_topologies_singleton_check": "kek_topologies",
	// passkey 挑戰值的用途值域：被放寬時不認得的用途也能寫入，取用端的用途比對失去唯一的資料層防線
	"webauthn_challenges_purpose_check": "webauthn_challenges",
	// 通知投遞層：通知內容的類別、分級、狀態、分派失敗原因值域與「指令告警必指向告警列」；
	// 待投遞紀錄的類別、分級、終態原因值域，以及區分帶快照與不帶快照的兩條約束。
	// 後兩條被放寬時，不帶快照的紀錄可帶密文快照（通道停用後仍送往舊網址），
	// 或系統安全告警可沒有快照（改址後改送新網址，產生當下的目的地失去意義）
	"notification_messages_category_check":    "notification_messages",
	"notification_messages_severity_check":    "notification_messages",
	"notification_messages_state_check":       "notification_messages",
	"notification_messages_fail_reason_check": "notification_messages",
	"notification_messages_alert_ref":         "notification_messages",
	"system_alert_outbox_category_check":      "system_alert_outbox",
	"system_alert_outbox_severity_check":      "system_alert_outbox",
	"system_alert_outbox_end_reason_check":    "system_alert_outbox",
	"system_alert_outbox_snapshot_ref":        "system_alert_outbox",
	"system_alert_outbox_live_ref":            "system_alert_outbox",
	// 定向通知：對個人派送只限能以個人為對象的型別（被放寬時 webhook 通道帶著旗標，分派會為它建立
	// 送不出去的個人訊息紀錄）；收件對象值域與「個人訊息必有收件人、頻道紀錄必無收件人、只用於系統事件」
	// （被放寬時收件人為空的個人訊息會被當成頻道紀錄送進頻道）
	"notification_channels_direct_message_type_check": "notification_channels",
	"system_alert_outbox_audience_check":              "system_alert_outbox",
	"system_alert_outbox_recipient_ref":               "system_alert_outbox",
	// 專用帳號主機動作：佈署紀錄的來源與狀態值域、標記形狀（被放寬時非十六進位的標記可寫入，
	// 而標記會填進主機端腳本，形狀是腳本參數驗證之外的資料層防線）；工作的動作、鑰匙取得方式、
	// 狀態值域與台數上下限；項目的狀態值域（被放寬時未結束的判定與部分唯一索引的條件對不上）
	"executor_host_provisions_origin_check": "executor_host_provisions",
	"executor_host_provisions_state_check":  "executor_host_provisions",
	"executor_host_provisions_marker_check": "executor_host_provisions",
	"executor_host_jobs_action_check":       "executor_host_jobs",
	"executor_host_jobs_key_source_check":   "executor_host_jobs",
	"executor_host_jobs_status_check":       "executor_host_jobs",
	"executor_host_jobs_item_count_check":   "executor_host_jobs",
	"executor_host_job_items_status_check":  "executor_host_job_items",
	// 來源限定的選擇與「不知道目前設定」的處理值域：被放寬時不認得的值也能寫入，
	// 送出與重試據以計算每一台清單的分支會落空
	"executor_host_jobs_source_mode_check":         "executor_host_jobs",
	"executor_host_jobs_source_unknown_mode_check": "executor_host_jobs",
	// 項目的登入帳號來源：欄位沒有預設值，漏填的空字串靠這條擋下；被放寬時會默默失去來源
	"executor_host_job_items_source_account_origin_check": "executor_host_job_items",
	// 項目送出移除時的佈署來源：被放寬時不認得的值也能寫入，執行前的比對會落空
	"executor_host_job_items_provision_origin_check": "executor_host_job_items",
	// 項目最近的主機金鑰判定：被放寬時不認得的值也能寫入，摘要分類會落到錯的一類
	"executor_host_job_items_host_key_decision_check": "executor_host_job_items",
}

func TestBaselineStructuralInvariantsPostgres(t *testing.T) {
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	const pgSchema = "baseline_structural_test"
	db := freshSchema(t, dsn, pgSchema)
	if err := applyBaseline(db); err != nil {
		t.Fatalf("baseline 失敗: %v", err)
	}
	if err := applyMigrationsAfterBaseline(db); err != nil {
		t.Fatalf("增量 migration 失敗: %v", err)
	}

	// ── 索引定義逐條比對 ──
	type idxRow struct {
		Name string
		Def  string
	}
	var idxRows []idxRow
	if err := db.Raw(`SELECT indexname AS name, indexdef AS def FROM pg_indexes WHERE schemaname = ?`,
		pgSchema).Scan(&idxRows).Error; err != nil {
		t.Fatalf("讀取 pg_indexes 失敗: %v", err)
	}
	if len(idxRows) < 150 {
		t.Fatalf("baseline 只建出 %d 條索引（下界 150）：比對基準已失真", len(idxRows))
	}
	defs := map[string]string{}
	for _, r := range idxRows {
		defs[r.Name] = r.Def
	}
	for name, tmpl := range baselineStructuralAssertions {
		want := fmt.Sprintf(tmpl, pgSchema)
		got, ok := defs[name]
		if !ok {
			t.Errorf("索引 %s 不存在於 baseline 產出的 schema：該索引承載的是資料層不變式，"+
				"缺席的症狀是重複列可以寫進去而沒有任何錯誤", name)
			continue
		}
		if got != want {
			t.Errorf("索引 %s 的定義已改變：\n  實際 %s\n  期望 %s\n"+
				"partial 條件／UNIQUE／欄序被改都不會改變索引數量，卻都會讓不變式失效",
				name, got, want)
		}
	}

	// ── CHECK 約束逐條比對 ──
	type conRow struct {
		Name  string
		Table string
		Def   string
	}
	var conRows []conRow
	if err := db.Raw(`
		SELECT con.conname AS name, rel.relname AS table, pg_get_constraintdef(con.oid) AS def
		FROM pg_constraint con
		JOIN pg_class rel ON rel.oid = con.conrelid
		JOIN pg_namespace n ON n.oid = con.connamespace
		WHERE n.nspname = ? AND con.contype = 'c'`, pgSchema).Scan(&conRows).Error; err != nil {
		t.Fatalf("讀取 pg_constraint 失敗: %v", err)
	}
	if len(conRows) != len(baselineCheckConstraints) {
		t.Errorf("CHECK 約束數 = %d, want %d（具名清單長度）", len(conRows), len(baselineCheckConstraints))
	}
	actualCons := map[string]conRow{}
	for _, r := range conRows {
		actualCons[r.Name] = r
	}
	for name, table := range baselineCheckConstraints {
		got, ok := actualCons[name]
		if !ok {
			t.Errorf("CHECK 約束 %s（%s）不存在於 baseline 產出的 schema", name, table)
			continue
		}
		if got.Table != table {
			t.Errorf("CHECK 約束 %s 掛在 %s，期望 %s", name, got.Table, table)
		}
	}
	// ldap_directories 的單列 CHECK 專屬斷言：不只是「存在」，定義必須真的是 singleton = 1
	if c, ok := actualCons["ldap_directories_singleton_check"]; ok {
		if !strings.Contains(strings.ToLower(c.Def), "singleton = 1") {
			t.Errorf("ldap_directories_singleton_check 的定義不是 (singleton = 1)：%s\n"+
				"CHECK 被放寬時 partial unique index 擋不住 singleton=2，單列保證即失效", c.Def)
		}
	}
	// offsite_profiles 的兩條 CHECK 專屬斷言：只斷言「存在」擋不住被放寬。
	// singleton＝1 被放寬時 partial unique index 擋不住 singleton=2，
	// 「現行世代至多一列」即失效
	if c, ok := actualCons["offsite_profiles_singleton_check"]; ok {
		if !strings.Contains(strings.ToLower(c.Def), "singleton = 1") {
			t.Errorf("offsite_profiles_singleton_check 的定義不是 (singleton = 1)：%s", c.Def)
		}
	}
	// kek_topologies 的單列 CHECK 專屬斷言：同上，被放寬時 unique index 擋不住 singleton=2
	if c, ok := actualCons["kek_topologies_singleton_check"]; ok {
		if !strings.Contains(strings.ToLower(c.Def), "singleton = 1") {
			t.Errorf("kek_topologies_singleton_check 的定義不是 (singleton = 1)：%s\n"+
				"兩列拓撲並存時「主金鑰送去哪裡解」取決於讀取順序", c.Def)
		}
	}
	// credential_mode ⇔ 密文非空的等價約束被放寬時，`revoked` 或 `default_chain`
	// 可與非空密文並存（撤銷後密文仍在＝撤銷沒有真的發生），
	// 或 `stored` 與空密文並存（取回時無憑證卻不呈現為撤銷）
	if c, ok := actualCons["offsite_profiles_credential_mode_check"]; ok {
		def := strings.ToLower(c.Def)
		for _, frag := range []string{"'stored'", "credentials_enc", "<>"} {
			if !strings.Contains(def, frag) {
				t.Errorf("offsite_profiles_credential_mode_check 的定義缺 %q：%s\n"+
					"該約束是「stored ⇔ credentials_enc 非空」的等價式，缺任一側即回到空密文歧義",
					frag, c.Def)
			}
		}
	}
	// command_alerts.kind 值域專屬斷言：增量 migration 重建後必須含 new_source_ip，
	// 否則新來源位址告警的 INSERT 在生產直接撞 CHECK 而告警靜默消失
	if c, ok := actualCons["command_alerts_kind_check"]; ok {
		for _, kind := range []string{"rule", "audit_degraded", "new_source_ip", "agent_breaker_tripped", "sensitive_reveal"} {
			if !strings.Contains(c.Def, "'"+kind+"'") {
				t.Errorf("command_alerts_kind_check 的值域缺 %q：%s", kind, c.Def)
			}
		}
	}
}
