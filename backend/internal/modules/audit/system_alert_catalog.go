package audit

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

// 系統告警類型目錄。
//
// 目錄是類型的唯一登錄處：鍵、分組、預設分級、允許的目標種類與宣告參數都在這裡。
// 目錄 API 與前端分組列表由本登錄產生，計數不寫死；測試把登錄與 port 的常數、
// 出站通知事件規格逐鍵比對，三處任何一處漏登都會轉紅。
// 預設分級以類型為單位：一個類型只有一個預設分級，需要不同預設時另立類型。

// SystemAlertGroup 目錄分組。
type SystemAlertGroup string

const (
	SystemAlertGroupAddressTransport  SystemAlertGroup = "address_transport"
	SystemAlertGroupSecret            SystemAlertGroup = "secret"
	SystemAlertGroupIdentityPrivilege SystemAlertGroup = "identity_privilege"
	SystemAlertGroupSecuritySettings  SystemAlertGroup = "security_settings"
	SystemAlertGroupNotification      SystemAlertGroup = "notification"
)

// SystemAlertParamKind 參數值域種類。
type SystemAlertParamKind string

const (
	// SystemAlertParamEnum 封閉允許清單。
	SystemAlertParamEnum SystemAlertParamKind = "enum"
	// SystemAlertParamInt 十進位整數（含負號）。
	SystemAlertParamInt SystemAlertParamKind = "int"
	// SystemAlertParamOpaque 自由字串，不翻譯，落地與出站前經共用淨化。
	SystemAlertParamOpaque SystemAlertParamKind = "opaque"
	// SystemAlertParamTokens 以逗號分隔的小寫代碼集合（欄位名、設定名這類由生產端凍結的值域）。
	SystemAlertParamTokens SystemAlertParamKind = "tokens"
)

// SystemAlertParamSpec 單一宣告參數。沒有任何秘密型：改密、綁定密碼這類只能以布林或動作類別表達，
// 網址只能是遮罩後的字串。
type SystemAlertParamSpec struct {
	Name     string
	Kind     SystemAlertParamKind
	Required bool
	Enum     []string
}

// SystemAlertTypeDef 一個系統告警類型的登錄項。
type SystemAlertTypeDef struct {
	Type            port.SystemAlertType
	Group           SystemAlertGroup
	DefaultSeverity string
	Targets         []port.SystemAlertTargetKind
	Params          []SystemAlertParamSpec
	// SystemActor 為真時，此類型的事件可由系統主體（行程自己，非任何使用者）產生。
	// 預設為假：其餘類型一律要有可指認的使用者操作者。
	SystemActor bool
	// BypassThreshold 只略過門檻判斷，仍限啟用中的通道。
	BypassThreshold bool
}

func systemAlertCatalogData() []SystemAlertTypeDef {
	return []SystemAlertTypeDef{
		{
			Type:            port.SystemAlertAssetAddressChanged,
			Group:           SystemAlertGroupAddressTransport,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset},
			Params: []SystemAlertParamSpec{
				{Name: "changed_fields", Kind: SystemAlertParamTokens, Required: true},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			Type:            port.SystemAlertTransportVerificationRelaxed,
			Group:           SystemAlertGroupAddressTransport,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset},
			Params: []SystemAlertParamSpec{
				{Name: "relaxed_settings", Kind: SystemAlertParamTokens, Required: true},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			Type:            port.SystemAlertAccessPolicyRelaxed,
			Group:           SystemAlertGroupAddressTransport,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset, port.SystemAlertTargetSystemSetting},
			Params: []SystemAlertParamSpec{
				{Name: "relax_type", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"override_lowered", "override_cleared", "default_lowered"}},
				{Name: "before_level", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "after_level", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "affected_assets", Kind: SystemAlertParamInt, Required: false},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			Type:            port.SystemAlertCustomSecretUsed,
			Group:           SystemAlertGroupSecret,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset, port.SystemAlertTargetCredential},
			Params: []SystemAlertParamSpec{
				{Name: "entry", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"change_password", "detach_shared", "declare_new_secret"}},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			Type:            port.SystemAlertIdentitySourceChanged,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetIdentitySource},
			Params: []SystemAlertParamSpec{
				{Name: "source_kind", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"ldap", "oidc"}},
				{Name: "changed_fields", Kind: SystemAlertParamTokens, Required: true},
				{Name: "bind_password_changed", Kind: SystemAlertParamEnum, Required: false, Enum: []string{"true", "false"}},
				{Name: "super_admin_count", Kind: SystemAlertParamInt, Required: false},
			},
		},
		{
			Type:            port.SystemAlertSecurityAdminAccountOperated,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetUser},
			Params: []SystemAlertParamSpec{
				{Name: "action", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"password_change", "mfa_disabled", "external_bound", "external_unbound", "rescue"}},
				// 被操作帳號的登入帳號（落地面以目標使用者識別碼在同一交易補查）
				{Name: "target_username", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			Type:            port.SystemAlertSelfPrivilegeIncreased,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetUser},
			Params: []SystemAlertParamSpec{
				{Name: "path", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "roles_before", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "roles_after", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "manageable_before", Kind: SystemAlertParamInt, Required: false},
				{Name: "manageable_after", Kind: SystemAlertParamInt, Required: false},
				{Name: "connectable_before", Kind: SystemAlertParamInt, Required: false},
				{Name: "connectable_after", Kind: SystemAlertParamInt, Required: false},
				// 角色定義變更時受影響的其他持有者人數（排除操作者本人）
				{Name: "other_holder_count", Kind: SystemAlertParamInt, Required: false},
			},
		},
		{
			Type:            port.SystemAlertSelfPrivilegeDecreased,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityLow,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetUser},
			Params: []SystemAlertParamSpec{
				{Name: "path", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "roles_before", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "roles_after", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "manageable_before", Kind: SystemAlertParamInt, Required: false},
				{Name: "manageable_after", Kind: SystemAlertParamInt, Required: false},
				{Name: "connectable_before", Kind: SystemAlertParamInt, Required: false},
				{Name: "connectable_after", Kind: SystemAlertParamInt, Required: false},
				// 角色定義變更時受影響的其他持有者人數（排除操作者本人）
				{Name: "other_holder_count", Kind: SystemAlertParamInt, Required: false},
			},
		},
		{
			Type:            port.SystemAlertManagementRoleGranted,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityMedium,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetUser, port.SystemAlertTargetUserGroup, port.SystemAlertTargetRoleMapping, port.SystemAlertTargetRole},
			Params: []SystemAlertParamSpec{
				{Name: "path", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "recipient", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "role_name", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "scope_summary", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "scope_node_ids", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "scope_node_count", Kind: SystemAlertParamInt, Required: false},
				// 角色定義變更時受影響的其他持有者人數（排除操作者本人）；帶值時通知改用角色定義變更的句型
				{Name: "other_holder_count", Kind: SystemAlertParamInt, Required: false},
			},
		},
		{
			Type:            port.SystemAlertRetentionShortened,
			Group:           SystemAlertGroupSecuritySettings,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetSystemSetting},
			Params: []SystemAlertParamSpec{
				{Name: "data_class", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"audit_log", "session_command", "alert", "recording"}},
				{Name: "days_before", Kind: SystemAlertParamInt, Required: true},
				{Name: "days_after", Kind: SystemAlertParamInt, Required: true},
			},
		},
		{
			Type:            port.SystemAlertOffsiteOrSyslogChanged,
			Group:           SystemAlertGroupSecuritySettings,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetSystemSetting},
			Params: []SystemAlertParamSpec{
				{Name: "subject", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"offsite", "syslog"}},
				{Name: "change", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"disabled", "destination_changed"}},
			},
		},
		{
			Type:            port.SystemAlertKeyTopologyChanged,
			Group:           SystemAlertGroupSecuritySettings,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetSystemSetting},
			Params: []SystemAlertParamSpec{
				{Name: "change_kind", Kind: SystemAlertParamTokens, Required: true},
			},
		},
		{
			Type:            port.SystemAlertRecordingFailcloseDisabled,
			Group:           SystemAlertGroupSecuritySettings,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetSystemSetting},
			Params:          []SystemAlertParamSpec{},
		},
		{
			Type:            port.SystemAlertRecordingDeleted,
			Group:           SystemAlertGroupSecuritySettings,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetSession},
			Params: []SystemAlertParamSpec{
				{Name: "session_id", Kind: SystemAlertParamInt, Required: true},
				{Name: "session_username", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			Type:            port.SystemAlertMappingRevalidationRelaxed,
			Group:           SystemAlertGroupSecuritySettings,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetSystemSetting},
			Params: []SystemAlertParamSpec{
				{Name: "hours_before", Kind: SystemAlertParamInt, Required: true},
				{Name: "hours_after", Kind: SystemAlertParamInt, Required: true},
			},
		},
		{
			Type:            port.SystemAlertHostKeyMismatch,
			Group:           SystemAlertGroupAddressTransport,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset},
			Params: []SystemAlertParamSpec{
				{Name: "path", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"terminal", "agent_terminal", "file_transfer", "connection_test", "credential_change", "credential_rotation", "account_inventory", "executor_login_check", "executor_host_provision", "graphics_file_download"}},
				{Name: "outcome", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"allowed", "refused"}},
				{Name: "record_source", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"own", "address"}},
				{Name: "recorded_fingerprint", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "observed_fingerprint", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "observed_algorithm", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "connection_ref", Kind: SystemAlertParamOpaque, Required: false},
				// 資產名稱（產生點在交易內帶入；位址與埠不出站）
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			Type:            port.SystemAlertHostKeyRecordChanged,
			Group:           SystemAlertGroupAddressTransport,
			DefaultSeverity: model.AlertSeverityMedium,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset},
			Params: []SystemAlertParamSpec{
				{Name: "change", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"adopted", "reset"}},
				{Name: "previous_fingerprint", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "adopted_fingerprint", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			Type:            port.SystemAlertSeverityChanged,
			Group:           SystemAlertGroupNotification,
			DefaultSeverity: model.AlertSeverityHigh,
			BypassThreshold: true,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetSystemSetting},
			Params: []SystemAlertParamSpec{
				{Name: "alert_type", Kind: SystemAlertParamTokens, Required: true},
				{Name: "severity_before", Kind: SystemAlertParamEnum, Required: true, Enum: []string{model.AlertSeverityHigh, model.AlertSeverityMedium, model.AlertSeverityLow}},
				{Name: "severity_after", Kind: SystemAlertParamEnum, Required: true, Enum: []string{model.AlertSeverityHigh, model.AlertSeverityMedium, model.AlertSeverityLow}},
			},
		},
		{
			Type:            port.SystemAlertNotificationChannelChanged,
			Group:           SystemAlertGroupNotification,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetNotificationChannel},
			Params: []SystemAlertParamSpec{
				{Name: "change", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"created", "updated", "disabled", "enabled", "deleted"}},
				{Name: "changed_fields", Kind: SystemAlertParamTokens, Required: false},
				{Name: "url_before", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "url_after", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "channel_name", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "target_before", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "target_after", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "dm_auto_off", Kind: SystemAlertParamEnum, Required: false, Enum: []string{"host", "type"}},
			},
		},
		{
			Type:            port.SystemAlertConcurrentInstanceDetected,
			Group:           SystemAlertGroupSecuritySettings,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetSystemSetting},
			SystemActor:     true,
			Params: []SystemAlertParamSpec{
				{Name: "signal", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"overridden", "peers"}},
				{Name: "peers_query", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"ok", "failed"}},
				{Name: "peers", Kind: SystemAlertParamInt, Required: false},
				{Name: "confirm_source", Kind: SystemAlertParamEnum, Required: false, Enum: []string{"env", "page"}},
				{Name: "confirmed_by", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			// 檔案傳輸目錄所在磁碟的可用空間低於設定值；由週期檢查以系統主體產生，恢復時不發
			Type:            port.SystemAlertSharedDriveLowSpace,
			Group:           SystemAlertGroupSecuritySettings,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetSystemSetting},
			SystemActor:     true,
			Params: []SystemAlertParamSpec{
				{Name: "free_bytes", Kind: SystemAlertParamInt, Required: true},
				{Name: "min_free_bytes", Kind: SystemAlertParamInt, Required: true},
				{Name: "resume_bytes", Kind: SystemAlertParamInt, Required: true},
			},
		},
		{
			Type:            port.SystemAlertUnmanagedPrivilegedAccount,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset},
			Params: []SystemAlertParamSpec{
				{Name: "new_count", Kind: SystemAlertParamInt, Required: true},
				{Name: "identity_mode", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"default_account", "executor"}},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			// 建立的個人 API token 授權角色含超級管理者或系統安全管理員；目標為建立者本人。
			// 參數不含明文或雜湊；角色以內建鍵或自訂角色名稱、半形逗號分隔，另以 *_role_levels 帶同序的層級、
			// access 帶彙總（高權限角色設為唯讀時仍發，分級不變）；expiry 為 at（另帶到期時刻）或 never
			Type:            port.SystemAlertPrivilegedAPITokenCreated,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetUser},
			Params: []SystemAlertParamSpec{
				{Name: "privileged_roles", Kind: SystemAlertParamOpaque, Required: true},
				// 與 privileged_roles 同序的層級（read｜read_write，半形逗號分隔）
				{Name: "privileged_role_levels", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "token_name", Kind: SystemAlertParamOpaque, Required: true},
				// token 擁有者的登入帳號（落地面以目標使用者識別碼在同一交易補查）
				{Name: "owner_username", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "granted_roles", Kind: SystemAlertParamOpaque, Required: true},
				// 與 granted_roles 同序的層級（read｜read_write，半形逗號分隔）；本欄出現前的告警沒有這個鍵
				{Name: "granted_role_levels", Kind: SystemAlertParamOpaque, Required: true},
				// 授權角色層級的彙總，依建立時的選擇
				{Name: "access", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"read", "read_write", "mixed"}},
				{Name: "expiry", Kind: SystemAlertParamEnum, Required: true, Enum: []string{"at", "never"}},
				{Name: "expires_at", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			// 以 API token 把系統保存的既有憑證掛到資產。entry 為入口：單筆（asset_create、account_create、bind、rebind）
			// 目標為該資產，帶 credential_name 與 asset_name；匯入（import）一次一則、目標為操作者，帶引用了既有憑證的
			// 資產數與涉及的憑證數，不列舉名稱。專用帳號的設定（executor_set）與更換（executor_rebind）同單筆；主機動作工作
			// （host_job）一個工作一則、目標為該工作，帶這次新掛的台數，不列舉名稱。
			// 參數不含秘密、密文、token 明文或雜湊，也不含連線位址
			Type:            port.SystemAlertAPITokenCredentialAttached,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityMedium,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset, port.SystemAlertTargetUser, port.SystemAlertTargetExecutorHostJob},
			Params: []SystemAlertParamSpec{
				{Name: "token_name", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "entry", Kind: SystemAlertParamEnum, Required: true, Enum: CredentialAttachEntries()},
				{Name: "credential_name", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "asset_count", Kind: SystemAlertParamInt, Required: false},
				{Name: "credential_count", Kind: SystemAlertParamInt, Required: false},
				{Name: "job_id", Kind: SystemAlertParamInt, Required: false},
				{Name: "action", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			// 以 API token 設定專用帳號，而它的秘密不是只有平台持有：呼叫端直接提供、由既有的登入帳號轉換，或引用一筆
			// 目前版本不是平台產生的共用憑證。單台指向該資產；主機動作工作一個工作一則、指向工作，台數只計這次新掛的；
			// 匯入一次一則、指向操作者。與掛載既有憑證的告警不重複。參數不含秘密、公鑰與連線位址
			Type:            port.SystemAlertAPITokenExecutorOwnSecret,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset, port.SystemAlertTargetExecutorHostJob, port.SystemAlertTargetUser},
			Params: []SystemAlertParamSpec{
				{Name: "scenario", Kind: SystemAlertParamEnum, Required: true, Enum: ExecutorOwnSecretScenarios()},
				{Name: "source", Kind: SystemAlertParamEnum, Required: true, Enum: ExecutorOwnSecretSources()},
				{Name: "token_name", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "secret_type", Kind: SystemAlertParamEnum, Required: false, Enum: []string{"private_key", "password"}},
				{Name: "change", Kind: SystemAlertParamEnum, Required: false, Enum: []string{"set", "replace", "import"}},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
				// 由登入帳號轉換時，那個帳號的名稱
				{Name: "account_name", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "credential_name", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "job_id", Kind: SystemAlertParamInt, Required: false},
				{Name: "action", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "asset_count", Kind: SystemAlertParamInt, Required: false},
				{Name: "credential_count", Kind: SystemAlertParamInt, Required: false},
			},
		},
		{
			// 沒有可比對的紀錄（或紀錄已重置）時，平台直接記下了主機出示的金鑰，而且連線由 API token 觸發，
			// 或資產的連線位址由 API token 設定。單次連線每次一則、指向資產；主機動作工作合成一則、指向工作，
			// 送出後才成為第一次連線的另一則。觸發的 token（token_*）與設定位址的 token（address_token_*）分開帶。
			Type:            port.SystemAlertAPITokenHostKeyFirstTrust,
			Group:           SystemAlertGroupAddressTransport,
			DefaultSeverity: model.AlertSeverityHigh,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetAsset, port.SystemAlertTargetExecutorHostJob},
			Params: []SystemAlertParamSpec{
				{Name: "scenario", Kind: SystemAlertParamEnum, Required: true, Enum: HostKeyFirstTrustScenarios()},
				{Name: "after_submit", Kind: SystemAlertParamEnum, Required: false, Enum: []string{"true", "false"}},
				{Name: "token_id", Kind: SystemAlertParamInt, Required: false},
				{Name: "token_name", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "path", Kind: SystemAlertParamEnum, Required: false, Enum: []string{"terminal", "agent_terminal", "file_transfer", "connection_test", "credential_change", "credential_rotation", "account_inventory", "executor_login_check", "executor_host_provision", "graphics_file_download"}},
				{Name: "asset_name", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "job_id", Kind: SystemAlertParamInt, Required: false},
				{Name: "action", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "item_count", Kind: SystemAlertParamInt, Required: false},
				// 工作的送出時間（RFC 3339、UTC），只有由工作觸發的帶
				{Name: "job_submitted_at", Kind: SystemAlertParamOpaque, Required: false},
				// 送出時沒有主機金鑰紀錄的台數；其中位址由 token 設定的台數，以及設定的有幾把
				{Name: "asset_count", Kind: SystemAlertParamInt, Required: false},
				{Name: "address_asset_count", Kind: SystemAlertParamInt, Required: false},
				{Name: "address_token_count", Kind: SystemAlertParamInt, Required: false},
				{Name: "address_token_id", Kind: SystemAlertParamInt, Required: false},
				{Name: "address_token_name", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "address_token_owner", Kind: SystemAlertParamOpaque, Required: false},
				{Name: "address_set_at", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
		{
			// 能管理其他使用者的帳號（有效權限含帳號管理，不論來源）只有 passkey、未啟用驗證器 App。
			// 由週期性檢查以系統主體產生，目標為該帳號；同一次進入這個狀態只發一則。
			// 帳號補綁驗證器 App、失去權限或不再有 passkey 後，使用者清單上的標示自動消失；告警本身照常人工處置。
			Type:            port.SystemAlertPasskeyOnlyAdmin,
			Group:           SystemAlertGroupIdentityPrivilege,
			DefaultSeverity: model.AlertSeverityMedium,
			Targets:         []port.SystemAlertTargetKind{port.SystemAlertTargetUser},
			SystemActor:     true,
			Params: []SystemAlertParamSpec{
				// 該帳號的登入帳號（落地面以目標使用者識別碼在同一交易補查）
				{Name: "target_username", Kind: SystemAlertParamOpaque, Required: true},
				{Name: "passkey_count", Kind: SystemAlertParamInt, Required: true},
				// 帳號管理權限的來源摘要（可省略）
				{Name: "path", Kind: SystemAlertParamOpaque, Required: false},
			},
		},
	}
}

// 首次記錄主機金鑰告警的情境，決定通知的句型。
const (
	// HostKeyFirstTrustTokenCall 由 token 觸發的單次連線
	HostKeyFirstTrustTokenCall = "token_call"
	// HostKeyFirstTrustAddressSetter 連線不是由 token 觸發，位址由 token 設定
	HostKeyFirstTrustAddressSetter = "address_setter"
	// HostKeyFirstTrustTokenJob／TokenJobLate 由 token 送出的工作：送出時就沒有紀錄的、送出後才成為第一次連線的
	HostKeyFirstTrustTokenJob     = "token_job"
	HostKeyFirstTrustTokenJobLate = "token_job_late"
	// HostKeyFirstTrustUserJob／UserJobMany／UserJobLate 由人送出的工作：設定位址的 token 有一把、不只一把、
	// 送出後才成為第一次連線的
	HostKeyFirstTrustUserJob     = "user_job"
	HostKeyFirstTrustUserJobMany = "user_job_many"
	HostKeyFirstTrustUserJobLate = "user_job_late"
)

// HostKeyFirstTrustScenarios 情境值域（順序固定）。
func HostKeyFirstTrustScenarios() []string {
	return []string{HostKeyFirstTrustTokenCall, HostKeyFirstTrustAddressSetter, HostKeyFirstTrustTokenJob, HostKeyFirstTrustTokenJobLate,
		HostKeyFirstTrustUserJob, HostKeyFirstTrustUserJobMany, HostKeyFirstTrustUserJobLate}
}

// 以 API token 掛載既有憑證告警的入口值域。
const (
	CredentialAttachEntryAssetCreate   = "asset_create"
	CredentialAttachEntryAccountCreate = "account_create"
	CredentialAttachEntryBind          = "bind"
	CredentialAttachEntryRebind        = "rebind"
	CredentialAttachEntryImport        = "import"
	// CredentialAttachEntryExecutorSet／ExecutorRebind 設定、更換專用帳號；HostJob 主機動作工作
	CredentialAttachEntryExecutorSet    = "executor_set"
	CredentialAttachEntryExecutorRebind = "executor_rebind"
	CredentialAttachEntryHostJob        = "host_job"
)

// CredentialAttachEntries 入口值域（順序固定）。
func CredentialAttachEntries() []string {
	return []string{CredentialAttachEntryAssetCreate, CredentialAttachEntryAccountCreate,
		CredentialAttachEntryBind, CredentialAttachEntryRebind, CredentialAttachEntryImport,
		CredentialAttachEntryExecutorSet, CredentialAttachEntryExecutorRebind, CredentialAttachEntryHostJob}
}

// 以 API token 用自帶的秘密設定專用帳號：情境決定通知的句型，來源說明秘密從哪裡來。
const (
	ExecutorOwnSecretInline           = "inline"
	ExecutorOwnSecretConvert          = "convert"
	ExecutorOwnSecretSharedCredential = "shared_credential"
	ExecutorOwnSecretHostJob          = "host_job"
	ExecutorOwnSecretImport           = "import"
)

// ExecutorOwnSecretSources 來源值域（順序固定）。
func ExecutorOwnSecretSources() []string {
	return []string{ExecutorOwnSecretInline, ExecutorOwnSecretConvert, ExecutorOwnSecretSharedCredential}
}

// ExecutorOwnSecretScenarios 情境值域（順序固定）。
func ExecutorOwnSecretScenarios() []string {
	return append(ExecutorOwnSecretSources(), ExecutorOwnSecretHostJob, ExecutorOwnSecretImport)
}

const systemAlertMaxTokens = 12

// SystemAlertCatalog 回傳目錄的複本（順序即登錄順序）；呼叫端不得改動登錄本體。
func SystemAlertCatalog() []SystemAlertTypeDef {
	out := make([]SystemAlertTypeDef, len(systemAlertCatalogData()))
	for i, d := range systemAlertCatalogData() {
		out[i] = cloneSystemAlertDef(d)
	}
	return out
}

// LookupSystemAlertType 以鍵取登錄項。
func LookupSystemAlertType(t port.SystemAlertType) (SystemAlertTypeDef, bool) {
	for _, d := range systemAlertCatalogData() {
		if d.Type == t {
			return cloneSystemAlertDef(d), true
		}
	}
	return SystemAlertTypeDef{}, false
}

func cloneSystemAlertDef(d SystemAlertTypeDef) SystemAlertTypeDef {
	d.Targets = append([]port.SystemAlertTargetKind(nil), d.Targets...)
	params := make([]SystemAlertParamSpec, len(d.Params))
	for i, p := range d.Params {
		p.Enum = append([]string(nil), p.Enum...)
		params[i] = p
	}
	d.Params = params
	return d
}

// ValidSystemAlertSeverity 分級只接受 high／medium／low。
func ValidSystemAlertSeverity(s string) bool {
	return model.ValidAlertSeverity(s)
}

// validateSystemAlertEvent 在寫入前嚴格驗證事件；任何違規一律回錯，不降級投遞。
// 在產生點拒絕只會讓生產端測試變紅，不會讓告警靜默消失，因為業務變更同時回滾。
func validateSystemAlertEvent(ev port.SystemAlertEvent) (SystemAlertTypeDef, error) {
	def, ok := LookupSystemAlertType(ev.Type)
	if !ok {
		return def, fmt.Errorf("系統告警類型未登錄: %q", ev.Type)
	}
	if err := validateSystemAlertActor(def, ev.Actor); err != nil {
		return def, err
	}
	allowed := false
	for _, k := range def.Targets {
		if k == ev.Target.Kind {
			allowed = true
			break
		}
	}
	if !allowed {
		return def, fmt.Errorf("系統告警 %s 不接受目標種類 %q", ev.Type, ev.Target.Kind)
	}
	declared := map[string]SystemAlertParamSpec{}
	for _, p := range def.Params {
		declared[p.Name] = p
	}
	keys := make([]string, 0, len(ev.Params))
	for k := range ev.Params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p, ok := declared[k]
		if !ok {
			return def, fmt.Errorf("系統告警 %s 未宣告參數 %q", ev.Type, k)
		}
		if err := validateSystemAlertParam(ev.Type, p, ev.Params[k]); err != nil {
			return def, err
		}
	}
	for _, p := range def.Params {
		if p.Required && strings.TrimSpace(ev.Params[p.Name]) == "" {
			return def, fmt.Errorf("系統告警 %s 缺必要參數 %q", ev.Type, p.Name)
		}
	}
	return def, nil
}

// validateSystemAlertActor 操作者不得為零值；只有帶 SystemActor 旗標的類型接受系統主體
// （UserID 0 且名稱恰為 port.SystemAlertSystemActorName），旗標不放寬使用者名為空。
func validateSystemAlertActor(def SystemAlertTypeDef, actor port.SystemAlertActor) error {
	if strings.TrimSpace(actor.Username) == "" {
		return fmt.Errorf("系統告警 %s 的操作者不得為零值", def.Type)
	}
	if actor.UserID == 0 && !(def.SystemActor && actor.Username == port.SystemAlertSystemActorName) {
		return fmt.Errorf("系統告警 %s 的操作者不得為零值", def.Type)
	}
	return nil
}

func validateSystemAlertParam(t port.SystemAlertType, p SystemAlertParamSpec, v string) error {
	if v == "" {
		return nil // 空值視同未提供；必要性另行檢查
	}
	switch p.Kind {
	case SystemAlertParamEnum:
		for _, e := range p.Enum {
			if e == v {
				return nil
			}
		}
		return fmt.Errorf("系統告警 %s 參數 %q 的值不在允許清單內", t, p.Name)
	case SystemAlertParamInt:
		if _, err := strconv.ParseInt(v, 10, 64); err != nil {
			return fmt.Errorf("系統告警 %s 參數 %q 不是整數", t, p.Name)
		}
	case SystemAlertParamTokens:
		parts := strings.Split(v, ",")
		if len(parts) > systemAlertMaxTokens {
			return fmt.Errorf("系統告警 %s 參數 %q 的代碼過多", t, p.Name)
		}
		for _, part := range parts {
			if !validSystemAlertToken(part) {
				return fmt.Errorf("系統告警 %s 參數 %q 含不合規的代碼", t, p.Name)
			}
		}
	case SystemAlertParamOpaque:
		// 值域由出站通知規格的共用淨化處理
	default:
		return fmt.Errorf("系統告警 %s 參數 %q 的種類未知", t, p.Name)
	}
	return nil
}

// validSystemAlertToken 小寫英數與底線，長度 1 到 40。
func validSystemAlertToken(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '_' {
			return false
		}
	}
	return true
}
