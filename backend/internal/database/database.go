package database

import (
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"github.com/custodexa/backend/config"
	"github.com/custodexa/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// DB 全域資料庫實例
var DB *gorm.DB

// StorageNow ORM 自動填入時刻（建立、更新、軟刪除時間）的取值：現在時刻截到微秒。
//
// PostgreSQL 的時間欄位保存到微秒，驅動在送出前直接捨去微秒以下的部分。若記憶體中的值保留奈秒，
// 寫入端點回傳的時間戳就會比隨後讀取多出幾位，同一時刻兩邊字串不同。截到微秒後，寫入當下記憶體中
// 的值與資料庫實際保存的值相同；PostgreSQL 上保存的值不變（原本就是同樣的捨去），只是記憶體這一側
// 不再多帶資料庫存不下的位數。
//
// 只影響 ORM 自動填入的欄位。稽核列的建立時刻在寫入前由模型自行定值（逐列完整性驗證與檢查點本來就
// 以微秒取值），不經這裡。
func StorageNow() time.Time {
	return time.Now().Local().Truncate(time.Microsecond)
}

// NewGormConfig 資料庫連線共用的 ORM 設定。正式啟動與需要與正式設定一致的測試環境都由此取得，
// 避免時間取值等行為在兩邊分歧。
func NewGormConfig(l logger.Interface) *gorm.Config {
	return &gorm.Config{Logger: l, NowFunc: StorageNow}
}

// NewGormLogger 資料庫日誌：release 只記錯誤，且失敗語句不帶參數值（只留佔位符）；
// 非 release 逐條記 SQL 並帶參數值（開發用）。
//
// 寫入的欄位值（稽核內容、憑證的公鑰等）不應因語句失敗而複寫到正式環境的日誌：
// 那份副本不受保留政策與完整性控制，揭露範圍也與產品的檢視授權不同。
func NewGormLogger(release bool, w io.Writer) logger.Interface {
	cfg := logger.Config{
		SlowThreshold:             200 * time.Millisecond,
		LogLevel:                  logger.Error,
		IgnoreRecordNotFoundError: false,
		Colorful:                  true,
		ParameterizedQueries:      true,
	}
	if !release {
		cfg.LogLevel, cfg.ParameterizedQueries = developmentLogLevel(), false
	}
	return logger.New(log.New(w, "\r\n", log.LstdFlags), cfg)
}

// InitDatabase 初始化資料庫連線
func InitDatabase(cfg *config.Config) error {
	var dialector gorm.Dialector
	var err error

	// 根據驅動選擇 dialector
	switch cfg.Database.Driver {
	case config.DBDriverSQLite:
		dialector = sqlite.Open(cfg.Database.Database)
	case config.DBDriverPostgres:
		dsn := fmt.Sprintf(
			"host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
			cfg.Database.Host,
			cfg.Database.Port,
			cfg.Database.Username,
			cfg.Database.Password,
			cfg.Database.Database,
			cfg.Database.SSLMode,
		)
		dialector = postgres.Open(dsn)
	default:
		// DB_DRIVER 缺值或不支援。**訊息一律取自 config.ValidateDatabaseDriver**
		// （單一事實源）：`cmd/server` 已在組態段先擋一次，但 cmd/test_migration
		// 等其餘入口只經此處，兩份訊息各寫一次必然分歧。
		if err := config.ValidateDatabaseDriver(cfg.Database.Driver); err != nil {
			return err
		}
		// 走到這裡代表驗證認可了某個值、但上面沒有對應 case——不是使用者組態問題，
		// 是清單與分支分歧。訊息指向該修的地方，不要讓它看起來像設定錯誤。
		return fmt.Errorf("資料庫驅動 %q 通過 config.ValidateDatabaseDriver 但 InitDatabase 無對應分支：兩處清單已分歧，請同步",
			cfg.Database.Driver)
	}

	// 連線資料庫
	//
	// **GORM 日誌等級依部署模式分流（release 只記錯誤）。**
	// `logger.Info` 會把**每一條 SQL 連同其參數值**寫到 stdout——在本產品中那不只是
	// 吵：稽核紀錄（`audit_logs`／`session_commands`）與憑證雜湊的內容會沿著這條路徑
	// **複寫出保留期與檢查點簽章鏈的保護範圍之外**。那份副本不受任何完整性控制，
	// 也不隨保留政策清除，等於在產品自己的護欄外再開一份明文。
	//
	// release 取 `logger.Error`：連線與查詢失敗仍會留下訊號（診斷能力不失），
	// 但不再逐條輸出 SQL；失敗語句也只記帶佔位符的 SQL，不帶參數值（見 NewGormLogger）。
	// 非 release（debug／test）維持 `Info` 以利開發，該模式的日誌含參數值。
	DB, err = gorm.Open(dialector, NewGormConfig(NewGormLogger(cfg.IsReleaseMode(), os.Stdout)))
	if err != nil {
		return fmt.Errorf("無法連線資料庫: %w", err)
	}

	log.Printf("資料庫連線成功 (驅動: %s)", cfg.Database.Driver)
	return nil
}

// schemaParityModels 全部由 baseline 建表的 model（單一事實源）。
//
// **本清單不再被執行，只被驗證**：
// 開機 AutoMigrate 已移除，schema 的唯一事實源是 baseline 的 DDL。這份清單自
// 「要建哪些表」轉為「baseline 必須與哪些 model 對得上」的比對來源，兩層守衛消費它：
//
//	第 1 層 schema_parity_test.go        離線欄位 parity（不需資料庫、不可被 skip）
//	第 2 層 index_declaration_parity_test.go  pg 上的型別／可空／預設／索引／約束 parity
//
// 移除 AutoMigrate 後，「model 改了而 baseline 沒改」成為本 change 新產生的最高頻
// 漂移形態；這兩層就是它的守衛。清單漏一個 model＝該 model 的漂移不再被檢查，
// 故新增 model 時必須同步登記於此。
var schemaParityModels = []interface{}{
	&model.AgentToolCall{},
	&model.AgentTaskReport{},
	&model.AgentProbeEvent{},
	&model.AgentVisibilityExposure{},
	&model.AccessRequest{},
	&model.AccessRequestItem{},
	&model.AccessRequestApproval{},
	&model.User{},
	&model.AgentToken{},
	&model.Role{},
	&model.PermissionStateEvent{},
	// 角色指派關聯表：加上來源欄之後不再是純關聯表，需納入結構對照
	&model.UserRole{},
	// 權限模型：群組指派、節點範圍、權限狀態
	&model.UserGroupRole{},
	&model.RoleBindingNode{},
	&model.AuthzState{},
	&model.RolePermission{},
	// 外部群組對角色映射：規則表與映射事實表
	&model.GroupRoleMapping{},
	&model.UserRoleMapping{},
	&model.ExternalGroup{},
	&model.GroupUserGroupMapping{},
	&model.UserRoleMappingRuleSupport{},
	&model.UserGroupMappingRuleSupport{},
	&model.UserChannelObservation{},
	&model.UserGroupMember{},
	&model.Asset{},
	&model.AssetGroup{},
	&model.Session{},
	&model.AuditLog{},                // 審計日誌
	&model.Snippet{},                 // terminal-snippets: 命令片段
	&model.AssetHostKey{},            // host-key-verification: TOFU host key
	&model.AssetHostKeyMismatch{},    // host-key-verification: 不符觀察紀錄
	&model.ClipboardEvent{},          // clipboard-audit: 剪貼簿內容留存
	&model.ChangeSecretPlan{},        // change-secret: 改密計劃
	&model.ChangeSecretRecord{},      // change-secret: 改密記錄
	&model.ChangeSecretCandidate{},   // 未驗證候選憑證（一帳號至多一筆）
	&model.SecurityPolicy{},          // 安全政策 key-value
	&model.PasswordHistory{},         // 密碼歷史（8.3.7）
	&model.RefreshToken{},            // Web 會話 refresh 憑證（8.2.8）
	&model.AccessReview{},            // audit-workflows: 週期性存取複審簽核（7.2.4）
	&model.DailyReviewLog{},          // 每日審閱簽核（10.4.1）
	&model.AuditFailureEvent{},       // 審計機制失效事件（10.7.2/10.7.3）
	&model.SyslogSetting{},           // syslog 轉發設定（10.3.3）
	&model.ExportSigningKey{},        // 匯出簽章金鑰（10.3.4）
	&model.IntegrityBaseline{},       // 完整性啟用基準（10.3.4，防清空規避）
	&model.AuditCheckpoint{},         // audit-checkpoint-chain: 簽章檢查點鏈（偵測「列被刪」）
	&model.CheckpointSigningKey{},    // audit-checkpoint-chain: 檢查點鏈 Ed25519 簽章鑰（自始帶版本欄）
	&model.AuditCheckpointTrim{},     // audit-checkpoint-chain: 鏈修剪記錄（殘鏈的新起點錨定，不隨被修剪點消失）
	&model.DataKey{},                 // 信封加密金鑰表（KEK 包裹的 DEK/HMAC 鑰）
	&model.TransmissionConsent{},     // 傳輸風險同意記錄
	&model.UserGroup{},               // 使用者群組（授權主體）
	&model.AssetNode{},               // 資產×節點成員（多歸屬 M2M）
	&model.AssetAccount{},            // 資產帳號（憑證自內嵌欄位遷出）
	&model.OIDCProvider{},            // OIDC provider 設定（多實例）
	&model.UserExternalIdentity{},    // 外部身分（issuer+client_id+subject）
	&model.OIDCFlowState{},           // 登入流程狀態（一次性）
	&model.OIDCLoginTicket{},         // callback→SPA 交棒憑證（一次性）
	&model.AuditRetentionWatermark{}, // auditor-workbench: 保留期清除水位（永不清除，逐類別一列）
	// 證據包非同步匯出 job。
	// **由增量 migration 建表，不在 baseline 內**——parity 守衛的解析對象
	// 已擴為 schemaDDLStatements()（baseline＋增量），本表因此同受兩層守衛
	&model.AuditExportJob{},
	// 來源限定功能：帳號 × 來源位址的已見基準（判定依據，不受保留清除）。
	// 由增量 migration 建表，同 audit_export_jobs 走 schemaDDLStatements() 受兩層守衛
	&model.UserSourceIP{},
	// 兩層自動驗證的營運狀態（單列）。
	// **明示為營運狀態而非證據**：本表不在鏈的覆蓋範圍內，可由 DB 直寫改寫成
	// 「最近驗過且通過」；它承載的是「機制到底有沒有在跑」這個 watchdog 盲點，
	// 以及未結案失敗區間集合（結案的唯一合法依據）
	&model.AuditChainVerifyState{},
	// 壓縮前本 model **刻意排除**於 AutoMigrate 清單之外，
	// 因為 GORM 不產出 inline CHECK，先建出的表會使 migration 的
	// `CREATE TABLE IF NOT EXISTS` 靜默略過，`CHECK (singleton = 1)` 在生產缺席。
	// AutoMigrate 消失後該排除理由一併消失：表由 baseline 建立，CHECK 就在建表語句裡。
	// 原守衛（TestLDAPDirectoryNotInAutoMigrateList）的保護對象改由兩條承接——
	// baseline 的 CHECK 專屬斷言（第 2 層 parity）與「產品程式碼零 AutoMigrate」的 AST 守衛。
	&model.LDAPDirectory{},
	// evidence-offsite-storage：離機儲存的設定世代表與保管帳冊。
	// 兩者由增量 migration 20260825_evidence_offsite 同批建表，走
	// schemaDDLStatements() 受兩層 parity 守衛。
	// OffsiteProfile 的兩條具名 CHECK（singleton＝1、credential_mode ⇔ 密文非空）
	// 就在建表語句裡，另由 baselineCheckConstraints 逐條比對；
	// credentials_enc 另受 keyvault 的 *Enc 信封登記 AST 守衛管轄
	&model.OffsiteProfile{},
	&model.OffsiteObject{},
	// 輪替證據報告的排程表。由增量 migration 20260903_rotation_evidence_report
	// 建表，走 schemaDDLStatements() 受兩層 parity 守衛
	&model.RotationReportSchedule{},
	// 以帳號為主軸的批次改密。由增量 migration 20260905_account_batch_rotation
	// 建表，走 schemaDDLStatements() 受兩層 parity 守衛
	&model.ChangeSecretBatch{},
	// 帳號憑證庫的四張表。由增量 migration 20260906_credential_library 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛。
	// credential_secret_versions 的兩個密文欄另受 keyvault 的 *Enc 信封登記
	// AST 守衛管轄（漏登會使退役 DEK 誤判零引用而銷毀仍在用的金鑰材料）
	&model.Credential{},
	&model.CredentialSecretVersion{},
	&model.CredentialRotation{},
	&model.CredentialRotationMember{},
	// 政策組的四張表。由增量 migration 20260909_policy_groups 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛。
	// policy_clause_annotations 刻意不指向條文列（見 migration_policy_groups.go
	// 檔頭）：條文被升級標記移除之後，機構寫的備註仍須存在
	&model.PolicyGroup{},
	&model.PolicyClause{},
	&model.PolicyClauseControl{},
	&model.PolicyClauseAnnotation{},
	// 委託拓撲單列表。由增量 migration 20260913_kek_topology 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛。
	// **全部欄位明文且不得改為信封加密欄**——讀取時點在已封存狀態，
	// 受信封保護的欄位在那個時點解不出來（見 migration_kek_topology.go 檔頭）
	&model.KEKTopology{},
	// 政策變更歷史（每日簽核的開關與業務時區）。由增量 migration
	// 20261012_daily_review_signoff 建表，走 schemaDDLStatements() 受兩層 parity 守衛
	&model.SecurityPolicyHistory{},
	// 保留下限抬升紀錄。由增量 migration 20261026_security_policy_floor_raises 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛
	&model.SecurityPolicyFloorRaise{},
	// 憑證主機身分承接紀錄。由增量 migration 20261027_credential_host_identity 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛；無外鍵
	&model.CredentialHostIdentityConfirmation{},
	// 使用者版本說明關閉狀態。由增量 migration 20261028_user_release_guidance 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛
	&model.UserReleaseGuidance{},
	// 憑證修改的範圍外影響確認。由增量 migration 20261029_credential_ownership 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛；無外鍵
	&model.CredentialImpactConfirmation{},
	// 主機帳號盤點兩張表。由增量 migration 20261102_host_account_inventory 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛；無外鍵，兩條部分索引只在 DDL
	&model.HostAccountScan{},
	&model.HostAccountFinding{},
	// 堡壘機專用帳號的測試登入結果。由增量 migration 20261103_executor_login_checks 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛；無外鍵
	&model.ExecutorLoginCheck{},
	// 鍵盤紀錄中繼資料。由增量 migration 20261105_keystroke_records 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛；無外鍵
	&model.KeystrokeRecord{},
	// 個人 API token 兩張表。由增量 migration 20261113_api_tokens 建表，
	// 走 schemaDDLStatements() 受兩層 parity 守衛；外鍵只在 DDL
	&model.APIToken{},
	&model.APITokenRole{},
	// 通知投遞層：通知通道（baseline 建表、增量加欄）、所有類別共用的待投遞紀錄
	// （system_alert_outbox，系統安全告警增量建表）與通知內容（增量建表）。
	// 待投遞紀錄的兩類約束與型別、語系值域只在 DDL，另由 baselineCheckConstraints 逐條比對
	&model.NotificationChannel{},
	&model.NotificationDelivery{},
	&model.NotificationMessage{},
	// passkey 兩張表。由增量 migration 20261201_webauthn 建表，走 schemaDDLStatements()
	// 受兩層 parity 守衛；外鍵與挑戰值用途的值域約束只在 DDL
	&model.WebAuthnCredential{},
	&model.WebAuthnChallenge{},
	// 專用帳號主機動作三張表。由增量 migration 20261222_executor_host_jobs 建表，走
	// schemaDDLStatements() 受兩層 parity 守衛；外鍵、值域約束與未結束項目的部分唯一索引只在 DDL
	&model.ExecutorHostProvision{},
	&model.ExecutorHostJob{},
	&model.ExecutorHostJobItem{},
}

// SchemaParityModels 回傳 schemaParityModels 的副本。
//
// **不是生產路徑**：本函式沒有任何產品程式碼消費者，存在的理由是**跨套件的
// 單元測試**——它們在 sqlite `:memory:` 上以 GORM 建表（baseline 是 postgres 專屬
// DDL，sqlite 跑不動），需要同一份 model 清單才不會各自抄一份而漏表。
//
// 回傳副本而非 slice 本身：呼叫端若不慎改寫，受害的是全庫 parity 守衛的比對基準。
func SchemaParityModels() []interface{} {
	out := make([]interface{}, len(schemaParityModels))
	copy(out, schemaParityModels)
	return out
}

// Close 關閉資料庫連線。
//
// **先釋放單實例鎖、再關連線池**：釘選連線不在池的
// 管理下，池關閉不會替它解鎖；反序則 watchdog 可能在池已關閉時把取消誤計成失鎖。
func Close() error {
	releaseInstanceLock()
	if DB != nil {
		sqlDB, err := DB.DB()
		if err != nil {
			return err
		}
		return sqlDB.Close()
	}
	return nil
}

// developmentLogLevel 非 release 的資料庫日誌等級：逐條記 SQL（開發用）。
// 預設值是只記錯誤且不帶參數值；只有明確判定為非 release 時才放寬到這個等級。
func developmentLogLevel() logger.LogLevel { return logger.Info }
