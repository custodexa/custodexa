package model

import "time"

// 專用帳號的主機動作：平台以資產上既有的登入帳號連到 Linux 主機，建立、重新佈署或移除
// 堡壘機專用帳號，或只做測試登入與盤點。一律以工作執行：一個工作含一種動作與 1 到 500 個
// 資產，每個資產一個項目，由背景工作者逐項執行。

// ExecutorHostProvision 一個專用帳號掛載在主機上的佈署紀錄，每個掛載至多一列。
//
// Marker 是掛載建立時產生的 16 位元組隨機值（32 個小寫十六進位字元），平台建立帳號時寫進
// 主機帳號的註解欄；不是秘密，只用來辨認「主機上這個帳號是不是這個掛載建立的」。
// Origin 建立時照操作者的指定，主機一回報就改以主機的為準，不論那次動作的結果。
// HostUID 與 HostHome 是主機回報的值，保存前已驗過形狀；尚未確認的紀錄在主機回報過之後也會有值
// （例如移除刪掉帳號之後才失敗，下一次要有紀錄可比）。佈署完成時必有值；之後的重新佈署要由平台重建
// 帳號而途中停下時會清空，因為原來的值屬於先前那個帳號。
// SourceRestriction 是最近一次確認寫進公鑰行的來源位址清單（逗號分隔的正規化位址或網段），
// 空字串表示沒有限定；State 為 deployed 且 SourceUncertain 為否時才可信。SourceUncertain 為是時，
// 上一次要寫的清單與這裡記的不同，而腳本送出後沒有得到確定的結果，主機上是舊的還是新的不知道。
// DeployedPublicKey 是最近一次寫到主機上的公鑰（型別與本體，不含註解），
// 重新佈署與移除時據此辨認主機上哪一行是平台寫的。
//
// 外鍵指向 asset_accounts 並設連帶刪除；資產帳號的清除是軟刪除（只填 deleted_at），
// 不會觸發連帶刪除，清除路徑要自行刪除本列。
type ExecutorHostProvision struct {
	AssetAccountID    uint       `gorm:"primaryKey;autoIncrement:false" json:"asset_account_id"`
	Origin            string     `gorm:"size:16;not null" json:"origin"`
	Marker            string     `gorm:"size:32;not null" json:"-"`
	State             string     `gorm:"size:16;not null" json:"state"`
	HostUID           *int64     `json:"-"`
	HostHome          *string    `gorm:"size:255" json:"-"`
	SourceRestriction string     `gorm:"type:text;not null;default:''" json:"-"`
	SourceUncertain   bool       `gorm:"not null;default:false" json:"-"`
	DeployedPublicKey string     `gorm:"type:text;not null;default:''" json:"-"`
	SourceAccountID   *uint      `json:"source_account_id"`
	DeployedAt        *time.Time `json:"deployed_at"`
}

// TableName 指定表名
func (ExecutorHostProvision) TableName() string { return "executor_host_provisions" }

// 佈署紀錄的來源：主機上的帳號由平台建立，或接管既有帳號。
const (
	ExecutorHostOriginCreated = "created"
	ExecutorHostOriginAdopted = "adopted"
)

// 佈署紀錄的狀態：pending＝已在平台登錄意圖、主機尚未確認完成；deployed＝主機已完成。
const (
	ExecutorHostStatePending  = "pending"
	ExecutorHostStateDeployed = "deployed"
)

// ExecutorHostMarkerHexLen 標記的十六進位字元數（16 位元組）。
const ExecutorHostMarkerHexLen = 32

// ExecutorHostJob 一次送出的主機動作工作。
//
// 選項在送出時決定並保存，執行期間不再改變。SourceMode 是來源限定的選擇（ExecutorHostSource*，
// 不寫公鑰行的 remove 與 verify 為空字串），SourceUnknownMode 是選了維持時、不知道目前設定的主機
// 怎麼處理（ExecutorHostSourceUnknownModes，不適用時為空字串）。SourceRestriction 是選了套用時、
// 送出當下安全政策的來源位址清單快照。每一台實際要寫的清單在項目上，主機步驟只讀項目，不看這三欄。
// AuthorizationID 指向送出時建立的背景授權脈絡（credential_job_authorizations，來源種類
// JobAuthSourceExecutorHost）；執行時仍以發起者當下的能力重驗。
// Status 由項目彙總：還有排隊中或執行中的項目時為 running；取消後沒有執行中的項目時為
// cancelled；其餘為 completed。CancelledAt 記取消的時刻（取消時仍有執行中項目者，狀態待其
// 結束才轉為 cancelled）。RetryOfJobID 是以重試開出的新工作所沿用的原工作。
type ExecutorHostJob struct {
	ID     uint   `gorm:"primarykey" json:"id"`
	Action string `gorm:"size:16;not null" json:"action"`
	// KeySource 鑰匙取得方式（ExecutorHostKeySource*）；只對 provision 有意義，其餘動作為空字串
	KeySource string `gorm:"size:16;not null;default:''" json:"key_source"`
	// SharedCredentialID 共用鑰匙的憑證：選用既有共用鑰時為所選者，產生一把共用時為送出時新建者
	SharedCredentialID *uint `json:"shared_credential_id"`
	// AccountName 專用帳號名（每台各自產生與產生一把共用時由送出決定；選用既有共用鑰時為空，取自憑證）
	AccountName       string `gorm:"size:32;not null;default:''" json:"account_name"`
	Adopt             bool   `gorm:"not null;default:false" json:"adopt"`
	SourceMode        string `gorm:"size:16;not null;default:''" json:"source_mode"`
	SourceUnknownMode string `gorm:"size:16;not null;default:''" json:"source_unknown_mode"`
	SourceRestriction string `gorm:"type:text;not null;default:''" json:"-"`
	// RunLoginCheck 僅 attach 有值，為 true 時接著測試登入並發起盤點。
	RunLoginCheck *bool `json:"run_login_check"`
	// RunInventory 完成後是否盤點；用指標是因為 GORM 遇到帶預設值的零值會改寫成預設值，false 會存成 true
	RunInventory *bool `gorm:"not null;default:true" json:"run_inventory"`
	// ConfirmedTotal 選用共用鑰匙時送出確認的總台數（這批完成後該憑證作為專用帳號的掛載總台數）
	ConfirmedTotal  *int   `json:"confirmed_total"`
	ItemCount       int    `gorm:"not null" json:"item_count"`
	InitiatedBy     uint   `gorm:"not null;index:idx_executor_host_jobs_initiated_by" json:"initiated_by"`
	InitiatedByName string `gorm:"size:100;not null;default:''" json:"initiated_by_name"`
	// APITokenID／APITokenName 送出這個工作的 API token 與當時的名稱；由登入工作階段送出者為空。
	// 重試記的是送出重試的那一次，不沿用原工作的
	APITokenID   *uint   `gorm:"column:api_token_id" json:"-"`
	APITokenName *string `gorm:"column:api_token_name;size:100" json:"-"`
	// FirstConnectionTotal 送出時算作第一次連線的項目數；升級前的工作為空，與 0 台分開
	FirstConnectionTotal *int `json:"-"`
	// FirstTrustAlerted／LateFirstTrustAlerted 首次信任告警是否已由某個項目認領：前者涵蓋送出時就算作
	// 第一次連線的項目，後者涵蓋送出後才成為第一次連線的。空值視為還沒有認領
	FirstTrustAlerted     *bool      `json:"-"`
	LateFirstTrustAlerted *bool      `json:"-"`
	AuthorizationID       *uint      `json:"-"`
	Status                string     `gorm:"size:16;not null" json:"status"`
	RetryOfJobID          *uint      `json:"retry_of_job_id"`
	CancelledBy           *uint      `json:"cancelled_by"`
	CancelledAt           *time.Time `json:"cancelled_at"`
	CreatedAt             time.Time  `json:"created_at"`
	EndedAt               *time.Time `json:"ended_at"`
}

// TableName 指定表名
func (ExecutorHostJob) TableName() string { return "executor_host_jobs" }

// WantsInventory 這個工作要不要盤點（沒有指定時為要）。
func (j ExecutorHostJob) WantsInventory() bool { return j.RunInventory == nil || *j.RunInventory }

// ExecutorHostJobItem 工作中的一個資產。
//
// 同一資產同一時間至多一個未結束（queued、running）的項目，由部分唯一索引強制。
// SourceAccountID 是送出時決定的登入帳號（只做測試登入與盤點時為空）。SourceAccountOrigin 記它
// 取自資產的預設登入帳號或由操作者指定（ExecutorHostAccountOrigin*），每一筆都要明確填入，資料庫不給預設值、
// 空字串會被約束擋下；沒有登入帳號的項目填操作者指定。ExecutorAccountID 是
// 本項目在平台登錄或操作的專用帳號掛載：送出時已有專用帳號的就記那一個，建立動作新登錄的在登錄時記下；撤回登錄時只
// 撤回這一個。重試沿用原項目記下的（移除會重新確認，記現在的）。
// ProvisionOrigin 是送出移除時佈署紀錄的來源（ExecutorHostOrigin*），也就是操作者確認過的那一種；其他動作，以及主機上
// 已移除、只剩清除平台設定的項目為空字串。
// ProvisionRef 是要處理的對象的摘要：移除為佈署紀錄（資產、專用帳號名與標記的雜湊），主機上已移除、只剩清除平台設定的
// 也有；其他動作為專用帳號（資產、掛載與帳號名的雜湊），送出時已有的在送出時記下，建立動作新登錄的與 ExecutorAccountID
// 同時記下，撤回登錄時清空。執行前與當下的比對，ExecutorAccountID、來源或摘要任一個不同就不撥號、不清除。
// SourceRestriction 是這一台要寫進公鑰行的來源位址清單，送出時依工作的選擇算好；空字串表示不限定。
// StepResults 是各步驟結果的 JSON 陣列（ExecutorHostStepResult），重試時據此判斷哪些步驟已完成。
// Diagnostic 是主機端腳本回報的錯誤訊息，合計至多 4,000 字元，超過的截斷並在結尾標示；內容是主機上工具的原文，可能含
// 公鑰與家目錄路徑。只給對該資產有專用帳號管理權限者，
// 不進稽核與伺服端日誌，結束 30 天後清空。CorrelationID 配對主機動作的開始與結束稽核。
// DebugInfo 是登入主機之後、取得 root 之前就失敗時的偵錯資訊（ExecutorHostDebugInfo 的 JSON），其他情形為空字串；
// 讀取權限、保存期限與不進稽核、日誌的界線與 Diagnostic 相同，另外也不給 API token。
// ClaimedAt 是工作者認領的時刻，每項期限自此起算（不含排隊時間）。
// FirstConnection 是送出時算不算第一次連線（與預檢同一個算法），升級前的項目與不連主機的工作為空。
// DialStartedAt 是第一次撥號之前記下的時刻，為空即從未開始連線；寫入後不變。HostKeyDecision 是最近一次的
// 主機金鑰判定（ExecutorHostKeyDecision*），已有首次信任紀錄時不再寫。FirstTrust* 是這個項目讓平台第一次信任
// 主機金鑰時的紀錄（連線位址、演算法、指紋、時間，以及當時設定位址的 token），只留第一次；之後改位址或重置金鑰
// 不影響這裡的值。
type ExecutorHostJobItem struct {
	ID                  uint       `gorm:"primarykey;index:idx_executor_host_job_items_status,priority:2" json:"id"`
	JobID               uint       `gorm:"not null;index:idx_executor_host_job_items_job_status,priority:1" json:"job_id"`
	AssetID             uint       `gorm:"not null" json:"asset_id"`
	SourceAccountID     *uint      `json:"source_account_id"`
	SourceAccountOrigin string     `gorm:"size:16;not null" json:"source_account_origin"`
	ExecutorAccountID   *uint      `json:"executor_account_id"`
	ProvisionOrigin     string     `gorm:"size:16;not null;default:''" json:"-"`
	ProvisionRef        string     `gorm:"size:64;not null;default:''" json:"-"`
	SourceRestriction   string     `gorm:"type:text;not null;default:''" json:"-"`
	Status              string     `gorm:"size:16;not null;index:idx_executor_host_job_items_job_status,priority:2;index:idx_executor_host_job_items_status,priority:1" json:"status"`
	CurrentStep         string     `gorm:"size:16;not null;default:''" json:"current_step"`
	FailedStep          string     `gorm:"size:16;not null;default:''" json:"failed_step"`
	ReasonCode          string     `gorm:"size:64;not null;default:''" json:"reason_code"`
	Diagnostic          string     `gorm:"type:text;not null;default:''" json:"-"`
	StepResults         string     `gorm:"type:text;not null;default:'[]'" json:"-"`
	DebugInfo           string     `gorm:"type:text;not null;default:''" json:"-"`
	InventoryScanID     *uint      `json:"inventory_scan_id"`
	RetryOfItemID       *uint      `json:"retry_of_item_id"`
	CorrelationID       string     `gorm:"size:64;not null;default:''" json:"-"`
	ClaimedAt           *time.Time `json:"-"`

	FirstConnection            *bool      `json:"-"`
	DialStartedAt              *time.Time `json:"-"`
	HostKeyDecision            *string    `gorm:"size:16" json:"-"`
	FirstTrustHost             *string    `gorm:"size:255" json:"-"`
	FirstTrustPort             *int       `json:"-"`
	FirstTrustAlgorithm        *string    `gorm:"size:64" json:"-"`
	FirstTrustFingerprint      *string    `gorm:"size:128" json:"-"`
	FirstTrustAt               *time.Time `json:"-"`
	FirstTrustAddressTokenID   *uint      `json:"-"`
	FirstTrustAddressTokenName *string    `gorm:"size:100" json:"-"`

	StartedAt *time.Time `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// TableName 指定表名
func (ExecutorHostJobItem) TableName() string { return "executor_host_job_items" }

// ExecutorHostStepResult 一個步驟的結果，存於 ExecutorHostJobItem.StepResults（JSON 陣列，依執行先後）。
//
// Result 為 ExecutorHostStepResult* 之一；Reason 為失敗時的原因碼。Flags 是主機回報的提示旗標
// （例如名稱服務含本機檔以外的來源），只放固定的值，不放主機輸出原文。
// Secret 是這一步登入主機時送的是金鑰或密碼（ExecutorHostSecret*），沒有登入就沒有值。連續驗證失敗的
// 判定計入登入帳號與提權密碼被拒，測試登入被拒則只在送的是密碼時計入。
// HasDiagnostic 表示項目在這一步寫過主機回報的訊息：訊息滿期清空之後，據此與「當時就沒有訊息」分開。
// LoginCheck 只在 login_check 步驟、測試登入有結果時有值。
// Cause、HasDebugInfo 與 Settled 只在 connect 步驟失敗時有值：比原因碼更細的說明依據（ExecutorHostCause*，判斷不出來
// 為空，不隨偵錯資訊清除）、曾有偵錯資訊的記號，以及偵錯查詢期間的退回依據（見 ExecutorHostSettled）。
type ExecutorHostStepResult struct {
	Step   string   `json:"step"`
	Result string   `json:"result"`
	Reason string   `json:"reason,omitempty"`
	Flags  []string `json:"flags,omitempty"`
	Secret string   `json:"secret,omitempty"`
	// Origin 只在主機步驟有值：主機這一次回報的帳號來源（ExecutorHostOrigin*），沒有回報時為空
	Origin string `json:"origin,omitempty"`
	// HasDiagnostic 見上
	HasDiagnostic bool                    `json:"diagnostic,omitempty"`
	LoginCheck    *ExecutorHostLoginCheck `json:"login_check,omitempty"`
	At            time.Time               `json:"at"`
	Cause         string                  `json:"cause,omitempty"`
	HasDebugInfo  bool                    `json:"has_debug_info,omitempty"`
	Settled       *ExecutorHostSettled    `json:"settled,omitempty"`
}

// ExecutorHostLoginCheck 項目自己保存的那一次測試登入：既有的結果表每個掛載只有一列、每次覆寫，
// 之後有人手動再測，項目上的紀錄不變。Code 為空即通過，否則為 ExecCheck* 結果碼。
// CorrelationID 是該次測試登入開始與結束兩筆稽核上的關聯識別。
type ExecutorHostLoginCheck struct {
	Code          string    `json:"code"`
	Method        string    `json:"method"`
	InventoryRead string    `json:"inventory_read"`
	CheckedAt     time.Time `json:"checked_at"`
	CorrelationID string    `json:"correlation_id"`
}

// 項目上保存的主機金鑰判定：相符、沿用同位址既有紀錄、不符。首次信任另記在 FirstTrust* 欄位。
const (
	ExecutorHostKeyDecisionMatched  = "matched"
	ExecutorHostKeyDecisionAdopted  = "adopted"
	ExecutorHostKeyDecisionMismatch = "mismatch"
)

// 登入主機時送的是金鑰或密碼。同一筆憑證兩者都有時記為密碼：金鑰被拒後會接著送密碼。
const (
	ExecutorHostSecretKey      = "key"
	ExecutorHostSecretPassword = "password"
)

// 工作的動作。
const (
	ExecutorHostActionProvision = "provision"
	ExecutorHostActionRedeploy  = "redeploy"
	ExecutorHostActionRemove    = "remove"
	ExecutorHostActionVerify    = "verify"
	ExecutorHostActionAttach    = "attach"
)

// 鑰匙取得方式：每台各自產生、產生一把供這批共用、選用憑證庫既有的共用鑰。
const (
	ExecutorHostKeySourceGenerate       = "generate"
	ExecutorHostKeySourceGenerateShared = "generate_shared"
	ExecutorHostKeySourceShared         = "shared"
)

// 來源限定的選擇：維持各台目前的設定（只用於重新佈署）、套用安全政策現在的清單、不限定。
// 選了維持而不知道某一台目前的設定時，處理方式為先不做、套用現在的清單、不限定三者之一。
const (
	ExecutorHostSourceKeep  = "keep"
	ExecutorHostSourceApply = "apply"
	ExecutorHostSourceNone  = "none"
	ExecutorHostSourceSkip  = "skip"
)

// ExecutorHostSourceUnknownModes 不知道目前設定時可選的處理方式，第一個為預設。
func ExecutorHostSourceUnknownModes() []string {
	return []string{ExecutorHostSourceSkip, ExecutorHostSourceApply, ExecutorHostSourceNone}
}

// 工作狀態（由項目彙總）。
const (
	ExecutorHostJobRunning   = "running"
	ExecutorHostJobCompleted = "completed"
	ExecutorHostJobCancelled = "cancelled"
)

// 項目狀態。queued、running 為未結束。
const (
	ExecutorHostItemQueued      = "queued"
	ExecutorHostItemRunning     = "running"
	ExecutorHostItemSucceeded   = "succeeded"
	ExecutorHostItemFailed      = "failed"
	ExecutorHostItemSkipped     = "skipped"
	ExecutorHostItemCancelled   = "cancelled"
	ExecutorHostItemInterrupted = "interrupted"
)

// 項目的登入帳號從哪裡來：送出當下資產的預設登入帳號，或操作者指定。
const (
	ExecutorHostAccountOriginDefault   = "default"
	ExecutorHostAccountOriginSpecified = "specified"
)

// 項目步驟。建立：register、connect、host、record、login_check、inventory；
// 重新佈署：connect、host、record、login_check；在主機上移除：connect、host、clear；
// 只做測試登入與盤點：login_check、inventory。
// connect 含登入與取得 root，沒有取得 root 就停在這一步；取得之後才進入 host。較早的紀錄把取不到 root 記在 host。
const (
	ExecutorHostStepRegister   = "register"
	ExecutorHostStepConnect    = "connect"
	ExecutorHostStepHost       = "host"
	ExecutorHostStepRecord     = "record"
	ExecutorHostStepLoginCheck = "login_check"
	ExecutorHostStepInventory  = "inventory"
	ExecutorHostStepClear      = "clear"
)

// 步驟結果。reverted 只用於建立動作的 register：主機步驟在確定沒有寫入時失敗，
// 這次登錄的專用帳號與佈署紀錄已撤回，重試時從登錄重新開始。
const (
	ExecutorHostStepResultOK       = "ok"
	ExecutorHostStepResultFailed   = "failed"
	ExecutorHostStepResultReverted = "reverted"
)

// 主機回報的提示旗標。
const (
	// ExecutorHostFlagExternalNameService 查不到帳號，而主機的名稱服務含本機檔以外的來源：
	// 目錄服務暫時連不上時「查不到」不等於「沒有這個帳號」
	ExecutorHostFlagExternalNameService = "external_name_service"
	// ExecutorHostFlagRuleFileKept 移除時規則檔不是平台為這個帳號寫的內容，沒有動它
	ExecutorHostFlagRuleFileKept = "rule_file_kept"
	// ExecutorHostFlagRuleRestoreFailed 寫入段失敗後，規則檔沒有成功回到動手前的內容
	ExecutorHostFlagRuleRestoreFailed = "rule_restore_failed"
	// ExecutorHostFlagSudoersFileMode 規則目錄有權限不是 0440 的檔案，檔名在診斷文字
	ExecutorHostFlagSudoersFileMode = "sudoers_file_mode"
	// ExecutorHostFlagShadowEntryLeft 帳號已不在，而密碼檔還有同名的列
	ExecutorHostFlagShadowEntryLeft = "shadow_entry_left"
	// ExecutorHostFlagScriptHeadLost 登入帳號的啟動檔可能讀走了腳本的開頭；主機上的結果未知
	ExecutorHostFlagScriptHeadLost = "script_head_lost"
)

// 預檢與送出時判為略過的原因碼（項目狀態為 skipped）。
const (
	ExecutorHostSkipPlatformUnsupported = "EXECUTOR_HOST_SKIP_PLATFORM_UNSUPPORTED"
	ExecutorHostSkipExecutorExists      = "EXECUTOR_HOST_SKIP_EXECUTOR_EXISTS"
	ExecutorHostSkipNoExecutor          = "EXECUTOR_HOST_SKIP_NO_EXECUTOR"
	ExecutorHostSkipNotKeyExecutor      = "EXECUTOR_HOST_SKIP_NOT_KEY_EXECUTOR"
	ExecutorHostSkipPublicKeyMissing    = "EXECUTOR_HOST_SKIP_PUBLIC_KEY_MISSING"
	ExecutorHostSkipNoProvisionRecord   = "EXECUTOR_HOST_SKIP_NO_PROVISION_RECORD"
	ExecutorHostSkipNoLoginAccount      = "EXECUTOR_HOST_SKIP_NO_LOGIN_ACCOUNT"
	ExecutorHostSkipCredentialRotating  = "EXECUTOR_HOST_SKIP_CREDENTIAL_ROTATING"
	ExecutorHostSkipItemActive          = "EXECUTOR_HOST_SKIP_ITEM_ACTIVE"
	ExecutorHostSkipSourceUnknown       = "EXECUTOR_HOST_SKIP_SOURCE_UNKNOWN"
	// ExecutorHostSkipLoginIsExecutor 登入帳號就是這台的專用帳號
	ExecutorHostSkipLoginIsExecutor = "EXECUTOR_HOST_SKIP_LOGIN_IS_EXECUTOR"
	// ExecutorHostSkipAccountNameTaken 平台上這台已有同名的登入帳號，專用帳號登錄不進去
	ExecutorHostSkipAccountNameTaken = "EXECUTOR_HOST_SKIP_ACCOUNT_NAME_TAKEN"
)

// ExecutorHostSkipReasons 全部略過原因碼（依上方宣告順序）。
func ExecutorHostSkipReasons() []string {
	return []string{
		ExecutorHostSkipPlatformUnsupported, ExecutorHostSkipExecutorExists, ExecutorHostSkipNoExecutor,
		ExecutorHostSkipNotKeyExecutor, ExecutorHostSkipPublicKeyMissing, ExecutorHostSkipNoProvisionRecord,
		ExecutorHostSkipNoLoginAccount, ExecutorHostSkipCredentialRotating, ExecutorHostSkipItemActive,
		ExecutorHostSkipSourceUnknown, ExecutorHostSkipLoginIsExecutor, ExecutorHostSkipAccountNameTaken,
	}
}

// 項目失敗、取消與中斷的原因碼。
const (
	// 連線與登入
	ExecutorHostConnectionFailed       = "EXECUTOR_HOST_CONNECTION_FAILED"
	ExecutorHostLoginFailed            = "EXECUTOR_HOST_LOGIN_FAILED"
	ExecutorHostHostKeyMismatch        = "EXECUTOR_HOST_HOST_KEY_MISMATCH"
	ExecutorHostHostKeyCheckFailed     = "EXECUTOR_HOST_HOST_KEY_CHECK_FAILED"
	ExecutorHostLoginSecretUnavailable = "EXECUTOR_HOST_LOGIN_SECRET_UNAVAILABLE"
	ExecutorHostScriptTimeout          = "EXECUTOR_HOST_SCRIPT_TIMEOUT"
	ExecutorHostScriptStopped          = "EXECUTOR_HOST_SCRIPT_STOPPED"
	ExecutorHostLoginSecretInvalid     = "EXECUTOR_HOST_LOGIN_SECRET_INVALID"
	ExecutorHostTimeout                = "EXECUTOR_HOST_TIMEOUT"
	// 提權
	ExecutorHostEscalationDenied           = "EXECUTOR_HOST_ESCALATION_DENIED"
	ExecutorHostEscalationNeedsPassword    = "EXECUTOR_HOST_ESCALATION_NEEDS_PASSWORD"
	ExecutorHostEscalationPasswordRejected = "EXECUTOR_HOST_ESCALATION_PASSWORD_REJECTED"
	ExecutorHostRootNotReady               = "EXECUTOR_HOST_ROOT_NOT_READY"
	ExecutorHostEscalationUnavailable      = "EXECUTOR_HOST_ESCALATION_UNAVAILABLE"
	ExecutorHostSudoMissing                = "EXECUTOR_HOST_SUDO_MISSING"
	ExecutorHostSudoRequiresTTY            = "EXECUTOR_HOST_SUDO_REQUIRES_TTY"
	// 主機端檢查段
	ExecutorHostNotRoot            = "EXECUTOR_HOST_NOT_ROOT"
	ExecutorHostToolMissing        = "EXECUTOR_HOST_TOOL_MISSING"
	ExecutorHostSudoersDirNotUsed  = "EXECUTOR_HOST_SUDOERS_DIR_NOT_INCLUDED"
	ExecutorHostSudoersInvalid     = "EXECUTOR_HOST_SUDOERS_INVALID"
	ExecutorHostToolPathUnsafe     = "EXECUTOR_HOST_TOOL_PATH_UNSAFE"
	ExecutorHostAccountExists      = "EXECUTOR_HOST_ACCOUNT_EXISTS"
	ExecutorHostAdoptedUIDMismatch = "EXECUTOR_HOST_ADOPTED_UID_MISMATCH"
	ExecutorHostHomePathOccupied   = "EXECUTOR_HOST_HOME_PATH_OCCUPIED"
	ExecutorHostAccountFilesUnsafe = "EXECUTOR_HOST_ACCOUNT_FILES_UNSAFE"
	ExecutorHostRuleFileConflict   = "EXECUTOR_HOST_RULE_FILE_CONFLICT"
	ExecutorHostBusy               = "EXECUTOR_HOST_BUSY"
	ExecutorHostSourceNotInList    = "EXECUTOR_HOST_SOURCE_NOT_IN_LIST"
	ExecutorHostSourceUnknown      = "EXECUTOR_HOST_SOURCE_UNKNOWN"

	ExecutorHostHomeParentNotWritable = "EXECUTOR_HOST_HOME_PARENT_NOT_WRITABLE"
	ExecutorHostGroupExists           = "EXECUTOR_HOST_GROUP_EXISTS"
	ExecutorHostAccountToolLeftover   = "EXECUTOR_HOST_ACCOUNT_TOOL_LEFTOVER"
	// 主機端寫入段
	ExecutorHostCreateAccountFailed = "EXECUTOR_HOST_CREATE_ACCOUNT_FAILED"
	ExecutorHostRuleSyntaxFailed    = "EXECUTOR_HOST_RULE_SYNTAX_FAILED"
	ExecutorHostRuleWriteFailed     = "EXECUTOR_HOST_RULE_WRITE_FAILED"
	ExecutorHostKeyWriteFailed      = "EXECUTOR_HOST_KEY_WRITE_FAILED"
	// 在主機上移除前的核對與刪除
	ExecutorHostRemoveMarkerMismatch = "EXECUTOR_HOST_REMOVE_MARKER_MISMATCH"
	ExecutorHostRemoveUIDMismatch    = "EXECUTOR_HOST_REMOVE_UID_MISMATCH"
	ExecutorHostRemoveHomeMismatch   = "EXECUTOR_HOST_REMOVE_HOME_MISMATCH"
	ExecutorHostRemoveHomeUnsafe     = "EXECUTOR_HOST_REMOVE_HOME_UNSAFE"
	ExecutorHostRemoveShared         = "EXECUTOR_HOST_REMOVE_SHARED"
	ExecutorHostRemoveMountPoint     = "EXECUTOR_HOST_REMOVE_MOUNT_POINT"
	ExecutorHostRemoveProcesses      = "EXECUTOR_HOST_REMOVE_PROCESSES_RUNNING"
	ExecutorHostRemoveAccountFailed  = "EXECUTOR_HOST_REMOVE_ACCOUNT_FAILED"
	ExecutorHostRemoveResidue        = "EXECUTOR_HOST_REMOVE_RESIDUE"
	ExecutorHostRemoveEntriesShared  = "EXECUTOR_HOST_REMOVE_ENTRIES_SHARED"
	// 參數與主機輸出
	ExecutorHostParamInvalid     = "EXECUTOR_HOST_PARAM_INVALID"
	ExecutorHostOutputMalformed  = "EXECUTOR_HOST_OUTPUT_MALFORMED"
	ExecutorHostOutputLimit      = "EXECUTOR_HOST_OUTPUT_LIMIT"
	ExecutorHostHostValueInvalid = "EXECUTOR_HOST_HOST_VALUE_INVALID"
	// 平台側步驟
	ExecutorHostRegisterFailed       = "EXECUTOR_HOST_REGISTER_FAILED"
	ExecutorHostLoginCheckFailed     = "EXECUTOR_HOST_LOGIN_CHECK_FAILED"
	ExecutorHostInventoryNotAccepted = "EXECUTOR_HOST_INVENTORY_NOT_ACCEPTED"
	ExecutorHostClearFailed          = "EXECUTOR_HOST_CLEAR_FAILED"
	// 執行時的重新判定
	ExecutorHostAuthorizationRevoked  = "EXECUTOR_HOST_AUTHORIZATION_REVOKED"
	ExecutorHostDefaultAccountChanged = "EXECUTOR_HOST_DEFAULT_ACCOUNT_CHANGED"
	ExecutorHostLoginAccountRotating  = "EXECUTOR_HOST_LOGIN_ACCOUNT_ROTATING"
	ExecutorHostAccountBusy           = "EXECUTOR_HOST_ACCOUNT_BUSY"
	// ExecutorHostProvisionOriginChanged 連線之前發現對象與送出時不同：專用帳號換了一個或改了名；移除另外包括佈署紀錄
	// 換了一份或來源變了
	ExecutorHostProvisionOriginChanged = "EXECUTOR_HOST_PROVISION_ORIGIN_CHANGED"
	// 送出工作或發起盤點的 API token 已不能再使用：還沒開始的全部停下
	ExecutorHostTokenRevoked       = "EXECUTOR_HOST_TOKEN_REVOKED"
	ExecutorHostTokenExpired       = "EXECUTOR_HOST_TOKEN_EXPIRED"
	ExecutorHostTokenOwnerDisabled = "EXECUTOR_HOST_TOKEN_OWNER_DISABLED"
	ExecutorHostTokenRestored      = "EXECUTOR_HOST_TOKEN_RESTORED"
	// ExecutorHostTokenScopeLost 這把 token 的有效權限不再涵蓋這一台，只影響這一台
	ExecutorHostTokenScopeLost = "EXECUTOR_HOST_TOKEN_SCOPE_LOST"
	// 工作層級的停止
	ExecutorHostConsecutiveAuthFailures = "EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES"
	ExecutorHostCancelledByUser         = "EXECUTOR_HOST_CANCELLED_BY_USER"
	ExecutorHostInterrupted             = "EXECUTOR_HOST_INTERRUPTED"
	ExecutorHostUnexpected              = "EXECUTOR_HOST_UNEXPECTED"
)

// ExecutorHostTokenStopReasons API token 已不能再使用的原因碼：整個工作停下，與只影響一台的 ExecutorHostTokenScopeLost 不同。
func ExecutorHostTokenStopReasons() []string {
	return []string{ExecutorHostTokenRevoked, ExecutorHostTokenExpired, ExecutorHostTokenOwnerDisabled, ExecutorHostTokenRestored}
}

// ExecutorHostFailureReasons 全部失敗、取消與中斷的原因碼（依上方宣告順序）。
func ExecutorHostFailureReasons() []string {
	return []string{
		ExecutorHostConnectionFailed, ExecutorHostLoginFailed, ExecutorHostHostKeyMismatch,
		ExecutorHostHostKeyCheckFailed, ExecutorHostLoginSecretInvalid, ExecutorHostTimeout,
		ExecutorHostLoginSecretUnavailable, ExecutorHostScriptTimeout, ExecutorHostScriptStopped,
		ExecutorHostEscalationDenied, ExecutorHostEscalationNeedsPassword, ExecutorHostEscalationPasswordRejected,
		ExecutorHostSudoMissing, ExecutorHostSudoRequiresTTY, ExecutorHostEscalationUnavailable, ExecutorHostRootNotReady,
		ExecutorHostNotRoot, ExecutorHostToolMissing, ExecutorHostSudoersDirNotUsed, ExecutorHostSudoersInvalid,
		ExecutorHostToolPathUnsafe, ExecutorHostAccountExists, ExecutorHostAdoptedUIDMismatch, ExecutorHostHomePathOccupied,
		ExecutorHostAccountFilesUnsafe, ExecutorHostRuleFileConflict, ExecutorHostBusy, ExecutorHostSourceNotInList,
		ExecutorHostSourceUnknown, ExecutorHostHomeParentNotWritable, ExecutorHostGroupExists, ExecutorHostAccountToolLeftover,
		ExecutorHostCreateAccountFailed, ExecutorHostRuleSyntaxFailed, ExecutorHostRuleWriteFailed,
		ExecutorHostKeyWriteFailed,
		ExecutorHostRemoveMarkerMismatch, ExecutorHostRemoveUIDMismatch, ExecutorHostRemoveHomeMismatch,
		ExecutorHostRemoveHomeUnsafe, ExecutorHostRemoveShared, ExecutorHostRemoveMountPoint,
		ExecutorHostRemoveProcesses, ExecutorHostRemoveAccountFailed, ExecutorHostRemoveResidue, ExecutorHostRemoveEntriesShared,
		ExecutorHostParamInvalid, ExecutorHostOutputMalformed, ExecutorHostOutputLimit, ExecutorHostHostValueInvalid,
		ExecutorHostRegisterFailed, ExecutorHostLoginCheckFailed, ExecutorHostInventoryNotAccepted,
		ExecutorHostClearFailed,
		ExecutorHostAuthorizationRevoked, ExecutorHostDefaultAccountChanged, ExecutorHostLoginAccountRotating,
		ExecutorHostAccountBusy, ExecutorHostProvisionOriginChanged,
		ExecutorHostTokenRevoked, ExecutorHostTokenExpired, ExecutorHostTokenOwnerDisabled, ExecutorHostTokenRestored,
		ExecutorHostTokenScopeLost,
		ExecutorHostConsecutiveAuthFailures, ExecutorHostCancelledByUser, ExecutorHostInterrupted,
		ExecutorHostUnexpected,
	}
}
