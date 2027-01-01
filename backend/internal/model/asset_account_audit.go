package model

import (
	"context"
)

// 資產帳號操作審計。
//
// 為何不掛 GORM hook（Asset 的做法）：帳號變更的可稽核事實是「哪個欄位被動過」，
// 而 hook 拿不到 diff（AfterUpdate 只看得到新值）——Asset 的 hook 正因此只能記
// 空 Details，真正的 diff 由 service 顯式呼叫 RecordAssetChange 補。帳號直接走
// 顯式呼叫，省掉「空事件 ＋ 補記事件」兩筆的既有毛病。
//
// 安全紅線：Details **只記欄位名稱**，永不含 PasswordEnc/PrivateKeyEnc 的密文或
// 任何明文憑證——審計庫的讀取面遠比憑證欄寬（auditor 角色、匯出、syslog 轉發），
// 把密文寫進去等於把憑證複製到一個防護較弱的位置。

// 帳號操作類型（審計 Details 的 operation 欄）
const (
	AccountOpCreate     = "create"
	AccountOpUpdate     = "update"
	AccountOpDelete     = "delete"
	AccountOpSetDefault = "set_default"
	// AccountOpSetSecret 操作者直接宣告新秘密（憑證庫的 SetSecret 與資產、帳號表單內嵌的同義宣告）。
	// 審計列的動作仍是 update，operation 取此值使「宣告秘密」與一般中繼資料修改可被分辨
	AccountOpSetSecret = "set_secret"
	// AccountOpDiscardCandidate admin 顯式清除未驗證的候選憑證
	// 候選是那把可能已在遠端生效的秘密的
	// 唯一副本，清除後只能以帶外途徑救回該帳號，故必須留痕
	AccountOpDiscardCandidate = "discard_candidate"
	// 堡壘機專用帳號（執行身分）的生命週期：設定、更換、清除、公鑰匯出
	AccountOpExecutorSet             = "executor_set"
	AccountOpExecutorReplace         = "executor_replace"
	AccountOpExecutorClear           = "executor_clear"
	AccountOpExecutorPublicKeyExport = "executor_public_key_export"
	// 專用帳號主機動作（建立、重新佈署、在主機上移除）的開始與結束，以關聯識別配對
	AccountOpExecutorHostStart = "executor_host_start"
	AccountOpExecutorHostDone  = "executor_host_done"
)

// ExecutorHostActionAudit 專用帳號主機動作的稽核內容，開始與結束共用同一個形狀。
// 只記識別、選項與固定的代碼：不含秘密、公鑰內容、來源位址內容、主機輸出與診斷文字。
type ExecutorHostActionAudit struct {
	Action string `json:"action"`
	// LoginAccountID／LoginUsername 用來連到主機的登入帳號
	LoginAccountID uint   `json:"login_account_id,omitempty"`
	LoginUsername  string `json:"login_username,omitempty"`
	Adopt          bool   `json:"adopt"`
	// SourceRestricted／SourceCount 這一台寫入的公鑰行有沒有限定來源、限定幾項；移除不寫公鑰行，不帶
	SourceRestricted *bool `json:"source_restricted,omitempty"`
	SourceCount      int   `json:"source_count,omitempty"`
	// Step／ReasonCode 停在哪一步與原因碼，只在沒有成功的結束稽核上有值
	Step       string `json:"step,omitempty"`
	ReasonCode string `json:"reason_code,omitempty"`
	// Probe 偵錯查詢的狀態（ExecutorHostProbe*），只在登入主機之後、取得 root 之前就失敗的結束稽核上有值
	Probe string `json:"probe,omitempty"`
	// NotConnected 這一台沒有開始連線就結束，沒有對應的開始稽核；ItemStatus 是結束時的項目狀態
	// （failed｜skipped｜interrupted），稽核狀態一律記為失敗
	NotConnected bool   `json:"not_connected,omitempty"`
	ItemStatus   string `json:"item_status,omitempty"`
}

// AssetAccountAudit 一次帳號操作的可稽核事實
type AssetAccountAudit struct {
	AssetID   uint
	AccountID uint
	// Username 操作當下的帳號名稱（帳號可能隨後改名或刪除，快照才問責得到人）
	Username string
	// Operation 見 AccountOp* 常數
	Operation string
	// Fields 被變更的欄位名稱清單（password/private_key 只記名稱，不記值）
	Fields []string
	// CredentialID／CredentialScope 該掛載當時引用的憑證識別與範圍
	// （dedicated／shared）。**只記識別與範圍，永不含憑證內容**。
	//
	// 為何範圍要與識別一起記：專用憑證隨掛載回收，事後拿識別回查已無列可查；
	// 而「這次動到的是一組只在這台生效的秘密，還是一組同時掛在 N 台上的秘密」
	// 正是帳號事件的影響面本身，事後推不回來
	CredentialID    uint
	CredentialScope string
	// CorrelationID／SecretSource 自訂秘密事件的關聯識別與秘密來源（custom｜random）；
	// 前者與同交易系統告警同值，後者只進審計 details。兩者都不含任何秘密內容
	CorrelationID string
	SecretSource  string
	// ExecutorSource／HostCount／PreviousAccountID／PreviousCredentialID 執行身分事件專用：
	// 設定來源（generate｜inline｜shared｜convert）、共用來源確認的總台數、更換前的掛載與憑證識別
	ExecutorSource       string
	ExecutorEntry        string
	HostCount            int
	PreviousAccountID    uint
	PreviousCredentialID uint
	// HostJobID／HostAction 主機動作的所屬工作與內容；由工作登錄或清除專用帳號時只帶前者
	HostJobID  uint
	HostAction *ExecutorHostActionAudit
	// AssetName 主機動作當下的資產名稱，只有主機動作的開始與結束帶
	AssetName string
	// Status 稽核狀態，空值即成功
	Status AuditStatus
}

// AssetAccountAuditDetails 審計 Details 的 JSON 形狀（與 AssetChangeDetails 平行，
// 但獨立命名——帳號事件的讀者需要一眼看出這不是資產欄位 diff）
type AssetAccountAuditDetails struct {
	Resource  string   `json:"resource"`
	AccountID uint     `json:"account_id"`
	Username  string   `json:"account_username"`
	Operation string   `json:"operation"`
	Fields    []string `json:"fields,omitempty"`
	// 本次操作所涉憑證的識別與範圍（見 AssetAccountAudit 的同名欄位）
	CredentialID    uint   `json:"credential_id,omitempty"`
	CredentialScope string `json:"credential_scope,omitempty"`
	CorrelationID   string `json:"correlation_id,omitempty"`
	SecretSource    string `json:"secret_source,omitempty"`
	// 執行身分事件專用（見 AssetAccountAudit 的同名欄位）；不含任何秘密或公鑰內容
	Source               string `json:"source,omitempty"`
	ExecutorEntry        string `json:"executor_source,omitempty"`
	HostCount            int    `json:"host_count,omitempty"`
	PreviousAccountID    uint   `json:"previous_account_id,omitempty"`
	PreviousCredentialID uint   `json:"previous_credential_id,omitempty"`
	// 主機動作的所屬工作與內容（見 AssetAccountAudit 的同名欄位）
	HostJobID  uint                     `json:"executor_host_job_id,omitempty"`
	HostAction *ExecutorHostActionAudit `json:"host_action,omitempty"`
	AssetName  string                   `json:"asset_name,omitempty"`
}

// `RecordAssetAccountChange` 與其私有的 `auditActionForAccountOp`
// 已隨 T-2 收口遷入 asset 模組（`internal/modules/asset/asset_audit_events.go` 的
// `writeAssetAccountAudit`），落地改經 `audit/port.WriteInTx`。本檔只留資料型別。

// UserFromContext 匯出 context 中的操作者身分（service 層審計呼叫用）。
// 無身分時回 (0, "system")——系統路徑（改密 runner、遷移）的操作同樣要留痕。
func UserFromContext(ctx context.Context) (uint, string) {
	return getUserFromContext(ctx)
}
