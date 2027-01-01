package model

// 專用帳號主機動作的偵錯資訊：登入主機之後、取得 root 之前就失敗的項目，保存平台已知的情形與偵錯查詢的結果。
// 只放固定的代碼、數字與版本字串；唯一來自主機原文的是 SudoMessageExcerpt，存入前已遮蔽。

// ExecutorHostDebugFormat 偵錯資訊的格式版本。
const ExecutorHostDebugFormat = 1

// ExecutorHostDebugMax 一份偵錯資訊存入資料庫的上限（位元組）。
const ExecutorHostDebugMax = 4096

// ExecutorHostDebugInfo 存於 ExecutorHostJobItem.DebugInfo（JSON）。欄位說明見 API 文件的「偵錯資訊」。
type ExecutorHostDebugInfo struct {
	Format               int                       `json:"format"`
	PlatformVersion      string                    `json:"platform_version"`
	Action               string                    `json:"action"`
	StoppedAt            string                    `json:"stopped_at"`
	Reason               string                    `json:"reason"`
	RootVia              string                    `json:"root_via"`
	Secret               string                    `json:"secret"`
	SudoExitCode         *int                      `json:"sudo_exit_code"`
	SudoMessage          string                    `json:"sudo_message"`
	SudoMessageExcerpt   string                    `json:"sudo_message_excerpt"`
	SudoValidateExitCode *int                      `json:"sudo_validate_exit_code"`
	PasswordPrompts      int                       `json:"password_prompts"`
	RootReady            bool                      `json:"root_ready"`
	ScriptSent           bool                      `json:"script_sent"`
	Probe                string                    `json:"probe"`
	ProbeSkipped         string                    `json:"probe_skipped"`
	Elapsed              ExecutorHostDebugElapsed  `json:"elapsed_ms"`
	System               *ExecutorHostDebugSystem  `json:"system"`
	Rules                *ExecutorHostDebugSudoers `json:"rules"`
}

// ExecutorHostDebugElapsed 各段耗時（毫秒）；沒有查詢時 Probe 為 nil。
type ExecutorHostDebugElapsed struct {
	Connect  int64  `json:"connect"`
	Escalate int64  `json:"escalate"`
	Probe    *int64 `json:"probe"`
}

// ExecutorHostDebugSystem 主機的系統與 sudo 版本，無法判斷的為 ExecutorHostDebugUnknown。
type ExecutorHostDebugSystem struct {
	LoginUIDIsRoot string `json:"login_uid_is_root"`
	SudoPath       string `json:"sudo_path"`
	SudoVersion    string `json:"sudo_version"`
	OS             string `json:"os"`
	Kernel         string `json:"kernel"`
}

// ExecutorHostDebugSudoers sudo 規則允不允許執行 sh 與 su、有沒有設 noexec。允許不代表免密碼。
type ExecutorHostDebugSudoers struct {
	Sh     string `json:"sh"`
	Su     string `json:"su"`
	Noexec string `json:"noexec"`
}

// ExecutorHostSettled 偵錯查詢期間記在「連線」一步的退回依據：失敗已定案，服務在查詢途中停止時據此完成退回。
// 正常收尾時移除，不進任何回應。
type ExecutorHostSettled struct {
	// Registered 這一次登錄了專用帳號；NewRecord 只有佈署紀錄是這一次建的；MarkedUncertain 這一次把來源限定標為不確定
	Registered      bool `json:"registered"`
	NewRecord       bool `json:"new_record"`
	MarkedUncertain bool `json:"marked_uncertain"`
	// Username 與 Origin 開始時的帳號名與佈署紀錄的來源。查詢期間可能改名或清除，收尾時照開始時的判斷與記錄
	Username string `json:"username"`
	Origin   string `json:"origin"`
}

// 偵錯資訊的固定值。
const (
	ExecutorHostDebugYes     = "yes"
	ExecutorHostDebugNo      = "no"
	ExecutorHostDebugUnknown = "unknown"

	ExecutorHostRootViaSudo = "sudo"
	ExecutorHostRootViaRoot = "root"

	ExecutorHostSudoPathStandard    = "standard"
	ExecutorHostSudoPathNonstandard = "nonstandard"
	ExecutorHostSudoPathMissing     = "missing"
)

// 主機回應的分類。
const (
	ExecutorHostMessagePasswordRequired = "password_required"
	ExecutorHostMessageNotAllowed       = "not_allowed"
	ExecutorHostMessageTTYRequired      = "tty_required"
	ExecutorHostMessageNotFound         = "not_found"
	ExecutorHostMessagePermissionDenied = "permission_denied"
	ExecutorHostMessageOther            = "other"
	ExecutorHostMessageNone             = "none"
)

// 偵錯查詢的狀態。
const (
	ExecutorHostProbeDone       = "done"
	ExecutorHostProbeIncomplete = "incomplete"
	ExecutorHostProbeSkipped    = "skipped"
)

// 沒有執行偵錯查詢的原因。
const (
	ExecutorHostProbeSkipDisabled   = "disabled"
	ExecutorHostProbeSkipJobLimit   = "job_limit"
	ExecutorHostProbeSkipNoTime     = "no_time"
	ExecutorHostProbeSkipUnreliable = "unreliable"
	ExecutorHostProbeSkipNotNeeded  = "not_needed"
)

// 取得 root 失敗時，比原因碼更細的說明依據。
const (
	ExecutorHostCauseSuOnly         = "su_only"
	ExecutorHostCauseShellDenied    = "shell_denied"
	ExecutorHostCauseNoexec         = "noexec"
	ExecutorHostCauseNoninteractive = "noninteractive"
)
