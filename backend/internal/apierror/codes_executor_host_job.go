package apierror

// 專用帳號主機動作的工作：預檢、送出、讀取、取消與重試的出口碼。
//
// 錯誤不帶資產、帳號或憑證的識別，只帶請求的欄位名與台數。
var (
	// 欄位缺漏、值域外，或在這個動作下不可帶；field 為請求的欄位名，只給程式判讀，文案不顯示
	CodeExecutorHostJobField = register("VALIDATION_EXECUTOR_HOST_JOB_FIELD", Descriptor{
		ZhFallback: "有一項內容沒有填、值無效，或不適用於這個動作，所以沒有送出。請重新整理頁面後再選一次。",
		Params: []ParamSpec{{Key: "field", Kind: ParamEnum, WireOnly: true,
			ZhLabels: identityLabels("action", "asset_ids", "login_account_id", "key_source", "shared_credential_id", "account_name",
				"shared_credential_name", "adopt", "source_mode", "source_unknown_mode", "run_inventory", "run_login_check", "shared_credential_ownership",
				"confirmed_total", "confirmed_remove", "groups")}},
	})
	CodeExecutorHostJobSize = register("VALIDATION_EXECUTOR_HOST_JOB_SIZE", Descriptor{
		ZhFallback: "一次最多 {max} 台，這次選了 {count} 台。請減少後再送出。",
		Params:     []ParamSpec{{Key: "max", Kind: ParamInt}, {Key: "count", Kind: ParamInt}},
	})
	CodeExecutorHostSourceListEmpty = register("RULE_EXECUTOR_HOST_SOURCE_LIST_EMPTY",
		Descriptor{ZhFallback: "安全政策的來源位址清單是空的，不能套用。先到安全政策設定，再試一次。"})
	// 不存在與看不到同一個碼
	CodeExecutorHostJobNotFound = register("NOTFOUND_EXECUTOR_HOST_JOB",
		Descriptor{ZhFallback: "找不到這個工作，或你目前沒有權限查看它。"})
	CodeExecutorHostJobNothingQueued = register("RULE_EXECUTOR_HOST_JOB_NOTHING_QUEUED",
		Descriptor{ZhFallback: "這個工作已經沒有排隊中的主機，沒有可以取消的。"})
	CodeExecutorHostJobNotEnded = register("RULE_EXECUTOR_HOST_JOB_NOT_ENDED",
		Descriptor{ZhFallback: "這個工作還沒結束，結束後才能重試。"})
	CodeExecutorHostRetryEmpty = register("RULE_EXECUTOR_HOST_RETRY_EMPTY",
		Descriptor{ZhFallback: "這個工作沒有可以直接重試的主機。請在「重試…」裡選要重試哪幾類。"})
	// 原因只給程式判讀，值同工作摘要；不說範圍外有幾台
	CodeExecutorHostDebugExportEmpty = register("RULE_EXECUTOR_HOST_DEBUG_EXPORT_EMPTY", Descriptor{
		ZhFallback: "沒有可匯出的偵錯資訊。",
		Params: []ParamSpec{{Key: "unavailable_reason", Kind: ParamEnum, WireOnly: true,
			ZhLabels: identityLabels("none_in_scope", "expired", "before_upgrade", "all_succeeded", "no_debug_info")}},
	})
	// 移除的內容依來源不同，兩個數字都是現在的台數
	CodeExecutorHostRemoveCount = register("RULE_EXECUTOR_HOST_REMOVE_COUNT", Descriptor{
		ZhFallback: "要移除的內容變了。現在是由平台建立 {created} 台、接管而來 {adopted} 台，請重新確認。",
		Params:     []ParamSpec{{Key: "created", Kind: ParamInt}, {Key: "adopted", Kind: ParamInt}},
	})
	CodeInternalExecutorHostJob = register("INTERNAL_EXECUTOR_HOST_JOB",
		Descriptor{ZhFallback: "伺服器發生錯誤，沒有完成。請稍後再試；持續發生請通知管理員。"})
)
