package apierror

// 圖形連線的檔案清單與下載。
//
// 同一組碼用在清單、要求下載與兌換票證；兌換時票證無效的各種情形共用一個碼，對外不分辨。
// 傳輸政策、帳號、來源網段與主機金鑰不符沿用既有的碼。
var (
	CodeSessionFilePath = register("VALIDATION_SESSION_FILE_PATH",
		Descriptor{ZhFallback: "檔案路徑不正確。請重新整理清單後再試。"})
	CodeSessionFileNotFound = register("NOTFOUND_SESSION_FILE",
		Descriptor{ZhFallback: "找不到這個檔案或資料夾。請重新整理清單後再試。"})
	// status 為共用磁碟的狀態；帳號制的檔案來源沒有啟用時也是 not_configured
	CodeSessionFileUnavailable = register("RULE_SESSION_FILE_UNAVAILABLE", Descriptor{
		ZhFallback: "這次連線不能取得檔案（狀態：{status}）。",
		Params: []ParamSpec{{Key: "status", Kind: ParamEnum, EnumNS: "sharedDriveStatus",
			ZhLabels: identityLabels("low_space", "unavailable", "not_configured")}},
	})
	CodeSessionFileAssetChanged = register("RULE_SESSION_FILE_ASSET_CHANGED",
		Descriptor{ZhFallback: "這個資產的連線設定已變更。請重新連線後再下載。"})
	CodeSessionFileTargetUnreachable = register("RULE_SESSION_FILE_TARGET_UNREACHABLE",
		Descriptor{ZhFallback: "檔案傳輸帳號連不上目標主機。請洽管理員。"})
	CodeSessionFileRead = register("INTERNAL_SESSION_FILE_READ",
		Descriptor{ZhFallback: "讀不到檔案。請稍後再試；持續發生時，請洽管理員。"})
	CodeSessionFileTimeout = register("INTERNAL_SESSION_FILE_TIMEOUT",
		Descriptor{ZhFallback: "讀取檔案逾時。請稍後再試。"})

	CodeSessionFileBusy = register("RULE_SESSION_FILE_BUSY",
		Descriptor{ZhFallback: "這個檔案還在寫入，或在遠端還開著。請等寫入完成並關閉檔案後再試。"})
	CodeSessionFileChanged = register("RULE_SESSION_FILE_CHANGED",
		Descriptor{ZhFallback: "檔案已變更或移走。請重新整理清單後再下載。"})
	CodeSessionDownloadActive = register("RULE_SESSION_DOWNLOAD_ACTIVE",
		Descriptor{ZhFallback: "這次連線已有一個下載在進行。請等它結束後再試。"})
	CodeSessionDownloadLimit = register("RULE_SESSION_DOWNLOAD_LIMIT",
		Descriptor{ZhFallback: "等待開始的下載太多。請稍後再試。"})
	CodeSessionDownloadFailed = register("INTERNAL_SESSION_DOWNLOAD",
		Descriptor{ZhFallback: "下載沒有開始（伺服器內部錯誤）。請稍後再試。"})

	CodeDownloadTicketInvalid = register("AUTH_DOWNLOAD_TICKET_INVALID",
		Descriptor{ZhFallback: "下載連結已失效。請回到連線頁面重新下載。"})
)
