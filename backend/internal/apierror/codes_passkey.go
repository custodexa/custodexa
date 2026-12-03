package apierror

// --- passkey（登入第二步、自助管理、增刪前的確認、強制註冊） ---
var (
	// CodePasskeyUnavailable passkey 功能在目前的對外位址設定下不可用
	CodePasskeyUnavailable = register("RULE_PASSKEY_UNAVAILABLE", Descriptor{ZhFallback: "passkey 需要以 https 與網域名稱存取本系統，目前的對外位址不符合條件。"})
	// CodePasskeyNoUsable 帳號在目前網域沒有可用的 passkey
	CodePasskeyNoUsable = register("RULE_PASSKEY_NONE_USABLE", Descriptor{ZhFallback: "這個帳號的 passkey 目前無法使用，請聯絡管理員。"})
	// CodePasskeyVerifyFailed passkey 驗證不成立（不分原因）
	CodePasskeyVerifyFailed = register("RULE_PASSKEY_VERIFY_FAILED", Descriptor{ZhFallback: "passkey 驗證未通過，請再試一次。"})
	// CodePasskeyChallengeExpired 挑戰值過期或已使用：重新開始即可
	CodePasskeyChallengeExpired = register("RULE_PASSKEY_CHALLENGE_EXPIRED", Descriptor{ZhFallback: "這次驗證已逾時或已使用，請重新開始。"})
	// CodePasskeyMalformed 驗證器回應無法解析
	CodePasskeyMalformed = register("VALIDATION_PASSKEY_RESPONSE", Descriptor{ZhFallback: "passkey 回應格式不正確，請重新開始。"})
	// CodePasskeyLimitReached 已達上限
	CodePasskeyLimitReached = register("RULE_PASSKEY_LIMIT_REACHED", Descriptor{ZhFallback: "passkey 已達 10 把的上限，請先刪除不用的再新增。"})
	// CodePasskeyNameInvalid 名稱不符規則
	CodePasskeyNameInvalid = register("VALIDATION_PASSKEY_NAME", Descriptor{ZhFallback: "名稱必填，長度 1 到 64 個字。"})
	// CodePasskeyNameTaken 名稱已使用（不分大小寫）
	CodePasskeyNameTaken = register("CONFLICT_PASSKEY_NAME", Descriptor{ZhFallback: "這個名稱已經用過，請換一個。"})
	// CodePasskeyNotFound 找不到這把 passkey
	CodePasskeyNotFound = register("NOTFOUND_PASSKEY", Descriptor{ZhFallback: "找不到這把 passkey。"})
	// CodePasskeyAlreadyRegistered 這把憑證已經登錄過
	CodePasskeyAlreadyRegistered = register("CONFLICT_PASSKEY_ALREADY_REGISTERED", Descriptor{ZhFallback: "這把 passkey 已經登錄過。"})
	// CodePasskeyRegistrationFailed 登錄回應不成立
	CodePasskeyRegistrationFailed = register("RULE_PASSKEY_REGISTRATION_FAILED", Descriptor{ZhFallback: "passkey 登錄未完成，請重新開始。"})
	// CodePasskeyConfirmationRequired 須先以現有的第二因子確認
	CodePasskeyConfirmationRequired = register("RULE_PASSKEY_CONFIRMATION_REQUIRED", Descriptor{ZhFallback: "請先以現有的驗證方式確認一次。"})
	// CodePasskeyConfirmationNotNeeded 帳號沒有任何第二因子，不需要確認
	CodePasskeyConfirmationNotNeeded = register("RULE_PASSKEY_CONFIRMATION_NOT_NEEDED", Descriptor{ZhFallback: "這個帳號尚未設定任何驗證方式，不需要確認。"})
	// CodePasskeyConfirmWithCode 已啟用驗證器 App：以驗證碼確認
	CodePasskeyConfirmWithCode = register("RULE_PASSKEY_CONFIRM_WITH_CODE", Descriptor{ZhFallback: "請輸入驗證器 App 目前顯示的驗證碼確認。"})
	// CodePasskeyConfirmationMismatch 這次確認不適用於此操作
	CodePasskeyConfirmationMismatch = register("RULE_PASSKEY_CONFIRMATION_MISMATCH", Descriptor{ZhFallback: "這次確認不適用於此操作，請重新確認。"})
	// CodePasskeyConfirmPurposeInvalid 確認的用途不正確
	CodePasskeyConfirmPurposeInvalid = register("VALIDATION_PASSKEY_CONFIRM_PURPOSE", Descriptor{ZhFallback: "確認的用途不正確。"})
	// CodePasskeyNoUsableFactor 沒有可用來確認的因子：由管理者處理
	CodePasskeyNoUsableFactor = register("RULE_PASSKEY_ADMIN_REQUIRED", Descriptor{ZhFallback: "這個帳號目前沒有可用的驗證方式，請聯絡管理員停用多因素驗證後重新設定。"})
	// CodePasskeyRequiresTOTP 須保留驗證器 App 的帳號未啟用驗證器 App 前不得登錄 passkey
	CodePasskeyRequiresTOTP = register("RULE_PASSKEY_TOTP_REQUIRED", Descriptor{ZhFallback: "具帳號管理權限的帳號須先啟用驗證器 App，才能新增 passkey。"})
	// CodePasskeyDeleteFirst 須保留驗證器 App 且有 passkey 的帳號：停用或重設驗證器 App 前須先刪除 passkey
	CodePasskeyDeleteFirst = register("RULE_PASSKEY_DELETE_FIRST", Descriptor{ZhFallback: "具帳號管理權限的帳號有 passkey 時，須先刪除 passkey，才能停用或重設驗證器 App。"})
)
