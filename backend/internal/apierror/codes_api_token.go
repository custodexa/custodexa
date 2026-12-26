package apierror

// 個人 API token：建立時的輸入與資格、名稱占用，以及以 API token 認證的請求被拒絕的原因。
// API token 認證失敗對外沿用既有的未認證錯誤碼（AUTH_TOKEN_INVALID），真實原因只進稽核。
// AUTH_API_TOKEN_READ_ONLY：每個授權角色皆為唯讀的 token 呼叫性質為寫的路由，閘門在處理函式之前拒絕。
const (
	SourceIPBasisDirect       = "direct_connection"
	SourceIPBasisTrustedProxy = "trusted_proxy"
)

var (
	CodeAPITokenNameInvalid             = register("API_TOKEN_NAME_INVALID", Descriptor{ZhFallback: "API token 名稱必填，且不能超過 100 個字"})
	CodeAPITokenRoleRequired            = register("API_TOKEN_ROLE_REQUIRED", Descriptor{ZhFallback: "請至少選擇一個角色"})
	CodeAPITokenRoleNotGrantable        = register("API_TOKEN_ROLE_NOT_GRANTABLE", Descriptor{ZhFallback: "勾選的角色中有你目前已沒有的管理角色，請重新選擇"})
	CodeAPITokenExpiryRequired          = register("API_TOKEN_EXPIRY_REQUIRED", Descriptor{ZhFallback: "請選擇到期時間"})
	CodeAPITokenExpiryInvalid           = register("API_TOKEN_EXPIRY_INVALID", Descriptor{ZhFallback: "到期時間必須在未來，且不能同時選擇永不到期"})
	CodeAPITokenNotEligible             = register("API_TOKEN_NOT_ELIGIBLE", Descriptor{ZhFallback: "你目前沒有管理權限，不能建立 API token"})
	CodeConflictAPITokenName            = register("CONFLICT_API_TOKEN_NAME", Descriptor{ZhFallback: "你已經有同名的 API token，請換一個名稱"})
	CodeAuthAPITokenForbiddenRoute      = register("AUTH_API_TOKEN_FORBIDDEN_ROUTE", Descriptor{ZhFallback: "API token 不能使用這個功能"})
	CodeAuthAPITokenSelfChangeForbidden = register("AUTH_API_TOKEN_SELF_CHANGE_FORBIDDEN", Descriptor{ZhFallback: "API token 不能變更所屬帳號本人的這項設定"})
	CodeAuthAPITokenReadOnly            = register("AUTH_API_TOKEN_READ_ONLY", Descriptor{ZhFallback: "這個 API token 設為唯讀，不能執行會改變資料的操作"})
	// token 與所屬帳號的各項檢查都通過，只有來源位址不在允許網段內。source_ip 是平台看到的位址；source_ip_basis
	// 說明它怎麼來的，只給程式判讀：direct_connection 是直接連線端（沒有設定可信代理，部署在代理後面時會是代理的
	// 位址），trusted_proxy 是依可信代理設定判定。不帶允許的網段
	CodeAuthAPITokenSourceNotAllowed = register("AUTH_API_TOKEN_SOURCE_NOT_ALLOWED", Descriptor{
		ZhFallback: "API token 有效，但來源位址 {source_ip} 不在所屬帳號的允許來源網段內",
		Params: []ParamSpec{{Key: "source_ip", Kind: ParamOpaque}, {Key: "source_ip_basis", Kind: ParamEnum, WireOnly: true,
			ZhLabels: identityLabels(SourceIPBasisDirect, SourceIPBasisTrustedProxy)}},
	})
	CodeAPITokenNotFound = register("NOTFOUND_API_TOKEN", Descriptor{ZhFallback: "API token 不存在"})
)
