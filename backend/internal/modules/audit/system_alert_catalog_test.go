package audit

import (
	"sort"
	"strings"
	"testing"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/notifycat"
	"gorm.io/gorm"
)

// frozenSystemAlertTable 目錄的凍結表：鍵 → 分組、預設分級。
// 目錄登錄必須與這張表逐鍵相等；新增類型要同時改登錄、出站通知規格、三語文案與本表。
var frozenSystemAlertTable = map[port.SystemAlertType][2]string{
	port.SystemAlertAssetAddressChanged:          {"address_transport", "high"},
	port.SystemAlertTransportVerificationRelaxed: {"address_transport", "high"},
	port.SystemAlertAccessPolicyRelaxed:          {"address_transport", "high"},
	port.SystemAlertHostKeyMismatch:              {"address_transport", "high"},
	port.SystemAlertHostKeyRecordChanged:         {"address_transport", "medium"},
	port.SystemAlertCustomSecretUsed:             {"secret", "high"},
	port.SystemAlertIdentitySourceChanged:        {"identity_privilege", "high"},
	port.SystemAlertSecurityAdminAccountOperated: {"identity_privilege", "high"},
	port.SystemAlertSelfPrivilegeIncreased:       {"identity_privilege", "high"},
	port.SystemAlertSelfPrivilegeDecreased:       {"identity_privilege", "low"},
	port.SystemAlertManagementRoleGranted:        {"identity_privilege", "medium"},
	port.SystemAlertRetentionShortened:           {"security_settings", "high"},
	port.SystemAlertOffsiteOrSyslogChanged:       {"security_settings", "high"},
	port.SystemAlertKeyTopologyChanged:           {"security_settings", "high"},
	port.SystemAlertRecordingFailcloseDisabled:   {"security_settings", "high"},
	port.SystemAlertRecordingDeleted:             {"security_settings", "high"},
	port.SystemAlertMappingRevalidationRelaxed:   {"security_settings", "high"},
	port.SystemAlertNotificationChannelChanged:   {"notification", "high"},
	port.SystemAlertSeverityChanged:              {"notification", "high"},
	port.SystemAlertConcurrentInstanceDetected:   {"security_settings", "high"},
	port.SystemAlertSharedDriveLowSpace:          {"security_settings", "high"},
	port.SystemAlertUnmanagedPrivilegedAccount:   {"identity_privilege", "high"},
	port.SystemAlertPrivilegedAPITokenCreated:    {"identity_privilege", "high"},
	port.SystemAlertAPITokenCredentialAttached:   {"identity_privilege", "medium"},
	port.SystemAlertPasskeyOnlyAdmin:             {"identity_privilege", "medium"},
	port.SystemAlertAPITokenHostKeyFirstTrust:    {"address_transport", "high"},
	port.SystemAlertAPITokenExecutorOwnSecret:    {"identity_privilege", "high"},
}

// nonSecretParamNames 名稱含秘密字樣但值不是秘密的參數：逐一列出並寫明理由，不放寬字樣判準本身。
var nonSecretParamNames = map[string]bool{
	// API token 的顯示名稱（使用者自訂的標籤），不是 token 明文或雜湊
	"token_name": true,
	// token 的識別碼、名稱、所屬帳號與把數
	"token_id": true, "address_token_id": true, "address_token_name": true, "address_token_owner": true, "address_token_count": true,
	// 秘密的種類（私鑰或密碼）
	"secret_type": true,
}

// sampleSystemAlertParams 依宣告為每個參數造一個合法值（可選參數也填，讓模板的可選段都走一遍）。
func sampleSystemAlertParams(def SystemAlertTypeDef) map[string]string {
	out := map[string]string{}
	for _, p := range def.Params {
		switch p.Kind {
		case SystemAlertParamEnum:
			out[p.Name] = p.Enum[0]
		case SystemAlertParamInt:
			out[p.Name] = "3"
		case SystemAlertParamTokens:
			out[p.Name] = "host,port"
		default:
			out[p.Name] = "sample"
		}
	}
	return out
}

func TestSystemAlertCatalogRegistry(t *testing.T) {
	cat := SystemAlertCatalog()
	if len(cat) != len(frozenSystemAlertTable) {
		t.Fatalf("目錄 %d 種，凍結表 %d 種", len(cat), len(frozenSystemAlertTable))
	}
	groups := map[SystemAlertGroup]int{}
	seen := map[port.SystemAlertType]bool{}
	for _, d := range cat {
		if seen[d.Type] {
			t.Fatalf("類型 %s 重複登錄", d.Type)
		}
		seen[d.Type] = true
		want, ok := frozenSystemAlertTable[d.Type]
		if !ok {
			t.Fatalf("目錄有凍結表沒有的類型 %s", d.Type)
		}
		if string(d.Group) != want[0] || d.DefaultSeverity != want[1] {
			t.Errorf("%s 分組或預設分級與凍結表不符: %s/%s vs %v", d.Type, d.Group, d.DefaultSeverity, want)
		}
		groups[d.Group]++
		if d.SystemActor != (d.Type == port.SystemAlertConcurrentInstanceDetected || d.Type == port.SystemAlertPasskeyOnlyAdmin || d.Type == port.SystemAlertSharedDriveLowSpace) {
			t.Errorf("%s 的 SystemActor 旗標為 %v：只有 concurrent_instance_detected、passkey_only_admin 與 shared_drive_low_space 可由系統主體產生", d.Type, d.SystemActor)
		}
		if len(d.Targets) == 0 {
			t.Errorf("%s 沒有宣告目標種類", d.Type)
		}
		// 宣告參數沒有秘密型：名稱帶 password 之類字樣者只能是布林（例如「綁定密碼已變更」）。
		for _, p := range d.Params {
			lower := strings.ToLower(p.Name)
			for _, bad := range []string{"password", "secret", "token", "private_key"} {
				isBool := p.Kind == SystemAlertParamEnum && strings.Join(p.Enum, ",") == "true,false"
				if strings.Contains(lower, bad) && !isBool && !nonSecretParamNames[p.Name] {
					t.Errorf("%s 的參數 %s 看起來是秘密型", d.Type, p.Name)
				}
			}
			if p.Kind == SystemAlertParamEnum && len(p.Enum) == 0 {
				t.Errorf("%s 的 enum 參數 %s 沒有允許清單", d.Type, p.Name)
			}
		}
	}
	if groups["address_transport"] != 6 || groups["secret"] != 1 || groups["identity_privilege"] != 10 ||
		groups["security_settings"] != 8 || groups["notification"] != 2 {
		t.Errorf("分組計數不符: %v", groups)
	}
	// 預設分級的語義：增高、減低、管理類發放中。
	for key, sev := range map[port.SystemAlertType]string{
		port.SystemAlertSelfPrivilegeIncreased: model.AlertSeverityHigh,
		port.SystemAlertSelfPrivilegeDecreased: model.AlertSeverityLow,
		port.SystemAlertManagementRoleGranted:  model.AlertSeverityMedium,
		port.SystemAlertHostKeyRecordChanged:   model.AlertSeverityMedium,
		// 以 API token 掛載既有憑證：預設中，可由管理者覆寫
		port.SystemAlertAPITokenCredentialAttached: model.AlertSeverityMedium,
	} {
		if d, _ := LookupSystemAlertType(key); d.DefaultSeverity != sev {
			t.Errorf("%s 預設分級 %s，應為 %s", key, d.DefaultSeverity, sev)
		}
	}

	// 出站通知規格：每個類型都有事件，參數＝目錄宣告＋actor＋severity；三語都能渲染且不是降級文案。
	events := map[string]bool{}
	for _, ev := range notifycat.Events() {
		events[string(ev)] = true
	}
	for _, d := range cat {
		ev, ok := notifycat.SystemAlertEvent(string(d.Type))
		if !ok || !events[string(ev)] {
			t.Fatalf("%s 沒有出站通知事件規格", d.Type)
		}
		spec, _ := notifycat.Spec(ev)
		var got, want []string
		for _, p := range spec.Params {
			if p.Name != "actor" && p.Name != "severity" {
				got = append(got, p.Name)
			}
		}
		for _, p := range d.Params {
			want = append(want, p.Name)
		}
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s 出站規格參數 %v 與目錄宣告 %v 不一致", d.Type, got, want)
		}
		params := sampleSystemAlertParams(d)
		params["actor"] = "alice"
		params["severity"] = d.DefaultSeverity
		clean, err := notifycat.Validate(ev, params)
		if err != nil {
			t.Fatalf("%s 範例參數未通過出站規格: %v", d.Type, err)
		}
		for _, lang := range notifycat.SupportedLangs {
			title, text := notifycat.Render(lang, ev, clean)
			degradedTitle, _ := notifycat.RenderDegraded(lang, ev, clean)
			if title == "" || text == "" || title == degradedTitle || strings.ContainsAny(text, "{}") {
				t.Errorf("%s 在 %s 渲染異常: %q / %q", d.Type, lang, title, text)
			}
		}
	}
	// 有效分級＝覆寫或預設；覆寫只接受三值。
	db := setupSystemAlertDB(t)
	if err := db.Transaction(func(tx *gorm.DB) error {
		ch, err := SetSystemAlertSeverityInTx(tx, port.SystemAlertManagementRoleGranted, "low", 7)
		if err != nil || ch.Before != "medium" || ch.After != "low" {
			t.Fatalf("調整分級: %+v %v", ch, err)
		}
		if _, err := SetSystemAlertSeverityInTx(tx, port.SystemAlertManagementRoleGranted, "off", 7); err != ErrSystemAlertSeverityInvalid {
			t.Fatalf("非三值分級應被拒: %v", err)
		}
		if _, err := SetSystemAlertSeverityInTx(tx, "no_such_type", "low", 7); err != ErrSystemAlertTypeUnknown {
			t.Fatalf("未登錄類型應被拒: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	views, err := ListSystemAlertSeverities(db)
	if err != nil || len(views) != len(cat) {
		t.Fatalf("列表: %d %v", len(views), err)
	}
	for _, v := range views {
		wantEff, wantAdj := frozenSystemAlertTable[v.Type][1], false
		if v.Type == port.SystemAlertManagementRoleGranted {
			wantEff, wantAdj = "low", true
		}
		if v.Effective != wantEff || v.Adjusted != wantAdj {
			t.Errorf("%s 有效分級/已調整: %s/%v，應為 %s/%v", v.Type, v.Effective, v.Adjusted, wantEff, wantAdj)
		}
	}
}

// 未納管特權帳號告警的登入身分參數：專用帳號身分的值通過目錄驗證，未知值被擋。
func TestSystemAlertUnmanagedPrivilegedIdentityModes(t *testing.T) {
	mk := func(mode string) port.SystemAlertEvent {
		return port.SystemAlertEvent{
			Type:   port.SystemAlertUnmanagedPrivilegedAccount,
			Actor:  port.SystemAlertActor{UserID: 1, Username: "admin"},
			Target: port.SystemAlertTarget{Kind: port.SystemAlertTargetAsset, ID: "7"},
			Params: map[string]string{"new_count": "1", "identity_mode": mode},
		}
	}
	for _, m := range []string{"default_account", "executor"} {
		if _, err := validateSystemAlertEvent(mk(m)); err != nil {
			t.Fatalf("identity_mode=%s 應通過：%v", m, err)
		}
	}
	if _, err := validateSystemAlertEvent(mk("other")); err == nil {
		t.Fatal("未知的 identity_mode 應被擋")
	}
}

// TestSystemAlertCatalogCredentialAttachedEntries 以 API token 掛載既有憑證：入口值域與出站規格一致、
// 單筆與匯入兩種句型照核可的文案渲染、目標只接受資產或使用者、未知入口被擋。
func TestSystemAlertCatalogCredentialAttachedEntries(t *testing.T) {
	def, ok := LookupSystemAlertType(port.SystemAlertAPITokenCredentialAttached)
	if !ok {
		t.Fatal("類型未登錄")
	}
	var catalogEnum []string
	for _, p := range def.Params {
		if p.Name == "entry" {
			catalogEnum = p.Enum
		}
	}
	ev, _ := notifycat.SystemAlertEvent(string(def.Type))
	spec, _ := notifycat.Spec(ev)
	var wireEnum []string
	for _, p := range spec.Params {
		if p.Name == "entry" {
			wireEnum = p.Enum
		}
	}
	if strings.Join(catalogEnum, ",") != strings.Join(wireEnum, ",") ||
		strings.Join(catalogEnum, ",") != "asset_create,account_create,bind,rebind,import,executor_set,executor_rebind,host_job" {
		t.Fatalf("入口值域不一致：目錄 %v、出站 %v", catalogEnum, wireEnum)
	}

	single := map[string]string{"actor": "ops-chen", "severity": "medium", "token_name": "tf-prod-apply",
		"entry": "asset_create", "credential_name": "prod-linux-root", "asset_name": "web-21"}
	clean, err := notifycat.Validate(ev, single)
	if err != nil {
		t.Fatalf("單筆參數未通過出站規格：%v", err)
	}
	// 分級只在 Slack 文字的第一行呈現一次（由投遞層加上），句尾不再重複
	title, text := notifycat.Render("zh-TW", ev, clean)
	if title != "API token 掛載既有憑證" ||
		text != "ops-chen 以 API token「tf-prod-apply」把憑證「prod-linux-root」掛到資產「web-21」（建立資產時引用）。" {
		t.Errorf("單筆渲染：%q / %q", title, text)
	}
	imp := map[string]string{"actor": "ops-chen", "severity": "medium", "token_name": "tf-prod-apply",
		"entry": "import", "asset_count": "6", "credential_count": "2"}
	clean, err = notifycat.Validate(ev, imp)
	if err != nil {
		t.Fatalf("匯入參數未通過出站規格：%v", err)
	}
	_, text = notifycat.Render("zh-TW", ev, clean)
	if text != "ops-chen 以 API token「tf-prod-apply」匯入資產，其中 6 台引用了 2 筆系統已保存的憑證。" {
		t.Errorf("匯入渲染：%q", text)
	}
	job := map[string]string{"actor": "ops-chen", "severity": "medium", "token_name": "tf-prod-apply",
		"entry": "host_job", "job_id": "31", "action": "provision", "asset_count": "100", "credential_count": "1"}
	if clean, err = notifycat.Validate(ev, job); err != nil {
		t.Fatalf("工作參數未通過出站規格：%v", err)
	}
	_, text = notifycat.Render("zh-TW", ev, clean)
	if text != "ops-chen 以 API token「tf-prod-apply」送出堡壘機專用帳號部署工作 #31，其中 100 台引用了 1 筆系統已保存的憑證。" {
		t.Errorf("工作渲染：%q", text)
	}
	for _, lang := range notifycat.SupportedLangs {
		for _, entry := range catalogEnum {
			p := map[string]string{"actor": "a", "severity": "medium", "token_name": "t", "entry": entry, "job_id": "3",
				"credential_name": "c", "asset_name": "n", "asset_count": "1", "credential_count": "1"}
			_, text := notifycat.Render(lang, ev, p)
			if strings.ContainsAny(text, "{}") {
				t.Errorf("%s/%s 渲染含未代入的佔位符：%q", lang, entry, text)
			}
			// 單筆的入口在括號內寫出掛載方式的短語（不是機器碼）
			if entry != "import" && entry != "host_job" && !strings.Contains(text, notifycat.Phrase(lang, notifycat.LexiconCredentialAttachEntry, entry)) {
				t.Errorf("%s/%s 渲染缺掛載方式短語：%q", lang, entry, text)
			}
		}
	}

	mk := func(kind port.SystemAlertTargetKind, entry string) port.SystemAlertEvent {
		return port.SystemAlertEvent{
			Type: port.SystemAlertAPITokenCredentialAttached, Actor: port.SystemAlertActor{UserID: 1, Username: "ops"},
			Target: port.SystemAlertTarget{Kind: kind, ID: "7"},
			Params: map[string]string{"token_name": "t", "entry": entry, "credential_name": "c", "asset_name": "n"},
		}
	}
	for _, k := range []port.SystemAlertTargetKind{port.SystemAlertTargetAsset, port.SystemAlertTargetUser, port.SystemAlertTargetExecutorHostJob} {
		if _, err := validateSystemAlertEvent(mk(k, "bind")); err != nil {
			t.Errorf("目標 %s 應通過：%v", k, err)
		}
	}
	if _, err := validateSystemAlertEvent(mk(port.SystemAlertTargetCredential, "bind")); err == nil {
		t.Error("目標為憑證應被擋")
	}
	if _, err := validateSystemAlertEvent(mk(port.SystemAlertTargetAsset, "detach")); err == nil {
		t.Error("未知入口應被擋")
	}
}

// TestSystemAlertExecutorOwnSecretText 以 API token 用自帶的秘密設定專用帳號：每種情境的目標與參數通過目錄與出站規格，
// 三語照核可的文案渲染；匯入可以同時有密碼與私鑰，句子不提類型。
func TestSystemAlertExecutorOwnSecretText(t *testing.T) {
	const tail = "詳情請至告警記錄的系統告警明細與操作日誌查看。"
	cases := map[string]struct {
		kind   port.SystemAlertTargetKind
		params map[string]string
		zh     string
	}{
		ExecutorOwnSecretInline: {port.SystemAlertTargetAsset, map[string]string{"source": "inline", "secret_type": "private_key", "change": "set", "asset_name": "web-21"},
			"alice 以 API token「ci-runner」設定資產「web-21」的堡壘機專用帳號，這把私鑰由呼叫端直接提供，不只平台持有。" + tail},
		ExecutorOwnSecretConvert: {port.SystemAlertTargetAsset, map[string]string{"source": "convert", "secret_type": "password", "change": "replace", "asset_name": "web-21", "account_name": "ops"},
			"alice 以 API token「ci-runner」把資產「web-21」的登入帳號「ops」轉為堡壘機專用帳號，這組密碼可能不只平台持有。" + tail},
		ExecutorOwnSecretSharedCredential: {port.SystemAlertTargetAsset, map[string]string{"source": "shared_credential", "secret_type": "private_key", "change": "set", "asset_name": "web-21", "credential_name": "ops-key"},
			"alice 以 API token「ci-runner」把不是平台產生的共用憑證「ops-key」設為資產「web-21」的堡壘機專用帳號，這把私鑰可能不只平台持有。" + tail},
		ExecutorOwnSecretHostJob: {port.SystemAlertTargetExecutorHostJob, map[string]string{"source": "shared_credential", "secret_type": "password", "credential_name": "ops-key", "job_id": "31", "action": "provision", "asset_count": "3"},
			"alice 以 API token「ci-runner」送出工作 #31，要把不是平台產生的共用憑證「ops-key」設為 3 台資產的堡壘機專用帳號，這組密碼可能不只平台持有。請到工作頁核對每一台。"},
		ExecutorOwnSecretImport: {port.SystemAlertTargetUser, map[string]string{"source": "shared_credential", "change": "import", "asset_count": "4", "credential_count": "2"},
			"alice 以 API token「ci-runner」匯入資產時，把 2 筆不是平台產生的共用憑證設為 4 台資產的堡壘機專用帳號，這些憑證可能不只平台持有。" + tail},
	}
	if len(cases) != len(ExecutorOwnSecretScenarios()) {
		t.Fatalf("情境 %d 種，案例 %d 種", len(ExecutorOwnSecretScenarios()), len(cases))
	}
	ev, _ := notifycat.SystemAlertEvent(string(port.SystemAlertAPITokenExecutorOwnSecret))
	spec, _ := notifycat.Spec(ev)
	enums := map[string]string{"scenario": strings.Join(ExecutorOwnSecretScenarios(), ","), "source": strings.Join(ExecutorOwnSecretSources(), ",")}
	for _, p := range spec.Params {
		if want := enums[p.Name]; want != "" && strings.Join(p.Enum, ",") != want {
			t.Fatalf("%s 值域不一致：%v", p.Name, p.Enum)
		}
	}
	for scenario, tc := range cases {
		params := map[string]string{"scenario": scenario, "token_name": "ci-runner"}
		for k, v := range tc.params {
			params[k] = v
		}
		if _, err := validateSystemAlertEvent(port.SystemAlertEvent{Type: port.SystemAlertAPITokenExecutorOwnSecret,
			Actor: port.SystemAlertActor{UserID: 1, Username: "alice"}, Target: port.SystemAlertTarget{Kind: tc.kind, ID: "31"}, Params: params}); err != nil {
			t.Fatalf("%s 未通過目錄：%v", scenario, err)
		}
		wire := map[string]string{"actor": "alice", "severity": "high"}
		for k, v := range params {
			wire[k] = v
		}
		clean, err := notifycat.Validate(ev, wire)
		if err != nil {
			t.Fatalf("%s 未通過出站規格：%v", scenario, err)
		}
		for _, lang := range notifycat.SupportedLangs {
			_, text := notifycat.Render(lang, ev, clean)
			if text == "" || strings.ContainsAny(text, "{}[]") || strings.Contains(text, "private_key") {
				t.Errorf("%s/%s 渲染異常：%q", scenario, lang, text)
			}
			if lang == "zh-TW" && text != tc.zh {
				t.Errorf("%s 渲染：%q", scenario, text)
			}
		}
	}
}

// TestSystemAlertHostKeyFirstTrustText 首次記錄主機金鑰：每種情境的目標與參數通過目錄與出站規格，三語各渲染一次；
// 由人送出的工作不寫成以 API token 送出，涵蓋很多台的句子不含任何一台的名稱。
func TestSystemAlertHostKeyFirstTrustText(t *testing.T) {
	setter := map[string]string{"address_token_id": "22", "address_token_name": "tf-setter", "address_token_owner": "chen"}
	job := map[string]string{"job_id": "31", "action": "provision", "item_count": "8", "after_submit": "false", "asset_count": "5", "job_submitted_at": "2026-03-04T05:06:07Z"}
	late := map[string]string{"job_id": "31", "action": "provision", "item_count": "8", "after_submit": "true", "asset_name": "web-21", "job_submitted_at": "2026-03-04T05:06:07Z"}
	token := map[string]string{"token_id": "11", "token_name": "ci-runner"}
	cases := map[string]struct {
		kind   port.SystemAlertTargetKind
		params []map[string]string
		zh     string
	}{
		HostKeyFirstTrustTokenCall: {port.SystemAlertTargetAsset, []map[string]string{token, setter, {"path": "executor_login_check", "asset_name": "web-21"}},
			"alice 以 API token「ci-runner」對資產「web-21」發起堡壘機專用帳號測試登入時，平台第一次記下這台的主機金鑰（沒有可核對的紀錄）。詳情請至告警記錄的系統告警明細與操作日誌查看。"},
		HostKeyFirstTrustAddressSetter: {port.SystemAlertTargetAsset, []map[string]string{setter, {"path": "credential_change", "asset_name": "web-21"}},
			"資產「web-21」的位址最近一次由 chen 的 API token「tf-setter」設定。改密第一次連到這台時，平台記下了它的主機金鑰。詳情請至告警記錄的系統告警明細與操作日誌查看。"},
		HostKeyFirstTrustTokenJob: {port.SystemAlertTargetExecutorHostJob, []map[string]string{token, setter, job, {"address_asset_count": "2", "address_token_count": "1"}},
			"alice 以 API token「ci-runner」送出的工作 #31 中，有 5 台資產沒有主機金鑰紀錄。平台會在各台第一次連線時直接記下它出示的金鑰。請到工作頁核對首次記錄的位址與指紋。這 5 台不會再逐台發通知。"},
		HostKeyFirstTrustTokenJobLate: {port.SystemAlertTargetExecutorHostJob, []map[string]string{token, late},
			"alice 以 API token「ci-runner」送出的工作 #31 中，有資產在送出後才成為第一次連線（原本的主機金鑰紀錄被重設，或位址改到沒有紀錄的主機）。平台直接記下了它出示的金鑰。請到工作頁核對位址與指紋。這個工作再有這種資產不會另發通知。"},
		HostKeyFirstTrustUserJob: {port.SystemAlertTargetExecutorHostJob, []map[string]string{setter, job, {"address_asset_count": "2", "address_token_count": "1"}},
			"alice 送出的工作 #31 中，有 5 台資產沒有主機金鑰紀錄，其中 2 台的位址最近一次由 chen 的 API token「tf-setter」設定。平台會在各台第一次連線時直接記下它出示的金鑰。請到工作頁核對首次記錄的位址與指紋。這 5 台不會再逐台發通知。"},
		HostKeyFirstTrustUserJobMany: {port.SystemAlertTargetExecutorHostJob, []map[string]string{job, {"address_asset_count": "5", "address_token_count": "2"}},
			"alice 送出的工作 #31 中，有 5 台資產沒有主機金鑰紀錄，其中 5 台的位址最近一次由 2 把 API token 設定。平台會在各台第一次連線時直接記下它出示的金鑰。請到工作頁核對首次記錄的位址與指紋。這 5 台不會再逐台發通知。"},
		HostKeyFirstTrustUserJobLate: {port.SystemAlertTargetExecutorHostJob, []map[string]string{setter, late},
			"alice 送出的工作 #31 中，資產「web-21」在送出後才成為第一次連線（原本的主機金鑰紀錄被重設，或位址改到沒有紀錄的主機）。它的位址最近一次由 chen 的 API token「tf-setter」設定。平台直接記下了它出示的金鑰。請到工作頁核對位址與指紋。這個工作再有這種資產不會另發通知。"},
	}
	if len(cases) != len(HostKeyFirstTrustScenarios()) {
		t.Fatalf("情境 %d 種，案例 %d 種", len(HostKeyFirstTrustScenarios()), len(cases))
	}
	ev, _ := notifycat.SystemAlertEvent(string(port.SystemAlertAPITokenHostKeyFirstTrust))
	spec, _ := notifycat.Spec(ev)
	for _, p := range spec.Params {
		if p.Name == "scenario" && strings.Join(p.Enum, ",") != strings.Join(HostKeyFirstTrustScenarios(), ",") {
			t.Fatalf("情境值域不一致：%v", p.Enum)
		}
	}
	byUser := map[string][]string{
		"zh-TW": {"以 API token", "不是同一把"}, "en-US": {"with API token", "not the same"}, "ja-JP": {"で送信したジョブ #31 では、API token", "alice が API token"},
	}
	for scenario, tc := range cases {
		params := map[string]string{"scenario": scenario}
		for _, m := range tc.params {
			for k, v := range m {
				params[k] = v
			}
		}
		if _, err := validateSystemAlertEvent(port.SystemAlertEvent{Type: port.SystemAlertAPITokenHostKeyFirstTrust,
			Actor: port.SystemAlertActor{UserID: 1, Username: "alice"}, Target: port.SystemAlertTarget{Kind: tc.kind, ID: "31"}, Params: params}); err != nil {
			t.Fatalf("%s 未通過目錄：%v", scenario, err)
		}
		wire := map[string]string{"actor": "alice", "severity": "high"}
		for k, v := range params {
			wire[k] = v
		}
		clean, err := notifycat.Validate(ev, wire)
		if err != nil {
			t.Fatalf("%s 未通過出站規格：%v", scenario, err)
		}
		for _, lang := range notifycat.SupportedLangs {
			_, text := notifycat.Render(lang, ev, clean)
			t.Logf("%s %s: %s", scenario, lang, text)
			if text == "" || strings.ContainsAny(text, "{}[]") {
				t.Errorf("%s/%s 渲染異常：%q", scenario, lang, text)
			}
			if lang == "zh-TW" && text != tc.zh {
				t.Errorf("%s 渲染：%q", scenario, text)
			}
			if strings.HasPrefix(scenario, "user_job") {
				for _, bad := range byUser[lang] {
					if strings.Contains(text, bad) {
						t.Errorf("%s/%s 由人送出的工作不該寫 %q：%q", scenario, lang, bad, text)
					}
				}
			}
			if tc.kind == port.SystemAlertTargetExecutorHostJob && scenario != HostKeyFirstTrustUserJobLate && strings.Contains(text, "web-21") {
				t.Errorf("%s/%s 不該帶單一資產的名稱：%q", scenario, lang, text)
			}
		}
	}
}
