package executorhost

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/model"
)

const testMarker = "0123456789abcdef0123456789abcdef"

// testPublicKey 現場產生的公鑰（「型別 本體」），私鑰不留。
func testPublicKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return publicKeyLine(t, pub)
}

func publicKeyLine(t *testing.T, key any) string {
	t.Helper()
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func validDeploy(t *testing.T) DeployParams {
	return DeployParams{
		Account: "custodexa-exec", Marker: testMarker,
		PublicKey: testPublicKey(t), KeyComment: "custodexa-credential-12",
	}
}

func validRemove(t *testing.T, origin string) RemoveParams {
	uid := int64(1001)
	return RemoveParams{
		Account: "custodexa-exec", Origin: origin, Marker: testMarker,
		HostUID: &uid, HostHome: "/home/custodexa-exec", DeployedPublicKey: testPublicKey(t),
	}
}

// hostileValues 每一個字串參數都必須拒絕的輸入：引號、空白、反斜線、換行、殼層特殊字元。
var hostileValues = map[string]string{
	"單引號": "a'b", "雙引號": `a"b`, "空白": "a b c", "定位字元": "a\tb", "反斜線": `a\b`,
	"換行": "a\nb", "結尾換行": "a\n", "歸位": "a\rb", "空字元": "a\x00b",
	"分號": "a;id", "錢字號": "a$HOME", "反引號": "a`id`", "命令替換": "a$(id)", "管線": "a|id",
	"與號": "a&id", "導向": "a>b", "萬用字元": "a*", "問號": "a?", "井號": "a#b", "驚嘆號": "!a",
	"波浪號": "~a", "大括號": "a{b,c}", "非 ASCII": "帳號", "過長": strings.Repeat("a", 5000),
}

func assertParamError(t *testing.T, script Script, err error, param, reason string) {
	t.Helper()
	var pe *ParamError
	if !errors.As(err, &pe) {
		t.Fatalf("應回 ParamError，得到 %v", err)
	}
	if pe.Param != param || pe.ReasonCode() != reason {
		t.Errorf("參數與原因碼 = %s／%s，預期 %s／%s", pe.Param, pe.ReasonCode(), param, reason)
	}
	if len(script.Text) != 0 || script.ResultPrefix != "" {
		t.Error("參數不符時不應產生腳本")
	}
}

func TestBuildDeployRejectsMalformedParams(t *testing.T) {
	key := testPublicKey(t)
	keyType, body, _ := strings.Cut(key, " ")
	fields := []struct {
		param string
		set   func(*DeployParams, string)
		extra map[string]string
	}{
		{"account", func(p *DeployParams, v string) { p.Account = v }, map[string]string{
			"空值": "", "大寫": "Exec", "數字開頭": "1exec", "連字號開頭": "-exec", "33 字元": strings.Repeat("a", 33),
			"冒號": "a:b", "斜線": "a/b", "句點": "a.b",
		}},
		{"marker", func(p *DeployParams, v string) { p.Marker = v }, map[string]string{
			"空值": "", "31 字元": testMarker[1:], "33 字元": testMarker + "0", "大寫": strings.ToUpper(testMarker),
		}},
		{"public_key", func(p *DeployParams, v string) { p.PublicKey = v }, map[string]string{
			"空值": "", "只有型別": keyType, "不允許的型別": "ssh-dss " + body, "型別與本體不符": "ssh-rsa " + body,
			"帶註解": key + " me", "帶選項": `command="id" ` + key, "兩個空白": keyType + "  " + body,
			"本體不是公鑰": keyType + " QUJD", "本體截短": key[:len(key)-8], "結尾換行": key + "\n", "兩行": key + "\n" + key,
			"本體含引號": keyType + " " + body[:10] + "'" + body[11:],
		}},
		{"key_comment", func(p *DeployParams, v string) { p.KeyComment = v }, map[string]string{
			"空值": "", "65 字元": strings.Repeat("a", 65),
		}},
		{"previous_public_key", func(p *DeployParams, v string) { p.PreviousPublicKey = v }, map[string]string{
			"帶註解": key + " me", "結尾換行": key + "\n",
		}},
		{"source_restriction", func(p *DeployParams, v string) { p.SourceRestriction = v }, map[string]string{
			"主機名": "host.example", "萬用字元位址": "10.0.0.*", "否定式": "!10.0.0.1", "主機位元不為零": "10.0.0.1/24",
			"前綴長度 0": "0.0.0.0/0", "前綴超出": "10.0.0.0/33", "空項": "10.0.0.1,,10.0.0.2", "結尾逗號": "10.0.0.1,",
			"區域識別": "fe80::1%eth0", "未壓縮": "2001:db8:0:0:0:0:0:1", "大寫": "2001:DB8::1",
			"IPv6 形式的 IPv4": "::ffff:10.0.0.1", "引號": `10.0.0.1"`,
			"17 項": strings.TrimSuffix(strings.Repeat("10.0.0.1,", 17), ","),
		}},
	}
	for _, f := range fields {
		for _, values := range []map[string]string{hostileValues, f.extra} {
			for name, value := range values {
				t.Run(f.param+"/"+name, func(t *testing.T) {
					p := validDeploy(t)
					f.set(&p, value)
					script, err := BuildDeploy(p)
					assertParamError(t, script, err, f.param, model.ExecutorHostParamInvalid)
				})
			}
		}
	}
}

// TestBuildDeployRejectsExpectedUID 預期 uid 的形狀不合法時不產生腳本。
func TestBuildDeployRejectsExpectedUID(t *testing.T) {
	for name, uid := range map[string]int64{"負數": -1, "超出上限": maxHostUID + 1} {
		t.Run(name, func(t *testing.T) {
			p := validDeploy(t)
			p.ExpectedHostUID = &uid
			script, err := BuildDeploy(p)
			assertParamError(t, script, err, "host_uid", model.ExecutorHostHostValueInvalid)
		})
	}
}

// TestBuildRemoveRejectsMalformedParams 每一個欄位在兩種來源下都驗：該來源用不到的欄位可以留空，
// 帶了值就同樣要合形狀。
func TestBuildRemoveRejectsMalformedParams(t *testing.T) {
	key := testPublicKey(t)
	created, adopted := model.ExecutorHostOriginCreated, model.ExecutorHostOriginAdopted
	both := []string{created, adopted}
	fields := []struct {
		param, reason string
		set           func(*RemoveParams, string)
		// required 不可留空的來源
		required []string
		extra    map[string]string
	}{
		{"account", model.ExecutorHostParamInvalid, func(p *RemoveParams, v string) { p.Account = v }, both, nil},
		{"origin", model.ExecutorHostParamInvalid, func(p *RemoveParams, v string) { p.Origin = v }, both, map[string]string{"未登錄": "other"}},
		{"marker", model.ExecutorHostParamInvalid, func(p *RemoveParams, v string) { p.Marker = v }, both, map[string]string{"過短": "abc"}},
		{"host_home", model.ExecutorHostHostValueInvalid, func(p *RemoveParams, v string) { p.HostHome = v }, []string{created}, map[string]string{
			"相對路徑": "home/x", "256 字元": "/" + strings.Repeat("a", 255), "絕對路徑含空白": "/home/a b",
			"絕對路徑含引號": "/home/a'b", "絕對路徑含命令替換": "/home/$(id)", "絕對路徑含換行": "/home/a\n/b", "冒號": "/home/a:b",
		}},
		{"deployed_public_key", model.ExecutorHostParamInvalid, func(p *RemoveParams, v string) { p.DeployedPublicKey = v }, []string{adopted}, map[string]string{
			"帶註解": key + " me", "格式不合的文字": "not a key",
		}},
	}
	for _, origin := range both {
		for _, f := range fields {
			reject := func(name, value string) {
				t.Run(origin+"/"+f.param+"/"+name, func(t *testing.T) {
					p := validRemove(t, origin)
					f.set(&p, value)
					script, err := BuildRemove(p)
					assertParamError(t, script, err, f.param, f.reason)
				})
			}
			for _, values := range []map[string]string{hostileValues, f.extra} {
				for name, value := range values {
					reject(name, value)
				}
			}
			if slices.Contains(f.required, origin) {
				reject("空值", "")
			}
		}
		for name, uid := range map[string]int64{"負數": -1, "超出上限": maxHostUID + 1} {
			t.Run(origin+"/host_uid/"+name, func(t *testing.T) {
				p := validRemove(t, origin)
				p.HostUID = &uid
				script, err := BuildRemove(p)
				assertParamError(t, script, err, "host_uid", model.ExecutorHostHostValueInvalid)
			})
		}
	}
}

// TestBuildRemoveNeedsWholeRecord uid 與家目錄的紀錄要就都有、要就都沒有；都沒有時只憑標記。
func TestBuildRemoveNeedsWholeRecord(t *testing.T) {
	p := validRemove(t, model.ExecutorHostOriginCreated)
	p.HostUID = nil
	script, err := BuildRemove(p)
	assertParamError(t, script, err, "host_uid", model.ExecutorHostHostValueInvalid)
	p = validRemove(t, model.ExecutorHostOriginCreated)
	p.HostHome = ""
	script, err = BuildRemove(p)
	assertParamError(t, script, err, "host_home", model.ExecutorHostHostValueInvalid)
	p.HostUID, p.Marker = nil, ""
	script, err = BuildRemove(p)
	assertParamError(t, script, err, "marker", model.ExecutorHostParamInvalid)
}

// TestBuildRejectsQuoteInEveryField 列舉參數結構的每一個字串欄位，單引號放在原本合法的值的開頭、中間與結尾。
// 日後新增的欄位也會被列舉到，沒有驗證就轉紅。
func TestBuildRejectsQuoteInEveryField(t *testing.T) {
	quoted := func(t *testing.T, params any, build func() (Script, error)) {
		v := reflect.ValueOf(params).Elem()
		tested := 0
		for i := range v.NumField() {
			field := v.Field(i)
			if field.Kind() != reflect.String {
				continue
			}
			valid := field.String()
			for _, value := range []string{"'", "'" + valid, valid + "'", valid[:len(valid)/2] + "'" + valid[len(valid)/2:], valid + "';id;'"} {
				field.SetString(value)
				script, err := build()
				var pe *ParamError
				if !errors.As(err, &pe) || len(script.Text) != 0 {
					t.Errorf("%s = %q 應被拒且不產生腳本，得到 %v", v.Type().Field(i).Name, value, err)
				}
			}
			field.SetString(valid)
			tested++
		}
		if _, err := build(); err != nil || tested < 5 {
			t.Fatalf("還原後應通過（%v），列舉到的字串欄位 %d 個", err, tested)
		}
	}
	for _, adopt := range []bool{false, true} {
		t.Run(fmt.Sprintf("佈署/接管=%v", adopt), func(t *testing.T) {
			p := validDeploy(t)
			p.Adopt, p.PreviousPublicKey, p.SourceRestriction = adopt, testPublicKey(t), "10.0.0.0/8"
			quoted(t, &p, func() (Script, error) { return BuildDeploy(p) })
		})
	}
	for _, origin := range []string{model.ExecutorHostOriginCreated, model.ExecutorHostOriginAdopted} {
		t.Run("移除/"+origin, func(t *testing.T) {
			p := validRemove(t, origin)
			quoted(t, &p, func() (Script, error) { return BuildRemove(p) })
		})
	}
}

// TestScriptHeadHasOnlyShapedValues 腳本開頭的變數指定恰為預期的那幾個，每一個值都符合該變數的形狀；
// 移除的腳本不含該來源用不到的欄位。
func TestScriptHeadHasOnlyShapedValues(t *testing.T) {
	key := `ssh-ed25519 [A-Za-z0-9+/]+={0,2}`
	fixed := map[string]string{
		"CX_PREFIX": `CXR-[0-9a-f]{32}`, "CX_RULE_NAME": `[a-z0-9][a-z0-9_-]*`, "CX_GECOS_PREFIX": `[A-Za-z0-9][A-Za-z0-9 _-]*`,
		"CX_LIMIT_SECONDS": `[1-9][0-9]{0,4}`, "CX_DIAG_MAX": `[1-9][0-9]{0,4}`, "CX_KEY_MAX": `[1-9][0-9]{0,4}`,
	}
	deploy := map[string]string{
		"CX_ACCOUNT": `[a-z_][a-z0-9_-]*`, "CX_MARKER": `[0-9a-f]{32}`, "CX_KEY": key, "CX_KEY_COMMENT": `[A-Za-z0-9._-]+`,
		"CX_OLD_KEY": `(` + key + `)?`, "CX_SOURCES": `[0-9a-f.:/,]*`, "CX_ADOPT": `[01]`, "CX_EXPECT_UID": `[0-9]*`,
	}
	created := map[string]string{
		"CX_ACCOUNT": deploy["CX_ACCOUNT"], "CX_ORIGIN": "created", "CX_MARKER": deploy["CX_MARKER"], "CX_UID": `[0-9]+`, "CX_HOME": `/[A-Za-z0-9/._-]*`,
	}
	adopted := map[string]string{"CX_ACCOUNT": deploy["CX_ACCOUNT"], "CX_ORIGIN": "adopted", "CX_MARKER": deploy["CX_MARKER"], "CX_OLD_KEY": key}
	assignment := regexp.MustCompile(`(?m)^(CX_[A-Z_]+)=(.*)$`)
	check := func(name string, want map[string]string, s Script, err error) {
		t.Run(name, func(t *testing.T) {
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for _, m := range assignment.FindAllStringSubmatch(string(s.Text), -1) {
				shape, ok := fixed[m[1]]
				if !ok {
					shape, ok = want[m[1]]
				}
				if !ok || got[m[1]] {
					t.Errorf("不在預期內或重複的變數指定: %s", m[1])
				}
				if !regexp.MustCompile(`\A'(?:` + shape + `)'\z`).MatchString(m[2]) {
					t.Errorf("%s 的值不合形狀: %s", m[1], m[2])
				}
				got[m[1]] = true
			}
			if len(got) != len(fixed)+len(want) {
				t.Errorf("變數指定 %d 個，預期 %d 個: %v", len(got), len(fixed)+len(want), got)
			}
		})
	}
	p := validDeploy(t)
	s, err := BuildDeploy(p)
	check("佈署", deploy, s, err)
	uid := int64(1001)
	p.Adopt, p.PreviousPublicKey, p.SourceRestriction, p.ExpectedHostUID = true, testPublicKey(t), "10.0.0.0/8,2001:db8::1", &uid
	s, err = BuildDeploy(p)
	check("佈署/選填欄位都帶", deploy, s, err)
	s, err = BuildRemove(validRemove(t, model.ExecutorHostOriginCreated))
	check("移除/created", created, s, err)
	markerOnly := map[string]string{"CX_ACCOUNT": deploy["CX_ACCOUNT"], "CX_ORIGIN": "created", "CX_MARKER": deploy["CX_MARKER"]}
	s, err = BuildRemove(RemoveParams{Account: account, Origin: model.ExecutorHostOriginCreated, Marker: testMarker})
	check("移除/created 只憑標記", markerOnly, s, err)
	s, err = BuildRemove(validRemove(t, model.ExecutorHostOriginAdopted))
	check("移除/adopted", adopted, s, err)
	s, err = BuildRemove(RemoveParams{Account: account, Origin: model.ExecutorHostOriginAdopted, Marker: testMarker, DeployedPublicKey: testPublicKey(t)})
	check("移除/adopted 只帶用得到的欄位", adopted, s, err)
}

func TestBuildAcceptsWellFormedParams(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{"ed25519": testPublicKey(t), "rsa": publicKeyLine(t, &rsaKey.PublicKey)}
	for name, curve := range map[string]elliptic.Curve{"p256": elliptic.P256(), "p384": elliptic.P384(), "p521": elliptic.P521()} {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = publicKeyLine(t, &k.PublicKey)
	}
	for name, key := range keys {
		t.Run("公鑰/"+name, func(t *testing.T) {
			p := validDeploy(t)
			p.PublicKey, p.PreviousPublicKey = key, key
			assertBuilt(t, key)(BuildDeploy(p))
		})
	}
	for _, account := range []string{"a", "_svc", "custodexa-exec", "root", strings.Repeat("a", 32)} {
		t.Run("帳號/"+account, func(t *testing.T) {
			p := validDeploy(t)
			p.Account = account
			assertBuilt(t, account)(BuildDeploy(p))
		})
	}
	for _, uid := range []int64{0, maxHostUID} {
		t.Run("預期 uid/"+strconv.FormatInt(uid, 10), func(t *testing.T) {
			p := validDeploy(t)
			p.ExpectedHostUID = &uid
			assertBuilt(t, strconv.FormatInt(uid, 10))(BuildDeploy(p))
		})
	}
	for _, sources := range []string{
		"10.0.0.1", "10.0.0.0/8", "2001:db8::1", "2001:db8::/32", "192.0.2.5,10.0.0.0/8,2001:db8::/32",
		strings.TrimSuffix(strings.Repeat("10.0.0.1,", 16), ","),
	} {
		t.Run("來源/"+sources, func(t *testing.T) {
			p := validDeploy(t)
			p.SourceRestriction = sources
			assertBuilt(t, sources)(BuildDeploy(p))
		})
	}
	for _, origin := range []string{model.ExecutorHostOriginCreated, model.ExecutorHostOriginAdopted} {
		t.Run("移除/"+origin, func(t *testing.T) {
			assertBuilt(t, origin)(BuildRemove(validRemove(t, origin)))
		})
	}
}

// assertBuilt 腳本有產生、值以單引號包住出現一次以上、前綴每次不同。
func assertBuilt(t *testing.T, value string) func(Script, error) {
	return func(s Script, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(s.Text, []byte("='"+value+"'\n")) {
			t.Errorf("腳本沒有值 %q 的變數指定", value)
		}
		if !bytes.Contains(s.Text, []byte("CX_PREFIX='"+s.ResultPrefix+"'\n")) || len(s.ResultPrefix) != len("CXR-")+2*resultPrefixBytes {
			t.Errorf("結果列前綴不符: %q", s.ResultPrefix)
		}
	}
}

func TestHostReportedValues(t *testing.T) {
	for raw, want := range map[string]int64{"0": 0, "1000": 1000, "4294967294": maxHostUID} {
		if got, err := ParseHostUID(raw); err != nil || got != want {
			t.Errorf("ParseHostUID(%q) = %d, %v", raw, got, err)
		}
	}
	bad := map[string]string{"空值": "", "負數": "-1", "正號": "+1", "前導零": "01", "超出上限": "4294967295", "十六進位": "0x10", "小數": "1.0"}
	for _, values := range []map[string]string{hostileValues, bad} {
		for name, raw := range values {
			if _, err := ParseHostUID(raw); err == nil {
				t.Errorf("uid 應拒絕 %s", name)
			}
		}
	}
	for _, home := range []string{"/", "/home/custodexa-exec", "/srv/users/a.b_c-d"} {
		if err := ValidateHostHome(home); err != nil {
			t.Errorf("家目錄 %q 應通過: %v", home, err)
		}
	}
	for name, raw := range hostileValues {
		if err := ValidateHostHome("/home/" + raw); err == nil {
			t.Errorf("家目錄應拒絕 %s", name)
		}
	}
}

func TestValidateLoginPassword(t *testing.T) {
	for name, pw := range map[string]string{"換行": "a\nb", "結尾換行": "a\n", "歸位": "a\rb", "空字元": "a\x00b"} {
		err := ValidateLoginPassword([]byte(pw))
		assertParamError(t, Script{}, err, "login_password", model.ExecutorHostLoginSecretInvalid)
		if strings.Contains(err.Error(), pw) {
			t.Errorf("%s：錯誤訊息不應含密碼", name)
		}
	}
	for _, pw := range []string{"", "plain", `p'a"s\s $w;o|r&d`, "密碼"} {
		if err := ValidateLoginPassword([]byte(pw)); err != nil {
			t.Errorf("應通過: %v", err)
		}
	}
}
