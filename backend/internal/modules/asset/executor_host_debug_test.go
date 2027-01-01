package asset

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/custodexa/backend/internal/model"
)

// 六種分類各一例，另加沒有回應與同時有幾種訊息時的取捨。
func TestHostMessageClasses(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		exit int
		want string
	}{
		"需要密碼":         {sudoNeedsPassword, 1, "password_required"},
		"不允許執行":        {sudoNotAllowed, 1, "not_allowed"},
		"沒有權限":         {sudoNoRights, 1, "not_allowed"},
		"密碼正確但不在規則中":   {"login is not in the sudoers file.  This incident will be reported.\n", 1, "not_allowed"},
		"規則只給別台主機":     {"login is not allowed to run sudo on fixture.  This incident will be reported.\n", 1, "not_allowed"},
		"密碼不對，再問一次":    {"\nSorry, try again.\n", -1, "password_required"},
		"要求終端機":        {sudoNeedsTTY, 1, "tty_required"},
		"找不到指令":        {"sudo: sh: command not found\n", 1, "not_found"},
		"結束碼 127":      {"odd\n", 127, "not_found"},
		"權限不足":         {"sh: 0: Permission denied\n", 126, "permission_denied"},
		"密碼不對之後說不在規則中": {"Sorry, try again.\nlogin is not in the sudoers file.\n", 1, "not_allowed"},
		"密碼不對之後要求終端機":  {"Sorry, try again.\n" + sudoNeedsTTY, 1, "tty_required"},
		"規則檔本身有問題":     {"sudo: /etc/sudoers is world writable\nsudo: no valid sudoers sources found, quitting\n", 1, "other"},
		"其他":           {"blocked by policy\n", 1, "other"},
		"只有空白":         {" \r\n\t\n", 1, "none"},
		"沒有回應":         {"", 1, "none"},
		"啟動檔先印了別的":     {"welcome\n" + sudoNeedsPassword, 1, "password_required"},
		"不允許優先於要密碼":    {sudoNeedsPassword + sudoNotAllowed, 1, "not_allowed"},
	} {
		s := &hostSession{cmd: hostNoPassword, exit: tc.exit}
		write := s.stderr(nil)
		// 逐位元組送達，辨認不依賴封包
		for _, b := range []byte(tc.text) {
			write([]byte{b})
		}
		assert.Equal(t, tc.want, s.message(), name)
		d := s.debugInfo(nil, hostNames{})
		assert.Equal(t, tc.want == "other", d.SudoMessageExcerpt != "", name+"：只有「其他」留片段")
	}
}

func TestHostExcerptMasking(t *testing.T) {
	names := hostNames{accounts: []string{"ops-login", "cx-exec", "al", "svcops@corp.example", `ADCORP\deployer`}, hosts: []string{"db-prod-01", "正式-core7", "db.corp.example", "10.20.30.40", "fd00:1::9"}}
	long := strings.Repeat("word ", 60)
	for name, tc := range map[string]struct {
		raw, password, want string
	}{
		"沒有敏感內容":        {"policy plugin refused (code 12)", "", "policy plugin refused (code 12)"},
		"控制字元與跳脫序列":     {"\x1b[31mblocked\x07\r\nby\tpolicy\x00", "", "[31mblocked by policy"},
		"只有非 ASCII":     {"權限被拒絕", "", ""},
		"夾雜非 ASCII":     {"錯誤 blocked 原因", "", "blocked"},
		"帳號名":           {"user ops-login and CX-EXEC refused", "", "user <account> and <account> refused"},
		"短帳號名只比整個詞":     {"al failed, algorithm unknown", "", "<account> failed, algorithm unknown"},
		"主機名與網域":        {"on db-prod-01.internal.example: DB-PROD-01", "", "on <host>: <host>"},
		"網域名稱的第一段":      {"host db.corp.example (db)", "", "host <host> (<host>)"},
		"含非 ASCII 的主機名": {"at core7 node", "", "at <host> node"},
		"平台上的位址":        {"from 10.20.30.40 to fd00:1::9", "", "from <address> to <address>"},
		"其他 IPv4":       {"peer 192.0.2.77:22, 198.51.100.0/24", "", "peer <address>:22, <address>/24"},
		"其他 IPv6":       {"peer 2001:db8:0:1:2:3:4:5 and fe80::1%eth0 and ::1", "", "peer <address> and <address> and <address>"},
		"時間不是位址":        {"at 12:34:56 failed", "", "at 12:34:56 failed"},
		"公鑰":            {"key ssh-ed25519 AAAAC3NzaC1lZDI1 refused", "", "key <redacted> refused"},
		"私鑰":            {"x -----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", "", "x <redacted>"},
		"指紋":            {"got SHA256:abc+/def=", "", "got <redacted>"},
		"長隨機字串":         {"ticket 9f86d081884c7d659a2feaa0c55ad015 used", "", "ticket <redacted> used"},
		"指名的秘密":         {"token=abc123 password: hunter2 ok", "", "<redacted> <redacted> ok"},
		"代號不會再被比對":      {"ops-login ops-login", "", "<account> <account>"},
		"含斜線的長金鑰":       {"key ABCDEFGHIJ1234567890KLMNO/restOfKey1234x end", "", "key <redacted> end"},
		"前段沒有數字的長金鑰":    {"key AbCdEfGhIjKlMnOpQrStUvWxYz/restOfKey1234x end", "", "key <redacted> end"},
		"斜線把金鑰切得很碎":     {"key aB3dE5/gH7jK9mN1pQ3/sT5vW7y end", "", "key <redacted> end"},
		"不到 40 字元的金鑰":   {"key ABCDEFGHIJ1234567890KLMNO/short end", "", "key <redacted> end"},
		"一般路徑不是金鑰":      {"no /usr/lib/python3/dist-packages here", "", "no /usr/lib/python3/dist-packages here"},
		"帳號帶網域":         {"refused svcops and corp.example", "", "refused <account> and <account>"},
		"帳號帶反斜線網域":      {"refused deployer in ADCORP", "", "refused <account> in <account>"},
		"主機自己的名稱":       {"sudo: unable to resolve host realdb07: Name or service not known", "", "sudo: unable to resolve host <host>: Name or service not known"},
		"敘述句裡的密碼":       {"password is Hunter2xyz now", "", "<redacted> now"},
		"Bearer 之後的值":   {"Authorization: Bearer abc123def456 end", "", "Authorization: <redacted> end"},
		"說明密碼狀態的句子":     {"your password is expired", "", "your password is expired"},
		"說明密碼將到期的句子":    {"your password is about to expire", "", "your password is about to expire"},
		"說明密碼被改的句子":     {"password was changed by policy", "", "password was changed by policy"},
		"過去式的敘述句":       {"password was Hunter2xyz ok", "", "<redacted> ok"},
		"引號裡的密碼":        {"password 'Hunter2 xyz' rejected", "", "<redacted> rejected"},
		"簡寫的欄位名":        {"pass=Hunter2xyz pass: Hunter2xyz ok", "", "<redacted> <redacted> ok"},
		"其他欄位名":         {"credential=abc secret_key: abc aws_secret_access_key = abc ok", "", "<redacted> <redacted> aws_<redacted> ok"},
		"不是欄位名":         {"tests passed: 3", "", "tests passed: 3"},
		"Basic 之後的值":    {"Authorization: Basic c3ZjOkh1= end", "", "<redacted> end"},
		"網址裡的帳號密碼":      {"at https://svc:Hunter2@repo.example/x end", "", "at https<redacted>repo.example/x end"},
		"雲端存取金鑰":        {"key AKIAIOSFODNN7EXAMPLE used", "", "key <redacted> used"},
		"主機自己的名稱再次出現":   {"unable to resolve host realdb07: x realdb07.lan refused", "", "unable to resolve host <host>: x <host> refused"},
		"截到 200 字元":     {long, "", long[:200]},
		"含密碼整段丟棄":       {"denied for S3cret!x now", "S3cret!x", ""},
		"大小寫不同的密碼":      {"denied for s3CRET!X now", "S3cret!x", ""},
		"密碼跨過第 200 字":   {strings.Repeat("a", 195) + "S3cret!x", "S3cret!x", ""},
		"密碼含中文":         {"denied 密碼abc片段xyz", "密碼abc片段xyz", ""},
		"密碼的中文被主機換掉":    {"denied ??abc?? xyz", "密碼abc片段xyz", ""},
		"密碼只有一段出現":      {"saw xyz here", "密碼abc片段xyz", ""},
		"密碼含定位字元":       {"denied ab\tcd", "ab\tcd", ""},
		"定位字元變成空白":      {"denied ab cd", "ab\tcd", ""},
		"密碼全是中文":        {"blocked", "密碼密碼", ""},
		"密碼與訊息無關":       {"blocked by policy", "S3cret!x", "blocked by policy"},
	} {
		got := hostExcerpt([]byte(tc.raw), []byte(tc.password), names)
		assert.Equal(t, tc.want, got, name)
		assert.LessOrEqual(t, len(got), 200, name)
	}
	for _, name := range []string{"", ".", "*", "a.b", "(", "a", "--"} {
		assert.NotPanics(t, func() { hostMask("x (a) a.b *", hostNames{accounts: []string{name}, hosts: []string{name}}) }, name)
	}
}

// 送過密碼，或訊息超過保留的長度，就只留分類。
func TestHostExcerptOmitted(t *testing.T) {
	s := &hostSession{exit: 1, raw: []byte("blocked"), cmd: hostPassword}
	assert.Equal(t, "blocked", s.debugInfo([]byte("pw-unrelated"), hostNames{}).SudoMessageExcerpt)
	s.passwordBegun = true
	d := s.debugInfo([]byte("pw-unrelated"), hostNames{})
	assert.Equal(t, []string{"other", ""}, []string{d.SudoMessage, d.SudoMessageExcerpt})

	s = &hostSession{exit: 1, cmd: hostNoPassword}
	write := s.stderr(nil)
	write([]byte(strings.Repeat("x", hostMessageKeep)))
	assert.False(t, s.overflow)
	write([]byte("y"))
	assert.True(t, s.overflow)
	assert.Len(t, s.raw, hostMessageKeep)
	d = s.debugInfo(nil, hostNames{})
	assert.Equal(t, []string{"other", ""}, []string{d.SudoMessage, d.SudoMessageExcerpt})
	// 保留的部分之外才出現的固定訊息照樣認得
	write([]byte(sudoNotAllowed))
	assert.Equal(t, model.ExecutorHostMessageNotAllowed, s.message())
}

// 只收下一部分就斷的輸入端。
type cutInput struct{ got []byte }

func (c *cutInput) Write(p []byte) (int, error) {
	c.got = append(c.got, p[:8]...)
	return 8, errors.New("closed")
}
func (*cutInput) Close() error { return nil }

// 密碼只寫出一部分就失敗：主機可能回顯那一段，比對完整密碼找不到，所以不留片段。原因碼的判定不變。
func TestHostExcerptOmittedAfterPartialPassword(t *testing.T) {
	password := []byte("Zq9-secret-login")
	in := &cutInput{}
	s := &hostSession{cmd: hostPassword, ctx: context.Background(), timeout: time.Minute, deadline: time.Now().Add(time.Minute), in: in, exit: -1, timer: time.NewTimer(time.Minute)}
	write := s.stderr(password)
	write([]byte(hostPrompt))
	write([]byte("\npolicy refused " + string(in.got) + "\n"))
	assert.Equal(t, "Zq9-secr", string(in.got))
	assert.False(t, s.passwordSent)
	assert.Equal(t, model.ExecutorHostRootNotReady, (&hostConnection{}).notReady(context.Background(), s))
	d := s.debugInfo(password, hostNames{})
	assert.Equal(t, []string{"other", ""}, []string{d.SudoMessage, d.SudoMessageExcerpt})
}
