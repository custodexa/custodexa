package asset

import (
	"bytes"
	"log"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/custodexa/backend/internal/model"
)

// 取得 root 失敗時的偵錯資訊：平台自己知道的、主機訊息的分類與遮蔽過的片段，以及偵錯查詢的結果。

const (
	// 記憶體中保留的主機訊息，只供分類與取片段；超過時不留片段
	hostMessageKeep = 4096
	hostExcerptMax  = 200
)

// hostNames 平台已知、要從主機訊息裡換成代號的名稱。
type hostNames struct {
	accounts, hosts []string
}

// diagnose 組出偵錯資訊，需要時執行偵錯查詢。r 的原因與「腳本沒有送出」在這之前已定，這裡只補上 Cause 與 Debug；
// 途中 panic 時維持已組好的部分。
func (c *hostConnection) diagnose(s *hostSession, password []byte, r *hostRunResult) {
	defer func() {
		if recover() != nil {
			log.Printf("[ExecutorHostItem] debug info panic recovered")
		}
	}()
	d := s.debugInfo(password, c.names)
	d.Reason, d.Elapsed = r.Reason, model.ExecutorHostDebugElapsed{Connect: c.dialed.Milliseconds(), Escalate: time.Since(c.began).Milliseconds()}
	d.Probe = model.ExecutorHostProbeIncomplete
	// 定案時就要有登入方式，不等撥號結束才補
	r.Debug, r.Secret = d, d.Secret
	if s.notAllowed {
		r.Cause = model.ExecutorHostCauseShellDenied
	}
	rules, skip := hostProbePlan(r.Reason, s)
	proceed := false
	if skip == "" {
		proceed, skip = c.settle(*r)
	}
	if skip != "" {
		d.Probe, d.ProbeSkipped = model.ExecutorHostProbeSkipped, skip
		return
	}
	if !proceed {
		return
	}
	start, run := time.Now(), c.probe
	if c.probeWith != nil {
		run = c.probeWith
	}
	p := run(rules)
	took := time.Since(start).Milliseconds()
	d.Elapsed.Probe, d.System, d.Rules = &took, p.system, p.rules
	if p.done {
		d.Probe = model.ExecutorHostProbeDone
	}
	if r.Cause == "" {
		r.Cause = hostCause(s, d.SudoMessage, p)
	}
}

// hostCause 依查詢結果判斷細分，第一個符合的為準；看不出來就留空。主機回報不允許執行的不必等查詢，在 diagnose 已先判定。
func hostCause(s *hostSession, message string, p hostProbeResult) string {
	if !p.done {
		return ""
	}
	if s.needsPassword && p.rules != nil && p.rules.Sh == model.ExecutorHostDebugNo {
		switch p.rules.Su {
		case model.ExecutorHostDebugYes:
			return model.ExecutorHostCauseSuOnly
		case model.ExecutorHostDebugNo:
			return model.ExecutorHostCauseShellDenied
		}
	}
	if p.rules != nil && p.rules.Noexec == model.ExecutorHostDebugYes && message == model.ExecutorHostMessagePermissionDenied {
		return model.ExecutorHostCauseNoexec
	}
	if p.noninteractive {
		return model.ExecutorHostCauseNoninteractive
	}
	return ""
}

// debugInfo 不必再問主機就知道的部分。
func (s *hostSession) debugInfo(password []byte, names hostNames) *model.ExecutorHostDebugInfo {
	d := &model.ExecutorHostDebugInfo{Format: model.ExecutorHostDebugFormat, StoppedAt: model.ExecutorHostStepConnect,
		RootVia: model.ExecutorHostRootViaSudo, Secret: model.ExecutorHostSecretKey, SudoExitCode: hostExitCode(s),
		SudoValidateExitCode: hostExitCode(s.validated), PasswordPrompts: s.prompts, RootReady: s.reached, SudoMessage: s.message()}
	if s.cmd == hostRoot {
		d.RootVia = model.ExecutorHostRootViaRoot
	}
	if len(password) > 0 {
		d.Secret = model.ExecutorHostSecretPassword
	}
	if d.SudoMessage == model.ExecutorHostMessageOther && !s.passwordBegun && !s.overflow {
		d.SudoMessageExcerpt = hostExcerpt(s.raw, password, names)
	}
	return d
}

func hostExitCode(s *hostSession) *int {
	if s == nil || s.exit < 0 {
		return nil
	}
	code := s.exit
	return &code
}

// message 主機在標準錯誤回應的分類。同時有幾種時，取對原因最有用的那一種。
func (s *hostSession) message() string {
	text := bytes.ToLower(s.raw)
	switch {
	case s.notAllowed || s.denied ||
		// 密碼正確而規則不含這個帳號或這台主機時的說法，只用在分類，不影響原因碼
		bytes.Contains(text, []byte("is not in the sudoers file")) || bytes.Contains(text, []byte("is not allowed to run sudo on")):
		return model.ExecutorHostMessageNotAllowed
	case s.tty:
		return model.ExecutorHostMessageTTYRequired
	case s.needsPassword || s.incorrect ||
		// 第一次密碼不對時 sudo 先說這句再問一次，平台在那時就停，等不到最後的總結
		bytes.Contains(text, []byte("sorry, try again")):
		return model.ExecutorHostMessagePasswordRequired
	case s.exit == 127 || bytes.Contains(text, []byte("not found")):
		return model.ExecutorHostMessageNotFound
	case bytes.Contains(text, []byte("permission denied")):
		return model.ExecutorHostMessagePermissionDenied
	case len(bytes.TrimSpace(text)) == 0:
		return model.ExecutorHostMessageNone
	}
	return model.ExecutorHostMessageOther
}

// hostCleanText 只留可列印的 ASCII，其餘換成空白，連續的空白併為一個。
func hostCleanText(b []byte) string {
	return strings.Join(strings.FieldsFunc(string(b), func(c rune) bool { return c <= ' ' || c > '~' }), " ")
}

// hostExcerpt 主機訊息可以保存的片段：至多 200 字元，已遮蔽。含登入密碼，或無法排除時整段丟棄。
// 密碼先以原始位元組比對，再以同樣清理過的比一次：密碼可以含中文或定位字元，清理之後各段會分開。
func hostExcerpt(raw, password []byte, names hostNames) string {
	text := hostCleanText(raw)
	if len(password) > 0 {
		clean := hostCleanText(password)
		if clean == "" || bytes.Contains(raw, password) || containsFold(text, clean) {
			return ""
		}
		if clean != string(password) && slices.ContainsFunc(strings.Fields(clean), func(part string) bool { return containsFold(text, part) }) {
			return ""
		}
	}
	text = hostMask(text, names)
	return text[:min(len(text), hostExcerptMax)]
}

func containsFold(text, part string) bool {
	return strings.Contains(strings.ToLower(text), strings.ToLower(part))
}

// hostSecretWords 後面會接秘密的欄位名與用語
const hostSecretWords = `password|passwd|passphrase|pass|pwd|token|secret|credentials?|api[_-]?key`

var (
	hostIPv4Text = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
	hostIPv6Text = regexp.MustCompile(`[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?:%[0-9A-Za-z_.-]+)?`)
	hostKeyText  = []*regexp.Regexp{
		regexp.MustCompile(`-----BEGIN .*`),
		regexp.MustCompile(`(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[0-9a-z-]+|sk-[0-9a-z@.-]+)(?: +\S+)?`),
		regexp.MustCompile(`(?:SHA256|MD5):\S+`),
		regexp.MustCompile(`(?i)(?:` + hostSecretWords + `)(?:[_-][\w-]*)? *[=:] *\S+`),
		regexp.MustCompile(`(?i)(?:` + hostSecretWords + `) +(?:"[^"]*"|'[^']*')`),
		regexp.MustCompile(`(?i)\bbearer +\S+`),
		regexp.MustCompile(`(?i)authorization: *basic +\S+`),
		regexp.MustCompile(`://\S+@`),
		regexp.MustCompile(`\bA(?:KIA|SIA)[A-Z0-9]{16}\b`),
	}
	// hostSaidText 敘述句裡的密碼；後面接的是狀態而不是值時不遮
	hostSaidText   = regexp.MustCompile(`(?i)(?:` + hostSecretWords + `) +(?:is|was):? +(\S+)`)
	hostSaidStatus = regexp.MustCompile(`(?i)^(?:a|an|the|not|too|now|about|changed|empty|expired|incorrect|invalid|locked|missing|needed|rejected|required|reset|unset|wrong)[.,;:!]*$`)
	// hostSelfText 主機查不到自己的名稱時印出的句子；那個名稱可能與平台上的不同
	hostSelfText   = regexp.MustCompile(`(?i)unable to resolve host(?:name)?:? +([A-Za-z0-9._-]+)`)
	hostRandomText = regexp.MustCompile(`[A-Za-z0-9+/=_-]{24,}`)
)

const (
	hostMaskAccount = "<account>"
	hostMaskHost    = "<host>"
	hostMaskAddress = "<address>"
	hostMaskSecret  = "<redacted>"
)

// hostMask 先標出每個字元屬於哪一種，再一次換成代號：後標的蓋過先標的，換上的代號不會再被比對。
func hostMask(text string, names hostNames) string {
	marks := make([]string, len(text))
	mark := func(spans [][]int, kind string) {
		for _, span := range spans {
			for i := span[0]; i < span[1]; i++ {
				marks[i] = kind
			}
		}
	}
	for _, v := range hostNameParts(names.accounts) {
		mark(hostNameText(v, false).FindAllStringIndex(text, -1), hostMaskAccount)
	}
	hosts := slices.Clone(names.hosts)
	for _, m := range hostSelfText.FindAllStringSubmatch(text, -1) {
		hosts = append(hosts, m[1])
	}
	for _, v := range hostNameParts(hosts) {
		if net.ParseIP(v) != nil {
			mark(hostNameText(v, false).FindAllStringIndex(text, -1), hostMaskAddress)
			continue
		}
		mark(hostNameText(v, true).FindAllStringIndex(text, -1), hostMaskHost)
	}
	mark(hostIPv4Text.FindAllStringIndex(text, -1), hostMaskAddress)
	for _, span := range hostIPv6Text.FindAllStringIndex(text, -1) {
		if v := text[span[0]:span[1]]; strings.Contains(v, "::") || strings.Count(v, ":") >= 5 {
			mark([][]int{span}, hostMaskAddress)
		}
	}
	for _, span := range hostSelfText.FindAllStringSubmatchIndex(text, -1) {
		mark([][]int{span[2:4]}, hostMaskHost)
	}
	for _, span := range hostRandomText.FindAllStringIndex(text, -1) {
		if hostLooksRandom(text[span[0]:span[1]]) {
			mark([][]int{span}, hostMaskSecret)
		}
	}
	for _, span := range hostSaidText.FindAllStringSubmatchIndex(text, -1) {
		if !hostSaidStatus.MatchString(text[span[2]:span[3]]) {
			mark([][]int{span[:2]}, hostMaskSecret)
		}
	}
	for _, re := range hostKeyText {
		mark(re.FindAllStringIndex(text, -1), hostMaskSecret)
	}
	return hostApplyMarks(text, marks)
}

func hostApplyMarks(text string, marks []string) string {
	var out strings.Builder
	for i := range len(text) {
		switch {
		case marks[i] == "":
			out.WriteByte(text[i])
		case i == 0 || marks[i-1] != marks[i]:
			out.WriteString(marks[i])
		}
	}
	return out.String()
}

// hostLooksRandom 夠長的一串是不是金鑰。金鑰可以含斜線，一般路徑也有，所以較短的要看起來像亂數：某一段本身就夠長而且含
// 數字，或同時有大小寫與數字。
func hostLooksRandom(v string) bool {
	const digits = "0123456789"
	if len(v) >= 40 || strings.ContainsAny(v, digits) && strings.ToLower(v) != v && strings.ToUpper(v) != v {
		return true
	}
	return slices.ContainsFunc(strings.Split(v, "/"), func(part string) bool { return len(part) >= 24 && strings.ContainsAny(part, digits) })
}

// hostNameParts 名稱經過與訊息相同的清理；含非 ASCII 字元的只剩片段，逐段比對。帳號帶的網域拆開比對，網域名稱另取第一段。
func hostNameParts(names []string) []string {
	var out []string
	for _, v := range names {
		clean := hostCleanText([]byte(v))
		if clean != v {
			for _, part := range strings.Fields(clean) {
				out = append(out, strings.Trim(part, "-_."))
			}
		}
		for _, part := range append([]string{clean}, strings.FieldsFunc(clean, func(c rune) bool { return c == '@' || c == '\\' })...) {
			out = append(out, part)
			if label, _, ok := strings.Cut(part, "."); ok && net.ParseIP(part) == nil {
				out = append(out, label)
			}
		}
	}
	out = slices.DeleteFunc(out, func(v string) bool { return v == "" })
	slices.Sort(out)
	return slices.Compact(out)
}

// hostNameText 比對一個名稱，不分大小寫。主機名稱連同相連的網域一起遮；兩個字元以內的名稱要獨立成詞才算，免得整段都被換掉。
func hostNameText(name string, host bool) *regexp.Regexp {
	pattern := regexp.QuoteMeta(name)
	switch {
	case len(name) < 3:
		pattern = `\b` + pattern + `\b`
	case host:
		pattern = `[A-Za-z0-9._-]*` + pattern + `[A-Za-z0-9._-]*`
	}
	return regexp.MustCompile(`(?i)` + pattern)
}
