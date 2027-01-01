package asset

import (
	"bytes"
	"io"
	"log"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/model"
)

// 取得 root 失敗之後的偵錯查詢：以同一條連線執行兩組固定的只讀指令。不送密碼、不寫檔、不重試，也不取得 root。
// 失敗的原因在查詢之前就定案並保存（見 diagnose），查詢逾時、斷線或 panic 都只影響偵錯資訊。

const (
	hostProbeSystemBegin = "CXP_SYSTEM_BEGIN"
	hostProbeSystemEnd   = "CXP_SYSTEM_END"
	hostProbeRulesBegin  = "CXP_RULES_BEGIN"
	hostProbeRulesEnd    = "CXP_RULES_END"

	// 系統與 sudo 的版本。os-release 逐列當文字讀，不載入：載入會執行檔案的內容。
	hostProbeSystem hostCommand = `env LC_ALL=C sh -c 'echo; echo ` + hostProbeSystemBegin +
		`; echo "uid $(id -u 2>/dev/null)"; echo "path $(command -v sudo 2>/dev/null)"` +
		`; sudo -V 2>/dev/null | { IFS= read -r l; printf "%s\n" "sudo $l"; }` +
		`; { while IFS= read -r l; do case "$l" in ID=*|VERSION_ID=*) printf "%s\n" "os $l";; esac; done; } 2>/dev/null </etc/os-release` +
		`; echo "kernel $(uname -sr 2>/dev/null)"; echo ` + hostProbeSystemEnd + `'`

	// sudo 規則。只在同一次動作的 hostValidate 已回 0 之後執行；規則列不出來就不逐項再問。
	// 規則寫成 su 加參數時，參數要相符才算允許，所以 su 與 su - 都問。
	hostProbeRules hostCommand = `env LC_ALL=C sh -c 'echo; echo ` + hostProbeRulesBegin +
		`; l=$(sudo -n -l 2>/dev/null); c=$?; echo "list $c"; if [ "$c" = 0 ]; then` +
		` sudo -n -l sh >/dev/null 2>&1; echo "sh $?"; sudo -n -l su >/dev/null 2>&1; echo "su $?"; sudo -n -l su - >/dev/null 2>&1; echo "su- $?";` +
		` printf "%s\n" "$l"; fi; echo ` + hostProbeRulesEnd + `'`

	// 兩組查詢合計的時限與輸出量，以及項目至少要剩多少時間才查。
	hostProbeTimeout = 10 * time.Second
	hostProbeLimit   = 16 << 10
	hostProbeMinLeft = 15 * time.Second
)

// hostProbeResult 查詢的結果。done 為假表示沒有做完，已取得的部分仍可用。
type hostProbeResult struct {
	done   bool
	system *model.ExecutorHostDebugSystem
	rules  *model.ExecutorHostDebugSudoers
	// noninteractive 指令正常結束，卻沒有執行平台要它做的事
	noninteractive bool
}

// hostProbePlan 失敗之後要查哪幾組；skip 非空表示不查及其原因。
func hostProbePlan(reason string, s *hostSession) (rules bool, skip string) {
	validated := s.validated != nil && s.validated.exit == 0
	switch reason {
	case model.ExecutorHostSudoMissing, model.ExecutorHostSudoRequiresTTY:
		return false, ""
	case model.ExecutorHostEscalationUnavailable:
		return validated, ""
	case model.ExecutorHostEscalationDenied:
		if s.passwordSent || s.validated != nil && !validated {
			return false, model.ExecutorHostProbeSkipNotNeeded
		}
		return validated, ""
	case model.ExecutorHostEscalationNeedsPassword, model.ExecutorHostEscalationPasswordRejected:
		return false, model.ExecutorHostProbeSkipNotNeeded
	}
	return false, model.ExecutorHostProbeSkipUnreliable
}

// probe 執行查詢，至多占用 hostProbeTimeout 加上關閉連線的寬限。時限到就關閉連線；之後這條連線不再使用。
func (c *hostConnection) probe(rules bool) hostProbeResult {
	limit := hostProbeTimeout
	if c.probeTimeout > 0 {
		limit = c.probeTimeout
	}
	defer time.AfterFunc(limit, c.close).Stop()
	out, done := make(chan hostProbeResult, 1), make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if recover() != nil {
				log.Printf("[ExecutorHostItem] debug query panic recovered")
			}
		}()
		out <- c.probeGroups(rules)
	}()
	if !c.settled(done) {
		return hostProbeResult{}
	}
	select {
	case r := <-out:
		return r
	default:
		return hostProbeResult{}
	}
}

func (c *hostConnection) probeGroups(rules bool) (r hostProbeResult) {
	left := hostProbeLimit
	text, ended := c.query(hostProbeSystem, &left)
	lines, begun, complete := hostProbeLines(text, hostProbeSystemBegin, hostProbeSystemEnd)
	clear(text)
	if ended && !begun {
		r.done, r.noninteractive = true, true
		return r
	}
	if begun {
		r.system = parseHostSystem(lines, complete, c.names)
	}
	if !ended || !complete {
		return r
	}
	if !rules {
		r.done = true
		return r
	}
	text, ended = c.query(hostProbeRules, &left)
	lines, begun, complete = hostProbeLines(text, hostProbeRulesBegin, hostProbeRulesEnd)
	clear(text)
	if begun {
		r.rules = parseHostRules(lines, complete)
	}
	r.done = ended && complete
	return r
}

// query 執行一條登錄過的查詢指令，輸入立即結束。兩條輸出串流都計入 left，超過就關閉連線；只留標準輸出。
// ended 表示收到了結束碼。
func (c *hostConnection) query(cmd hostCommand, left *int) (out []byte, ended bool) {
	switch cmd {
	case hostProbeSystem, hostProbeRules:
	default:
		return nil, false
	}
	// 前一個通道可能是因為斷線才結束，先確認連線還在，理由同 exchange
	if _, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		return nil, false
	}
	ch, requests, err := c.client.OpenChannel("session", nil)
	if err != nil {
		return nil, false
	}
	defer ch.Close()
	s := &hostSession{finish: time.AfterFunc(time.Hour, c.close)}
	defer s.finish.Stop()
	exits := s.serve(requests)
	if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{string(cmd)})); err != nil || !ok {
		return nil, false
	}
	ch.CloseWrite()
	var mu sync.Mutex
	// 一次配足，途中不換緩衝，用完才清得乾淨
	buf := bytes.NewBuffer(make([]byte, 0, hostProbeLimit))
	over := false
	collect := func(keep bool) hostProbeWriter {
		return func(p []byte) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			if *left -= len(p); *left < 0 {
				over = true
				c.close()
				return 0, io.ErrShortBuffer
			}
			if keep {
				buf.Write(p)
			}
			return len(p), nil
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { io.Copy(collect(false), ch.Stderr()) })
	wg.Go(func() { io.Copy(collect(true), ch) })
	for code := range exits {
		ended = ended || code >= 0
	}
	wg.Wait()
	return buf.Bytes(), ended && !over
}

type hostProbeWriter func([]byte) (int, error)

func (w hostProbeWriter) Write(p []byte) (int, error) { return w(p) }

// hostProbeLines 開始標記與結束標記之間的完整列。啟動檔可能先印出別的東西，所以標記要整列相同。
func hostProbeLines(text []byte, begin, end string) (lines []string, begun, complete bool) {
	for {
		line, rest, whole := bytes.Cut(text, []byte{'\n'})
		if !whole {
			return lines, begun, false
		}
		text = rest
		switch {
		case !begun:
			begun = string(line) == begin
		case string(line) == end:
			return lines, true, true
		default:
			lines = append(lines, string(line))
		}
	}
}

var hostVersionText = regexp.MustCompile(`^[A-Za-z0-9._+ -]{1,64}$`)

// hostVersion 版本與系統名稱只收英數字與少數符號，其餘記為無法判斷。
func hostVersion(v string) string {
	if v = strings.TrimSpace(v); !hostVersionText.MatchString(v) {
		return model.ExecutorHostDebugUnknown
	}
	return v
}

// hostSystemWords 系統與核心版本常見的字。名稱剛好是其中一段時不遮，否則正常的版本會看不出來；這樣的名稱也認不出是哪一台。
const hostSystemWords = "linux generic amd64 x86_64 i686 aarch64 arm64 armv7l ppc64le s390x debian ubuntu centos rhel rocky almalinux fedora alpine amzn " +
	"oracle opensuse suse sles arch gentoo freebsd sunos photon azure aws gcp cloud server virtual lts smp el7 el8 el9 el10 microsoft-standard-wsl2"

var (
	hostDigitsText = regexp.MustCompile(`^[0-9._+-]+$`)
	// hostReleaseText 數字之後緊接發行版代號，表示前面是套件的版次，例如 209.161.7.2.el8uek
	hostReleaseText = regexp.MustCompile(`^[0-9.]*\.(?:el|fc|oe|amzn)[0-9]`)
)

// hostVersionMasked 版本欄位也遮平台已知的名稱與位址：核心與系統的名稱可以自訂。只換掉名稱本身，其餘的版本資訊留著。
// 四段數字可能就是版本，平台不知道的要符合三點才算位址：第一段是兩位數以上（核心與 sudo 的主版本都是個位數）、
// 前面不是緊接數字、後面不是發行版代號。
func hostVersionMasked(v string, names hostNames) string {
	if v = hostVersion(v); v == model.ExecutorHostDebugUnknown {
		return v
	}
	marks := make([]string, len(v))
	mark := func(spans [][]int, kind string) {
		for _, span := range spans {
			for i := span[0]; i < span[1]; i++ {
				marks[i] = kind
			}
		}
	}
	for _, group := range []struct {
		names []string
		kind  string
	}{{names.accounts, hostMaskAccount}, {names.hosts, hostMaskHost}} {
		for _, name := range hostNameParts(group.names) {
			kind := group.kind
			if net.ParseIP(name) != nil {
				kind = hostMaskAddress
			} else if hostDigitsText.MatchString(name) || strings.Contains(hostSystemWords, strings.ToLower(name)) {
				continue
			}
			mark(hostNameText(name, false).FindAllStringIndex(v, -1), kind)
		}
	}
	for _, span := range hostIPv4Text.FindAllStringIndex(v, -1) {
		first, _, _ := strings.Cut(v[span[0]:span[1]], ".")
		glued := span[0] > 0 && v[span[0]-1] >= '0' && v[span[0]-1] <= '9'
		if len(first) > 1 && !glued && !hostReleaseText.MatchString(v[span[1]:]) {
			mark([][]int{span}, hostMaskAddress)
		}
	}
	return hostApplyMarks(v, marks)
}

func hostYesNo(yes bool) string {
	if yes {
		return model.ExecutorHostDebugYes
	}
	return model.ExecutorHostDebugNo
}

// parseHostSystem 沒收到或不合規的欄位記為無法判斷；complete 為假時不把沒收到的說成沒有。
func parseHostSystem(lines []string, complete bool, names hostNames) *model.ExecutorHostDebugSystem {
	const unknown = model.ExecutorHostDebugUnknown
	r := &model.ExecutorHostDebugSystem{LoginUIDIsRoot: unknown, SudoPath: unknown, SudoVersion: unknown, OS: unknown, Kernel: unknown}
	var id, version string
	for _, line := range lines {
		key, v, _ := strings.Cut(line, " ")
		switch key {
		case "uid":
			if uid, err := strconv.ParseUint(v, 10, 32); err == nil {
				r.LoginUIDIsRoot = hostYesNo(uid == 0)
			}
		case "path":
			switch {
			case v == "":
				r.SudoPath = model.ExecutorHostSudoPathMissing
			case v == "/usr/bin/sudo" || v == "/bin/sudo":
				r.SudoPath = model.ExecutorHostSudoPathStandard
			case strings.HasPrefix(v, "/"):
				r.SudoPath = model.ExecutorHostSudoPathNonstandard
			}
		case "sudo":
			if v, ok := strings.CutPrefix(v, "Sudo version "); ok {
				r.SudoVersion = hostVersionMasked(v, names)
			}
		case "os":
			name, v, _ := strings.Cut(v, "=")
			v = strings.Trim(v, `"'`)
			if name == "ID" {
				id = v
			} else if name == "VERSION_ID" {
				version = v
			}
		case "kernel":
			r.Kernel = hostVersionMasked(v, names)
		}
	}
	if id != "" && complete {
		r.OS = hostVersionMasked(strings.TrimSpace(id+" "+version), names)
	}
	return r
}

// parseHostRules 結束碼 0 為允許、1 為不允許，其餘與沒收到的都是無法判斷。規則的文字只在這裡看有沒有 noexec，不保存。
func parseHostRules(lines []string, complete bool) *model.ExecutorHostDebugSudoers {
	const unknown = model.ExecutorHostDebugUnknown
	r := &model.ExecutorHostDebugSudoers{Sh: unknown, Su: unknown, Noexec: unknown}
	answer := map[string]string{"sh": unknown, "su": unknown, "su-": unknown}
	n := 0
	for ; n < len(lines); n++ {
		key, v, _ := strings.Cut(lines[n], " ")
		if _, asked := answer[key]; !asked && key != "list" {
			break
		}
		switch v {
		case "0":
			answer[key] = model.ExecutorHostDebugYes
		case "1":
			answer[key] = model.ExecutorHostDebugNo
		}
	}
	r.Sh = answer["sh"]
	switch {
	case answer["su"] == model.ExecutorHostDebugYes || answer["su-"] == model.ExecutorHostDebugYes:
		r.Su = model.ExecutorHostDebugYes
	case answer["su"] == model.ExecutorHostDebugNo && answer["su-"] == model.ExecutorHostDebugNo:
		r.Su = model.ExecutorHostDebugNo
	}
	rules := strings.Join(lines[n:], "\n")
	tokens := strings.FieldsFunc(rules, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' || c == '\n' })
	switch {
	case slices.Contains(tokens, "NOEXEC:") || slices.Contains(tokens, "noexec"):
		r.Noexec = model.ExecutorHostDebugYes
	case complete && strings.Contains(strings.Join(strings.Fields(rules), " "), "may run the following commands"):
		r.Noexec = model.ExecutorHostDebugNo
	}
	return r
}
