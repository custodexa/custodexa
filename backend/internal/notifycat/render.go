package notifycat

import (
	"embed"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
)

//go:embed locales/*.json
var localeFS embed.FS

// DefaultLang 未知/空語系的 fallback。zh-TW 為文案源語言。
const DefaultLang = "zh-TW"

// SupportedLangs 目錄支援的語系（順序即完備性守衛的比對順序）。
var SupportedLangs = []string{"zh-TW", "en-US", "ja-JP"}

// message 單一 (event, variant) 的模板對。
type message struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

// catalog[lang][event][variant] → 模板。啟動時 init 載入並固化。
var catalog = map[string]map[Event]map[string]message{}

func init() {
	for _, lang := range SupportedLangs {
		raw, err := localeFS.ReadFile(path.Join("locales", lang+".json"))
		if err != nil {
			// embed 缺檔屬建置期錯誤，不可能在執行期修復
			panic(fmt.Sprintf("notifycat: 載入語系檔 %s 失敗: %v", lang, err))
		}
		var parsed map[Event]map[string]message
		if err := json.Unmarshal(raw, &parsed); err != nil {
			panic(fmt.Sprintf("notifycat: 解析語系檔 %s 失敗: %v", lang, err))
		}
		catalog[lang] = parsed
	}
}

// Render 渲染出站 Slack 標題與內文。
//
// 語系未支援即 fallback DefaultLang；事件或 variant 於目錄缺鍵時再降一級走
// RenderDegraded——本函式永不回空字串對，合規告警不因目錄問題消失。
//
// params 期望為 Validate 的回傳值（已淨化）；未經驗證直接呼叫亦安全：
// opaque 值在插值前仍會過 SanitizeOpaque。插值後的值一律經 Slack mrkdwn 轉義，
// 模板本體不轉義（保留自家文案的 mrkdwn 能力）——呼叫端**不得**再對整串二次轉義。
func Render(lang string, event Event, params map[string]string) (title, text string) {
	return RenderLinked(lang, event, params, false)
}

// RenderLinked 同 Render；hasLink 為真且事件宣告 LinkedVariants 時改用有連結版本的模板
// （呼叫端另在文字最後附上連結）。
func RenderLinked(lang string, event Event, params map[string]string, hasLink bool) (title, text string) {
	lang = resolveLang(lang)
	msg, ok := lookup(lang, event, params, hasLink)
	if !ok {
		return RenderDegraded(lang, event, params)
	}
	values := renderValues(lang, event, params)
	return interpolate(msg.Title, values), interpolate(msg.Text, values)
}

// resolveLang 未支援語系一律落 DefaultLang（Render 與 Phrase 共用同一判準）。
func resolveLang(lang string) string {
	if _, ok := catalog[lang]; ok {
		return lang
	}
	return DefaultLang
}

// lookup 依 lang → event → variant 取模板（lang 已由 resolveLang 收斂）。
func lookup(lang string, event Event, params map[string]string, hasLink bool) (message, bool) {
	byEvent, ok := catalog[lang]
	if !ok {
		byEvent = catalog[DefaultLang]
	}
	variants, ok := byEvent[event]
	if !ok {
		return message{}, false
	}
	key := variantKey(event, params)
	if spec, ok := registry[event]; ok && hasLink && spec.LinkedVariants {
		key += linkedSuffix
	}
	msg, ok := variants[key]
	return msg, ok
}

// variantKey 依 EventSpec.VariantParam 取 variant 鍵；無宣告或值缺失即 default。
func variantKey(event Event, params map[string]string) string {
	spec, ok := registry[event]
	if !ok {
		return variantDefault
	}
	if spec.VariantParam == "" {
		keys := make([]string, 0, len(spec.PresenceVariants))
		for v := range spec.PresenceVariants {
			keys = append(keys, v)
		}
		sort.Strings(keys)
		for _, v := range keys {
			if params[spec.PresenceVariants[v]] != "" {
				return v
			}
		}
		return variantDefault
	}
	v := params[spec.VariantParam]
	if v == "" {
		return variantDefault
	}
	keys := make([]string, 0, len(spec.PresenceVariants))
	for p := range spec.PresenceVariants {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		if params[spec.PresenceVariants[p]] != "" {
			return v + "_" + p
		}
	}
	return v
}

// 分級調整只有類型鍵，不能套用個別事件的參數或假定某一種觸發情境。
// 沒有預設標題時取各情境共用的標題，並行實例的括號內是個別情境。
func systemAlertTypeTitle(lang, key string) string {
	event, ok := SystemAlertEvent(key)
	if !ok {
		return key
	}
	variants := catalog[lang][event]
	if msg, ok := variants[variantDefault]; ok && msg.Title != "" && !strings.Contains(msg.Title, "{") {
		return msg.Title
	}
	var title string
	for _, msg := range variants {
		name := msg.Title
		if event == EventSystemAlertConcurrentInstanceDetected {
			if i := strings.IndexAny(name, "（("); i >= 0 {
				name = strings.TrimSpace(name[:i])
			}
		}
		if name == "" || strings.Contains(name, "{") || (title != "" && title != name) {
			return key
		}
		title = name
	}
	if title == "" {
		return key
	}
	return title
}

// renderValues 將 params 轉為插值用值：
//   - 宣告 Lexicon 者：值視為詞庫鍵，換成該語系短語（缺鍵回吐機器碼）
//   - 其餘（opaque / enum / int）：值本身直接插值
//
// 淨化紀律：**所有** kind 的值一律過 SanitizeOpaque，
// 不因宣告的 kind 而豁免。理由是 Render 的契約明載「未經 Validate 直接呼叫
// 亦安全」——只有 Validate 走過的路徑才保證 enum 值落在允許清單內；免驗證
// 路徑（降級投遞、單測、未來新呼叫點）的 enum/int 值可以是任意字串，把
// 「值域封閉」當既成事實就是把注入面留給最沒人看守的那條路。已驗證過的
// 值再淨化一次是冪等的無害操作，代價僅一次字串掃描。
// Lexicon 分支同理：Phrase 缺鍵時會回吐傳入的機器碼原文，同屬未驗證輸入。
func renderValues(lang string, event Event, params map[string]string) map[string]string {
	spec := registry[event]
	out := make(map[string]string, len(params))
	for k, v := range params {
		if v == "" {
			continue
		}
		if p, ok := spec.param(k); ok && p.Lexicon != "" && p.List {
			out[k] = renderLexiconList(lang, p.Lexicon, v)
			continue
		}
		if p, ok := spec.param(k); ok && p.Lexicon != "" {
			out[k] = slackEscape(SanitizeOpaque(Phrase(lang, p.Lexicon, v)))
			continue
		}
		if p, ok := spec.param(k); ok && p.Duration {
			out[k] = renderDuration(lang, v)
			continue
		}
		if p, ok := spec.param(k); ok && p.Bytes {
			out[k] = renderBytes(v)
			continue
		}
		if p, ok := spec.param(k); ok && p.Kind == KindDateList {
			out[k] = renderDateList(lang, p, v, params)
			continue
		}
		if p, ok := spec.param(k); ok && p.Levels != "" {
			out[k] = renderLeveledList(lang, v, params[p.Levels])
			continue
		}
		if event == EventSystemAlertSeverityChanged && k == "alert_type" {
			v = systemAlertTypeTitle(lang, v)
		}
		out[k] = slackEscape(SanitizeOpaque(v))
	}
	// 前後值成對且相同：文字略過這一對（webhook 不經這裡，照樣輸出）
	for _, p := range spec.Params {
		if p.PairWith == "" {
			continue
		}
		if a, b := params[p.Name], params[p.PairWith]; a != "" && a == b {
			delete(out, p.Name)
			delete(out, p.PairWith)
		}
	}
	return out
}

// renderLexiconList 逗號分隔清單逐項查詞庫（缺鍵回吐該項的機器碼），以該語系的分隔符連接；每一段各自淨化。
func renderLexiconList(lang string, lex Lexicon, v string) string {
	items := strings.Split(v, ",")
	parts := make([]string, 0, len(items))
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		parts = append(parts, SanitizeOpaque(Phrase(lang, lex, it)))
	}
	return slackEscape(SanitizeOpaque(strings.Join(parts, Phrase(lang, LexiconListFormat, ListFormatKeySep))))
}

// renderBytes 位元組數寫成易讀的大小，與畫面的寫法相同（1024 進位、一位小數、不足 1 KB 寫整數）。
// 不是非負整數時原樣輸出（只淨化）。
func renderBytes(v string) string {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return slackEscape(SanitizeOpaque(v))
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	size, unit := float64(n), 0
	for size >= 1024 && unit < len(units)-1 {
		size, unit = size/1024, unit+1
	}
	if unit == 0 {
		return strconv.FormatInt(n, 10) + " B"
	}
	return strconv.FormatFloat(size, 'f', 1, 64) + " " + units[unit]
}

// renderDuration 分鐘數寫成該語系的時長：整小時只寫小時、不足一小時只寫分鐘、其餘寫小時加分鐘。
// 不是正整數時原樣輸出（只淨化）。
func renderDuration(lang, v string) string {
	minutes, err := strconv.Atoi(v)
	if err != nil || minutes <= 0 {
		return slackEscape(SanitizeOpaque(v))
	}
	h, m := minutes/60, minutes%60
	hourPart := func() string {
		key := DurationKeyHours
		if h == 1 {
			key = DurationKeyHour
		}
		return strings.ReplaceAll(Phrase(lang, LexiconDuration, key), "{h}", strconv.Itoa(h))
	}
	minutePart := func() string {
		key := DurationKeyMinutes
		if m == 1 {
			key = DurationKeyMinute
		}
		return strings.ReplaceAll(Phrase(lang, LexiconDuration, key), "{m}", strconv.Itoa(m))
	}
	var out string
	switch {
	case m == 0:
		out = hourPart()
	case h == 0:
		out = minutePart()
	default:
		out = strings.NewReplacer("{hours}", hourPart(), "{minutes}", minutePart()).
			Replace(Phrase(lang, LexiconDuration, DurationKeyCombined))
	}
	return slackEscape(SanitizeOpaque(out))
}

// renderLeveledList 名稱清單逐項附上層級短語（ParamSpec.Levels）。名稱與層級項數不同、或層級為空時
// 退回原樣只列名稱：寧可少一個註記，不可把層級配錯角色。每一段都各自淨化。
func renderLeveledList(lang, names, levels string) string {
	ns := strings.Split(names, ",")
	ls := strings.Split(levels, ",")
	if levels == "" || len(ns) != len(ls) {
		return slackEscape(SanitizeOpaque(names))
	}
	item := Phrase(lang, LexiconAPITokenLevel, APITokenLevelKeyItem)
	parts := make([]string, 0, len(ns))
	for i, n := range ns {
		label := Phrase(lang, LexiconAPITokenLevel, ls[i])
		parts = append(parts, strings.NewReplacer("{role}", SanitizeOpaque(n), "{level}", SanitizeOpaque(label)).Replace(item))
	}
	return slackEscape(SanitizeOpaque(strings.Join(parts, Phrase(lang, LexiconAPITokenLevel, APITokenLevelKeySep))))
}

// RenderDegraded 目錄無鍵／參數不合契約時的 generic 文案。
//
// 不依賴任何 per-event 鍵，但**依賴收件通道語系**：標題與骨幹文案取自
// LexiconDegraded 詞庫（三語，受 checkLexicons 完備性守衛保護），event
// 識別字以 {event} 佔位符插入——降級是給人看的異常告知，用收件人看不懂的
// 語言等於少講一件事。
//
// 參數只列 EventSpec 宣告的鍵（FilterDeclared）：未註冊 event 一鍵不列。
// 呼叫端多半已先過 FilterDeclared，此處重跑一次是冪等的縱深防禦——
// Render 的目錄缺鍵分支與未來的新呼叫點都會落到這裡，不能假設誰先過濾了。
//
// 呼叫端的 Slack 外框（`<等級符號> *<title>*\n<text>`）套上後即為
// design 所述的降級形態。
func RenderDegraded(lang string, event Event, params map[string]string) (title, text string) {
	lang = resolveLang(lang)
	title = Phrase(lang, LexiconDegraded, DegradedKeyTitle)
	text = interpolate(Phrase(lang, LexiconDegraded, DegradedKeyText), map[string]string{
		"event": slackEscape(SanitizeOpaque(string(event))),
	})

	kept, _ := FilterDeclared(event, params)
	if len(kept) == 0 {
		return title, text
	}
	keys := make([]string, 0, len(kept))
	for k := range kept {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, slackEscape(k)+": "+slackEscape(kept[k]))
	}
	return title, text + "\n" + strings.Join(lines, "\n")
}

// interpolate 展開模板。
//
// 語法：
//   - `{name}` 佔位符：以 values[name] 取代；缺值或空值時視為未解析。
//   - `[...]` 可選段：段內含佔位符且其中任一未解析時，整段捨去；
//     段內無佔位符時恆保留。用於「資產名查不到就不出現分隔符」這類條件。
//
// 未解析且不在可選段內的佔位符以空字串取代（絕不回吐 `{name}` 給使用者）。
func interpolate(tmpl string, values map[string]string) string {
	var out strings.Builder
	out.Grow(len(tmpl))

	var seg strings.Builder // 可選段暫存；段外直接寫 out
	inOptional := false
	segHasPlaceholder := false
	segResolved := true

	write := func(s string) {
		if inOptional {
			seg.WriteString(s)
			return
		}
		out.WriteString(s)
	}

	runes := []rune(tmpl)
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '[':
			if inOptional {
				break // 不支援巢狀：視為字面量（完備性守衛已擋不平衡括號）
			}
			inOptional, segHasPlaceholder, segResolved = true, false, true
			continue
		case ']':
			if !inOptional {
				break
			}
			inOptional = false
			if !segHasPlaceholder || segResolved {
				out.WriteString(seg.String())
			}
			seg.Reset()
			continue
		case '{':
			end := indexRuneFrom(runes, i+1, '}')
			if end < 0 {
				break // 無閉合括號：當字面量
			}
			v := values[string(runes[i+1:end])]
			if v == "" {
				segResolved = false
			}
			segHasPlaceholder = true
			write(v)
			i = end
			continue
		}
		write(string(runes[i]))
	}
	// 未閉合的可選段（模板守衛已擋，此處保底原樣輸出而非吞掉）
	out.WriteString(seg.String())
	return out.String()
}

func indexRuneFrom(runes []rune, from int, target rune) int {
	for i := from; i < len(runes); i++ {
		if runes[i] == target {
			return i
		}
	}
	return -1
}

// renderDateList Slack 的逐行清單；總數多於清單元素時加「另有 N 天」（通道語系）
func renderDateList(lang string, p ParamSpec, v string, params map[string]string) string {
	items := splitDateList(v)
	var b strings.Builder
	for _, d := range items {
		b.WriteString("\n• ")
		b.WriteString(slackEscape(SanitizeOpaque(d)))
	}
	if p.Total != "" {
		if total, err := strconv.Atoi(params[p.Total]); err == nil && total > len(items) {
			more := strings.ReplaceAll(Phrase(lang, LexiconDateList, DateListKeyMore), "{n}", strconv.Itoa(total-len(items)))
			b.WriteString("\n")
			b.WriteString(slackEscape(SanitizeOpaque(more)))
		}
	}
	return b.String()
}
