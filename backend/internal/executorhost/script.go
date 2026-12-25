package executorhost

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/custodexa/backend/internal/branding"
	"github.com/custodexa/backend/internal/model"
)

// 腳本的形狀：第一段是變數指定，中間只有函式定義，最後一行呼叫 cx_main 並把標準輸入導向空裝置。
// 殼層要讀完全部定義才會執行到最後一行，執行時裡面的程式已經讀不到腳本；傳到一半斷線時
// 只會定義函式，什麼都不執行。開頭幾列可能被登入帳號的啟動檔讀走，所以執行環境的設定都在函式內，
// 函式一開始先確認每個變數都在且形狀正確。
//
// 結果列：每列以 ResultPrefix 加一個空白開頭，其後以空白分隔欄位。沒有這個前綴的輸出一律不是結果。
// 第一列之前先送一個換行，登入環境留下的半列文字才不會黏在它前面。
//
//	start                               腳本開始執行
//	flag <名稱>                         提示旗標，名稱見 model 的 ExecutorHostFlag 常數
//	value origin|uid|home <值>          佈署：完成時的主機現況。移除：動手前核對到的來源，平台建立的另有
//	                                    uid 與家目錄；主機上已沒有這個帳號時都不回報。
//	                                    來源可能與紀錄不同，以主機回報的為準；uid 與家目錄保存前須再驗形狀
//	phase write                         檢查全部通過，開始寫入
//	diag <文字>                         系統工具的訊息或檔名，只含可見 ASCII、每列至多 400 字元，可有多列
//	end ok                              全部完成
//	end fail check|write <步驟> <原因碼> 停在哪一段、哪一步；停在 check 表示主機沒有變化
//
// end 恰有一列且在最後。只有收到它才算知道結果：一列帶前綴的都沒有，或有 start 而沒有 end，
// 一律是主機上的結果未知，不能當成沒有變化。前綴遺失時腳本只送出 HeadLostLine，不檢查也不寫入；
// 對平台而言結果仍是未知，這一行只用來提示可能的原因。

//go:embed script_common.sh
var scriptCommon string

//go:embed script_deploy.sh
var scriptDeploy string

//go:embed script_remove.sh
var scriptRemove string

const (
	// scriptLimitSeconds 腳本自己的時限，比平台給每個項目的期限短
	scriptLimitSeconds = 90
	// diagMaxChars 一列診斷文字的長度上限
	diagMaxChars = 400
	// resultPrefixBytes 結果列前綴中隨機值的位元組數
	resultPrefixBytes = 16
	// ruleFileName 規則目錄下的檔名，與專用帳號名無關
	ruleFileName = branding.Slug + "-executor"
	// gecosPrefix 平台建立的帳號在註解欄的開頭，其後接標記
	gecosPrefix = branding.Name + " executor"

	// HeadLostLine 腳本開頭被讀走、沒有前綴可用時送出的固定文字
	HeadLostLine = branding.Slug + "-executor: script head missing"

	// cx_init 是第一個函式：開頭以後的任何一列被讀走，它就不存在，cx_ready 不會成立
	scriptTail = "cx_main() {\n\tcx_ready=\n\tcx_init\n" +
		"\t[ \"${cx_ready}\" = 1 ] || { printf '\\n%s\\n' '" + HeadLostLine + "' >&3; exit 1; }\n\tcx_work\n}\n" +
		"cx_main 3>&1 >/dev/null 2>&1 </dev/null; exit\n"
)

// Script 一次執行所用的腳本與辨認其結果列的前綴。
type Script struct {
	Text         []byte
	ResultPrefix string
}

// scriptVar 腳本開頭的一個變數指定。
type scriptVar struct{ name, value string }

// BuildDeploy 產生建立或重新佈署的腳本；任何參數的形狀不符時回 *ParamError，不產生腳本。
func BuildDeploy(p DeployParams) (Script, error) {
	if err := p.validate(); err != nil {
		return Script{}, err
	}
	return renderDeploy(p)
}

// BuildRemove 產生在主機上移除的腳本；任何參數的形狀不符時回 *ParamError，不產生腳本。
func BuildRemove(p RemoveParams) (Script, error) {
	if err := p.validate(); err != nil {
		return Script{}, err
	}
	return renderRemove(p)
}

func renderDeploy(p DeployParams) (Script, error) {
	adopt := "0"
	if p.Adopt {
		adopt = "1"
	}
	expectUID := ""
	if p.ExpectedHostUID != nil {
		expectUID = strconv.FormatInt(*p.ExpectedHostUID, 10)
	}
	return render(scriptDeploy, []scriptVar{
		{"CX_ACCOUNT", p.Account},
		{"CX_MARKER", p.Marker},
		{"CX_KEY", p.PublicKey},
		{"CX_KEY_COMMENT", p.KeyComment},
		{"CX_OLD_KEY", p.PreviousPublicKey},
		{"CX_SOURCES", p.SourceRestriction},
		{"CX_ADOPT", adopt},
		{"CX_EXPECT_UID", expectUID},
	})
}

// renderRemove 只寫入該來源用得到、而且有紀錄的欄位。
func renderRemove(p RemoveParams) (Script, error) {
	vars := []scriptVar{{"CX_ACCOUNT", p.Account}, {"CX_ORIGIN", p.Origin}, {"CX_MARKER", p.Marker}}
	if p.Origin == model.ExecutorHostOriginCreated {
		if p.HostUID != nil {
			vars = append(vars, scriptVar{"CX_UID", strconv.FormatInt(*p.HostUID, 10)}, scriptVar{"CX_HOME", p.HostHome})
		}
	} else {
		vars = append(vars, scriptVar{"CX_OLD_KEY", p.DeployedPublicKey})
	}
	return render(scriptRemove, vars)
}

// render 組出完整腳本。值以單引號包住、不做跳脫：能走到這裡的值都已驗過不含單引號，
// 腳本自己也會再驗一次形狀。
func render(body string, vars []scriptVar) (Script, error) {
	nonce := make([]byte, resultPrefixBytes)
	if _, err := rand.Read(nonce); err != nil {
		return Script{}, fmt.Errorf("產生結果列前綴失敗: %w", err)
	}
	prefix := "CXR-" + hex.EncodeToString(nonce)
	fixed := []scriptVar{
		{"CX_PREFIX", prefix},
		{"CX_RULE_NAME", ruleFileName},
		{"CX_GECOS_PREFIX", gecosPrefix},
		{"CX_LIMIT_SECONDS", strconv.Itoa(scriptLimitSeconds)},
		{"CX_DIAG_MAX", strconv.Itoa(diagMaxChars)},
		{"CX_KEY_MAX", strconv.Itoa(maxKeyLen)},
	}
	var b strings.Builder
	for _, v := range append(fixed, vars...) {
		b.WriteString(v.name + "='" + v.value + "'\n")
	}
	b.WriteString(withoutComments(scriptCommon))
	b.WriteString(withoutComments(body))
	b.WriteString(scriptTail)
	return Script{Text: []byte(b.String()), ResultPrefix: prefix}, nil
}

// withoutComments 去掉整行的註解與空行：送到主機的只有會執行的內容。
func withoutComments(src string) string {
	var b strings.Builder
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}
