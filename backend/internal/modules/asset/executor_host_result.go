package asset

import (
	"bytes"
	"slices"
	"strings"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/model"
)

// 主機輸出不直接交給工作層。只有合法的完整結束列才准許依階段處理結果。
type hostRunResult struct {
	Phase, Step, Reason              string
	Flags                            []string
	UID                              *int64
	Home, Origin, Diagnostic         string
	ScriptSent, EndReceived, Unknown bool
	// Secret 這次登入送的是金鑰或密碼，沒有撥號時為空
	Secret string
	// Cause 比原因碼更細的說明依據；Debug 偵錯資訊，只有登入主機之後、取得 root 之前就失敗時才有
	Cause string
	Debug *model.ExecutorHostDebugInfo
	// stored 項目上已有這份偵錯資訊，收尾時不再寫
	stored bool
}

// succeeded 主機明確回報全部完成。
func (r hostRunResult) succeeded() bool { return r.EndReceived && !r.Unknown && r.Reason == "" }

// wroteNothing 有正面依據確定主機沒有被寫入，只有兩種：腳本沒有送出，或收到寫明停在檢查段的結束列。
// 送出之後沒有任何結果不屬於這兩種。
func (r hostRunResult) wroteNothing() bool {
	return !r.ScriptSent || r.EndReceived && !r.Unknown && r.Reason != "" && r.Phase == "check"
}

// accountMissing 移除回報完成，但主機上沒有這個名稱的帳號，留著的規則檔又不是為這個名稱寫的。平台上改過名就是這樣：
// 原來名稱的帳號、公鑰與 sudo 規則可能都還有效。主機上有這個帳號時一定回報來源，所以沒有來源就是沒有帳號。
func (r hostRunResult) accountMissing() bool {
	return r.succeeded() && r.Origin == "" && slices.Contains(r.Flags, model.ExecutorHostFlagRuleFileKept)
}

func hostFailure(reason string) hostRunResult {
	return hostRunResult{Reason: reason}
}

func parseHostResult(out []byte, prefix string, password []byte, deploy bool) hostRunResult {
	var r hostRunResult
	var bad, headLost bool
	var diag, rejected []string
	for len(out) > 0 {
		line, rest, complete := bytes.Cut(out, []byte{'\n'})
		if !complete {
			break
		}
		out = rest
		if string(line) == executorhost.HeadLostLine {
			headLost = true
			continue
		}
		data, ok := bytes.CutPrefix(line, []byte(prefix+" "))
		if !ok {
			continue
		}
		if r.EndReceived {
			bad = true
			continue
		}
		if bytes.HasPrefix(data, []byte("diag ")) {
			msg := data[5:]
			if r.Phase == "" || len(msg) > 400 || bytes.IndexFunc(msg, func(c rune) bool { return c < 32 || c > 126 }) >= 0 {
				bad = true
				continue
			}
			if len(password) > 0 && bytes.Contains(msg, password) {
				continue
			}
			diag = append(diag, string(msg))
			continue
		}
		if !r.consume(string(data), &rejected) {
			bad = true
		}
	}
	if !r.EndReceived {
		if headLost {
			r.Flags = append(r.Flags, model.ExecutorHostFlagScriptHeadLost)
		}
		r.Unknown = true
		r.Reason = model.ExecutorHostInterrupted
	} else if bad {
		r.Unknown = true
		r.Reason = model.ExecutorHostOutputMalformed
	} else if r.Reason == "" && (len(rejected) > 0 || deploy && (r.UID == nil || r.Home == "" || r.Origin == "")) {
		r.Reason = model.ExecutorHostHostValueInvalid
	}
	// 不合規的值可能先後出現在任何一列診斷，整份收完才過濾。
	diag = slices.DeleteFunc(diag, func(msg string) bool {
		return slices.ContainsFunc(rejected, func(v string) bool { return v != "" && strings.Contains(msg, v) })
	})
	r.Diagnostic = strings.Join(diag, "\n")
	return r
}

func (r *hostRunResult) consume(line string, rejected *[]string) bool {
	if r.Phase == "" {
		if line != "start" {
			return false
		}
		r.Phase = "check"
		return true
	}
	kind, value, _ := strings.Cut(line, " ")
	switch kind {
	case "phase":
		if value != "write" || r.Phase != "check" {
			return false
		}
		r.Phase = value
	case "flag":
		switch value {
		case model.ExecutorHostFlagExternalNameService, model.ExecutorHostFlagRuleFileKept, model.ExecutorHostFlagRuleRestoreFailed, model.ExecutorHostFlagSudoersFileMode, model.ExecutorHostFlagShadowEntryLeft:
			if !slices.Contains(r.Flags, value) {
				r.Flags = append(r.Flags, value)
			}
		default:
			return false
		}
	case "value":
		return r.value(value, rejected)
	case "end":
		if value == "ok" && r.Phase == "write" {
			r.EndReceived = true
			return true
		}
		fields := strings.Split(value, " ")
		if len(fields) != 4 || fields[0] != "fail" || fields[1] != r.Phase || !hostScriptReason(fields[3]) {
			return false
		}
		switch fields[2] {
		case "params", "tools", "rule_file", "account", "home", "shared", "mounts", "entries", "processes", "residue", "rule", "delete", "key", "files", "root", "lock", "sudoers", "leftover", "tool_path", "group", "source", "create":
		default:
			return false
		}
		r.Step, r.Reason, r.EndReceived = fields[2], fields[3], true
		switch r.Reason {
		case model.ExecutorHostTimeout:
			r.Reason = model.ExecutorHostScriptTimeout
		case model.ExecutorHostInterrupted:
			r.Reason = model.ExecutorHostScriptStopped
		}
	default:
		return false
	}
	return true
}

// 每個值各自判定，不合規的只丟掉那一個。
func (r *hostRunResult) value(pair string, rejected *[]string) bool {
	key, v, _ := strings.Cut(pair, " ")
	ok := false
	switch key {
	case "uid":
		uid, err := executorhost.ParseHostUID(v)
		if ok = err == nil && r.UID == nil; ok {
			r.UID = &uid
		}
	case "home":
		if ok = executorhost.ValidateHostHome(v) == nil && r.Home == ""; ok {
			r.Home = v
		}
	case "origin":
		if ok = (v == model.ExecutorHostOriginCreated || v == model.ExecutorHostOriginAdopted) && r.Origin == ""; ok {
			r.Origin = v
		}
	default:
		return false
	}
	if !ok {
		*rejected = append(*rejected, v)
	}
	return true
}

// 只接受主機腳本能送出的原因，工作層與連線層的判定不可由對端指定。
func hostScriptReason(s string) bool {
	switch s {
	case model.ExecutorHostAccountExists,
		model.ExecutorHostAccountFilesUnsafe,
		model.ExecutorHostAccountToolLeftover,
		model.ExecutorHostAdoptedUIDMismatch,
		model.ExecutorHostBusy,
		model.ExecutorHostCreateAccountFailed,
		model.ExecutorHostGroupExists,
		model.ExecutorHostHomeParentNotWritable,
		model.ExecutorHostHomePathOccupied,
		model.ExecutorHostHostValueInvalid,
		model.ExecutorHostInterrupted,
		model.ExecutorHostKeyWriteFailed,
		model.ExecutorHostNotRoot,
		model.ExecutorHostParamInvalid,
		model.ExecutorHostRemoveAccountFailed,
		model.ExecutorHostRemoveEntriesShared,
		model.ExecutorHostRemoveHomeMismatch,
		model.ExecutorHostRemoveHomeUnsafe,
		model.ExecutorHostRemoveMarkerMismatch,
		model.ExecutorHostRemoveMountPoint,
		model.ExecutorHostRemoveProcesses,
		model.ExecutorHostRemoveResidue,
		model.ExecutorHostRemoveShared,
		model.ExecutorHostRemoveUIDMismatch,
		model.ExecutorHostRuleFileConflict,
		model.ExecutorHostRuleSyntaxFailed,
		model.ExecutorHostRuleWriteFailed,
		model.ExecutorHostSourceNotInList,
		model.ExecutorHostSourceUnknown,
		model.ExecutorHostSudoersDirNotUsed,
		model.ExecutorHostSudoersInvalid,
		model.ExecutorHostTimeout,
		model.ExecutorHostToolMissing,
		model.ExecutorHostToolPathUnsafe,
		model.ExecutorHostUnexpected:
		return true
	}
	return false
}
