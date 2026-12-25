package asset

import (
	"strings"
	"testing"

	"github.com/custodexa/backend/internal/model"
)

func TestHostScriptReasons(t *testing.T) {
	for _, code := range []string{
		"EXECUTOR_HOST_ACCOUNT_EXISTS",
		"EXECUTOR_HOST_ACCOUNT_FILES_UNSAFE",
		"EXECUTOR_HOST_ACCOUNT_TOOL_LEFTOVER",
		"EXECUTOR_HOST_ADOPTED_UID_MISMATCH",
		"EXECUTOR_HOST_BUSY",
		"EXECUTOR_HOST_CREATE_ACCOUNT_FAILED",
		"EXECUTOR_HOST_GROUP_EXISTS",
		"EXECUTOR_HOST_HOME_PARENT_NOT_WRITABLE",
		"EXECUTOR_HOST_HOME_PATH_OCCUPIED",
		"EXECUTOR_HOST_HOST_VALUE_INVALID",
		"EXECUTOR_HOST_INTERRUPTED",
		"EXECUTOR_HOST_KEY_WRITE_FAILED",
		"EXECUTOR_HOST_NOT_ROOT",
		"EXECUTOR_HOST_PARAM_INVALID",
		"EXECUTOR_HOST_REMOVE_ACCOUNT_FAILED",
		"EXECUTOR_HOST_REMOVE_ENTRIES_SHARED",
		"EXECUTOR_HOST_REMOVE_HOME_MISMATCH",
		"EXECUTOR_HOST_REMOVE_HOME_UNSAFE",
		"EXECUTOR_HOST_REMOVE_MARKER_MISMATCH",
		"EXECUTOR_HOST_REMOVE_MOUNT_POINT",
		"EXECUTOR_HOST_REMOVE_PROCESSES_RUNNING",
		"EXECUTOR_HOST_REMOVE_RESIDUE",
		"EXECUTOR_HOST_REMOVE_SHARED",
		"EXECUTOR_HOST_REMOVE_UID_MISMATCH",
		"EXECUTOR_HOST_RULE_FILE_CONFLICT",
		"EXECUTOR_HOST_RULE_SYNTAX_FAILED",
		"EXECUTOR_HOST_RULE_WRITE_FAILED",
		"EXECUTOR_HOST_SOURCE_NOT_IN_LIST",
		"EXECUTOR_HOST_SOURCE_UNKNOWN",
		"EXECUTOR_HOST_SUDOERS_DIR_NOT_INCLUDED",
		"EXECUTOR_HOST_SUDOERS_INVALID",
		"EXECUTOR_HOST_TIMEOUT",
		"EXECUTOR_HOST_TOOL_MISSING",
		"EXECUTOR_HOST_TOOL_PATH_UNSAFE",
		"EXECUTOR_HOST_UNEXPECTED",
	} {
		t.Run(code, func(t *testing.T) {
			r := parseHostResult([]byte("p start\np end fail check account "+code+"\n"), "p", nil, false)
			want := code
			switch code {
			case model.ExecutorHostTimeout:
				want = "EXECUTOR_HOST_SCRIPT_TIMEOUT"
			case model.ExecutorHostInterrupted:
				want = "EXECUTOR_HOST_SCRIPT_STOPPED"
			}
			if !r.EndReceived || r.Reason != want || r.Unknown {
				t.Error("原因碼對照不符")
			}
		})
	}
	for _, flag := range []string{"external_name_service", "rule_file_kept", "rule_restore_failed", "sudoers_file_mode", "shadow_entry_left"} {
		t.Run(flag, func(t *testing.T) {
			r := parseHostResult([]byte("p start\np flag "+flag+"\np phase write\np end ok\n"), "p", nil, false)
			if !r.EndReceived || r.Reason != "" || strings.Join(r.Flags, ",") != flag {
				t.Error("旗標對照不符")
			}
		})
	}
	r := parseHostResult([]byte("p start\np flag script_head_lost\np phase write\np end ok\n"), "p", nil, false)
	if r.Reason != model.ExecutorHostOutputMalformed || len(r.Flags) > 0 || !r.Unknown {
		t.Error("對端自行填入平台旗標")
	}
}

func TestHostReportedValues(t *testing.T) {
	for _, phase := range []string{"check", "write"} {
		for code, want := range map[string]string{model.ExecutorHostTimeout: "EXECUTOR_HOST_SCRIPT_TIMEOUT", model.ExecutorHostInterrupted: "EXECUTOR_HOST_SCRIPT_STOPPED", "": "", "ok": ""} {
			if phase == "check" && code == "ok" {
				continue
			}
			raw := "p start\np diag safe\np value uid 42\np value home /demo\n"
			if phase == "write" {
				raw += "p phase write\n"
			}
			if code == "ok" {
				raw += "p end ok\n"
			} else if code != "" {
				raw += "p end fail " + phase + " account " + code + "\n"
			} else {
				want = model.ExecutorHostInterrupted
			}
			r := parseHostResult([]byte(raw), "p", nil, false)
			if r.Unknown != (code == "") || r.EndReceived != (code != "") || r.Reason != want || r.Phase != phase || r.UID == nil || *r.UID != 42 || r.Home != "/demo" || r.Diagnostic != "safe" {
				t.Errorf("階段 %s，原因 %s 的回報值或結果有誤", phase, code)
			}
		}
	}
}

func TestHostInvalidHome(t *testing.T) {
	raw := "p start\np diag safe\np diag rejected /bad$path\np value home /bad$path\np value uid 42\np diag /bad$path\np diag kept\np end fail check account " + model.ExecutorHostAccountExists + "\n"
	r := parseHostResult([]byte(raw), "p", nil, false)
	if r.Unknown || !r.EndReceived || r.Reason != model.ExecutorHostAccountExists || r.Home != "" || r.UID == nil || *r.UID != 42 || r.Diagnostic != "safe\nkept" {
		t.Error("不合規的家目錄外洩或影響其他值與失敗原因")
	}
}

func TestHostRemoveBadValue(t *testing.T) {
	// 移除沒有必須回報的值，主機也沒有回報失敗時，仍要指出有值不合規。
	r := parseHostResult([]byte("p start\np value uid 4294967295\np value home /demo\np phase write\np end ok\n"), "p", nil, false)
	if r.Reason != model.ExecutorHostHostValueInvalid || !r.EndReceived || r.Unknown || r.UID != nil || r.Home != "/demo" {
		t.Error("不合規的值沒有列為失敗，或影響其他值")
	}
}
