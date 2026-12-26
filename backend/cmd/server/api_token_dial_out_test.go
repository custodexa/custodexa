package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/identity"
)

// 會讓平台立刻以保存的秘密對外連線的動作原則上對 API token 不開放（端到端）：脫離共用、資產連線測試、整組改密、
// 改密計劃立即執行。每一項以存在且可成功的目標驗證——同一請求由
// 持有相同角色的人類送出時會走到授權之後的分支（不以雙方同回 400 或 404 當成結果相同），token 則回 403、
// 不寫入、不對外連線。
//
// 逐條開放的是專用帳號的設定、測試登入與盤點：讀寫層級的 token 與同角色的人類同樣連得出去，全唯讀的 token 被拒且不連線。

func (e *baselineEnv) dialOutRequest(method, path string, body any, settle time.Duration) baselineRequest {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	return baselineRequest{Method: method, Path: path, Body: raw, ContentType: "application/json", Settle: settle}
}

// executorCount 現存（未刪除）的專用帳號數。
func (e *baselineEnv) executorCount(assetID uint) int64 {
	e.t.Helper()
	var n int64
	if err := e.db.Model(&model.AssetAccount{}).Where("asset_id = ? AND purpose = ?", assetID, model.AccountPurposeExecutor).
		Count(&n).Error; err != nil {
		e.t.Fatalf("計數專用帳號：%v", err)
	}
	return n
}

// TestAPITokenDialOutActionsStayClosed 見檔頭。
func TestAPITokenDialOutActionsStayClosed(t *testing.T) {
	apiTokenBaselineGate(t)
	e := newBaselineEnv(t)
	pairs := seedAPITokenPairs(e)
	super := pairs[0]
	ssh := e.object("asset.ssh").(uint)
	shared := e.object("credential.shared").(uint)
	sharedAccount := e.object("account.sshShared").(uint)
	plan := e.object("changeSecretPlan.1").(uint)
	forbidden := string(apierror.CodeAuthAPITokenForbiddenRoute)
	executorBody := map[string]any{"source": "inline", "username": "cmp-exec", "password": "Cmp-Exec-Known-1", "expected_account_id": 0}

	cases := []struct {
		name string
		req  baselineRequest
		// dials 人類送出時會對外連線（以接收端被打到為證）
		dials bool
	}{
		{"脫離共用", e.dialOutRequest(http.MethodPost, fmt.Sprintf("/api/v1/credentials/%d/bindings/%d/detach", shared, sharedAccount),
			map[string]any{"source": "custom", "password": "Cmp-Detach-Known-1"}, 0), true},
		{"資產連線測試", e.dialOutRequest(http.MethodPost, fmt.Sprintf("/api/v1/assets/%d/test-connection", ssh),
			map[string]any{"timeout": 2}, 0), true},
		{"整組改密", e.dialOutRequest(http.MethodPost, fmt.Sprintf("/api/v1/credentials/%d/rotations", shared),
			map[string]any{"mode": "group", "policy": map[string]any{"length": 16, "include_symbol": true, "exclude_ambiguous": true}},
			300*time.Millisecond), false},
		{"改密計劃立即執行", e.dialOutRequest(http.MethodPost, fmt.Sprintf("/api/v1/change-secret-plans/%d/run", plan), nil,
			300*time.Millisecond), false},
	}
	for _, c := range cases {
		t.Run("APIToken DialOut "+c.name, func(t *testing.T) {
			hr := e.cmpRun(super.human, c.req, super.humanSelf, super.tokenSelf)
			if hr.Status == http.StatusBadRequest || hr.Status == http.StatusForbidden || hr.Status == http.StatusNotFound {
				t.Fatalf("同一請求由人類送出應走到授權之後的分支，得到 %d %v", hr.Status, hr.Body)
			}
			if c.dials && len(hr.Remote) == 0 {
				t.Fatalf("人類送出應對外連線（接收端未被打到），得到 %d %v", hr.Status, hr.Body)
			}
			if !c.dials && !is2xx(hr.Status) {
				t.Fatalf("人類送出應成功，得到 %d %v", hr.Status, hr.Body)
			}
			tr := e.cmpRun(super.token, c.req, super.tokenSelf, super.humanSelf)
			if tr.Status != http.StatusForbidden || cmpErrorCode(tr) != forbidden {
				t.Errorf("token 應回 403 %s，得到 %d %v", forbidden, tr.Status, tr.Body)
			}
			if len(tr.DB) > 0 || len(tr.Remote) > 0 || len(tr.Alerts) > 0 || len(tr.FS) > 0 {
				t.Errorf("token 被拒卻有變更或對外連線 db=%v remote=%v alerts=%v fs=%v", tr.DB, tr.Remote, tr.Alerts, tr.FS)
			}
		})
	}

	const dialNone, dialSome, dialUnchecked = "無", "有", "不比對"
	// 專用帳號與盤點：逐一由人類、讀寫層級的 token、全唯讀的 token 送出同一個請求
	readOnly := e.apiTokenIssueLeveled(super.tokenSelf, "cmp-read-only", identity.APITokenRoleGrant{RoleID: super.grantedRole[0], Level: model.APITokenLevelRead})
	e.apiTokenRetemplate()
	loginCheck := fmt.Sprintf("/api/v1/assets/%d/executor/login-check", ssh)
	executor := fmt.Sprintf("/api/v1/assets/%d/executor", ssh)
	for _, c := range []struct {
		name, method, path string
		body               any
		// withExecutor 目標先有一個專用帳號
		withExecutor bool
		dials        string
	}{
		{"專用帳號的設定", http.MethodPut, executor, executorBody, false, dialNone},
		{"專用帳號的登入測試", http.MethodPost, loginCheck, nil, true, dialSome},
		{"專用帳號的清除", http.MethodDelete, executor, nil, true, dialNone},
		// 盤點在回應之後才執行，在這裡的 SQLite 夾具上會與請求自己的稽核寫入搶鎖而沒有連線；只比對受理，
		// 連線與所用的帳號由 asset 套件在 PostgreSQL 上以假 SSH 伺服器驗證
		{"盤點", http.MethodPost, fmt.Sprintf("/api/v1/assets/%d/account-inventory/scans", ssh), nil, true, dialUnchecked},
	} {
		t.Run("APIToken DialOut 開放："+c.name, func(t *testing.T) {
			type outcome struct {
				status, dials int
				executors     int64
				code          string
			}
			send := func(subj *baselineSubject) outcome {
				defer e.apiTokenRuleRestore()
				if c.withExecutor {
					// 登入頻率以主機加帳號名計，每次用不同的帳號名，免得後面的主體是被限流擋下
					target := map[string]any{"source": "inline", "username": "cmp-exec-" + strings.ToLower(subj.ID), "password": "Cmp-Exec-Known-1", "expected_account_id": 0}
					if code, body := e.apiTokenRuleCall(super.human, http.MethodPut, executor, target); !is2xx(code) {
						t.Fatalf("人類設定專用帳號應成功，得到 %d %v", code, body)
					}
				}
				e.takeDials()
				code, body := e.apiTokenRuleCall(subj, c.method, c.path, c.body)
				return outcome{code, e.takeDials(), e.executorCount(ssh), apiTokenRuleCode(body)}
			}
			human, token := send(super.human), send(super.token)
			dialed := func(o outcome) bool { return c.dials == dialUnchecked || (o.dials > 0) == (c.dials == dialSome) }
			if !is2xx(human.status) || !dialed(human) {
				t.Fatalf("人類送出應成功、對外連線為 %s，得到 %+v", c.dials, human)
			}
			if token.status != human.status || token.executors != human.executors || !dialed(token) {
				t.Errorf("讀寫層級的 token 應與人類相同：token %+v；人類 %+v", token, human)
			}
			want := int64(0)
			if c.withExecutor {
				want = 1
			}
			if got := send(readOnly); got != (outcome{http.StatusForbidden, 0, want, string(apierror.CodeAuthAPITokenReadOnly)}) {
				t.Errorf("全唯讀的 token 應被拒且不變更、不連線：%+v", got)
			}
		})
	}
}

// takeDials 等盤點的背景工作做完（它在回應之後才連線），取出到目前為止的對外連線數。
func (e *baselineEnv) takeDials() int {
	e.t.Helper()
	awaitGoroutines(e.t, baselineSettleTimeout, pendingNotifications, []string{"(*HostAccountInventoryService)."})
	n := 0
	for _, hits := range e.recv.take() {
		n += hits
	}
	return n
}
