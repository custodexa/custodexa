package asset

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
)

// 單台流程對開發靶機的整合測試：資料庫、憑證解析、測試登入與盤點都是真的。每個情境開始前與結束後
// 以靶機自己的還原指令回到基準。

const (
	targetRule   = "/etc/sudoers.d/custodexa-executor"
	targetScript = 20000 // 用戶端送出這麼多位元組時，腳本已經開始送出
)

type targetHost struct {
	t    *testing.T
	name string
	data hostTargetData
}

// root 以靶機的 root 執行準備與查證指令，回傳標準輸出。
func (h targetHost) root(cmd string) string {
	h.t.Helper()
	client, err := ssh.Dial("tcp", h.name+":22", &ssh.ClientConfig{User: "root", Timeout: 10 * time.Second,
		Auth: []ssh.AuthMethod{ssh.Password(h.data.Passwords["root"])}, HostKeyCallback: h.data.check(h.t, h.name)})
	require.NoError(h.t, err)
	defer client.Close()
	session, err := client.NewSession()
	require.NoError(h.t, err)
	out, err := session.Output("PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin; " + cmd)
	require.NoError(h.t, err, "%s: %s", cmd, out)
	return strings.TrimSpace(string(out))
}

func (h targetHost) state() string { return h.root("target-state") }
func (h targetHost) reset() {
	h.t.Helper()
	require.Contains(h.t, h.root("target-restore"), "restore: ok")
}

// keys 帳號公鑰檔的內容；沒有檔案時為空。
func (h targetHost) keys(account string) string {
	return h.root(`f=$(getent passwd ` + account + ` | cut -d: -f6)/.ssh/authorized_keys; [ ! -e "$f" ] || cat "$f"`)
}
func (h targetHost) entry(account string) []string {
	return strings.Split(h.root("getent passwd "+account+" || :"), ":")
}

// client 靶機看到的平台來源位址。
func (h targetHost) client() string { return h.root(`echo "${SSH_CONNECTION%% *}"`) }

// 限定來源的清單：含平台自己的位址，之後的測試登入才進得去。
func (h targetHost) sources() string { return h.client() + ",192.0.2.10" }

func newTargetEnv(h targetHost, login string) *targetEnv {
	t := h.t
	t.Helper()
	db := openChangeSecretFixtureDB(t)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(8)
	require.NoError(t, db.AutoMigrate(&model.Asset{}, &model.AssetAccount{}, &model.Credential{}, &model.CredentialSecretVersion{},
		&model.AuditLog{}, &model.AssetGroup{}, &model.AssetNode{}, &model.AssetHostKey{}, &model.AssetHostKeyMismatch{}, &model.User{},
		&model.ChangeSecretCandidate{}, &model.CredentialJobAuthorization{}, &model.CredentialImpactConfirmation{}, &model.ExecutorLoginCheck{},
		&model.HostAccountScan{}, &model.HostAccountFinding{}, &model.ExecutorHostJob{}, &model.ExecutorHostJobItem{}))
	old := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = old })
	f := newExecutorFixture(t, db)
	keys, _ := newHostKeyTestService(db)
	limits := defaultExecutorCheckLimits()
	limits.TargetBurst = 100
	limiter := newExecutorCheckLimiterWith(limits)
	inventory := NewHostAccountInventoryService(db, f.assets, keys, invPolicies{"host_privileged_groups_posix": "root,sudo,wheel,admin"},
		audit.NewTxSink(), &recordingAlertSink{})
	inventory.UseExecutorIdentity(f.assets, limiter)
	t.Cleanup(inventory.wg.Wait)
	checks := NewExecutorLoginCheckService(db, f.assets, keys, audit.NewTxSink(), limiter)
	checks.UseInitiatorRecheck(allowTokenRecheck{}, allowExecutorScope{})
	e := &targetEnv{h: h, inventory: inventory, checks: checks, itemEnv: &itemEnv{executorFixture: f, t: t}}
	e.asset, err = f.assets.Create(WithSystemCaller(context.Background()), &CreateAssetRequest{Name: "target", Protocol: model.ProtocolSSH,
		Host: h.name, Port: 22, Username: login, Password: h.data.Passwords[login], CreatedBy: 1})
	require.NoError(t, err)
	require.NoError(t, db.Where("asset_id = ? AND purpose = ?", e.asset.ID, model.AccountPurposeLogin).First(&e.login).Error)
	e.svc = NewExecutorHostItemService(db, e.exec, f.assets, keys, checks, inventory)
	return e
}

type targetEnv struct {
	*itemEnv
	h         targetHost
	inventory *HostAccountInventoryService
	checks    *ExecutorLoginCheckService
	proxy     *targetProxy
}

type targetWant struct{ status, step, reason string }

var targetOK = targetWant{status: model.ExecutorHostItemSucceeded}

// do 執行一個項目並核對結果，另記耗時供報告使用。
func (e *targetEnv) do(want targetWant, action string, mutate func(*model.ExecutorHostJob, *model.ExecutorHostJobItem)) model.ExecutorHostJobItem {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.t.Context(), 180*time.Second)
	defer cancel()
	began := time.Now()
	id := e.item(action, mutate)
	require.NoError(e.t, e.svc.Run(ctx, id))
	e.inventory.wg.Wait()
	item := e.reload(id)
	e.t.Logf("%s：%s %s %s，%.1f 秒", action, item.Status, item.FailedStep, item.ReasonCode, time.Since(began).Seconds())
	require.Equal(e.t, want, targetWant{item.Status, item.FailedStep, item.ReasonCode}, "診斷：%s", item.Diagnostic)
	return item
}

func (e *targetEnv) set(fields map[string]any) {
	e.t.Helper()
	require.NoError(e.t, e.db.Model(&model.Asset{}).Where("id = ?", e.asset.ID).Updates(fields).Error)
}

func withSources(list string) func(*model.ExecutorHostJob, *model.ExecutorHostJobItem) {
	return func(_ *model.ExecutorHostJob, i *model.ExecutorHostJobItem) { i.SourceRestriction = list }
}

func withAccount(name string, adopt bool) func(*model.ExecutorHostJob, *model.ExecutorHostJobItem) {
	return func(j *model.ExecutorHostJob, _ *model.ExecutorHostJobItem) { j.AccountName, j.Adopt = name, adopt }
}

// deployed 主機與佈署紀錄兩邊一致。
func (e *targetEnv) deployed(account, origin, sources string) *model.ExecutorHostProvision {
	e.t.Helper()
	p := e.provision()
	require.NotNil(e.t, p)
	entry := e.h.entry(account)
	require.Len(e.t, entry, 7)
	assert.Equal(e.t, model.ExecutorHostStateDeployed, p.State)
	assert.Equal(e.t, origin, p.Origin)
	assert.Equal(e.t, sources, p.SourceRestriction)
	assert.False(e.t, p.SourceUncertain)
	require.NotNil(e.t, p.HostUID)
	assert.Equal(e.t, entry[2], jsonNumber(*p.HostUID))
	assert.Equal(e.t, entry[5], *p.HostHome)
	assert.Equal(e.t, origin == model.ExecutorHostOriginCreated, strings.HasSuffix(entry[4], p.Marker))
	assert.Equal(e.t, "440 0", e.h.root("stat -c '%a %u' "+targetRule))
	assert.Equal(e.t, "0", e.h.root("grep -q '^"+account+" ' "+targetRule+"; echo $?"))
	var ours []string
	for line := range strings.Lines(e.h.keys(account)) {
		if strings.Contains(line, strings.Fields(p.DeployedPublicKey)[1]) {
			ours = append(ours, line)
		}
	}
	require.Len(e.t, ours, 1, "平台的公鑰恰有一行")
	assert.Equal(e.t, sources != "", strings.HasPrefix(ours[0], `from="`+sources+`" `))
	assert.Equal(e.t, sources == "", strings.HasPrefix(ours[0], "ssh-"))
	return p
}

func jsonNumber(v any) string { raw, _ := json.Marshal(v); return string(raw) }

func (e *targetEnv) executors() (n int64) {
	require.NoError(e.t, e.db.Model(&model.AssetAccount{}).Where("asset_id = ? AND purpose = ?", e.asset.ID, model.AccountPurposeExecutor).Count(&n).Error)
	return n
}

func TestExecutorHostItemTarget(t *testing.T) {
	data := hostTargets(t)
	names := make([]string, 0, len(data.Keys))
	for name := range data.Keys {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			run := func(scenario string, fn func(*testing.T, targetHost)) {
				t.Run(scenario, func(t *testing.T) {
					h := targetHost{t: t, name: name, data: data}
					h.reset()
					t.Cleanup(h.reset)
					fn(t, h)
				})
			}
			for _, login := range []string{"root", "prov-nopass", "prov-pass"} {
				run("生命週期/"+login, func(t *testing.T, h targetHost) { targetLifecycle(t, h, login) })
			}
			run("沒有寫入的失敗", targetRefused)
			run("更換主機金鑰", targetHostKeyChanged)
			run("結束列沒有送到", targetLostEnd)
			run("平台已設定而主機沒有帳號", targetRedeployCreates)
			run("接管", targetAdopt)
			if h := (targetHost{t: t, name: name, data: data}); h.root("if command -v useradd >/dev/null; then echo yes; fi") == "yes" {
				run("接管 uid 0 與系統帳號", targetAdoptPrivileged)
				run("建立途中失敗與中斷", targetHalfway)
			}
		})
	}
}

// 建立、手動再測、只做測試登入與盤點、重新佈署三種來源限定、移除。
func targetLifecycle(t *testing.T, h targetHost, login string) {
	e := newTargetEnv(h, login)
	before := h.state()
	sources := ""
	if login == "prov-nopass" {
		sources = h.sources()
	}
	item := e.do(targetOK, model.ExecutorHostActionProvision, withSources(sources))
	first := e.deployed("cx-exec", model.ExecutorHostOriginCreated, sources)
	check := stepsOf(t, item)[model.ExecutorHostStepLoginCheck]
	require.NotNil(t, check.LoginCheck)
	assert.Empty(t, check.LoginCheck.Code)
	assert.Equal(t, model.ExecutorCheckMethodSudoNopasswd, check.LoginCheck.Method)
	assert.Equal(t, model.ExecutorCheckInventoryOK, check.LoginCheck.InventoryRead)
	assert.Equal(t, model.ExecutorHostSecretKey, check.Secret)
	assert.EqualValues(t, 2, countAuditByCorrelation(e.db, check.LoginCheck.CorrelationID), "測試登入的開始與結束各一筆")
	var scan model.HostAccountScan
	require.NoError(t, e.db.First(&scan, *item.InventoryScanID).Error)
	assert.Equal(t, model.HostAccountScanSucceeded, scan.Status, scan.FailureReason)
	assert.Equal(t, model.StatusSuccess, e.pair(item).row.Status)

	again, err := e.checks.Run(t.Context(), e.asset.ID, checkActor)
	require.NoError(t, err)
	assert.True(t, again.Success)
	assert.Equal(t, item.StepResults, e.reload(item.ID).StepResults, "之後手動再測，項目上的紀錄不變")

	written := h.state()
	item = e.do(targetOK, model.ExecutorHostActionVerify, nil)
	assert.NotNil(t, item.InventoryScanID)
	assert.Equal(t, written, h.state(), "只做測試登入與盤點不寫主機")

	line := h.keys("cx-exec")
	e.do(targetOK, model.ExecutorHostActionRedeploy, withSources(sources))
	assert.Equal(t, line, h.keys("cx-exec"), "維持來源限定時公鑰行逐字相同")
	fingerprint := first.DeployedPublicKey
	for _, next := range []string{h.client() + ",198.51.100.0/24", ""} {
		e.do(targetOK, model.ExecutorHostActionRedeploy, withSources(next))
		p := e.deployed("cx-exec", model.ExecutorHostOriginCreated, next)
		assert.Equal(t, fingerprint, p.DeployedPublicKey, "不換鑰")
		assert.Equal(t, first.Marker, p.Marker)
	}

	e.do(targetOK, model.ExecutorHostActionRemove, nil)
	assert.Nil(t, e.mount())
	assert.Zero(t, e.executors())
	assert.Equal(t, before, h.state(), "主機回到動作前的樣子")
}

func targetRefused(t *testing.T, h targetHost) {
	before := h.state()
	e := newTargetEnv(h, "prov-nosudo")
	clean := func() {
		t.Helper()
		assert.Nil(t, e.mount(), "登錄已撤回")
		assert.Zero(t, e.executors())
		pin, err := readExecutorPin(e.db, e.asset.ID)
		require.NoError(t, err)
		assert.Nil(t, pin, "原有的改密仍走原路徑")
		assert.Equal(t, before, h.state(), "主機沒有變更")
	}
	item := e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostEscalationDenied}, model.ExecutorHostActionProvision, nil)
	clean()
	assert.Equal(t, model.StatusFailure, e.pair(item).row.Status)
	e.set(map[string]any{"port": 1})
	e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostConnectionFailed}, model.ExecutorHostActionProvision, nil)
	clean()
}

// 另起一個 sshd 換它的主機金鑰，靶機本身的金鑰不動。它在登入工作階段裡啟動，過不了 PAM 的登入識別檢查，所以不經 PAM。
func targetHostKeyChanged(t *testing.T, h targetHost) {
	e := newTargetEnv(h, "prov-nosudo")
	const dir = "/run/ehsh-hostkey"
	stop := "[ ! -e " + dir + "/pid ] || kill $(cat " + dir + "/pid); "
	t.Cleanup(func() { h.root(stop + "rm -rf " + dir) })
	start := func(n string) {
		h.root(stop + "sleep 0.3; mkdir -p " + dir + "; ssh-keygen -q -t ed25519 -N '' -f " + dir + "/k" + n + " && $(command -v sshd) -p 2200 -o HostKey=" + dir + "/k" + n +
			" -o PidFile=" + dir + "/pid -o UsePAM=no -o LogLevel=DEBUG -E " + dir + "/log" + n)
	}
	e.set(map[string]any{"port": 2200})
	start("1")
	e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostEscalationDenied}, model.ExecutorHostActionProvision, nil)
	const attempts = "grep -c 'userauth-request' " + dir + "/log"
	assert.NotEqual(t, "0", h.root(attempts+"1 || :"), "對照：金鑰相符時看得到認證嘗試")
	before := h.state()
	start("2")
	item := e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostHostKeyMismatch}, model.ExecutorHostActionProvision, nil)
	assert.Equal(t, "0", h.root(attempts+"2 || :"), "不符時沒有認證嘗試")
	assert.Nil(t, e.mount())
	assert.Equal(t, before, h.state())
	var row model.AuditLog
	require.NoError(t, e.db.Where("action = ?", model.ActionHostKeyMismatch).First(&row).Error)
	assert.Contains(t, row.Details, `"outcome":"`+hostKeyOutcomeRefused+`"`)
	assert.Contains(t, row.Details, item.CorrelationID)
}

// targetProxy 轉送到靶機；cut 時在腳本開始送出後扣住主機的輸出，等主機做完再切斷。
type targetProxy struct {
	addr string
	cut  atomic.Bool
}

func (e *targetEnv) throughProxy(settle func()) {
	t := e.t
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	p := &targetProxy{addr: ln.Addr().String()}
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer in.Close()
				out, err := net.Dial("tcp", e.h.name+":22")
				if err != nil {
					return
				}
				defer out.Close()
				var sent atomic.Int64
				var withheld atomic.Bool
				go func() {
					defer out.Close() // 用戶端離開時主機端也要結束，登入的行程才不會留著
					buf := make([]byte, 32<<10)
					for {
						n, err := in.Read(buf)
						if p.cut.Load() && sent.Add(int64(n)) > targetScript && !withheld.Swap(true) {
							go func() { settle(); in.Close(); out.Close() }()
						}
						if _, werr := out.Write(buf[:n]); err != nil || werr != nil {
							return
						}
					}
				}()
				buf := make([]byte, 32<<10)
				for {
					n, err := out.Read(buf)
					if !withheld.Load() {
						if _, werr := in.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	host, port := splitHostPortT(t, p.addr)
	e.set(map[string]any{"host": host, "port": port})
	e.proxy = p
}

func targetLostEnd(t *testing.T, h targetHost) {
	e := newTargetEnv(h, "root")
	// 主機上的腳本結束（放開鎖）之後才切斷
	e.throughProxy(func() { h.root("sleep 1; while ! flock -n /etc/sudoers true; do sleep 0.2; done") })
	lost := targetWant{model.ExecutorHostItemInterrupted, model.ExecutorHostStepHost, model.ExecutorHostInterrupted}

	e.proxy.cut.Store(true)
	item := e.do(lost, model.ExecutorHostActionProvision, nil)
	assert.Equal(t, model.StatusUnknown, e.pair(item).row.Status)
	p := e.provision()
	require.NotNil(t, p, "專用帳號與佈署紀錄保留")
	assert.Equal(t, model.ExecutorHostStatePending, p.State)
	assert.Nil(t, p.HostUID)
	uid := h.entry("cx-exec")[2]
	assert.Equal(t, "440 0", h.root("stat -c '%a %u' "+targetRule), "主機上其實已全部完成")

	e.proxy.cut.Store(false)
	e.do(targetOK, model.ExecutorHostActionProvision, nil)
	assert.Equal(t, uid, h.entry("cx-exec")[2], "沒有重建帳號")
	assert.EqualValues(t, 1, e.executors())
	assert.Equal(t, p.Marker, e.deployed("cx-exec", model.ExecutorHostOriginCreated, "").Marker)

	// 改來源限定：斷線的不確定，停在檢查段的不是
	sources := h.sources()
	release := h.hold()
	busy := e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepHost, model.ExecutorHostBusy}, model.ExecutorHostActionRedeploy, withSources(sources))
	release()
	assert.NotEmpty(t, busy.CorrelationID)
	assert.False(t, e.provision().SourceUncertain)
	assert.Empty(t, e.provision().SourceRestriction)
	e.proxy.cut.Store(true)
	e.do(lost, model.ExecutorHostActionRedeploy, withSources(sources))
	assert.True(t, e.provision().SourceUncertain)
	assert.Equal(t, model.ExecutorHostStateDeployed, e.provision().State)
	e.proxy.cut.Store(false)
	e.do(targetOK, model.ExecutorHostActionRedeploy, withSources(sources))
	e.deployed("cx-exec", model.ExecutorHostOriginCreated, sources)

	// 主機連不上時平台資料保留
	_, port := splitHostPortT(t, e.proxy.addr)
	e.set(map[string]any{"port": 1})
	e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepConnect, model.ExecutorHostConnectionFailed}, model.ExecutorHostActionRemove, nil)
	assert.NotNil(t, e.provision())
	e.set(map[string]any{"port": port})
	e.proxy.cut.Store(true)
	e.do(lost, model.ExecutorHostActionRemove, nil)
	assert.NotNil(t, e.provision(), "移除的結果未知時平台資料保留")
	assert.Equal(t, []string{""}, h.entry("cx-exec"))
	e.proxy.cut.Store(false)
	e.do(targetOK, model.ExecutorHostActionRemove, nil)
	assert.Nil(t, e.mount())
}

// hold 占住主機端的鎖，回傳放開的函式。
func (h targetHost) hold() (release func()) {
	h.t.Helper()
	const flag = "/run/ehsh-hold"
	h.root("touch " + flag + "; (flock 8; while [ -e " + flag + " ]; do sleep 0.1; done) 8</etc/sudoers >/dev/null 2>&1 & sleep 0.3")
	free := func() { h.root("rm -f " + flag + "; sleep 0.3") }
	h.t.Cleanup(free)
	return free
}

func targetRedeployCreates(t *testing.T, h targetHost) {
	e := newTargetEnv(h, "prov-pass")
	e.preset(nil)
	e.do(targetOK, model.ExecutorHostActionRedeploy, nil)
	e.deployed("cx-exec", model.ExecutorHostOriginCreated, "")
	assert.EqualValues(t, 1, e.executors())
	h.reset()
	e.do(targetOK, model.ExecutorHostActionRedeploy, nil)
	e.deployed("cx-exec", model.ExecutorHostOriginCreated, "")
}

func targetAdopt(t *testing.T, h targetHost) {
	const account = "custodexa-exec"
	if len(h.entry(account)) == 1 {
		// 沒有預放同名帳號的靶機現場建一個
		h.root("adduser -D -s /bin/sh " + account + " && echo '" + account + ":*' | chpasswd -e && ssh-keygen -q -t ed25519 -N '' -f /run/ehsh-key && " +
			"install -d -m 0700 -o " + account + " -g " + account + " /home/" + account + "/.ssh && " +
			"install -m 0600 -o " + account + " -g " + account + " /run/ehsh-key.pub /home/" + account + "/.ssh/authorized_keys && rm -f /run/ehsh-key /run/ehsh-key.pub")
	}
	before, own := h.state(), h.keys(account)
	require.NotEmpty(t, own)
	exists := targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepHost, model.ExecutorHostAccountExists}

	e := newTargetEnv(h, "prov-nopass")
	e.do(exists, model.ExecutorHostActionProvision, withAccount(account, false))
	assert.Nil(t, e.mount())
	assert.Equal(t, before, h.state(), "未指定接管時主機沒有變化")

	e.do(targetOK, model.ExecutorHostActionProvision, withAccount(account, true))
	p := e.deployed(account, model.ExecutorHostOriginAdopted, "")
	assert.Contains(t, h.keys(account), own, "原有公鑰仍在")

	// 接管過的不必再指定一次；換成另一個 uid 就停下，明確指定後才寫入
	h.root("rm -f " + targetRule)
	e.do(targetOK, model.ExecutorHostActionRedeploy, nil)
	assert.Equal(t, *p.HostUID, *e.deployed(account, model.ExecutorHostOriginAdopted, "").HostUID)
	// 還原指令不還原既有家目錄的擁有者，自己改回去
	owner := h.root("stat -c %u /home/" + account)
	t.Cleanup(func() { h.root("chown -R " + owner + " /home/" + account) })
	h.root("sed -i 's/^" + account + ":\\([^:]*\\):[0-9]*:/" + account + ":\\1:4321:/' /etc/passwd && chown -R 4321 /home/" + account)
	changed := h.state()
	e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepHost, model.ExecutorHostAdoptedUIDMismatch}, model.ExecutorHostActionRedeploy, nil)
	assert.Equal(t, changed, h.state(), "uid 不同時主機沒有變化")
	assert.Equal(t, *p.HostUID, *e.provision().HostUID)
	e.do(targetOK, model.ExecutorHostActionRedeploy, withAccount("", true))
	assert.EqualValues(t, 4321, *e.deployed(account, model.ExecutorHostOriginAdopted, "").HostUID)

	e.do(targetOK, model.ExecutorHostActionRemove, nil)
	assert.Nil(t, e.mount())
	assert.Equal(t, own, h.keys(account), "只移除平台寫入的部分")
	assert.Len(t, h.entry(account), 7)
	assert.Equal(t, "no", h.root("[ -e "+targetRule+" ] && echo yes || echo no"))

	// 手動準備的專用帳號：沒有佈署紀錄
	e.preset(nil)
	require.NoError(t, e.db.Model(&model.AssetAccount{}).Where("id = ?", e.mount().ID).Update("username", account).Error)
	before = h.state()
	e.do(exists, model.ExecutorHostActionRedeploy, nil)
	assert.Equal(t, before, h.state())
	assert.NotNil(t, e.mount())
	e.do(targetOK, model.ExecutorHostActionRedeploy, withAccount("", true))
	e.deployed(account, model.ExecutorHostOriginAdopted, "")
}

func targetAdoptPrivileged(t *testing.T, h targetHost) {
	h.root("useradd -o -u 0 -g 0 -m -s /bin/sh -p '*' cxzero && useradd -r -m -s /bin/sh -p '*' cxsystem")
	for _, account := range []string{"cxzero", "cxsystem"} {
		e := newTargetEnv(h, "root")
		e.do(targetOK, model.ExecutorHostActionProvision, withAccount(account, true))
		p := e.deployed(account, model.ExecutorHostOriginAdopted, "")
		assert.Less(t, *p.HostUID, int64(1000))
		e.do(targetOK, model.ExecutorHostActionRemove, nil)
		assert.Len(t, h.entry(account), 7)
	}
}

// 以帳號工具的掛勾讓主機端停在建帳號之後：一次讓公鑰寫不進去，一次直接結束腳本。
func targetHalfway(t *testing.T, h targetHost) {
	const dir = "/etc/shadow-maint"
	require.Equal(t, "no", h.root("[ -e "+dir+" ] && echo yes || echo no"), "靶機原本就有掛勾")
	unhook := func() { h.root("rm -rf " + dir) }
	t.Cleanup(unhook)
	hook := func(event, body string) {
		unhook()
		h.root("mkdir -p " + dir + "/" + event + ".d && printf '#!/bin/sh\\n%s\\n' '" + body + "' > " + dir + "/" + event + ".d/ehsh && chmod 755 " + dir + "/" + event + ".d/ehsh")
	}
	e := newTargetEnv(h, "prov-nopass")

	hook("useradd-post", `ln -s /run/none "/home/$SUBJECT/.ssh"`)
	item := e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepHost, model.ExecutorHostKeyWriteFailed}, model.ExecutorHostActionProvision, nil)
	assert.Equal(t, model.StatusFailure, e.pair(item).row.Status)
	first := e.provision()
	require.NotNil(t, first, "寫入段失敗後專用帳號保留")
	exec := e.mount().ID
	e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepHost, model.ExecutorHostAccountFilesUnsafe}, model.ExecutorHostActionProvision, nil)
	require.NotNil(t, e.mount(), "重試停在檢查段仍保留")
	assert.Equal(t, exec, e.mount().ID)
	assert.Equal(t, first.Marker, e.provision().Marker)
	h.root("rm /home/cx-exec/.ssh")
	uid := h.entry("cx-exec")[2]
	e.do(targetOK, model.ExecutorHostActionProvision, nil)
	assert.Equal(t, uid, h.entry("cx-exec")[2])
	e.do(targetOK, model.ExecutorHostActionRemove, nil)

	// 腳本的上兩層是 timeout 與執行腳本的殼層
	kill := `p=$PPID; for i in 1 2; do p=$(sed -n "s/^PPid:[[:space:]]*//p" /proc/$p/status); done; kill -KILL $p`
	interrupted := targetWant{model.ExecutorHostItemInterrupted, model.ExecutorHostStepHost, model.ExecutorHostInterrupted}
	hook("useradd-post", kill)
	e.do(interrupted, model.ExecutorHostActionProvision, nil)
	unhook()
	uid = h.entry("cx-exec")[2]
	assert.Equal(t, "no", h.root("[ -e "+targetRule+" ] && echo yes || echo no"), "停在建帳號之後")
	e.do(targetOK, model.ExecutorHostActionProvision, nil)
	assert.Equal(t, uid, h.entry("cx-exec")[2], "重試沒有重建帳號")
	assert.EqualValues(t, 1, e.executors(), "只有一筆專用憑證")
	e.do(targetOK, model.ExecutorHostActionRemove, nil)

	// 建到一半的移除；刪帳號之後失敗時紀錄已有 uid 與家目錄
	hook("useradd-post", kill)
	e.do(interrupted, model.ExecutorHostActionProvision, nil)
	require.Nil(t, e.provision().HostUID)
	uid = h.entry("cx-exec")[2]
	hook("userdel-post", `mkdir "/home/$SUBJECT"`)
	e.do(targetWant{model.ExecutorHostItemFailed, model.ExecutorHostStepHost, model.ExecutorHostRemoveAccountFailed}, model.ExecutorHostActionRemove, nil)
	assert.Equal(t, []string{""}, h.entry("cx-exec"), "帳號列已刪")
	p := e.provision()
	require.NotNil(t, p)
	require.NotNil(t, p.HostUID)
	assert.Equal(t, uid, jsonNumber(*p.HostUID))
	assert.Equal(t, "/home/cx-exec", *p.HostHome)
	unhook()
	h.root("rmdir /home/cx-exec")
	e.do(targetOK, model.ExecutorHostActionRemove, nil)
	assert.Nil(t, e.mount())
	assert.Equal(t, []string{""}, h.entry("cx-exec"))
}
