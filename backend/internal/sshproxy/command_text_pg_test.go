package sshproxy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/testgate"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

// newCommandPG 在獨立 schema 建指令與告警的表，並載入兩條規則；存不存得下只有真的資料庫會檢查。
func newCommandPG(t *testing.T) (*gorm.DB, *audit.AlertMatcher, gatewayapi.AlertSink) {
	t.Helper()
	dsn := testgate.Value(t, testgate.EnvPGDSN)
	open := func(dsn string) *gorm.DB {
		db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard})
		require.NoError(t, err)
		t.Cleanup(func() {
			if s, err := db.DB(); err == nil {
				_ = s.Close()
			}
		})
		return db
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	schema := "cmdtext_" + hex.EncodeToString(b[:])
	admin := open(dsn)
	require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() { _ = admin.Exec("DROP SCHEMA IF EXISTS " + schema + " CASCADE") })
	db := open(dsn + " search_path=" + schema)
	require.NoError(t, db.AutoMigrate(&model.SessionCommand{}, &model.CommandAlert{}, &model.AlertRule{}))
	for _, r := range []model.AlertRule{
		{SubjectKind: model.AlertSubjectAll, Direction: model.DirectionInput, Name: "刪除", Pattern: `rm -rf .{3}$`, Severity: "high", Action: "alert", Enabled: true},
		{SubjectKind: model.AlertSubjectAll, Direction: model.DirectionInput, Name: "清空", Pattern: `(?i)drop table`, Severity: "high", Action: "block", Enabled: true},
	} {
		require.NoError(t, db.Create(&r).Error)
	}
	sink := audit.NewAlertRecorder(db)
	m := audit.InitAlertMatcher(db, sink)
	t.Cleanup(func() { audit.InitAlertMatcher(nil, nil) })
	require.NoError(t, m.LoadRules())
	return db, m, sink
}

func alertCommands(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	var out []string
	require.NoError(t, db.Model(&model.CommandAlert{}).Order("id").Pluck("command", &out).Error)
	return out
}

// 還原指令的虛擬螢幕失敗時改用純文字行，文字可能帶不合法的編碼。
// 那一筆要留下，同一批的其他指令與告警也要留下；比對看的是原本的內容。
func TestUnstorableCommandKeepsItsBatchPG(t *testing.T) {
	for name, v := range map[string]struct{ in, want string }{
		"不合法的編碼": {"rm -rf \xff\xfe/", "rm -rf \uFFFD/"},
		"切斷的字元":  {"rm -rf /a\xe6\xb8", "rm -rf /a\uFFFD"},
	} {
		t.Run(name, func(t *testing.T) {
			db, _, _ := newCommandPG(t)
			aid := uint(3)
			s := &CommandStore{sessionID: 42, userID: 7, assetID: &aid, protocol: "ssh", db: db,
				ch: make(chan model.SessionCommand, commandQueueSize), done: make(chan struct{})}
			p := NewCommandParser(s.Enqueue, "ssh")
			p.render = func(string, int, []byte) screenRender { panic("測試注入：虛擬螢幕解析失敗") }
			for _, cmd := range []string{"whoami", v.in, "rm -rf /ab"} {
				typeCommand(p, cmd)
			}
			go s.writeLoop() // 三筆都已在佇列，同一批寫入
			s.Close()
			var got []string
			require.NoError(t, db.Model(&model.SessionCommand{}).Order("seq").Pluck("command", &got).Error)
			require.Equal(t, []string{"whoami", v.want, "rm -rf /ab"}, got)
			require.Contains(t, alertCommands(t, db), "rm -rf /ab")
			if name == "不合法的編碼" { // 原本是三個字元，換字後只剩兩個；規則要三個
				require.Contains(t, alertCommands(t, db), v.want)
			}
		})
	}
}

// 被擋下的指令含存不下的字元時，阻斷告警仍要留下。
func TestUnstorableBlockedCommandIsRecordedPG(t *testing.T) {
	t.Run("終端", func(t *testing.T) {
		db, m, sink := newCommandPG(t)
		c := newCommandBlocker(m, sink, 42, 7, 3, "ssh")
		require.NotNil(t, c.Inspect([]byte("drop table \xff;\r")))
		require.Equal(t, []string{"drop table \uFFFD;"}, alertCommands(t, db))
	})
	t.Run("資料庫查詢介面", func(t *testing.T) {
		db, m, sink := newCommandPG(t)
		d := &stubDialect{currentDB: "app"}
		f := newConsoleFixture(t, d)
		f.s.recorder, f.s.matcher, f.s.alerts = newConsoleCommandStore(db), m, sink
		var msg consoleClientMessage
		require.NoError(t, json.Unmarshal([]byte(`{"type":"query","sql":"drop table t\u0000"}`), &msg))
		f.runQuery(msg.SQL)
		var rows []model.SessionCommand
		require.NoError(t, db.Find(&rows).Error)
		require.Len(t, rows, 1)
		require.Equal(t, "drop table t\uFFFD", rows[0].Command)
		require.Equal(t, model.ResultStatusBlocked, rows[0].ResultStatus)
		require.Equal(t, []string{"drop table t\uFFFD"}, alertCommands(t, db))
		require.Negative(t, indexOfPrefix(d.callLog(), "exec:"))
	})
}

// 沒有命中規則、但紀錄存不下原文的語句照舊不執行：紀錄與實際送出的內容必須一致。
func TestUnstorableStatementIsNotExecutedPG(t *testing.T) {
	db, m, sink := newCommandPG(t)
	d := &stubDialect{currentDB: "app"}
	f := newConsoleFixture(t, d)
	f.s.recorder, f.s.matcher, f.s.alerts = newConsoleCommandStore(db), m, sink
	f.runQuery("select '\x00'")
	require.Negative(t, indexOfPrefix(d.callLog(), "exec:"))
	require.Equal(t, string(apierror.CodeDBConsoleAuditUnavailable), lastErrorCode(f.drain()))
	var n int64
	require.NoError(t, db.Model(&model.SessionCommand{}).Count(&n).Error)
	require.Zero(t, n)
}

// legalCommands 都存得下、但容易被當成要清理的內容，紀錄必須與原文逐位元組相同。
func legalCommands() []string {
	return []string{
		"ls -l", "echo '測試 👩‍👩‍👧 e\u0301'", "printf 'a\tb\nc\r\n'", "\uFEFFselect 1", "a\uFFFDb",
		"\x01\x1b[31m\x7f", "a\u0085b\u2028c\u202Ed", "\U0010FFFF\uE000", "  前後空白  ", strings.Repeat("長", 20000),
	}
}

func addInputRule(t *testing.T, db *gorm.DB, m *audit.AlertMatcher, name, pattern, action string) {
	t.Helper()
	require.NoError(t, db.Create(&model.AlertRule{SubjectKind: model.AlertSubjectAll, Direction: model.DirectionInput,
		Name: name, Pattern: pattern, Severity: "high", Action: action, Enabled: true}).Error)
	require.NoError(t, m.LoadRules())
}

func newConsolePG(t *testing.T) (*gorm.DB, *audit.AlertMatcher, *stubDialect, *consoleFixture) {
	t.Helper()
	db, m, sink := newCommandPG(t)
	d := &stubDialect{currentDB: "app"}
	f := newConsoleFixture(t, d)
	f.s.recorder, f.s.matcher, f.s.alerts = newConsoleCommandStore(db), m, sink
	return db, m, d, f
}

func recordedStatements(t *testing.T, db *gorm.DB) []model.SessionCommand {
	t.Helper()
	var rows []model.SessionCommand
	require.NoError(t, db.Order("seq").Find(&rows).Error)
	return rows
}

// 換字只針對存不下的內容。控制字元、組合字元、既有的替代字元與前後空白都照原樣記錄，告警也一樣。
func TestLegalCommandIsRecordedVerbatimPG(t *testing.T) {
	db, m, _ := newCommandPG(t)
	addInputRule(t, db, m, "全部", `(?s).+`, "alert")
	aid := uint(3)
	s := &CommandStore{sessionID: 42, userID: 7, assetID: &aid, protocol: "ssh", db: db,
		ch: make(chan model.SessionCommand, commandQueueSize), done: make(chan struct{})}
	for _, c := range legalCommands() {
		s.Enqueue(c, time.Now())
	}
	go s.writeLoop()
	s.Close()
	var got []string
	for _, r := range recordedStatements(t, db) {
		got = append(got, r.Command)
	}
	require.Equal(t, legalCommands(), got)
	require.Equal(t, legalCommands(), alertCommands(t, db))
}

// unhealthyMatcher 規則載入失敗的比對器：資料庫查詢介面此時不送出任何語句。
type unhealthyMatcher struct{ *audit.AlertMatcher }

func (unhealthyMatcher) BlockerHealth() error { return errors.New("測試注入：規則不可用") }

// 比對器不可用而沒有送出的語句，含存不下的字元時仍要留下紀錄。
func TestUnstorableStatementRecordedWhenMatcherUnavailablePG(t *testing.T) {
	db, m, d, f := newConsolePG(t)
	f.s.matcher = unhealthyMatcher{m}
	f.runQuery("select '\x00'")
	rows := recordedStatements(t, db)
	require.Len(t, rows, 1)
	require.Equal(t, "select '\uFFFD'", rows[0].Command)
	require.Equal(t, model.ReasonMatcherUnavailable, rows[0].ResultReason)
	require.Negative(t, indexOfPrefix(d.callLog(), "exec:"))
	require.Equal(t, string(apierror.CodeDBConsoleBlockerUnavailable), lastErrorCode(f.drain()))
}

// 前一句被擋而沒有送出的後續語句，含存不下的字元時仍要逐句留下紀錄。
func TestUnstorableStatementRecordedAfterBatchStoppedPG(t *testing.T) {
	db, _, d, f := newConsolePG(t)
	f.s.runSubmission([]string{"drop table a", "select '\x00'", "select 2"})
	rows := recordedStatements(t, db)
	require.Len(t, rows, 3)
	require.Equal(t, "select '\uFFFD'", rows[1].Command)
	require.Equal(t, model.ReasonBatchStopped, rows[1].ResultReason)
	require.Equal(t, "select 2", rows[2].Command)
	require.Equal(t, model.ReasonBatchStopped, rows[2].ResultReason)
	require.Negative(t, indexOfPrefix(d.callLog(), "exec:"))
}

// 阻斷規則比對的是原文：只認得原文的規則仍要擋下，紀錄與告警才是換過的字。
func TestBlockRuleSeesOriginalStatementPG(t *testing.T) {
	db, m, d, f := newConsolePG(t)
	addInputRule(t, db, m, "含空字元", `x\x00y`, "block")
	f.runQuery("select 'x\x00y'")
	rows := recordedStatements(t, db)
	require.Len(t, rows, 1)
	require.Equal(t, model.ReasonMatcherHit, rows[0].ResultReason)
	require.Equal(t, []string{"select 'x\uFFFDy'"}, alertCommands(t, db))
	require.Negative(t, indexOfPrefix(d.callLog(), "exec:"))
}
