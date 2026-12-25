package audit

import (
	"errors"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setAlertLevel(t *testing.T, db *gorm.DB, typ port.SystemAlertType, level string) {
	t.Helper()
	require.NoError(t, db.Transaction(func(tx *gorm.DB) error {
		_, err := SetSystemAlertSeverityInTx(tx, typ, level, 1)
		return err
	}))
}

func checkThresholdResult(t *testing.T, db *gorm.DB, r port.SystemAlertReceipt, skipped []SkippedChannel, urls ...string) {
	t.Helper()
	require.Equal(t, len(urls), r.Destinations)
	require.Zero(t, r.Unreadable)
	require.Equal(t, len(skipped), r.SkippedChannels)
	view, err := NewSystemAlertCatalogService(db, nil).Detail(r.AlertID)
	require.NoError(t, err)
	require.Equal(t, skipped, view.SkippedChannels)
	rows := outboxRows(t, db)
	require.Len(t, rows, len(urls))
	counts := map[string]int{}
	for _, row := range rows {
		require.Equal(t, model.NotificationDeliveryPending, row.State)
		require.Equal(t, r.AlertID, derefUint(row.AlertID))
		counts[row.URLEnc]++
	}
	for _, url := range urls {
		require.Equal(t, 1, counts[url])
	}
}

func TestSystemAlertThreshold(t *testing.T) {
	for _, tc := range []struct {
		min, level string
		want       int
	}{
		{"low", "low", 1}, {"low", "medium", 1}, {"low", "high", 1},
		{"medium", "low", 0}, {"medium", "medium", 1}, {"medium", "high", 1},
		{"high", "low", 0}, {"high", "medium", 0}, {"high", "high", 1},
	} {
		t.Run(tc.min+"/"+tc.level, func(t *testing.T) {
			db := setupSystemAlertDB(t)
			ch := seedRawChannel(t, db, "ops", newStubReceiver(t, 0).srv.URL, "")
			require.NoError(t, db.Model(&ch).Update("min_severity", tc.min).Error)
			ev := validGrantEvent()
			setAlertLevel(t, db, ev.Type, tc.level)
			r := raiseEvent(t, db, NewSystemAlertSink(nil), ev.Type, ev.Params)
			require.Equal(t, tc.level, r.Severity)
			if tc.want == 0 {
				checkThresholdResult(t, db, r, []SkippedChannel{{ch.ID, ch.Name, tc.min}})
			} else {
				checkThresholdResult(t, db, r, []SkippedChannel{}, ch.URL)
			}
		})
	}
}

func TestThresholdRollback(t *testing.T) {
	db := setupSystemAlertDB(t)
	ch := seedRawChannel(t, db, "strict", newStubReceiver(t, 0).srv.URL, "")
	require.NoError(t, db.Model(&ch).Update("min_severity", "high").Error)
	rollback := errors.New("回滾")
	err := db.Transaction(func(tx *gorm.DB) error {
		r, err := port.RaiseInTx(NewSystemAlertSink(nil), tx, validGrantEvent())
		if err != nil {
			return err
		}
		checkThresholdResult(t, tx, r, []SkippedChannel{{ch.ID, ch.Name, "high"}})
		return rollback
	})
	require.ErrorIs(t, err, rollback)
	for _, table := range []string{"command_alerts", "system_alert_details"} {
		require.Zero(t, systemAlertRowCount(t, db, table))
	}
}

func TestThresholdUnreadable(t *testing.T) {
	db := setupSystemAlertDB(t)
	ch := seedRawChannel(t, db, "strict", "enc:broken:url", "")
	require.NoError(t, db.Model(&ch).Update("min_severity", "high").Error)
	svc := newChannelSvc(t, db, &brokenCodec{})
	now := time.Now()
	require.NoError(t, svc.fillChannelHealth(&ch, now))
	before := ch.Health.Abandoned7d
	ev := validGrantEvent()
	setAlertLevel(t, db, ev.Type, "low")
	r := raiseEvent(t, db, NewSystemAlertSink(&brokenCodec{}), ev.Type, ev.Params)
	checkThresholdResult(t, db, r, []SkippedChannel{{ch.ID, ch.Name, "high"}})
	require.NoError(t, svc.fillChannelHealth(&ch, now))
	require.Equal(t, before, ch.Health.Abandoned7d)
}

func TestThresholdSyslog(t *testing.T) {
	db, sink := outboxTestSetup(t, model.NotificationChannel{Name: "strict", Type: "webhook", Enabled: true, URL: newStubReceiver(t, 0).srv.URL, MinSeverity: "high"})
	ev := validGrantEvent()
	setAlertLevel(t, db, ev.Type, "low")
	r := raiseEvent(t, db, sink, ev.Type, ev.Params)
	require.Equal(t, "low", r.Severity)
	require.Empty(t, outboxRows(t, db))
	for _, table := range []string{"command_alerts", "system_alert_details"} {
		require.EqualValues(t, 1, systemAlertRowCount(t, db, table))
	}
	w := fastWorker(db)
	var ids []uint
	w.tee = func(a model.CommandAlert) { ids = append(ids, a.ID) }
	w.RunOnce()
	w.RunOnce()
	require.Equal(t, []uint{r.AlertID}, ids)
}

type thresholdRecorder struct {
	*systemAlertSink
	receipt port.SystemAlertReceipt
}

func (s *thresholdRecorder) raise(tx *gorm.DB, ev port.SystemAlertEvent, extra []systemAlertDestination) (port.SystemAlertReceipt, error) {
	r, err := s.systemAlertSink.raise(tx, ev, extra)
	s.receipt = r
	return r, err
}

func TestThresholdChannelChange(t *testing.T) {
	for _, action := range []string{"raise", "url", "disable", "delete", "create", "repair"} {
		t.Run(action, func(t *testing.T) {
			db := setupSystemAlertDB(t)
			svc := newChannelSvc(t, db, &brokenCodec{})
			recorder := &thresholdRecorder{systemAlertSink: NewSystemAlertSink(&brokenCodec{}).(*systemAlertSink)}
			svc.SetSystemAlertSink(recorder)
			setAlertLevel(t, db, port.SystemAlertNotificationChannelChanged, "medium")
			strict := seedRawChannel(t, db, "strict", newStubReceiver(t, 0).srv.URL, "")
			require.NoError(t, db.Model(&strict).Update("min_severity", "high").Error)
			other := seedRawChannel(t, db, "other", newStubReceiver(t, 0).srv.URL, "")
			urls := []string{other.URL}
			old, next := newStubReceiver(t, 0).srv.URL, newStubReceiver(t, 0).srv.URL
			req := &NotificationChannelRequest{Name: "ops", ActorID: 5, ActorName: "admin", MinSeverity: strp("high")}
			if action == "create" {
				req.URL = next
				_, err := svc.Create(req)
				require.NoError(t, err)
				urls = append(urls, next)
			} else {
				if action == "repair" {
					old = "enc:broken:url"
				} else {
					urls = append(urls, old)
				}
				ch := seedRawChannel(t, db, "ops", old, "")
				if action != "raise" {
					require.NoError(t, db.Model(&ch).Update("min_severity", "high").Error)
				}
				if action == "delete" {
					require.NoError(t, svc.Delete(ch.ID, channelActor))
				} else {
					switch action {
					case "url", "repair":
						req.URL = next
						urls = append(urls, next)
					case "disable":
						req.Enabled = boolp(false)
					}
					_, err := svc.Update(ch.ID, req)
					require.NoError(t, err)
				}
			}
			checkThresholdResult(t, db, recorder.receipt, []SkippedChannel{{strict.ID, strict.Name, "high"}}, urls...)
		})
	}
}

func TestThresholdSharedDestination(t *testing.T) {
	db := setupSystemAlertDB(t)
	url := newStubReceiver(t, 0).srv.URL
	strict := seedRawChannel(t, db, "strict", url, "")
	require.NoError(t, db.Model(&strict).Update("min_severity", "high").Error)
	seedRawChannel(t, db, "other", url, "")
	ev := validGrantEvent()
	r := raiseEvent(t, db, NewSystemAlertSink(nil), ev.Type, ev.Params)
	checkThresholdResult(t, db, r, []SkippedChannel{{strict.ID, strict.Name, "high"}}, url)
}
