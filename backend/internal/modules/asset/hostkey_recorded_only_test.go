package asset

import (
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/model"
)

// 只核對、不記錄的路徑：沒有記錄時照連也不建立；相符放行；不符拒絕並留痕；判定或留痕失敗時拒絕。
func TestHostKeyRecordedOnly(t *testing.T) {
	const assetID, addr = uint(11), "10.0.9.1:22"
	db := setupHostKeyDB(t)
	svc, alerts := newHostKeyTestService(db)
	dial := func(at string, key ssh.PublicKey) error {
		return svc.CallbackForRecorded(HostKeyDialContext{AssetID: assetID, Path: HostKeyPathGraphicsFileDownload,
			UserID: hostKeyTestUserID, Username: hostKeyTestUsername, ClientIP: "198.51.100.7"})(at, nil, key)
	}
	records := func() (n int64) { db.Model(&model.AssetHostKey{}).Count(&n); return n }

	recorded, other := genHostKey(t), genHostKey(t)
	if err := dial(addr, recorded); err != nil || records() != 0 {
		t.Fatalf("沒有記錄時應照連而且不建立記錄: err=%v 記錄 %d", err, records())
	}
	if err, _ := hostKeyDial(svc, assetID, HostKeyPathTerminal, addr, recorded); err != nil {
		t.Fatal(err)
	}
	if err := dial(addr, recorded); err != nil {
		t.Errorf("相符應放行: %v", err)
	}
	if err := dial("10.0.9.1:2222", other); err != nil || records() != 1 {
		t.Errorf("別的埠沒有記錄，應照連: err=%v 記錄 %d", err, records())
	}
	if len(alerts.events) != 0 || countAudit(t, db, model.ActionHostKeyMismatch) != 0 {
		t.Error("沒有不符時不應留痕")
	}
	if err := dial(addr, other); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("不符應拒絕: %v", err)
	}
	if n := countAudit(t, db, model.ActionHostKeyMismatch); n != 1 {
		t.Errorf("不符的稽核 = %d", n)
	}
	if len(alerts.events) != 1 || alerts.events[0].Params["path"] != string(HostKeyPathGraphicsFileDownload) {
		t.Errorf("系統告警 = %+v", alerts.events)
	}
	var rec model.AssetHostKey
	if err := db.First(&rec).Error; err != nil || rec.Fingerprint != ssh.FingerprintSHA256(recorded) {
		t.Errorf("記錄不得改寫: %v %s", err, rec.Fingerprint)
	}

	svc.SetAuditTxSink(failingTxSink{errors.New("寫不進去")})
	if err := dial(addr, genHostKey(t)); !errors.Is(err, ErrHostKeyCheckFailed) {
		t.Errorf("留痕失敗應拒絕: %v", err)
	}
	if err := db.Migrator().DropTable(&model.AssetHostKey{}); err != nil {
		t.Fatal(err)
	}
	if err := dial(addr, recorded); !errors.Is(err, ErrHostKeyCheckFailed) {
		t.Errorf("查不到記錄時應拒絕: %v", err)
	}
}
