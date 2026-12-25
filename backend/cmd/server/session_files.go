package main

import (
	"context"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/session"
	"github.com/custodexa/backend/internal/seal"
	"github.com/custodexa/backend/internal/sessionfiles"
)

// newSessionFiles 建立圖形連線的檔案清單與下載（尚未啟動）。
//
// 開始與結果紀錄同步寫入、不受稽核開關管制：沒有紀錄就不送出內容。
// 清單與登記前的拒絕沒有內容離開，走一般的非同步寫入。
func newSessionFiles(db *gorm.DB, notes sessionfiles.Notes, failures *audit.AuditFailureService) *sessionfiles.Hub {
	return sessionfiles.NewHub(sessionfiles.Config{
		Store: downloadRecords{audit.NewKeyedRecords(db)},
		Notes: notes,
		OnRecordFailure: func(err error) {
			failures.Report(model.MechanismAuditWrite, model.CauseAuditWriteSyncRefused,
				map[string]string{"detail": err.Error(), "surface": "session_file_download"})
		},
	})
}

// downloadRecords 下載的開始與結果寫進稽核紀錄；對象是連線的資產上的檔案。
type downloadRecords struct{ *audit.KeyedRecords }

func (d downloadRecords) Write(ctx context.Context, ev sessionfiles.Event, key string) error {
	return d.KeyedRecords.Write(ctx, audit.KeyedRecord{Key: key, UserID: ev.UserID, Username: ev.Username,
		Action: ev.Action, Resource: model.ResourceFile, ResourceID: ev.AssetID, AssetID: ev.AssetID,
		Status: ev.Status, Path: ev.Path, ClientIP: ev.ClientIP, Details: ev.Details})
}

// sessionFilesReconciler 補記「有開始、查無結果」的下載。判定能不能補記的條件與共用磁碟的清除相同：
// 只有本實例連著這個資料庫時，沒有結果才代表已經中斷。
func sessionFilesReconciler(db *gorm.DB, sessions *session.SessionService) *sessionfiles.Reconciler {
	records := audit.NewKeyedRecords(db)
	return &sessionfiles.Reconciler{
		Exclusive: sharedDriveExclusive,
		Open: func(ctx context.Context, prefix, startSuffix, resultSuffix string) ([]sessionfiles.OpenStart, error) {
			rows, err := records.Open(ctx, model.ActionFileDownload, prefix, startSuffix, resultSuffix)
			out := make([]sessionfiles.OpenStart, 0, len(rows))
			for _, r := range rows {
				out = append(out, sessionfiles.OpenStart{Key: r.Key, Event: sessionfiles.Event{UserID: r.UserID,
					Username: r.Username, AssetID: r.AssetID, Action: r.Action, Status: r.Status, Path: r.Path,
					ClientIP: r.ClientIP, Details: r.Details}})
			}
			return out, err
		},
		SessionEnded: sessions.HasEnded,
	}
}

// interruptDownloads 中止進行中的下載並等它們寫完結果。沒有解封時沒有下載，直接返回。
func interruptDownloads(machine *seal.Machine) func(context.Context) error {
	return func(ctx context.Context) error {
		g, ok := machine.Snapshot().Services.(*appGraph)
		if !ok || g == nil || g.sessionFiles == nil {
			return nil
		}
		return g.sessionFiles.Interrupt(ctx)
	}
}
