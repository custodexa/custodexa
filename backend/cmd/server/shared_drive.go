package main

import (
	"context"
	"log"
	"strconv"

	"gorm.io/gorm"

	"github.com/custodexa/backend/config"
	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/shareddrive"
)

// newSharedDrive 依部署設定建立 RDP 共用磁碟的管理器（尚未啟動）。
func newSharedDrive(cfg config.SharedDriveConfig) *shareddrive.Manager {
	return shareddrive.NewManager(shareddrive.Config{
		Dir: cfg.Dir, MinFree: sharedDriveMinFree(cfg.MinFree), Exclusive: sharedDriveExclusive,
	})
}

// sharedDriveMinFree 解析門檻。填錯時用預設值而不是關閉：這是保護磁碟的設定，失效方向要偏向有保護。
func sharedDriveMinFree(raw string) uint64 {
	if raw == "" {
		return shareddrive.DefaultMinFree
	}
	n, err := shareddrive.ParseSize(raw)
	if err != nil {
		log.Printf("[SharedDrive] 錯誤：RDP_SHARED_MIN_FREE 的值無效，改用預設值: err=%v default=%d", err, shareddrive.DefaultMinFree)
		return shareddrive.DefaultMinFree
	}
	return n
}

// sharedDriveExclusive 只有持有單實例鎖、而且沒有其他實例連著同一個資料庫時，
// 才能把不屬於本實例的連線目錄當成殘留。任何一項查不到都當成不能。
func sharedDriveExclusive(ctx context.Context) (bool, string) {
	if state := database.InstanceGuardSnapshot().State; state != database.GuardStateHeld {
		return false, "instance_guard_" + string(state)
	}
	peers, err := database.InstanceGuardProbePeers(ctx)
	switch {
	case err != nil:
		return false, "peer_check_failed"
	case peers > 0:
		return false, "other_instances"
	}
	return true, ""
}

// sharedDriveAlertTarget 空間不足告警的目標名稱。
const sharedDriveAlertTarget = "shared_drive"

// sharedDriveLowSpaceNotifier 可用空間低於設定值時產生系統告警。不是由人的操作觸發，所以沒有對應的操作日誌。
// 回錯時由管理器在下一次檢查重送。
func sharedDriveLowSpaceNotifier(db *gorm.DB, alerts port.SystemAlertSink) func(context.Context, shareddrive.LowSpace) error {
	return func(ctx context.Context, low shareddrive.LowSpace) error {
		return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			_, err := port.RaiseInTx(alerts, tx, port.SystemAlertEvent{
				Type:   port.SystemAlertSharedDriveLowSpace,
				Actor:  port.SystemAlertActor{UserID: 0, Username: port.SystemAlertSystemActorName},
				Target: port.SystemAlertTarget{Kind: port.SystemAlertTargetSystemSetting, ID: sharedDriveAlertTarget},
				Params: map[string]string{
					"free_bytes":     strconv.FormatUint(low.Free, 10),
					"min_free_bytes": strconv.FormatUint(low.Min, 10),
					"resume_bytes":   strconv.FormatUint(low.Resume, 10),
				},
			})
			return err
		})
	}
}
