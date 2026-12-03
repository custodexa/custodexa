package identity

import (
	"fmt"
	"log"
	"strconv"
	"time"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
)

// 「只有 passkey 的管理者」系統告警。
//
// 帳號處於「有效權限含帳號管理（不論來源）、至少一把 passkey、未啟用驗證器 App」時，管理者要收到一則系統告警。
// 進入這個狀態的路徑很多，其中有成批的（修改角色的權限、修改群組的角色、外部群組映射重算），
// 逐一在寫入點判定既容易漏也會讓成批操作變慢，所以改由週期性檢查以當下狀態判定：
// 不論從哪條路徑進入，下一次檢查都看得到。
//
// 去重：users.passkey_admin_alerted_at。發出告警與寫入標記在同一筆交易（條件式更新只對標記為空的列成立），
// 同一次進入只發一則；檢查看到帳號已離開狀態時清空標記，之後再次進入會再發。
// 不做自動結案：告警照常人工處置；帳號補綁之後，使用者清單上的標示自己消失（每次讀取即時判定）。

// PasskeyOnlyAdminAlerter 週期性檢查並發出「只有 passkey 的管理者」告警。
type PasskeyOnlyAdminAlerter struct {
	db       *gorm.DB
	alerts   port.SystemAlertSink
	resolver TOTPRequirementResolver
}

// NewPasskeyOnlyAdminAlerter 建立檢查器；resolver 為 nil 時用以授權模組解析有效權限的判定。
func NewPasskeyOnlyAdminAlerter(db *gorm.DB, alerts port.SystemAlertSink, resolver TOTPRequirementResolver) *PasskeyOnlyAdminAlerter {
	if resolver == nil {
		resolver = AuthzTOTPRequirement{}
	}
	return &PasskeyOnlyAdminAlerter{db: db, alerts: alerts, resolver: resolver}
}

// PasskeyOnlyAdminScanResult 一次檢查的結果（供測試與日誌）。
type PasskeyOnlyAdminScanResult struct {
	Raised  int // 本次發出的告警數
	Cleared int // 本次清空的標記數（帳號已離開狀態）
	Failed  int // 判定或寫入失敗、本次略過的帳號數（下次檢查重試）
}

// passkeyOnlyCandidate 有 passkey、未啟用驗證器 App 的人類帳號。
type passkeyOnlyCandidate struct {
	ID       uint
	Username string
	KeyCount int64
}

// ScanPasskeyOnlyAdmins 檢查一次。單一帳號的失敗只略過該帳號，不影響其他帳號；回傳錯誤只在讀取候選清單失敗時。
// 有發出或失敗時自行記錄日誌（排程呼叫端不再處理回傳值）。
func (a *PasskeyOnlyAdminAlerter) ScanPasskeyOnlyAdmins(now time.Time) (PasskeyOnlyAdminScanResult, error) {
	var res PasskeyOnlyAdminScanResult
	if a == nil || a.db == nil {
		return res, fmt.Errorf("只有 passkey 的管理者檢查未初始化")
	}
	candidates, err := passkeyOnlyCandidates(a.db, nil)
	if err != nil {
		log.Printf("[PasskeyOnlyAdminAlerter] %v", err)
		return res, err
	}
	// inState：處於狀態的帳號；undecided：判定失敗、這次不動標記的帳號
	inState := map[uint]bool{}
	undecided := map[uint]bool{}
	for _, c := range candidates {
		constrained, err := a.resolver.RequiresTOTP(a.db, c.ID)
		if err != nil {
			log.Printf("[PasskeyOnlyAdminAlerter] 判定帳號 %d 是否具帳號管理權限失敗: %v", c.ID, err)
			undecided[c.ID] = true
			res.Failed++
			continue
		}
		if !constrained {
			continue
		}
		inState[c.ID] = true
		raised, err := a.raiseOnEntry(c.ID, now)
		if err != nil {
			log.Printf("[PasskeyOnlyAdminAlerter] 帳號 %d 的告警未能發出: %v", c.ID, err)
			res.Failed++
			continue
		}
		if raised {
			res.Raised++
		}
	}
	cleared, err := a.clearLeft(inState, undecided)
	if err != nil {
		log.Printf("[PasskeyOnlyAdminAlerter] 清空已離開狀態的標記失敗: %v", err)
		res.Failed++
	}
	res.Cleared = cleared
	if res.Raised > 0 || res.Failed > 0 {
		log.Printf("[PasskeyOnlyAdminAlerter] raised=%d cleared=%d failed=%d", res.Raised, res.Cleared, res.Failed)
	}
	return res, nil
}

// passkeyOnlyCandidates 有 passkey、未啟用驗證器 App 的人類帳號（已刪除者除外）；onlyID 非 nil 時只查該帳號。
func passkeyOnlyCandidates(db *gorm.DB, onlyID *uint) ([]passkeyOnlyCandidate, error) {
	q := db.Table("users").
		Select("users.id AS id, users.username AS username, COUNT(webauthn_credentials.id) AS key_count").
		Joins("JOIN webauthn_credentials ON webauthn_credentials.user_id = users.id").
		Where("users.deleted_at IS NULL AND users.totp_enabled = ? AND users.kind <> ?", false, model.KindAgent)
	if onlyID != nil {
		q = q.Where("users.id = ?", *onlyID)
	}
	var out []passkeyOnlyCandidate
	if err := q.Group("users.id, users.username").Order("users.id").Scan(&out).Error; err != nil {
		return nil, fmt.Errorf("讀取只有 passkey 的帳號失敗: %w", err)
	}
	return out, nil
}

// raiseOnEntry 帳號處於狀態而尚未發過：同一筆交易內重查狀態、寫入標記、發出告警。
// 標記已存在（這次進入已發過）回 false；交易內重查已不在狀態也回 false，留給下次檢查。
func (a *PasskeyOnlyAdminAlerter) raiseOnEntry(userID uint, now time.Time) (bool, error) {
	raised := false
	err := a.db.Transaction(func(tx *gorm.DB) error {
		rows, err := passkeyOnlyCandidates(tx, &userID)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return nil
		}
		constrained, err := a.resolver.RequiresTOTP(tx, userID)
		if err != nil {
			return err
		}
		if !constrained {
			return nil
		}
		upd := tx.Model(&model.User{}).Where("id = ? AND passkey_admin_alerted_at IS NULL", userID).
			UpdateColumn("passkey_admin_alerted_at", now)
		if upd.Error != nil {
			return fmt.Errorf("寫入告警標記失敗: %w", upd.Error)
		}
		if upd.RowsAffected == 0 {
			return nil
		}
		if _, err := port.RaiseInTx(a.alerts, tx, port.SystemAlertEvent{
			Type:       port.SystemAlertPasskeyOnlyAdmin,
			Actor:      port.SystemAlertActor{UserID: 0, Username: port.SystemAlertSystemActorName},
			OccurredAt: now,
			Target:     port.SystemAlertTarget{Kind: port.SystemAlertTargetUser, ID: strconv.FormatUint(uint64(userID), 10)},
			Params: map[string]string{
				"target_username": rows[0].Username,
				"passkey_count":   strconv.FormatInt(rows[0].KeyCount, 10),
			},
		}); err != nil {
			return fmt.Errorf("產生系統告警失敗: %w", err)
		}
		raised = true
		return nil
	})
	return raised, err
}

// clearLeft 清空已離開狀態的帳號的標記（判定失敗的帳號這次不動）。
func (a *PasskeyOnlyAdminAlerter) clearLeft(inState, undecided map[uint]bool) (int, error) {
	var marked []uint
	if err := a.db.Unscoped().Model(&model.User{}).Where("passkey_admin_alerted_at IS NOT NULL").
		Pluck("id", &marked).Error; err != nil {
		return 0, fmt.Errorf("讀取告警標記失敗: %w", err)
	}
	left := make([]uint, 0, len(marked))
	for _, id := range marked {
		if !inState[id] && !undecided[id] {
			left = append(left, id)
		}
	}
	if len(left) == 0 {
		return 0, nil
	}
	upd := a.db.Unscoped().Model(&model.User{}).Where("id IN ?", left).UpdateColumn("passkey_admin_alerted_at", nil)
	if upd.Error != nil {
		return 0, fmt.Errorf("清空告警標記失敗: %w", upd.Error)
	}
	return int(upd.RowsAffected), nil
}
