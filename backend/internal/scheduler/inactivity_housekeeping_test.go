package scheduler

import (
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/robfig/cron/v3"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/identity"
)

// TestHousekeepingSpecParses 認證流程短效資料的清除頻率是合法的 cron 運算式。
func TestHousekeepingSpecParses(t *testing.T) {
	p := cron.NewParser(cron.Second | cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)
	if _, err := p.Parse(housekeepingSpec); err != nil {
		t.Fatalf("清除頻率的 cron 運算式非法 (%q): %v", housekeepingSpec, err)
	}
}

// TestHousekeepingRemovesExpiredRows 登記外部單一登入流程狀態與 passkey 挑戰值兩個清除工作後執行一次：
// 過期列被刪除、未過期列保留。
func TestHousekeepingRemovesExpiredRows(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&model.User{}, &model.OIDCFlowState{}, &model.OIDCLoginTicket{}, &model.WebAuthnChallenge{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	u := model.User{Username: "hk-user", Active: true}
	if err := db.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	for i, exp := range []time.Time{now.Add(-time.Minute), now.Add(time.Hour)} {
		state := []string{"expired-state", "live-state"}[i]
		if err := db.Create(&model.OIDCFlowState{State: state, Nonce: "n", PKCEVerifier: "v", ProviderID: 1,
			BindingHash: "b", ExpiresAt: exp}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&model.WebAuthnChallenge{ChallengeHash: state, UserID: u.ID, FlowBinding: state,
			Purpose: model.WebAuthnPurposeLogin, SessionData: "{}", RPID: "bastion.example.com",
			ExpiresAt: exp, CreatedAt: now}).Error; err != nil {
			t.Fatal(err)
		}
	}

	s := NewInactivityCleanupScheduler(nil)
	oidc := identity.NewOIDCLoginService(db, nil, nil, nil, nil)
	s.AddHousekeeping("oidc_flow_state", func(time.Time) { oidc.CleanupExpired() })
	s.AddHousekeeping("webauthn_challenges", func(at time.Time) { identity.CleanupExpiredChallenges(db, at) })
	if got := s.HousekeepingJobs(); len(got) != 2 || got[0] != "oidc_flow_state" || got[1] != "webauthn_challenges" {
		t.Fatalf("應登記兩個清除工作，got %v", got)
	}
	s.RunHousekeeping(now)

	var states []model.OIDCFlowState
	db.Find(&states)
	if len(states) != 1 || states[0].State != "live-state" {
		t.Fatalf("過期的流程狀態應被刪、未過期的保留，got %+v", states)
	}
	var chals []model.WebAuthnChallenge
	db.Find(&chals)
	if len(chals) != 1 || chals[0].ChallengeHash != "live-state" {
		t.Fatalf("過期的挑戰值應被刪、未過期的保留，got %d 列", len(chals))
	}
}

// TestHousekeepingJobPanicIsContained 單一清除工作 panic 不影響其他工作與行程。
func TestHousekeepingJobPanicIsContained(t *testing.T) {
	s := NewInactivityCleanupScheduler(nil)
	ran := false
	s.AddHousekeeping("a_panics", func(time.Time) { panic("boom") })
	s.AddHousekeeping("b_runs", func(time.Time) { ran = true })
	s.RunHousekeeping(time.Now())
	if !ran {
		t.Fatal("另一個清除工作應照常執行")
	}
}
