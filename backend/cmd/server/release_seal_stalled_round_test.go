package main

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/config"
	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/seal"
)

// 封存時改密的一輪遲遲不結束：不再等待、封存照樣完成，之後可以解封。
func TestSealFinishesWhenChangeSecretRoundStalls(t *testing.T) {
	env := newSealIntegrationEnv(t, func(c *config.SealConfig) {
		c.BackoffBase, c.BackoffMax = time.Millisecond, time.Millisecond
	})
	require.NoError(t, database.DB.Create(&model.ChangeSecretPlan{
		Name: "stalled", AssetIDs: "[]", Accounts: `["@ALL"]`, Cron: "@every 1s", Enabled: true,
	}).Error)

	// 排程觸發後讀取計畫時停住。停在取得連線之前，不影響其他人使用資料庫；
	// 攔截在服務啟動之前註冊，啟動之後才生效
	var hold atomic.Bool
	entered, leave := make(chan struct{}, 64), make(chan struct{})
	require.NoError(t, database.DB.Callback().Query().Before("gorm:query").Register("test:stall_round", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*model.ChangeSecretPlan); ok && hold.Load() {
			entered <- struct{}{}
			<-leave
		}
	}))
	var left atomic.Bool
	letGo := func() {
		if left.CompareAndSwap(false, true) {
			close(leave)
		}
	}
	defer letGo()
	require.Equal(t, http.StatusOK, env.do(http.MethodPost, "/api/v1/seal/unseal", initPayload(testInitialKEK)).Code)
	hold.Store(true)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("改密沒有被觸發")
	}

	began := time.Now()
	res, err := env.machine.Seal(context.Background(), seal.SealRequest{Actor: 1})
	t.Logf("封存耗時 %v，結果 %v", time.Since(began), err)
	require.NoError(t, err)
	require.Equal(t, seal.StateSealed, res.State)
	require.Less(t, time.Since(began), 10*time.Second)

	// 前一輪還沒結束也能解封。停用計畫，放開後那一輪讀到停用就結束
	hold.Store(false)
	require.NoError(t, database.DB.Model(&model.ChangeSecretPlan{}).Where("name = ?", "stalled").Update("enabled", false).Error)
	w := retryUnsealUntilOK(t, env, fmt.Sprintf(`{"kek":%q}`, testInitialKEK))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	letGo()
	require.Equal(t, http.StatusOK, env.do(http.MethodGet, "/health", "").Code)
}
