package asset

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/custodexa/backend/internal/model"
)

// 資產詳情上的主機佈署摘要與最近一次主機動作。只帶畫面要說的事：標記、家目錄、uid 與來源位址的內容都不在這裡。

// 佈署摘要的狀態與來源限定狀態。
const (
	hostDeploymentNone  = "none"
	hostSourceUncertain = "uncertain"
)

// ExecutorHostDeployment 一個專用帳號在主機上的佈署摘要。
type ExecutorHostDeployment struct {
	Status         string     `json:"status"`
	Origin         string     `json:"origin"`
	DeployedAt     *time.Time `json:"deployed_at"`
	SourceState    string     `json:"source_state"`
	SourceCount    int        `json:"source_count"`
	SourceOutdated bool       `json:"source_outdated"`
}

// ExecutorHostLatestItem 這台最近一次主機動作的項目，附上重試這一台要帶回的選項。
type ExecutorHostLatestItem struct {
	ExecutorHostItemView
	Action            string `json:"action"`
	SourceMode        string `json:"source_mode"`
	SourceUnknownMode string `json:"source_unknown_mode"`
	RunInventory      bool   `json:"run_inventory"`
	Adopt             bool   `json:"adopt"`
}

// ExecutorHostAssetState 一台資產的主機佈署摘要。Deployment 在沒有設定專用帳號時為 nil。
type ExecutorHostAssetState struct {
	Deployment *ExecutorHostDeployment
	LatestItem *ExecutorHostLatestItem
}

// AssetState 讀取一台的佈署摘要與最近一次主機動作。範圍外與不存在同形。
func (s *ExecutorHostJobService) AssetState(ctx context.Context, assetID uint) (*ExecutorHostAssetState, error) {
	if err := s.executors.authorize(ctx, s.db, assetID); err != nil {
		return nil, err
	}
	exec, err := findExecutor(s.db, assetID)
	if err != nil {
		return nil, err
	}
	out := &ExecutorHostAssetState{}
	if exec != nil {
		prov, err := findHostProvision(s.db, exec.ID)
		if err != nil {
			return nil, err
		}
		out.Deployment = hostDeployment(prov, splitSources(policySourceList(s.policies)))
	}
	out.LatestItem, err = s.latestItem(ctx, assetID, exec)
	return out, err
}

func hostDeployment(p *model.ExecutorHostProvision, policySources []string) *ExecutorHostDeployment {
	if p == nil {
		return &ExecutorHostDeployment{Status: hostDeploymentNone}
	}
	d := &ExecutorHostDeployment{Status: p.State, Origin: p.Origin, DeployedAt: p.DeployedAt}
	if p.State != model.ExecutorHostStateDeployed {
		return d
	}
	sources := splitSources(p.SourceRestriction)
	switch {
	case p.SourceUncertain:
		d.SourceState = hostSourceUncertain
	case len(sources) == 0:
		d.SourceState = hostSourceUnrestricted
	default:
		d.SourceState, d.SourceCount, d.SourceOutdated = hostSourceRestricted, len(sources), !sameSources(sources, policySources)
	}
	return d
}

// latestItem 還沒結束的項目；沒有的話，最近一次以失敗或中斷結束、而且之後專用帳號沒有被清除、更換或另行設定的。
// 略過與取消的沒有動過這台，不算一次。
func (s *ExecutorHostJobService) latestItem(ctx context.Context, assetID uint, exec *model.AssetAccount) (*ExecutorHostLatestItem, error) {
	pick := func(statuses ...string) (*model.ExecutorHostJobItem, error) {
		var rows []model.ExecutorHostJobItem
		if err := s.db.Omit("diagnostic", "debug_info").Where("asset_id = ? AND status IN ?", assetID, statuses).Order("id DESC").Limit(1).Find(&rows).Error; err != nil {
			return nil, fmt.Errorf("查詢這台最近的主機動作失敗: %w", err)
		}
		if len(rows) == 0 {
			return nil, nil
		}
		return &rows[0], nil
	}
	row, err := pick(hostItemUnfinished...)
	if err != nil {
		return nil, err
	}
	unfinished := row != nil
	if !unfinished {
		if row, err = pick(model.ExecutorHostItemSucceeded, model.ExecutorHostItemFailed, model.ExecutorHostItemInterrupted); err != nil {
			return nil, err
		}
	}
	if row == nil || row.Status == model.ExecutorHostItemSucceeded {
		return nil, nil
	}
	var job model.ExecutorHostJob
	if err := s.db.First(&job, row.JobID).Error; err != nil {
		return nil, fmt.Errorf("查詢這台最近的主機動作失敗: %w", err)
	}
	items, err := describeItems(s.db, &job, []model.ExecutorHostJobItem{*row})
	if err != nil {
		return nil, err
	}
	if !unfinished && !items[0].stillCurrent(job.Action, exec) {
		return nil, nil
	}
	views, err := s.itemViews(ctx, &job, items)
	if err != nil {
		return nil, err
	}
	return &ExecutorHostLatestItem{ExecutorHostItemView: views[0], Action: job.Action, SourceMode: job.SourceMode, SourceUnknownMode: job.SourceUnknownMode,
		RunInventory: job.WantsInventory(), Adopt: job.Adopt}, nil
}

// stillCurrent 這次失敗之後，專用帳號是否還是當時留下的樣子。
func (i *hostJobItem) stillCurrent(action string, exec *model.AssetAccount) bool {
	reverted := slices.ContainsFunc(i.steps, func(v model.ExecutorHostStepResult) bool { return v.Result == model.ExecutorHostStepResultReverted })
	switch {
	case reverted, i.ExecutorAccountID == nil && (action == model.ExecutorHostActionProvision || action == model.ExecutorHostActionAttach) && exec == nil:
		return exec == nil
	case i.ExecutorAccountID != nil:
		return exec != nil && exec.ID == *i.ExecutorAccountID
	}
	// 還沒記下是哪一個就停了：之後才設定的不算
	return exec != nil && i.EndedAt != nil && !exec.CreatedAt.After(*i.EndedAt)
}
