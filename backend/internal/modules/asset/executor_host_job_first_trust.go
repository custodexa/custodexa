package asset

import (
	"cmp"
	"fmt"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/authz/disclosure"
)

// 工作的首次記錄主機金鑰：台數與逐台的紀錄都讀項目上保存的內容，不讀資產或主機金鑰的現值。

// ExecutorHostFirstTrustSummary 送出時沒有主機金鑰紀錄的那些台各是什麼結果，只算讀取者範圍內的。
// First 到 NotContacted 六類互斥，加總等於 NoRecord。Late 是送出後才成為第一次連線的，不在 NoRecord 裡。
type ExecutorHostFirstTrustSummary struct {
	// 範圍外首次記錄的台數，不指出是哪幾台，也不給其他類別
	disclosure.AssetCountField
	NoRecord int `json:"no_record"`
	// First 平台直接記下了主機出示的金鑰
	First int `json:"first"`
	// Mismatch 與已有的紀錄不同，沒有記錄
	Mismatch int `json:"mismatch"`
	// Reused 沿用同位址的紀錄，或別的連線已先替這台記下，核對相符
	Reused int `json:"reused"`
	// Pending 排隊中或執行中，還沒有判定
	Pending int `json:"pending"`
	// NoKey 已開始連線，沒有取得金鑰就結束
	NoKey int `json:"no_key"`
	// NotContacted 從未開始連線就結束
	NotContacted int `json:"not_contacted"`
	Late         int `json:"late"`
}

// ExecutorHostFirstTrust 一台首次記錄當時的位址與金鑰。之後改位址或重置金鑰，這裡的值不變。
type ExecutorHostFirstTrust struct {
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	Algorithm   string    `json:"algorithm"`
	Fingerprint string    `json:"fingerprint"`
	At          time.Time `json:"at"`
	// AfterSubmit 送出後才成為第一次連線
	AfterSubmit bool `json:"after_submit"`
	// AddressTokenID／AddressTokenName 當時設定位址的 API token；不是由 token 設定的為空
	AddressTokenID   *uint   `json:"address_token_id"`
	AddressTokenName *string `json:"address_token_name"`
}

func (i *hostJobItem) firstConnection() bool { return i.FirstConnection != nil && *i.FirstConnection }

func (n *ExecutorHostFirstTrustSummary) add(i *hostJobItem) {
	if !i.firstConnection() {
		if i.FirstTrustAt != nil {
			n.Late++
		}
		return
	}
	n.NoRecord++
	decision := ""
	if i.HostKeyDecision != nil {
		decision = *i.HostKeyDecision
	}
	switch {
	case i.FirstTrustAt != nil:
		n.First++
	case decision == model.ExecutorHostKeyDecisionMismatch:
		n.Mismatch++
	case decision != "":
		n.Reused++
	case i.Status == model.ExecutorHostItemQueued || i.Status == model.ExecutorHostItemRunning:
		n.Pending++
	case i.DialStartedAt != nil:
		n.NoKey++
	default:
		n.NotContacted++
	}
}

func (s *ExecutorHostJobService) firstTrustSummary(v hostJobView, job *model.ExecutorHostJob, items []hostJobItem) (*ExecutorHostFirstTrustSummary, error) {
	if job.FirstConnectionTotal == nil {
		return nil, nil
	}
	out := &ExecutorHostFirstTrustSummary{}
	for i := range items {
		out.add(&items[i])
	}
	outside := 0
	if !v.reach.All {
		var err error
		if outside, err = s.firstTrustOutside(job.ID, items); err != nil {
			return nil, err
		}
	}
	out.AssetCountField = outOfScopeAssets(outside)
	return out, nil
}

// firstTrustOutside 已首次記錄、而不在 visible 裡的項目數。工作還在執行時，visible 讀出之後又會有項目完成首次記錄，
// 所以逐項比對識別，不拿兩次讀取的台數相減：範圍內剛完成的那一台會被算成範圍外。
// 比對放在這裡而不放進查詢，visible 是空的或有幾百台都一樣。
func (s *ExecutorHostJobService) firstTrustOutside(jobID uint, visible []hostJobItem) (int, error) {
	var recorded []uint
	if err := s.db.Model(&model.ExecutorHostJobItem{}).Where("job_id = ? AND first_trust_at IS NOT NULL", jobID).Pluck("id", &recorded).Error; err != nil {
		return 0, fmt.Errorf("查詢首次記錄主機金鑰的項目失敗: %w", err)
	}
	seen := make(map[uint]bool, len(visible))
	for i := range visible {
		seen[visible[i].ID] = true
	}
	n := 0
	for _, id := range recorded {
		if !seen[id] {
			n++
		}
	}
	return n, nil
}

func (i *hostJobItem) firstTrust() *ExecutorHostFirstTrust {
	if i.FirstTrustAt == nil {
		return nil
	}
	out := &ExecutorHostFirstTrust{At: *i.FirstTrustAt, AfterSubmit: !i.firstConnection(),
		AddressTokenID: i.FirstTrustAddressTokenID, AddressTokenName: i.FirstTrustAddressTokenName}
	if i.FirstTrustHost != nil {
		out.Host = *i.FirstTrustHost
	}
	if i.FirstTrustPort != nil {
		out.Port = *i.FirstTrustPort
	}
	if i.FirstTrustAlgorithm != nil {
		out.Algorithm = *i.FirstTrustAlgorithm
	}
	if i.FirstTrustFingerprint != nil {
		out.Fingerprint = *i.FirstTrustFingerprint
	}
	return out
}

// compareFirstTrust 位址由 token 設定的在前，同一組依記下的先後。只用於都有首次記錄的項目。
func compareFirstTrust(a, b hostJobItem) int {
	group := func(i *hostJobItem) int {
		if i.FirstTrustAddressTokenID != nil {
			return 0
		}
		return 1
	}
	return cmp.Or(cmp.Compare(group(&a), group(&b)), a.FirstTrustAt.Compare(*b.FirstTrustAt), cmp.Compare(a.ID, b.ID))
}
