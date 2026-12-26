package asset

import (
	"context"
	"time"

	"github.com/custodexa/backend/internal/model"
)

// 資產的連線位址最近一次由哪把 API token 設定。「位址」是主機金鑰比對用的位址（HostKeyAddress）：它除了主機與通訊埠，
// 還取決於協定、改密通道與改密用的 SSH 埠，改這幾項同樣會改變平台連到哪裡。

// stampCreatedAddress 由 API token 建立或匯入的資產記下是哪一把；其他來源不記。
func stampCreatedAddress(ctx context.Context, a *model.Asset) {
	if ref, ok := model.APITokenRefFrom(ctx); ok {
		setAddressToken(a, ref)
	}
}

// stampUpdatedAddress 修改之後更新標記。old 為鎖內重讀的舊列，a 為即將寫入的新列。
//
// 由 token 修改時，主機或位址改變就記為這一把。其他來源修改時，主機改變才清空；只改通訊埠、協定或改密通道時保留，
// 主機仍是 token 填的那一台。
func stampUpdatedAddress(ctx context.Context, old, a *model.Asset) {
	hostChanged := model.NormalizeHostKeyHost(old.Host) != model.NormalizeHostKeyHost(a.Host)
	oldHost, oldPort, oldOK := old.HostKeyAddress()
	host, port, ok := a.HostKeyAddress()
	addressChanged := oldOK != ok || oldHost != host || oldPort != port
	if ref, byToken := model.APITokenRefFrom(ctx); byToken {
		if hostChanged || addressChanged {
			setAddressToken(a, ref)
		}
		return
	}
	if hostChanged {
		a.AddressTokenID, a.AddressTokenName, a.AddressTokenAt = nil, nil, nil
	}
}

func setAddressToken(a *model.Asset, ref model.APITokenRef) {
	now := time.Now()
	a.AddressTokenID, a.AddressTokenName = ref.Columns()
	a.AddressTokenAt = &now
}
