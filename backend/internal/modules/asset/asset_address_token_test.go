package asset

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
)

// 資產的連線位址最近一次由哪把 API token 設定：識別、名稱與時間三欄一起寫、一起清。
func TestAssetAddressToken(t *testing.T) {
	const otherToken, otherName = 77, "earlier-token"
	past := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

	type mark struct {
		id   uint
		name string
		at   string // past＝原本那一次；now＝這次寫的；空＝沒有
	}
	read := func(t *testing.T, f *attachFixture, id uint) mark {
		var a model.Asset
		require.NoError(t, f.db.First(&a, id).Error)
		if a.AddressTokenID == nil && a.AddressTokenName == nil && a.AddressTokenAt == nil {
			return mark{}
		}
		require.NotNil(t, a.AddressTokenID)
		require.NotNil(t, a.AddressTokenName)
		require.NotNil(t, a.AddressTokenAt)
		m := mark{*a.AddressTokenID, *a.AddressTokenName, "now"}
		if a.AddressTokenAt.Equal(past) {
			m.at = "past"
		} else {
			require.WithinDuration(t, time.Now(), *a.AddressTokenAt, time.Minute)
		}
		return m
	}
	mine, earlier, none := mark{41, attachTokenName, "now"}, mark{otherToken, otherName, "past"}, mark{}

	t.Run("建立與匯入", func(t *testing.T) {
		f := setupAttachFixture(t)
		create := func(name string) *CreateAssetRequest {
			return &CreateAssetRequest{Name: name, Protocol: model.ProtocolSSH, Host: "192.0.2.11", Port: 22}
		}
		a, err := f.assets.Create(attachTokenCtx(), create("by-token"))
		require.NoError(t, err)
		assert.Equal(t, mine, read(t, f, a.ID))
		a, err = f.assets.Create(attachHumanCtx(), create("by-human"))
		require.NoError(t, err)
		assert.Equal(t, none, read(t, f, a.ID))

		port := 22
		batch := func(name string) *ImportBatch {
			return &ImportBatch{Source: ImportSourceForm, Rows: []ImportRow{{Name: name, Protocol: "ssh", Host: "192.0.2.12", Port: &port}}}
		}
		for name, tc := range map[string]struct {
			token bool
			want  mark
		}{"imp-token": {true, mine}, "imp-human": {false, none}} {
			ctx := attachHumanCtx()
			if tc.token {
				ctx = attachTokenCtx()
			}
			_, err := f.assets.ImportAssets(ctx, batch(name), 1, "admin")
			require.NoError(t, err)
			var got model.Asset
			require.NoError(t, f.db.Where("name = ?", name).First(&got).Error)
			assert.Equal(t, tc.want, read(t, f, got.ID), name)
		}
	})

	str := func(s string) *string { return &s }
	num := func(n int) *int { return &n }
	proto := func(p model.ProtocolType) *model.ProtocolType { return &p }
	ssh := model.Asset{Protocol: model.ProtocolSSH, Host: "db.example.invalid", Port: 22}
	rdp := model.Asset{Protocol: model.ProtocolRDP, Host: "win.example.invalid", Port: 3389}
	rdpSSH := rdp
	rdpSSH.RotationChannel, rdpSSH.RotationSSHPort = model.RotationChannelWindowsSSH, 22

	for name, tc := range map[string]struct {
		from  model.Asset
		req   UpdateAssetRequest
		token bool
		want  mark
	}{
		"token 改主機":          {ssh, UpdateAssetRequest{Host: str("192.0.2.20")}, true, mine},
		"token 改通訊埠":         {ssh, UpdateAssetRequest{Port: num(2222)}, true, mine},
		"token 改協定":          {ssh, UpdateAssetRequest{Protocol: proto(model.ProtocolRDP)}, true, mine},
		"token 改改密通道":        {rdp, UpdateAssetRequest{RotationChannel: str(model.RotationChannelWindowsSSH)}, true, mine},
		"token 改改密用的 SSH 埠":  {rdpSSH, UpdateAssetRequest{RotationSSHPort: num(2222)}, true, mine},
		"token 改沒有用到的 SSH 埠": {rdp, UpdateAssetRequest{RotationSSHPort: num(2222)}, true, earlier},
		"token 改沒有比對位址的主機":   {rdp, UpdateAssetRequest{Host: str("192.0.2.21")}, true, mine},
		"token 只改名稱":         {ssh, UpdateAssetRequest{Name: str("renamed")}, true, earlier},
		"token 送出相同的主機":      {ssh, UpdateAssetRequest{Host: str("db.example.invalid")}, true, earlier},
		"人改主機":               {ssh, UpdateAssetRequest{Host: str("192.0.2.22")}, false, none},
		"人只改通訊埠":             {ssh, UpdateAssetRequest{Port: num(2222)}, false, earlier},
		"人改協定":               {ssh, UpdateAssetRequest{Protocol: proto(model.ProtocolRDP)}, false, earlier},
		"人改改密通道":             {rdp, UpdateAssetRequest{RotationChannel: str(model.RotationChannelWindowsSSH)}, false, earlier},
		"人只改主機名稱的大小寫":        {ssh, UpdateAssetRequest{Host: str("DB.example.invalid")}, false, earlier},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupAttachFixture(t)
			f.assets.SetSecurityChangeAlertSink(f.sink)
			a := tc.from
			id, tokenName := uint(otherToken), otherName
			a.Name, a.Active = "target", true
			a.AddressTokenID, a.AddressTokenName, a.AddressTokenAt = &id, &tokenName, &past
			require.NoError(t, f.db.Create(&a).Error)
			ctx := attachHumanCtx()
			if tc.token {
				ctx = attachTokenCtx()
			}
			_, err := f.assets.Update(ctx, a.ID, &tc.req)
			require.NoError(t, err)
			assert.Equal(t, tc.want, read(t, f, a.ID))
		})
	}
}
