package audit

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/seal"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

// 金鑰收回之後，交易內的落地面不寫入沒有簽章的列：回錯並由呼叫端回滾整筆交易。
func TestSealedTxSinkRejectsUnsignedRowAfterClose(t *testing.T) {
	db := newIntegrityDB(t)
	gate := &seal.MaterialGate{}
	sink := NewSealedTxSink(gate)
	write := func(path string) error {
		return db.Transaction(func(tx *gorm.DB) error {
			return sink.WriteInTx(tx, port.AuditEvent{Action: string(model.ActionUpdate), Resource: string(model.ResourceAuth),
				Status: string(model.StatusSuccess), Request: gatewayapi.RequestMeta{Path: path}})
		})
	}
	count := func() (n int64) {
		require.NoError(t, db.Model(&model.AuditLog{}).Count(&n).Error)
		return n
	}
	// 閘還開著：與原本的落地面相同，沒有簽章服務時也照寫
	require.NoError(t, write("/open"))
	require.EqualValues(t, 1, count())

	require.True(t, gate.CloseWith(nil))
	require.ErrorIs(t, write("/closed"), seal.ErrMaterialSealed)
	require.EqualValues(t, 1, count(), "整筆回滾")

	// 收回之前就取得寫入許可的仍有簽章，照常寫入
	model.SetAuditCreateHooks(func(l *model.AuditLog) { l.IntegrityHMAC, l.KeyVersion = "signed", 1 }, nil)
	t.Cleanup(func() { model.SetAuditCreateHooks(nil, nil) })
	require.NoError(t, write("/signed"))
	require.EqualValues(t, 2, count())
}

// 金鑰收回之後直接寫入的列仍會落地，日誌留下的欄位足以對上那一列。
func TestUnsignedRowLeavesMatchingLogLine(t *testing.T) {
	gate := &seal.MaterialGate{}
	require.True(t, gate.CloseWith(nil))
	svc := &AuditIntegrityService{gate: gate}
	var out bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(prev)
	row := &model.AuditLog{Action: model.ActionLogin, Resource: model.ResourceAuth, Status: model.StatusFailure,
		CreatedAt: time.Date(2027, 1, 1, 8, 30, 15, 123456000, time.FixedZone("", 8*3600)), Username: "someone", ClientIP: "192.0.2.7"}
	svc.StampOne(row)
	require.Empty(t, row.IntegrityHMAC)
	require.Equal(t, 1, strings.Count(out.String(), "\n"))
	require.Contains(t, out.String(), "金鑰已收回，稽核列沒有簽章（action=login resource=auth status=failure at=2027-01-01T00:30:15.123456Z）")
	require.NotContains(t, out.String(), "someone")
	require.NotContains(t, out.String(), "192.0.2.7")
}
