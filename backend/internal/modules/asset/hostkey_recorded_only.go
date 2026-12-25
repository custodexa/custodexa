package asset

import (
	"errors"
	"log"
	"net"
	"strconv"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
)

// HostKeyPathGraphicsFileDownload 圖形會話的檔案下載：由後端以資產的檔案傳輸帳號連目標主機。
// 指紋不符即拒絕，不送出憑證。
const HostKeyPathGraphicsFileDownload HostKeyPath = "graphics_file_download"

// CallbackForRecorded 只核對、不記錄的主機金鑰檢查：
//   - 撥號位址有記錄而相符：放行；
//   - 有記錄而不符：留下觀察紀錄、稽核與系統告警後拒絕（ErrHostKeyChanged），憑證沒有送出；
//   - 沒有記錄：放行，也不建立記錄——是否信任一台主機，不由下載檔案的動作決定；
//   - 查不到或留痕失敗：拒絕（ErrHostKeyCheckFailed）。
//
// 比對撥號位址的記錄而不是資產自身的：資產自身的記錄屬於它的主要連線，檔案傳輸另有自己的埠。
func (s *HostKeyService) CallbackForRecorded(dc HostKeyDialContext) ssh.HostKeyCallback {
	return func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		host, port, ok := dialAddress(hostname)
		if !ok {
			return ErrHostKeyCheckFailed
		}
		rec, err := s.LookupAddress(host, port)
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound) || err == nil && rec == nil:
			return nil
		case err != nil:
			log.Printf("[HostKey] 判定失敗（fail-closed）: assetID=%d path=%s err=%v", dc.AssetID, dc.Path, err)
			return ErrHostKeyCheckFailed
		}
		fp := ssh.FingerprintSHA256(key)
		if rec.Fingerprint == fp {
			return nil
		}
		dec := HostKeyDecision{Outcome: HostKeyMismatch, Source: HostKeyRecordAddress,
			RecordedFingerprint: rec.Fingerprint, ObservedFingerprint: fp}
		if _, err := s.traceMismatch(dc, host, port, key, dec, false); err != nil {
			log.Printf("[HostKey] 不符留痕失敗（fail-closed）: assetID=%d path=%s err=%v", dc.AssetID, dc.Path, err)
			if failure := audit.GetAuditFailure(); failure != nil {
				failure.Report(model.MechanismAuditWrite, model.CauseHostKeyMismatchRecordFailed, map[string]string{
					"asset_id": strconv.FormatUint(uint64(dc.AssetID), 10),
					"path":     string(dc.Path),
				})
			}
			return ErrHostKeyCheckFailed
		}
		return ErrHostKeyChanged
	}
}
