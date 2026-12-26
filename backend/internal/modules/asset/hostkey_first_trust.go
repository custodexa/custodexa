package asset

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/pkg/gatewayapi"
)

// 主機金鑰的信任建立：沒有紀錄時記下、重置後重新記下、沿用同位址既有紀錄，三種走同一個交易。
//
// 交易內依序取資產鎖、位址鎖，再以鎖內讀到的內容重新分類後才寫入；寫信任紀錄、工作項目上的紀錄、告警旗標、
// 稽核與告警一起提交。撥號由 API token 觸發，或資產的連線位址由 API token 設定時才留稽核與告警。

// HostKeyAddressSetter 設定資產連線位址的 API token：識別、當時的名稱與時間。
type HostKeyAddressSetter struct {
	TokenID   uint
	TokenName string
	At        time.Time
}

// HostKeyAddressSetterOf 資產的連線位址最近一次由哪一把 API token 設定；不是由 token 設定的為 nil。
func HostKeyAddressSetterOf(a *model.Asset) *HostKeyAddressSetter {
	if a == nil || a.AddressTokenID == nil || *a.AddressTokenID == 0 {
		return nil
	}
	out := &HostKeyAddressSetter{TokenID: *a.AddressTokenID}
	if a.AddressTokenName != nil {
		out.TokenName = *a.AddressTokenName
	}
	if a.AddressTokenAt != nil {
		out.At = *a.AddressTokenAt
	}
	return out
}

// APITokenOwnerLookup 以呼叫端的交易查一把 API token 所屬帳號的登入帳號；撤銷的 token 與已刪除的帳號照樣查得到，
// 查無時回空字串。
type APITokenOwnerLookup func(tx *gorm.DB, tokenID uint) (string, error)

// SetAPITokenOwnerLookup 注入所屬帳號查詢（組裝根呼叫）。未注入時，需要寫出位址設定者的連線一律中止。
func (s *HostKeyService) SetAPITokenOwnerLookup(f APITokenOwnerLookup) { s.tokenOwner = f }

// errHostKeyTrustTrace 信任建立的留痕（項目紀錄、稽核、告警）寫不進去；信任紀錄隨交易一併回滾。
var errHostKeyTrustTrace = errors.New("首次記下主機金鑰的留痕寫入失敗")

// hostKeyAddressLockNamespace 位址鎖的命名空間，與資產鎖分開
const hostKeyAddressLockNamespace = 0x484C // "HL"

// lockHostKeyAddress 對同一撥號位址的信任建立取交易級鎖，讓同位址的兩台依序判定。一律在資產鎖之後取；
// 位址未知時不取。鍵是位址的雜湊：不同位址雜湊相同只會多等，不影響判定。
func lockHostKeyAddress(tx *gorm.DB, host string, dialPort int) error {
	if host == "" || dialPort <= 0 || tx.Dialector.Name() != "postgres" {
		return nil
	}
	if err := tx.Exec("SELECT pg_advisory_xact_lock(?, ?)", hostKeyAddressLockNamespace, hostKeyAddressLockKey(host, dialPort)).Error; err != nil {
		return fmt.Errorf("取得主機金鑰位址鎖失敗: %w", err)
	}
	return nil
}

func hostKeyAddressLockKey(host string, dialPort int) int32 {
	h := fnv.New32a()
	_, _ = fmt.Fprintf(h, "%s|%d", host, dialPort)
	return int32(h.Sum32()) // #nosec G115 -- 只取位元樣式當鎖的鍵
}

// recordTrust 在一個交易內建立信任。鎖內重新分類為不符時不寫任何東西，由呼叫端照不符的流程處理；
// 重新分類為相符時（等鎖期間別的連線已替這台記下）只更新位址。
func (s *HostKeyService) recordTrust(dc HostKeyDialContext, host string, dialPort int, key ssh.PublicKey) (HostKeyDecision, error) {
	var dec HostKeyDecision
	err := s.db.Transaction(func(tx *gorm.DB) error {
		if err := lockAssetHostKey(tx, dc.AssetID); err != nil {
			return err
		}
		if err := lockHostKeyAddress(tx, host, dialPort); err != nil {
			return err
		}
		d, rec, err := classifyHostKey(tx, dc.AssetID, host, dialPort, key)
		if err != nil {
			return err
		}
		dec = d
		switch {
		case dec.Outcome == HostKeyMismatch:
			return nil
		case dec.Outcome == HostKeyMatched:
			return refreshHostKeyAddress(tx, rec, host, dialPort)
		case dec.Outcome == HostKeyRecorded && rec != nil:
			err = rewriteResetHostKey(tx, rec, host, dialPort, key)
		default:
			err = createHostKeyRow(tx, dc.AssetID, host, dialPort, key)
		}
		if err != nil {
			return err
		}
		if err := s.traceTrust(tx, dc, host, dialPort, key, dec); err != nil {
			return fmt.Errorf("%w: %w", errHostKeyTrustTrace, err)
		}
		return nil
	})
	if err != nil {
		return HostKeyDecision{}, err
	}
	return dec, nil
}

// refreshHostKeyAddress 金鑰相符而位址不同或未記時，更新為目前的撥號位址。
func refreshHostKeyAddress(db *gorm.DB, rec *model.AssetHostKey, host string, dialPort int) error {
	if host == "" || dialPort <= 0 || rec.Host == host && rec.Port == dialPort {
		return nil
	}
	if err := db.Model(&model.AssetHostKey{}).Where("id = ?", rec.ID).
		Updates(map[string]any{"host": host, "port": dialPort}).Error; err != nil {
		return fmt.Errorf("host key 位址更新失敗: %w", err)
	}
	return nil
}

func createHostKeyRow(tx *gorm.DB, assetID uint, host string, dialPort int, key ssh.PublicKey) error {
	row := model.AssetHostKey{AssetID: assetID, Algorithm: key.Type(), Fingerprint: ssh.FingerprintSHA256(key),
		PublicKey: base64.StdEncoding.EncodeToString(key.Marshal()), TrustGeneration: 1}
	if host != "" && dialPort > 0 {
		row.Host, row.Port = host, dialPort
	}
	if err := tx.Create(&row).Error; err != nil {
		return fmt.Errorf("host key 記錄失敗: %w", err)
	}
	return nil
}

// rewriteResetHostKey 重置後第一次連線：改寫自身列並清除觀察紀錄。指紋或演算法改變時世代在同一個 UPDATE 內加一，
// 同一把金鑰重新記錄不推進。呼叫端已在資產鎖內讀到 cur 仍為重置待記錄。
func rewriteResetHostKey(tx *gorm.DB, cur *model.AssetHostKey, host string, dialPort int, key ssh.PublicKey) error {
	fp := ssh.FingerprintSHA256(key)
	changes := map[string]any{
		"algorithm":     key.Type(),
		"fingerprint":   fp,
		"public_key":    base64.StdEncoding.EncodeToString(key.Marshal()),
		"reset_pending": false,
	}
	if host != "" && dialPort > 0 {
		changes["host"], changes["port"] = host, dialPort
	}
	if cur.Fingerprint != fp || cur.Algorithm != key.Type() {
		changes["trust_generation"] = gorm.Expr("trust_generation + 1")
	}
	res := tx.Model(&model.AssetHostKey{}).Where("id = ? AND reset_pending = ?", cur.ID, true).Updates(changes)
	if res.Error != nil {
		return fmt.Errorf("host key 重置後記錄失敗: %w", res.Error)
	}
	if res.RowsAffected != 1 {
		return errors.New("host key 重置後記錄失敗: 記錄狀態已改變")
	}
	return clearHostKeyObservations(tx, cur.AssetID)
}

// hostKeyTrustDetails 首次記下與沿用兩種稽核的 details。位址設定者一組與觸發的 token 分開：後者在稽核列自己的欄位。
type hostKeyTrustDetails struct {
	AssetName         string `json:"asset_name,omitempty"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Algorithm         string `json:"algorithm"`
	Fingerprint       string `json:"fingerprint"`
	Path              string `json:"path"`
	AccountID         uint   `json:"account_id"`
	ConnectionRef     string `json:"connection_ref,omitempty"`
	HostJobID         uint   `json:"executor_host_job_id,omitempty"`
	AfterSubmit       bool   `json:"after_submit,omitempty"`
	AddressTokenID    uint   `json:"address_token_id,omitempty"`
	AddressTokenName  string `json:"address_token_name,omitempty"`
	AddressTokenOwner string `json:"address_token_owner,omitempty"`
	AddressSetAt      string `json:"address_set_at,omitempty"`
	CorrelationID     string `json:"correlation_id"`
}

// hostKeyTrust 一次信任建立要留痕的內容。
type hostKeyTrust struct {
	dc       HostKeyDialContext
	host     string
	port     int
	key      ssh.PublicKey
	adopted  bool
	now      time.Time
	setter   *HostKeyAddressSetter
	owner    string
	item     *model.ExecutorHostJobItem
	corr     string
	lateItem bool
}

// traceTrust 在建立信任的交易內留痕。工作的項目不論由誰觸發都記；稽核與告警只在撥號由 token 觸發，
// 或位址由 token 設定時寫。沿用既有紀錄只寫稽核。
func (s *HostKeyService) traceTrust(tx *gorm.DB, dc HostKeyDialContext, host string, dialPort int, key ssh.PublicKey, dec HostKeyDecision) error {
	t := &hostKeyTrust{dc: dc, host: host, port: dialPort, key: key, adopted: dec.Outcome == HostKeyAdopted, now: s.now()}
	var err error
	// 撥號時載入的設定者優先：這次連到的位址是它設定的。撥號之後才改的，看寫入當下
	if t.setter = dc.AddressSetter; t.setter == nil {
		if t.setter, err = currentAddressSetter(tx, dc.AssetID); err != nil {
			return err
		}
	}
	if err := t.recordOnItem(tx); err != nil {
		return err
	}
	if dc.APIToken.ID == 0 && t.setter == nil {
		return nil
	}
	if t.setter != nil {
		if t.owner, err = s.ownerOf(tx, t.setter.TokenID); err != nil {
			return err
		}
	}
	if t.corr, err = newAssetCorrelationID(); err != nil {
		return err
	}
	if err := s.writeTrustAudit(tx, t); err != nil {
		return err
	}
	if t.adopted {
		return nil
	}
	return s.alertFirstTrust(tx, t)
}

// currentAddressSetter 寫入當下資產的位址設定者。
func currentAddressSetter(tx *gorm.DB, assetID uint) (*HostKeyAddressSetter, error) {
	var a model.Asset
	if err := tx.Unscoped().Select("id", "address_token_id", "address_token_name", "address_token_at").
		Where("id = ?", assetID).Limit(1).Find(&a).Error; err != nil {
		return nil, fmt.Errorf("查詢資產的位址設定者失敗: %w", err)
	}
	return HostKeyAddressSetterOf(&a), nil
}

func (s *HostKeyService) ownerOf(tx *gorm.DB, tokenID uint) (string, error) {
	if s.tokenOwner == nil {
		return "", errors.New("API token 所屬帳號的查詢未注入")
	}
	owner, err := s.tokenOwner(tx, tokenID)
	if err != nil {
		return "", fmt.Errorf("查詢 API token 的所屬帳號失敗: %w", err)
	}
	if owner == "" {
		return "-", nil
	}
	return owner, nil
}

// recordOnItem 記在工作的項目上：首次記下只留第一次，之後改位址或重置都不影響；沿用記為判定結果。
func (t *hostKeyTrust) recordOnItem(tx *gorm.DB) error {
	id := t.dc.HostItemID
	if id == 0 {
		return nil
	}
	if t.adopted {
		if err := recordHostItemDecision(tx, id, HostKeyAdopted); err != nil {
			return err
		}
	} else {
		changes := map[string]any{"first_trust_host": t.host, "first_trust_port": t.port, "first_trust_algorithm": t.key.Type(),
			"first_trust_fingerprint": ssh.FingerprintSHA256(t.key), "first_trust_at": t.now}
		if t.setter != nil {
			changes["first_trust_address_token_id"], changes["first_trust_address_token_name"] = t.setter.TokenID, t.setter.TokenName
		}
		if err := tx.Model(&model.ExecutorHostJobItem{}).Where("id = ? AND first_trust_at IS NULL", id).Updates(changes).Error; err != nil {
			return fmt.Errorf("寫入項目的首次記錄失敗: %w", err)
		}
	}
	var item model.ExecutorHostJobItem
	if err := tx.Select("id", "job_id", "first_connection").Where("id = ?", id).First(&item).Error; err != nil {
		return fmt.Errorf("查詢主機動作的項目失敗: %w", err)
	}
	t.item, t.lateItem = &item, item.FirstConnection == nil || !*item.FirstConnection
	return nil
}

// recordHostItemDecision 把這次判定記在工作的項目上；已有首次記錄的不再改。itemID 為 0 表示不是工作發起的撥號。
func recordHostItemDecision(db *gorm.DB, itemID uint, outcome HostKeyOutcome) error {
	if itemID == 0 {
		return nil
	}
	decision := map[HostKeyOutcome]string{HostKeyMatched: model.ExecutorHostKeyDecisionMatched,
		HostKeyAdopted: model.ExecutorHostKeyDecisionAdopted, HostKeyMismatch: model.ExecutorHostKeyDecisionMismatch}[outcome]
	if decision == "" {
		return nil
	}
	if err := db.Model(&model.ExecutorHostJobItem{}).Where("id = ? AND first_trust_at IS NULL", itemID).
		Update("host_key_decision", decision).Error; err != nil {
		return fmt.Errorf("寫入項目的主機金鑰判定失敗: %w", err)
	}
	return nil
}

// assetNameIn 寫入當下的資產名稱，已刪除的照樣查得到；查無時為空字串。
func assetNameIn(tx *gorm.DB, id uint) (string, error) {
	var a model.Asset
	if err := tx.Unscoped().Select("id", "name").Where("id = ?", id).Limit(1).Find(&a).Error; err != nil {
		return "", fmt.Errorf("查詢資產名稱失敗: %w", err)
	}
	return a.Name, nil
}

func (s *HostKeyService) writeTrustAudit(tx *gorm.DB, t *hostKeyTrust) error {
	name, err := assetNameIn(tx, t.dc.AssetID)
	if err != nil {
		return err
	}
	d := hostKeyTrustDetails{AssetName: name, Host: t.host, Port: t.port, Algorithm: t.key.Type(), Fingerprint: ssh.FingerprintSHA256(t.key),
		Path: string(t.dc.Path), AccountID: t.dc.AccountID, ConnectionRef: t.dc.ConnectionRef, CorrelationID: t.corr}
	if t.item != nil {
		d.HostJobID, d.AfterSubmit = t.item.JobID, !t.adopted && t.lateItem
	}
	if t.setter != nil {
		d.AddressTokenID, d.AddressTokenName, d.AddressTokenOwner = t.setter.TokenID, t.setter.TokenName, t.owner
		d.AddressSetAt = t.setter.setAt()
	}
	details, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("序列化主機金鑰信任稽核失敗: %w", err)
	}
	action := model.ActionHostKeyFirstTrust
	if t.adopted {
		action = model.ActionHostKeyReused
	}
	assetID := t.dc.AssetID
	if err := port.WriteInTx(s.auditSink, tx, gatewayapi.AuditEvent{
		OccurredAt: t.now,
		Actor:      gatewayapi.Actor{UserID: t.dc.UserID, Username: t.dc.Username},
		Action:     string(action),
		Resource:   string(model.ResourceAsset),
		ResourceID: &assetID,
		Status:     string(model.StatusSuccess),
		AssetID:    &assetID,
		Request:    t.dc.requestMeta(),
		Details:    string(details),
	}); err != nil {
		return fmt.Errorf("寫入主機金鑰信任稽核失敗: %w", err)
	}
	return nil
}

func (a *HostKeyAddressSetter) setAt() string {
	if a.At.IsZero() {
		return ""
	}
	return a.At.UTC().Format(time.RFC3339)
}

// alertFirstTrust 單次連線每次一則，指向資產。工作合成一則，由第一個首次記下的項目認領：送出時就沒有紀錄的一則，
// 送出後才成為第一次連線的另一則，都指向工作。
func (s *HostKeyService) alertFirstTrust(tx *gorm.DB, t *hostKeyTrust) error {
	params := map[string]string{}
	if t.dc.APIToken.ID != 0 {
		params["token_id"], params["token_name"] = formatUint(t.dc.APIToken.ID), t.dc.APIToken.Name
	}
	ev := port.SystemAlertEvent{Type: port.SystemAlertAPITokenHostKeyFirstTrust,
		Actor:    port.SystemAlertActor{UserID: t.dc.UserID, Username: t.dc.Username},
		ClientIP: t.dc.ClientIP, OccurredAt: t.now, CorrelationID: t.corr, Params: params}
	if t.item == nil {
		assetID := t.dc.AssetID
		ev.Target, ev.AssetID = port.SystemAlertTarget{Kind: port.SystemAlertTargetAsset, ID: formatUint(assetID)}, &assetID
		params["path"] = string(t.dc.Path)
		params["scenario"] = audit.HostKeyFirstTrustAddressSetter
		if t.dc.APIToken.ID != 0 {
			params["scenario"] = audit.HostKeyFirstTrustTokenCall
		}
		t.setterParams(params)
	} else {
		claimed, err := claimFirstTrustAlert(tx, t.item.JobID, t.lateItem)
		if err != nil || !claimed {
			return err
		}
		ev.Target = port.SystemAlertTarget{Kind: port.SystemAlertTargetExecutorHostJob, ID: formatUint(t.item.JobID)}
		if err := s.firstTrustJobParams(tx, t, params); err != nil {
			return err
		}
	}
	if _, err := port.RaiseInTx(s.alertSink, tx, ev); err != nil {
		return fmt.Errorf("產生首次記錄主機金鑰的系統告警失敗: %w", err)
	}
	return nil
}

// claimFirstTrustAlert 以條件式更新認領工作的告警旗標；已被別的項目認領時回 false。交易回滾時旗標一併回滾。
func claimFirstTrustAlert(tx *gorm.DB, jobID uint, late bool) (bool, error) {
	column := "first_trust_alerted"
	if late {
		column = "late_first_trust_alerted"
	}
	res := tx.Model(&model.ExecutorHostJob{}).Where("id = ? AND ("+column+" IS NULL OR "+column+" = ?)", jobID, false).Update(column, true)
	if res.Error != nil {
		return false, fmt.Errorf("認領首次記錄的告警失敗: %w", res.Error)
	}
	return res.RowsAffected == 1, nil
}

// setterParams 觸發告警的這一台的位址設定者。
func (t *hostKeyTrust) setterParams(params map[string]string) {
	if t.setter == nil {
		return
	}
	params["address_token_id"], params["address_token_name"], params["address_token_owner"] = formatUint(t.setter.TokenID), t.setter.TokenName, t.owner
	if at := t.setter.setAt(); at != "" {
		params["address_set_at"] = at
	}
}

// firstTrustJobParams 由工作觸發的告警參數。涵蓋很多台的那一則不帶任何一台的名稱，位址設定者只有一把時才帶名稱；
// 送出後才成為第一次連線的那一則只說得出觸發的這一台。
func (s *HostKeyService) firstTrustJobParams(tx *gorm.DB, t *hostKeyTrust, params map[string]string) error {
	var job model.ExecutorHostJob
	if err := tx.Select("id", "action", "item_count", "first_connection_total", "created_at").Where("id = ?", t.item.JobID).First(&job).Error; err != nil {
		return fmt.Errorf("查詢主機動作的工作失敗: %w", err)
	}
	params["job_id"], params["action"], params["item_count"] = formatUint(job.ID), job.Action, strconv.Itoa(job.ItemCount)
	params["after_submit"], params["job_submitted_at"] = strconv.FormatBool(t.lateItem), job.CreatedAt.UTC().Format(time.RFC3339)
	byToken := t.dc.APIToken.ID != 0
	if t.lateItem {
		params["scenario"] = audit.HostKeyFirstTrustUserJobLate
		if byToken {
			params["scenario"] = audit.HostKeyFirstTrustTokenJobLate
		}
		name, err := assetNameIn(tx, t.dc.AssetID)
		if err != nil {
			return err
		}
		params["asset_name"] = name
		t.setterParams(params)
		return nil
	}
	if job.FirstConnectionTotal != nil {
		params["asset_count"] = strconv.Itoa(*job.FirstConnectionTotal)
	}
	assets, tokens, err := t.addressSetters(tx)
	if err != nil {
		return err
	}
	if assets > 0 {
		params["address_asset_count"], params["address_token_count"] = strconv.Itoa(assets), strconv.Itoa(len(tokens))
	}
	params["scenario"] = audit.HostKeyFirstTrustUserJob
	switch {
	case byToken:
		params["scenario"] = audit.HostKeyFirstTrustTokenJob
	case len(tokens) > 1:
		params["scenario"] = audit.HostKeyFirstTrustUserJobMany
	}
	if len(tokens) != 1 {
		return nil
	}
	for id, name := range tokens {
		owner, err := s.ownerOf(tx, id)
		if err != nil {
			return err
		}
		params["address_token_id"], params["address_token_name"], params["address_token_owner"] = formatUint(id), name, owner
	}
	return nil
}

// addressSetters 送出時就沒有紀錄的那些台裡，位址由 token 設定的台數，以及設定的是哪幾把（識別對名稱）。
// 觸發的這一台以這次留痕認定的設定者為準：撥號之後位址被改掉時，資產列上已經看不到。
func (t *hostKeyTrust) addressSetters(tx *gorm.DB) (int, map[uint]string, error) {
	covered := tx.Model(&model.ExecutorHostJobItem{}).Select("asset_id").Where("job_id = ? AND first_connection = ?", t.item.JobID, true)
	var rows []model.Asset
	if err := tx.Unscoped().Select("id", "address_token_id", "address_token_name").
		Where("id IN (?) AND id <> ? AND address_token_id IS NOT NULL", covered, t.dc.AssetID).Order("id").Find(&rows).Error; err != nil {
		return 0, nil, fmt.Errorf("查詢各台的位址設定者失敗: %w", err)
	}
	n, tokens := 0, map[uint]string{}
	if t.setter != nil {
		n, tokens[t.setter.TokenID] = 1, t.setter.TokenName
	}
	for i := range rows {
		setter := HostKeyAddressSetterOf(&rows[i])
		if setter == nil {
			continue
		}
		n++
		if _, ok := tokens[setter.TokenID]; !ok {
			tokens[setter.TokenID] = setter.TokenName
		}
	}
	return n, tokens, nil
}

func formatUint(v uint) string { return strconv.FormatUint(uint64(v), 10) }

// reportHostKeyTraceFailure 留痕寫不進去時上報稽核失效。
func reportHostKeyTraceFailure(dc HostKeyDialContext, cause string) {
	if failure := audit.GetAuditFailure(); failure != nil {
		failure.Report(model.MechanismAuditWrite, cause, map[string]string{"asset_id": formatUint(dc.AssetID), "path": string(dc.Path)})
	}
}

func logHostKeyFailure(dc HostKeyDialContext, what string, err error) {
	log.Printf("[HostKey] %s（fail-closed）: assetID=%d path=%s err=%v", what, dc.AssetID, dc.Path, err)
}
