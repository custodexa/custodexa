package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
	"github.com/custodexa/backend/internal/sessionfiles"
	"github.com/custodexa/backend/pkg/gatewayapi"
	"github.com/custodexa/backend/pkg/guacamole"
	"gorm.io/gorm"
)

// auditName 寫進操作日誌的檔案路徑。path 放得進路徑欄；縮短過的另帶完整的路徑。
type auditName struct{ path, full string }

// newAuditName 規則與下載的紀錄相同。
func newAuditName(name string) auditName {
	path, full := sessionfiles.AuditPath(name)
	return auditName{path: path, full: full}
}

// detail 細節裡的完整路徑欄位；沒有縮短時不寫。
func (n auditName) detail() string { return detailField("full_path", n.full) }

// guacAckClientForbidden guacamole status CLIENT_FORBIDDEN（0x0303=771）：
// 串流被伺服端政策拒絕。**必須回送**——只丟棄指令會讓客戶端的上傳進度條停在
// 原地無限等待（data-transfer-control 5.3）。前端據此狀態碼查譯三語訊息。
const guacAckClientForbidden = "771"

// guacAckServerBusy guacamole status SERVER_BUSY（0x0201=513）：平台目前不接受新的檔案，與政策無關。
const guacAckServerBusy = "513"

// 傳輸被平台擋下的原因碼：寫進操作日誌，上傳的另放在 ack 的訊息欄。
// **客戶端 SHALL 只依訊息欄分辨原因**——圖形閘道自己寫檔失敗也回 771，狀態碼分不出來。
// 共用磁碟的原因碼由 shareddrive 套件定義。
const (
	transferReasonPolicy = "global_policy"
	// transferReasonChannel 政策允許下載，但圖形通道本身不提供
	transferReasonChannel = "channel_unsupported"
)

// TransferDecider 傳輸能力的逐次判定（data-transfer-control）。
//
// **每次呼叫都必須是當下值**，不得是連線建立時的一次性快照：政策改動經既有 30 秒
// 政策快取窗口後即應對進行中連線生效（SFTP 與 file_tap 屬即時層）。
// nil＝不判定（既有測試路徑，一律放行，行為與改動前一致）。
type TransferDecider func(action string) bool

// UploadGate 平台目前擋下新上傳的原因碼；空字串代表不擋。每次開啟上傳時呼叫一次。
type UploadGate func() string

// FileTapVerdict FileTap 對單一指令的處置。
//
// **零值是「不轉發」**，這是刻意的：新增分支忘了設 Forward 的失敗方向是擋住而非放行。
// 呼叫端（tunnel）SHALL 先回送 Ack（若有）再依 Forward 決定是否轉發。
type FileTapVerdict struct {
	Forward bool
	// Ack 非 nil 時 SHALL 回送給客戶端（WS 側），使其不無限等待
	Ack *guacamole.Instruction
}

// forward 放行的 verdict（多數指令的結果）
var fileTapForward = FileTapVerdict{Forward: true}

// FileTap 重組 guacamole 檔案傳輸流、寫審計並執行資料傳輸管控
// （vnc-file-transfer 審計＋data-transfer-control 強制；同時涵蓋 RDP 磁碟與
// VNC SFTP 兩條 guac 圖形通道）。比照 ClipboardTap 攔 put/blob/end 指令，
// 只記元資料（檔名＋大小），不留檔案內容；入庫失敗不影響會話。
// 掛在 client→guacd 方向（上傳 put，以及客戶端主動觸發的下載 get）。
//
// **這是 guac 通道的主強制點**，guacd 的 disable-upload／sftp-disable-* 參數是縱深
// 防線：guacd 版本一換，只靠參數的控制就消失了。
type FileTap struct {
	// mu 保護串流狀態：指令觀察在 WS→guacd 泵上，收線結算在 Close 的呼叫者上，兩者並行
	mu sync.Mutex
	// closed 收線結算之後不再登記新串流
	closed bool
	// seq 本連線內的傳輸序號，上傳與下載共用；上傳另與串流 index 合成串接各筆紀錄的串流識別
	seq int
	db  *gorm.DB
	// auditSink 檔案傳輸審計的投遞面（AP-28）。**刻意是 DirectSink 而非
	// AuditLogService**：本點現況走 db.Create 直寫，從不看 AuditLogEnabled——
	// 接到受開關管制的 sink 上會在開關關閉時新增「留痕消失」行為（見
	// internal/modules/audit/async_sink.go 的 DirectSink 註解）
	auditSink gatewayapi.AsyncSink
	sessionID uint
	userID    uint
	assetID   *uint
	// assetName 資產名稱快照，寫進紀錄的細節
	assetName string
	protocol  string
	streams   map[string]*fileUploadStream
	// deniedStreams 已被拒的上傳 stream index 集合（**串流狀態機**，
	// data-transfer-control 5.2）。`put` 擋了但後續 `blob` 照轉＝檔案照樣寫入，
	// 是本組最可能的錯誤；被拒的 stream 其 blob／end 一併丟棄
	deniedStreams map[string]bool
	// decide 逐次能力判定；nil＝不判定（既有測試路徑）
	decide TransferDecider
	// uploadGate 政策以外的上傳閘；nil＝不擋
	uploadGate UploadGate
}

type fileUploadStream struct {
	name auditName
	size int64
	// id 串流識別：開始、完成、未完成三種紀錄以它串接（審計列不可更新，故各自獨立成列）
	id string
}

// 上傳紀錄的階段（details.phase）：開始、完成、連線關閉時仍未結束
const (
	uploadPhaseStarted    = "started"
	uploadPhaseCompleted  = "completed"
	uploadPhaseIncomplete = "incomplete"
)

// NewFileTap 建立單一連線的檔案傳輸觀察器；db/session 缺失時回傳可安全 no-op 的實例。
// 不帶管控（既有呼叫形態）——管控以 SetDecider 注入。
func NewFileTap(db *gorm.DB, auditSink gatewayapi.AsyncSink, sessionID, userID uint, assetID *uint, protocol string) *FileTap {
	return &FileTap{
		db:            db,
		auditSink:     auditSink,
		sessionID:     sessionID,
		userID:        userID,
		assetID:       assetID,
		protocol:      protocol,
		streams:       make(map[string]*fileUploadStream),
		deniedStreams: make(map[string]bool),
	}
}

// SetDecider 注入逐次能力判定。nil 時 FileTap 維持純觀察（不阻擋任何東西）。
func (t *FileTap) SetDecider(d TransferDecider) {
	if t == nil {
		return
	}
	t.decide = d
}

// SetUploadGate 注入政策以外的上傳閘（須在隧道啟動前）。政策先判，兩者同時成立時記政策。
func (t *FileTap) SetUploadGate(g UploadGate) {
	if t == nil {
		return
	}
	t.uploadGate = g
}

// SetAssetName 設定寫進紀錄的資產名稱（須在隧道啟動前）。
func (t *FileTap) SetAssetName(name string) { t.assetName = name }

// NextTransfer 配發下一個傳輸序號。下載與上傳共用，所以同一次連線內不會重複。
func (t *FileTap) NextTransfer() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq++
	return t.seq
}

// uploadDenial 這次上傳被擋的原因碼與要回給客戶端的狀態碼；放行時原因為空字串
func (t *FileTap) uploadDenial() (reason, status string) {
	if !t.allows(policy.TransferActionFileUpload) {
		return transferReasonPolicy, guacAckClientForbidden
	}
	if t.uploadGate != nil {
		if reason := t.uploadGate(); reason != "" {
			return reason, guacAckServerBusy
		}
	}
	return "", ""
}

// allows 單動作判定；未注入 decider 時一律放行
func (t *FileTap) allows(action string) bool {
	if t.decide == nil {
		return true
	}
	return t.decide(action)
}

// via 依協議標記上傳通道（審計可讀）
func (t *FileTap) via() string {
	if t.protocol == "rdp" {
		return "guac-drive"
	}
	return "guac-sftp"
}

// Observe 觀察一條指令並回傳處置；非檔案傳輸相關指令一律放行。
//
// guac filesystem 上傳序列：put[object,stream,mimetype,name]（或 file[stream,mimetype,name]）→ blob[stream,data]… → end[stream]
// 下載觸發：get[object_index, name]（guacd 回 body 開串流）；一律不轉送。
//
// **能力判定每個 put／get 至多一次**（5.7）：判定結果登記在 stream 狀態上，
// 後續 blob／end 只查表不重查政策。
func (t *FileTap) Observe(inst *guacamole.Instruction) FileTapVerdict {
	if inst.Opcode == "get" {
		t.recordGet(inst)
		return FileTapVerdict{Forward: false}
	}
	if t == nil || t.db == nil || t.sessionID == 0 {
		return fileTapForward
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return fileTapForward
	}
	switch inst.Opcode {
	case "put":
		// args: [object_index, stream_index, mimetype, name]
		if len(inst.Args) < 4 {
			return fileTapForward
		}
		return t.openUpload(inst.Args[1], newAuditName(inst.Args[3]))
	case "file":
		// 客戶端直接開上傳串流的另一種指令。args: [stream_index, mimetype, name]
		if len(inst.Args) < 3 {
			return fileTapForward
		}
		name := inst.Args[2]
		if t.protocol == "rdp" {
			name = rdpDrivePath(name)
		}
		return t.openUpload(inst.Args[0], newAuditName(name))
	case "blob":
		// args: [stream_index, base64data]——只累加大小，不留內容
		if len(inst.Args) < 2 {
			return fileTapForward
		}
		streamIdx := inst.Args[0]
		if t.deniedStreams[streamIdx] {
			// **本組最可能的錯誤在此**：put 擋了但 blob 照轉＝檔案照樣寫入
			return FileTapVerdict{Forward: false}
		}
		s, ok := t.streams[streamIdx]
		if !ok {
			return fileTapForward
		}
		data, err := base64.StdEncoding.DecodeString(inst.Args[1])
		if err != nil {
			return fileTapForward
		}
		s.size += int64(len(data))
		return fileTapForward
	case "end":
		// args: [stream_index]
		if len(inst.Args) < 1 {
			return fileTapForward
		}
		streamIdx := inst.Args[0]
		if t.deniedStreams[streamIdx] {
			delete(t.deniedStreams, streamIdx)
			return FileTapVerdict{Forward: false}
		}
		s, ok := t.streams[streamIdx]
		if !ok {
			return fileTapForward
		}
		delete(t.streams, streamIdx)
		t.submitUpload(model.StatusSuccess, s, uploadPhaseCompleted)
		return fileTapForward
	}
	return fileTapForward
}

// rdpDrivePath file 指令送進 RDP 磁碟後的實際位置。這個指令只帶檔名，圖形閘道一律放在
// 磁碟的根目錄，並把名稱裡的路徑分隔字元換成底線；put 的名稱本來就是完整路徑。
func rdpDrivePath(name string) string {
	return "/" + strings.NewReplacer("/", "_", `\`, "_").Replace(name)
}

// recordGet 客戶端要求圖形閘道送出檔案（get[object_index, name]）：圖形通道不帶下載內容，
// 不論政策都不轉送，並留一筆被拒。不回 ack——串流要由圖形閘道的回應建立，此時沒有編號可指。
func (t *FileTap) recordGet(inst *guacamole.Instruction) {
	if t == nil || t.db == nil || t.sessionID == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	var name auditName
	if len(inst.Args) > 1 {
		name = newAuditName(inst.Args[1])
	}
	reason := transferReasonChannel
	if !t.allows(policy.TransferActionFileDownload) {
		reason = transferReasonPolicy
	}
	t.recordDenied(model.ActionFileDownload, name, reason)
}

// recordDenied 寫入被拒留痕（data-transfer-control）。
//
// **「被拒不留痕」是本題最容易犯的錯**：拒絕分支常直接 return，審計只寫在成功路徑。
// 沒有這一筆，「有沒有人試著把資料帶出去」這個稽核問題就無法回答。
func (t *FileTap) recordDenied(action model.AuditAction, name auditName, reason string) {
	t.submit(action, model.StatusDenied, name, fmt.Sprintf(`{"session_id":%d,%s%s"size":0,"via":%q,"reason":%q}`,
		t.sessionID, t.assetDetail(), name.detail(), t.via(), reason))
}

// openUpload put 與 file 共用的開串流處理：每次開串流判定一次；拒絕時登記為被拒串流、
// 回非零 ack 並留 denied 紀錄；允許時登記串流並立即留一筆開始紀錄（留痕不依賴客戶端送 end）。
// 呼叫端已持有 t.mu。
func (t *FileTap) openUpload(streamIdx string, name auditName) FileTapVerdict {
	if reason, status := t.uploadDenial(); reason != "" {
		// 登記為被拒 stream：後續 blob／end 一併丟棄（串流狀態機）
		t.deniedStreams[streamIdx] = true
		delete(t.streams, streamIdx)
		// 拒絕留痕：大小為 0（未收 blob）
		t.recordDenied(model.ActionFileUpload, name, reason)
		return FileTapVerdict{
			Forward: false,
			Ack: &guacamole.Instruction{
				Opcode: "ack",
				Args:   []string{streamIdx, reason, status},
			},
		}
	}
	delete(t.deniedStreams, streamIdx)
	t.seq++
	s := &fileUploadStream{name: name, id: fmt.Sprintf("%s:%d", streamIdx, t.seq)}
	t.streams[streamIdx] = s
	t.submitUpload(model.StatusSuccess, s, uploadPhaseStarted)
	return fileTapForward
}

// FinishOpenStreams 收線結算：仍未收到 end 的上傳串流各留一筆 failure 的未完成紀錄（含已轉送大小），
// 不標為成功。收線之後不再登記新串流；重複呼叫不會重複結算。
func (t *FileTap) FinishOpenStreams() {
	if t == nil || t.db == nil || t.sessionID == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	for idx, s := range t.streams {
		delete(t.streams, idx)
		t.submitUpload(model.StatusFailure, s, uploadPhaseIncomplete)
	}
}

// submitUpload 寫入一筆上傳階段紀錄（開始、完成、未完成）
func (t *FileTap) submitUpload(status model.AuditStatus, s *fileUploadStream, phase string) {
	size := s.size
	if phase == uploadPhaseStarted {
		size = 0
	}
	t.submit(model.ActionFileUpload, status, s.name, fmt.Sprintf(
		`{"session_id":%d,%s%s"size":%d,"via":%q,"phase":%q,"stream":%q}`, t.sessionID, t.assetDetail(), s.name.detail(), size, t.via(), phase, s.id))
}

// assetDetail 細節裡的資產名稱欄位；沒有名稱時不寫。名稱由管理員輸入，以 JSON 規則跳脫。
func (t *FileTap) assetDetail() string { return detailField("asset_name", t.assetName) }

// detailField 細節裡的一個文字欄位，值以 JSON 規則跳脫；沒有值時不寫。
func detailField(key, value string) string {
	if value == "" {
		return ""
	}
	v, _ := json.Marshal(value)
	return `"` + key + `":` + string(v) + ","
}

// submit 檔案傳輸審計的單一投遞實作（各階段與被拒共用，杜絕兩條路徑漂移）
func (t *FileTap) submit(action model.AuditAction, status model.AuditStatus, name auditName, details string) {
	db := t.db
	sink := t.auditSink
	sessionID := t.sessionID
	userID := t.userID
	assetID := t.assetID
	go func() {
		var username string
		db.Model(&model.User{}).Select("username").Where("id = ?", userID).Scan(&username)
		if username == "" {
			username = fmt.Sprintf("uid:%d", userID)
		}
		if sink == nil {
			log.Printf("[FileTap] 稽核投遞面未注入，檔案傳輸留痕已丟失: session=%d action=%s status=%s",
				sessionID, action, status)
			return
		}
		// 收口後（AP-28）：改經 AsyncSink，繞過 AuditLogEnabled 分支。
		// 失敗處置維持現況——只記 log、不回壓會話（fail-open，刻意不改）
		if err := sink.Submit(context.Background(), gatewayapi.AuditEvent{
			Action:     string(action),
			Resource:   string(model.ResourceFile),
			ResourceID: assetID,
			// ResourceID 維持既有語義（resource=file 的既有查詢靠它），主體鍵另記：
			// 工作台的檔案傳輸類只讀 asset_id（auditor-workbench）
			AssetID: assetID,
			Status:  string(status),
			Actor:   gatewayapi.Actor{UserID: userID, Username: username},
			Request: gatewayapi.RequestMeta{Path: name.path},
			Details: details,
		}); err != nil {
			log.Printf("[FileTap] 檔案傳輸稽核留存失敗: session=%d action=%s err=%v", sessionID, action, err)
		}
	}()
}
