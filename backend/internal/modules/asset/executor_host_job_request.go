package asset

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/model"
)

// 專用帳號主機動作的工作：請求的形狀與格式檢查。預檢與送出收同一份請求，格式不合的一律在查任何資料之前拒絕。

// ExecutorHostJobMaxAssets 一個工作的資產上限（去重之後）。
const ExecutorHostJobMaxAssets = 500

// ExecutorHostJobRequest 預檢與送出的請求。用指標的欄位要分得出「沒帶」與「帶了零值」。
type ExecutorHostJobRequest struct {
	Action                    string                    `json:"action"`
	AssetIDs                  []uint                    `json:"asset_ids"`
	LoginAccountID            *uint                     `json:"login_account_id,omitempty"`
	KeySource                 string                    `json:"key_source,omitempty"`
	SharedCredentialID        *uint                     `json:"shared_credential_id,omitempty"`
	AccountName               string                    `json:"account_name,omitempty"`
	SharedCredentialName      string                    `json:"shared_credential_name,omitempty"`
	SharedCredentialOwnership *CredentialOwnershipInput `json:"shared_credential_ownership,omitempty"`
	Adopt                     bool                      `json:"adopt,omitempty"`
	SourceMode                string                    `json:"source_mode,omitempty"`
	SourceUnknownMode         string                    `json:"source_unknown_mode,omitempty"`
	RunLoginCheck             *bool                     `json:"run_login_check,omitempty"`
	RunInventory              *bool                     `json:"run_inventory,omitempty"`
	ConfirmedTotal            *int                      `json:"confirmed_total,omitempty"`
	ConfirmedRemove           *ExecutorHostRemoveInput  `json:"confirmed_remove,omitempty"`
	supplied                  map[string]bool
}

// 保留欄位是否出現，避免把不適用的 false、空字串或 null 當成沒帶。
func (r *ExecutorHostJobRequest) UnmarshalJSON(data []byte) error {
	type wire ExecutorHostJobRequest
	var v wire
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	*r = ExecutorHostJobRequest(v)
	r.supplied = make(map[string]bool, len(fields))
	for key := range fields {
		r.supplied[strings.ToLower(key)] = true
	}
	return nil
}

// ExecutorHostRemoveInput 移除時操作者確認過的內容，三個都要帶。Confirmations 是確認值：送出時一個，重試時選到的每一組各一個。
type ExecutorHostRemoveInput struct {
	Created       *int     `json:"created"`
	Adopted       *int     `json:"adopted"`
	Confirmations []string `json:"confirmations"`
}

func (r *ExecutorHostRemoveInput) read() (*hostRemoveConfirmed, error) {
	if r.Created == nil || r.Adopted == nil || *r.Created < 0 || *r.Adopted < 0 || len(r.Confirmations) == 0 {
		return nil, hostJobField("confirmed_remove")
	}
	return &hostRemoveConfirmed{created: *r.Created, adopted: *r.Adopted, confirmations: slices.Sorted(slices.Values(r.Confirmations))}, nil
}

// hostRemoveConfirmed 檢查過形狀的 ExecutorHostRemoveInput，確認值已排序。
type hostRemoveConfirmed struct {
	created, adopted int
	confirmations    []string
}

// check 與現在的各組比對：台數相加要相同，確認值要一組對一個。
func (c *hostRemoveConfirmed) check(now []ExecutorHostRemoveSummary) error {
	e := &ExecutorHostRemoveCountError{}
	var values []string
	for _, n := range now {
		e.Created, e.Adopted, values = e.Created+n.Created, e.Adopted+n.Adopted, append(values, n.Confirmation)
	}
	slices.Sort(values)
	if e.Created != c.created || e.Adopted != c.adopted || !slices.Equal(values, c.confirmations) {
		return e
	}
	return nil
}

// ExecutorHostRemoveCountError 要移除的對象與確認時不同。帶的是當下的台數；換了對象時可能與確認的相同。
type ExecutorHostRemoveCountError struct{ Created, Adopted int }

func (e *ExecutorHostRemoveCountError) Error() string {
	return fmt.Sprintf("要移除的內容與確認時不同：現在由平台建立的有 %d 台、接管的有 %d 台", e.Created, e.Adopted)
}

// ExecutorHostJobFieldError 欄位缺漏、值域外，或在這個動作下不可帶。Field 為請求的欄位名。
type ExecutorHostJobFieldError struct{ Field string }

func (e *ExecutorHostJobFieldError) Error() string {
	return "主機動作的工作請求不正確：" + e.Field
}

// ExecutorHostJobSizeError 去重之後沒有資產或超過上限。
type ExecutorHostJobSizeError struct{ Max, Count int }

func (e *ExecutorHostJobSizeError) Error() string {
	return fmt.Sprintf("一次最多 %d 台，這次選了 %d 台", e.Max, e.Count)
}

// ErrExecutorHostSourceListEmpty 選了套用來源位址清單，而安全政策的清單是空的：照做等於不限定，不默默改變意思。
var ErrExecutorHostSourceListEmpty = errors.New("安全政策沒有設定來源位址清單，無法套用")

func hostJobField(name string) error { return &ExecutorHostJobFieldError{Field: name} }

// hostJobSpec 檢查過的請求。重試另帶各資產的登入帳號與已完成的步驟。
type hostJobSpec struct {
	action             string
	assetIDs           []uint
	loginAccountID     uint
	keySource          string
	sharedCredentialID uint
	accountName        string
	sharedName         string
	ownership          *CredentialOwnershipInput
	adopt              bool
	sourceMode         string
	unknownMode        string
	runInventory       bool
	confirmedTotal     *int
	// confirmedRemove 移除時操作者確認過的內容
	confirmedRemove *hostRemoveConfirmed
	retry           *hostJobRetry
	// visible 主體看得到的資產，在交易之前算好；不在其中的與範圍外同樣處理
	visible map[uint]bool
}

// hostJobRetry 由先前的工作開出新工作時沿用的內容，以資產識別為鍵。
type hostJobRetry struct {
	jobID uint
	// confirmedTotal 原工作確認過的總台數；重算之後沒有超過就沿用，不必再確認一次
	confirmedTotal *int
	items          map[uint]hostRetryItem
}

type hostRetryItem struct {
	itemID uint
	// group 原項目所屬的分組
	group ExecutorHostRetryKey
	// loginAccountID 操作者當初指定的登入帳號；0 表示取自預設，重試時重取當下的預設
	loginAccountID uint
	// executorAccountID 當時的專用帳號；換過之後，先前的步驟就不算數
	executorAccountID uint
	// executorRef 當時專用帳號的摘要（見 executorRef 函式）；移除的項目上是佈署紀錄的摘要，重試時不用
	executorRef string
	// inventoryScanID 先前已受理的盤點
	inventoryScanID *uint
	// steps 先前項目的步驟結果
	steps []model.ExecutorHostStepResult
}

// resumed 建立看原項目的帳號摘要，掛載看登錄是否成功。失敗時可能留有原帳號編號，不能單憑編號判為接續。
func (r hostRetryItem) resumed(action string) bool {
	return action == model.ExecutorHostActionProvision && r.executorRef != "" || action == model.ExecutorHostActionAttach && hostStepDone(r.steps, model.ExecutorHostStepRegister)
}

func (s *hostJobSpec) retryItem(assetID uint) hostRetryItem {
	if s.retry == nil {
		return hostRetryItem{}
	}
	return s.retry.items[assetID]
}

// deploys 會把公鑰寫到主機上的動作（建立與重新佈署）。
func (s *hostJobSpec) deploys() bool {
	return s.action == model.ExecutorHostActionProvision || s.action == model.ExecutorHostActionRedeploy
}

// usesSharedKey 引用共用憑證時，新增掛載前要確認總台數。
func (s *hostJobSpec) usesSharedKey() bool {
	return referencesSharedCredential(s.action, s.keySource)
}

func referencesSharedCredential(action, source string) bool {
	return action == model.ExecutorHostActionAttach || source == model.ExecutorHostKeySourceShared || source == model.ExecutorHostKeySourceGenerateShared
}

// 僅沿用既有登錄的重試不會再次掛載，不要求新的掛載能力或台數確認。
func (s *hostJobSpec) attachResumeOnly() bool {
	return s.action == model.ExecutorHostActionAttach && s.retry != nil && !slices.ContainsFunc(s.assetIDs, func(id uint) bool { return !s.retryItem(id).resumed(s.action) })
}

// appliesSourceList 這個請求可能會用到安全政策的來源位址清單。
func (s *hostJobSpec) appliesSourceList() bool {
	return s.sourceMode == model.ExecutorHostSourceApply || s.unknownMode == model.ExecutorHostSourceApply
}

// credentialCaps 鑰匙取得方式所需的憑證能力。
func (s *hostJobSpec) credentialCaps() []string {
	switch s.keySource {
	case model.ExecutorHostKeySourceGenerate:
		return []string{CredCapCreate}
	case model.ExecutorHostKeySourceGenerateShared:
		return []string{CredCapCreate, CredCapBind}
	}
	if s.usesSharedKey() {
		return []string{CredCapBind}
	}
	return nil
}

// newHostJobSpec 格式檢查：值域、必填，以及在這個動作下不可帶的欄位。不查資料庫。
func newHostJobSpec(req *ExecutorHostJobRequest) (*hostJobSpec, error) {
	if req == nil {
		return nil, hostJobField("action")
	}
	s := &hostJobSpec{action: req.Action, assetIDs: DedupeBatchIDs(req.AssetIDs), adopt: req.Adopt, confirmedTotal: req.ConfirmedTotal}
	switch s.action {
	case model.ExecutorHostActionProvision, model.ExecutorHostActionRedeploy, model.ExecutorHostActionRemove, model.ExecutorHostActionVerify, model.ExecutorHostActionAttach:
	default:
		return nil, hostJobField("action")
	}
	if n := len(s.assetIDs); n == 0 || n > ExecutorHostJobMaxAssets {
		return nil, &ExecutorHostJobSizeError{Max: ExecutorHostJobMaxAssets, Count: n}
	}
	for _, id := range s.assetIDs {
		if id == 0 {
			return nil, hostJobField("asset_ids")
		}
	}
	if s.action == model.ExecutorHostActionAttach {
		for _, field := range []string{"key_source", "source_mode", "source_unknown_mode", "adopt", "login_account_id", "run_inventory", "account_name", "shared_credential_name", "shared_credential_ownership", "confirmed_remove"} {
			if req.supplied[field] {
				return nil, hostJobField(field)
			}
		}
	}
	if (req.RunLoginCheck != nil && s.action != model.ExecutorHostActionAttach) || (req.supplied["run_login_check"] && req.RunLoginCheck == nil) {
		return nil, hostJobField("run_login_check")
	}
	single := len(s.assetIDs) == 1
	if req.LoginAccountID != nil {
		if !single || *req.LoginAccountID == 0 || s.action == model.ExecutorHostActionVerify || s.action == model.ExecutorHostActionAttach {
			return nil, hostJobField("login_account_id")
		}
		s.loginAccountID = *req.LoginAccountID
	}
	if s.adopt && (!single || !s.deploys()) {
		return nil, hostJobField("adopt")
	}
	if err := s.readKeySource(req); err != nil {
		return nil, err
	}
	if err := s.readSource(req); err != nil {
		return nil, err
	}
	withInventory := s.action == model.ExecutorHostActionProvision || s.action == model.ExecutorHostActionVerify
	if req.RunInventory != nil && !withInventory {
		return nil, hostJobField("run_inventory")
	}
	s.runInventory = withInventory && (req.RunInventory == nil || *req.RunInventory)
	if s.action == model.ExecutorHostActionAttach {
		s.runInventory = req.RunLoginCheck == nil || *req.RunLoginCheck
	}
	if req.ConfirmedTotal != nil && (!s.usesSharedKey() || *req.ConfirmedTotal < 0) {
		return nil, hostJobField("confirmed_total")
	}
	if req.ConfirmedRemove != nil {
		if s.action != model.ExecutorHostActionRemove {
			return nil, hostJobField("confirmed_remove")
		}
		var err error
		if s.confirmedRemove, err = req.ConfirmedRemove.read(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *hostJobSpec) readKeySource(req *ExecutorHostJobRequest) error {
	s.keySource = req.KeySource
	generated := false
	switch {
	case s.action != model.ExecutorHostActionProvision:
		if s.keySource != "" {
			return hostJobField("key_source")
		}
	case s.keySource == model.ExecutorHostKeySourceGenerate, s.keySource == model.ExecutorHostKeySourceGenerateShared:
		generated = true
	case s.keySource != model.ExecutorHostKeySourceShared:
		return hostJobField("key_source")
	}
	if shared := s.usesSharedKey() && !generated; shared != (req.SharedCredentialID != nil) || shared && *req.SharedCredentialID == 0 {
		return hostJobField("shared_credential_id")
	}
	if req.SharedCredentialID != nil {
		s.sharedCredentialID = *req.SharedCredentialID
	}
	if generated {
		if executorhost.ValidateAccountName(req.AccountName) != nil {
			return hostJobField("account_name")
		}
	} else if req.AccountName != "" {
		return hostJobField("account_name")
	}
	s.accountName = req.AccountName
	s.sharedName = strings.TrimSpace(req.SharedCredentialName)
	if s.keySource != model.ExecutorHostKeySourceGenerateShared {
		if req.SharedCredentialName != "" {
			return hostJobField("shared_credential_name")
		}
		if req.SharedCredentialOwnership != nil {
			return hostJobField("shared_credential_ownership")
		}
		return nil
	}
	if ValidateCredentialName(s.sharedName) != nil {
		return hostJobField("shared_credential_name")
	}
	s.ownership = req.SharedCredentialOwnership
	return ValidateCredentialOwnershipInput(s.ownership)
}

func (s *hostJobSpec) readSource(req *ExecutorHostJobRequest) error {
	s.sourceMode, s.unknownMode = req.SourceMode, req.SourceUnknownMode
	switch s.sourceMode {
	case model.ExecutorHostSourceApply, model.ExecutorHostSourceNone:
		if !s.deploys() {
			return hostJobField("source_mode")
		}
	case model.ExecutorHostSourceKeep:
		if s.action != model.ExecutorHostActionRedeploy {
			return hostJobField("source_mode")
		}
		switch s.unknownMode {
		case "":
			s.unknownMode = model.ExecutorHostSourceSkip
		case model.ExecutorHostSourceSkip, model.ExecutorHostSourceApply, model.ExecutorHostSourceNone:
		default:
			return hostJobField("source_unknown_mode")
		}
		return nil
	case "":
		if s.deploys() {
			return hostJobField("source_mode")
		}
	default:
		return hostJobField("source_mode")
	}
	if s.unknownMode != "" {
		return hostJobField("source_unknown_mode")
	}
	return nil
}
