package asset

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/kernel/dberr"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit/port"
	"github.com/custodexa/backend/internal/modules/keyvault"
	"github.com/custodexa/backend/pkg/crypto"
)

// 憑證的管理面：建立、更新、列表與詳情、範圍轉換、刪除。
//
// # 憑證與掛載的分工
//
// 憑證持有「這組秘密是誰、長什麼樣」——登入帳號名、秘密型別、認證方式、協定族；
// 掛載列持有「哪台主機以它登入」——資產、是否預設、是否特權、該台當下的就位版本。
// 特權標記刻意留在掛載列：同一組秘密在不同主機上的特權性可以不同，存進憑證會讓
// 一台機器上的分類錯誤擴散到全部成員。
//
// # 兩種範圍的生滅語義不同
//
// 專用憑證恰有一個掛載，隨掛載建立與刪除（同一交易），名稱為 NULL、顯示名由
// 「資產名 / 帳號名」計算；共用憑證具名、可掛多台，是整組輪替的對象。
// 兩者之間的轉換一律是顯式操作，不因卸載到剩一個掛載就自動發生——自動轉換會讓
// 「這組秘密還共用嗎」這個問題的答案在管理者沒有下過任何指令時改變。
//
// # 為什麼共用憑證的帳號名不可改
//
// 「同一資產上同一登入帳號名只掛一次」是掛載列的不變式，而共用憑證掛在 N 台上，
// 改名要在 N 台各自重驗一次不撞名；任一台撞名時，改名要嘛整筆失敗（於是管理者
// 面對一個沒有指出是哪一台的錯誤），要嘛部分成立（於是同一組秘密在不同機器上叫
// 不同名字，那已經不是同一個身分了）。專用憑證恰有一個掛載，沒有這個問題，故可改。

// 憑證名稱長度上限，與 model 的 size:128 同源。
const credentialNameMaxLen = 128

var (
	// ErrCredentialNameRequired 共用憑證必須具名（對應 VALIDATION_CREDENTIAL_NAME_REQUIRED）
	ErrCredentialNameRequired = errors.New("共用憑證必須提供名稱")
	// ErrCredentialNameTooLong 逾 model 欄位長度（VALIDATION_CREDENTIAL_NAME_TOO_LONG）
	ErrCredentialNameTooLong = errors.New("憑證名稱超過長度上限（128 字元）")
	// ErrCredentialNameInvalid 名稱含控制字元（VALIDATION_CREDENTIAL_NAME_INVALID）。
	// 與帳號名同一威脅面：名稱會進審計快照與稽核報告，ESC 序列可操縱讀 log 的終端
	ErrCredentialNameInvalid = errors.New("憑證名稱不得含換行或控制字元")
	// ErrCredentialNameExists 同名共用憑證已存在（CONFLICT_CREDENTIAL_NAME）。
	// 唯一性只在未軟刪的共用憑證之間成立：軟刪後名稱立即可被重用
	ErrCredentialNameExists = errors.New("已有同名的共用憑證")
	// ErrCredentialUsernameImmutable 共用憑證的登入帳號名建立後不可改
	// （VALIDATION_CREDENTIAL_USERNAME_IMMUTABLE）
	ErrCredentialUsernameImmutable = errors.New("共用憑證的登入帳號名建立後不可修改，請另建憑證並重新掛載")
	// ErrCredentialScopeInvalid 範圍值域外（VALIDATION_CREDENTIAL_SCOPE_INVALID）
	ErrCredentialScopeInvalid = errors.New("憑證範圍僅允許 dedicated 或 shared")
	// ErrCredentialSecretTypeInvalid 秘密型別值域外（VALIDATION_CREDENTIAL_SECRET_TYPE_INVALID）
	ErrCredentialSecretTypeInvalid = errors.New("秘密型別僅允許 password 或 ssh_key")
	// ErrCredentialSecretRequired 建立憑證未提供任何秘密（VALIDATION_CREDENTIAL_SECRET_REQUIRED）
	ErrCredentialSecretRequired = errors.New("建立共用憑證必須提供密碼或私鑰")
	// ErrCredentialProtocolFamilyInvalid 協定族值域外
	ErrCredentialProtocolFamilyInvalid = errors.New("協定族不在值域內")
	// ErrCredentialInUse 仍有掛載時拒刪（RULE_CREDENTIAL_IN_USE）。
	// 掛載資產名單以 CredentialInUseError 帶回，僅具憑證管理權限者看得到
	ErrCredentialInUse = errors.New("憑證仍被資產掛載，請先卸載後再刪除")
	// ErrCredentialHasPendingCandidate 仍有未決候選秘密時拒刪：
	// 候選是「已下達遠端、尚未驗證」的秘密，刪掉憑證即失去把它提交回來的去處
	ErrCredentialHasPendingCandidate = errors.New("憑證仍有未決的候選秘密，請先收斂後再刪除")
	// ErrCredentialRotationActive 輪替進行中的衝突操作（RULE_CREDENTIAL_ROTATION_ACTIVE）
	ErrCredentialRotationActive = errors.New("憑證的改密進行中，暫不接受此操作")
	// ErrCredentialSharedRequiresName 轉共用未提供名稱（RULE_CREDENTIAL_SHARED_REQUIRES_NAME）
	ErrCredentialSharedRequiresName = errors.New("轉為共用憑證必須提供名稱")
	// ErrCredentialToDedicatedMultiBinding 多掛載不可轉專用
	// （RULE_CREDENTIAL_TO_DEDICATED_MULTI_BINDING）
	ErrCredentialToDedicatedMultiBinding = errors.New("憑證掛載於多個資產，不可轉為專用")
	// ErrCredentialToDedicatedNoBinding 零掛載不可轉專用
	// （RULE_CREDENTIAL_TO_DEDICATED_NO_BINDING）。專用憑證的顯示名由它唯一的掛載
	// 算出，零掛載轉專用會產生一筆沒有顯示名、沒有人能用、也沒有掛載可以把它帶走的
	// 憑證；零掛載的共用憑證要的是刪除，不是換範圍
	ErrCredentialToDedicatedNoBinding = errors.New("憑證沒有任何掛載，不可轉為專用")
)

// CredentialInUseError 憑證仍有掛載時的拒刪結果，帶回掛載該憑證的資產名單。
//
// **包著 ErrCredentialInUse**（`errors.Is` 對只看哨兵的呼叫端仍成立），只多帶名單：
// 沒有名單，管理者面對的就是一句「還有人在用」而無從下手；名單本身是共用拓撲的
// 一部分，故只對具憑證管理權限者回傳（路由層授權點承擔可見性）。
type CredentialInUseError struct {
	Assets []string
	// OutOfScopeAssets 範圍化檢視者看不到的掛載台數；Scoped 為 false 時不適用（全域主體不帶此欄）
	OutOfScopeAssets int
	Scoped           bool
}

func (e *CredentialInUseError) Error() string { return ErrCredentialInUse.Error() }

func (e *CredentialInUseError) Unwrap() error { return ErrCredentialInUse }

// CreateCredentialRequest 建立共用憑證（憑證庫「新增」與資產表單的就地新建共用皆走此）。
type CreateCredentialRequest struct {
	Name           string `json:"name"`
	Username       string `json:"username"`
	SecretType     string `json:"secret_type"`
	AuthMethod     string `json:"auth_method"`
	ProtocolFamily string `json:"protocol_family"`
	Note           string `json:"note"`
	Password       string `json:"password"`
	PrivateKey     string `json:"private_key"`
	// Ownership 管理歸屬（nil＝未帶：不限範圍的主體預設全域，範圍化主體必須指定）
	Ownership *CredentialOwnershipInput `json:"ownership"`
}

// UpdateCredentialRequest 更新憑證（nil＝不動）。
//
// Username 對共用憑證一律拒絕；對專用憑證允許，並於其唯一掛載所屬的資產內重驗
// 不撞名，同時同步掛載列上過渡期的顯示副本。
type UpdateCredentialRequest struct {
	Name     *string `json:"name"`
	Note     *string `json:"note"`
	Username *string `json:"username"`
	// Ownership 改歸（僅共用憑證；規則見 credential_ownership_reassign.go）
	Ownership *CredentialOwnershipInput `json:"ownership"`
}

// ConvertCredentialScopeRequest 範圍轉換：轉共用時 Name 必填。
type ConvertCredentialScopeRequest struct {
	Scope string `json:"scope"`
	Name  string `json:"name"`
	// Ownership 轉共用時的管理歸屬（規則同建立）；轉專用帶此欄即不合法
	Ownership *CredentialOwnershipInput `json:"ownership"`
}

// CredentialFilter 列表過濾條件（空字串＝該條件不生效）。
type CredentialFilter struct {
	Scope    string
	Username string
	Search   string
	// SecretType 秘密型別（password｜ssh_key）；值域外回 ErrCredentialSecretTypeInvalid
	SecretType string
	// ProtocolFamily 協定族；值域外回 ErrCredentialProtocolFamilyInvalid。
	//
	// 呼叫端不直接給族別，而是給「資產協定＋Windows OpenSSH 開關」由接入層以
	// model.ProtocolFamilyForAsset 推導後填入此欄——族別是協定與改密通道共同決定的
	// 計算值，讓呼叫端自己算會在通道規則改變時開始說謊。
	ProtocolFamily string
	// Ownership 管理歸屬篩選（global｜asset｜node）；值域外回 ErrCredentialOwnershipInvalid
	Ownership string
	// OwnerNodeID 歸屬節點篩選；範圍化檢視者於範圍外的節點自然回空
	OwnerNodeID *uint
	// ExactName 非 nil＝只列名稱與其完全相同的憑證（呼叫端已依建立時的判重規則去頭尾空白）；
	// 與其他條件同一查詢、在可見範圍之內套用。專用憑證的名稱為 NULL，不會命中
	ExactName *string
}

// CredentialService 憑證的管理面服務。
//
// 與 AssetAccountService 共用同一個 codec 實例（由組裝根注入）：兩份 codec 會讓
// 憑證在管理員沒察覺時走不同的加密路徑，寫得進去卻讀不回來。
type CredentialService struct {
	assets  *AssetService
	crypto  crypto.ColumnCodec
	mgmt    credentialManagementGate
	auditTx port.TxSink
	// alerts 自訂秘密使用的系統告警落地面（SetSecret 等）；未注入時該類操作回
	// port.ErrSystemAlertSinkMissing 並整筆回滾，不退回直接通知
	alerts port.SystemAlertSink
	// ownership 共用憑證歸屬的交易內範圍判定（credential_ownership.go）；未注入時建立共用憑證 fail-close
	ownership CredentialOwnershipScopePort
	// scope 憑證庫範圍化讀取投影來源（credential_scope.go）；未注入＝不帶範圍化欄位
	scope CredentialScopeSource
	// bindPreTxHook、bindLockedHook 測試用接縫（見 SetBindHooksForTest）；正式組裝恆為 nil
	bindPreTxHook  func()
	bindLockedHook func(tx *gorm.DB) error
}

// SetBindHooksForTest 測試用：preTx 在掛載的交易外判定通過之後、開交易之前呼叫；locked 在交易取得
// 拓撲序列化鎖之後、資產與憑證列鎖及鎖後重判之前呼叫，回錯誤即回滾。用以模擬「判定後狀態被他人
// 改變」與「同交易內撤權」。正式組裝不呼叫
func (s *CredentialService) SetBindHooksForTest(preTx func(), locked func(tx *gorm.DB) error) {
	s.bindPreTxHook, s.bindLockedHook = preTx, locked
}

// NewCredentialService 建立憑證服務。codec SHALL 與 assets 用同一個實例。
func NewCredentialService(assets *AssetService, codec crypto.ColumnCodec, auditTx port.TxSink) *CredentialService {
	return &CredentialService{assets: assets, crypto: codec, auditTx: auditTx}
}

// WithManagementAuthorizer 注入憑證管理授權判定器（見 credential_management_authz.go）。
// 未注入時所有管理操作 fail closed，不是放行。
func (s *CredentialService) WithManagementAuthorizer(a CredentialManagementAuthorizer) *CredentialService {
	s.mgmt = credentialManagementGate{authorizer: a}
	return s
}

// WithSystemAlertSink 注入交易內系統告警落地面（組裝根）。
func (s *CredentialService) WithSystemAlertSink(sink port.SystemAlertSink) *CredentialService {
	s.alerts = sink
	return s
}

// ValidateCredentialName 憑證名稱驗證。
//
// 拒全部 C0/C1 控制字元與 DEL，理由同帳號名：名稱會進審計快照、稽核報告與 UI，
// ESC 序列可操縱讀 log 的終端。空字串於此視為合法（共用必填由呼叫端另行判定），
// 使「沒有名稱」與「名稱寫壞了」兩件事分開回應。
func ValidateCredentialName(name string) error {
	for _, r := range name {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return ErrCredentialNameInvalid
		}
	}
	if len([]rune(name)) > credentialNameMaxLen {
		return ErrCredentialNameTooLong
	}
	return nil
}

// Create 建立一筆共用憑證與其 v1 密文版本（零掛載）。
//
// **密文屬操作者宣告**：管理者在此輸入的秘密表達的是「遠端現況就是這樣」，故同一
// 交易把憑證的現行版本指向 v1。這不宣稱該秘密在任何主機上有效——憑證此刻零掛載，
// 有效與否由第一次掛載後的連線或改密揭露。
func (s *CredentialService) Create(ctx context.Context, req *CreateCredentialRequest) (*CredentialDTO, error) {
	decision, err := s.mgmt.require(ctx, nil, CredentialManagementRequest{
		Operation: CredOpCreate, Capabilities: []string{CredCapCreate},
	})
	if err != nil {
		return nil, err
	}
	if decision.ScopeNarrowingRequired && s.ownership == nil {
		// 只因節點範圍來源放行的建立必須經歸屬判定收斂；判定未注入時拒絕（交易內的歸屬判定同樣 fail closed）
		return nil, fmt.Errorf("%w: 範圍化建立缺歸屬判定", ErrCredentialAuthzUnavailable)
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, ErrCredentialNameRequired
	}
	if err := ValidateCredentialName(name); err != nil {
		return nil, err
	}
	if err := ValidateAccountUsername(req.Username); err != nil {
		return nil, err
	}
	if err := validateAccountNote(req.Note); err != nil {
		return nil, err
	}
	authMethod, err := normalizeAccountAuthMethod(req.AuthMethod)
	if err != nil {
		return nil, err
	}
	if !model.IsProtocolFamily(req.ProtocolFamily) {
		return nil, ErrCredentialProtocolFamilyInvalid
	}
	if err := ValidateCredentialOwnershipInput(req.Ownership); err != nil {
		return nil, err
	}
	if req.SecretType != "" && req.SecretType != model.ChangeSecretTypePassword &&
		req.SecretType != model.ChangeSecretTypeSSHKey {
		return nil, ErrCredentialSecretTypeInvalid
	}
	if req.Password == "" && req.PrivateKey == "" {
		return nil, ErrCredentialSecretRequired
	}
	// 人工輸入的私鑰在任何寫入之前先以連線用的同一個解析函式檢查（並取得其公鑰）
	privateKeyPublic, err := ValidatePrivateKey(req.PrivateKey)
	if err != nil {
		return nil, err
	}

	// 加密在交易外先做（純 CPU／可能觸及 KMS，不佔 DB 交易）
	var passwordEnc, privateKeyEnc string
	if req.Password != "" {
		enc, eerr := s.crypto.EncryptFor(ctx, keyvault.RefCredentialVersionPassword, req.Password)
		if eerr != nil {
			return nil, fmt.Errorf("加密密碼失敗: %w", eerr)
		}
		passwordEnc = enc
	}
	if req.PrivateKey != "" {
		enc, eerr := s.crypto.EncryptFor(ctx, keyvault.RefCredentialVersionPrivateKey, req.PrivateKey)
		if eerr != nil {
			return nil, fmt.Errorf("加密私鑰失敗: %w", eerr)
		}
		privateKeyEnc = enc
	}
	secretType := credentialSecretTypeFor(passwordEnc != "", privateKeyEnc != "")
	if req.SecretType != "" {
		secretType = req.SecretType
	}

	userID, operator := model.UserFromContext(ctx)
	cred := &model.Credential{
		Name:           &name,
		Scope:          model.CredentialScopeShared,
		Username:       req.Username,
		SecretType:     secretType,
		AuthMethod:     authMethod,
		ProtocolFamily: req.ProtocolFamily,
		Note:           req.Note,
	}
	txErr := database.DB.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		// 第一個動作取拓撲序列化鎖：歸屬節點不得在判定之後、寫入之前被刪
		if err := s.beginOwnershipTx(tx); err != nil {
			return err
		}
		owner, err := resolveSharedOwnershipTx(ctx, tx, s.ownership, userID, CredCapCreate, req.Ownership)
		if err != nil {
			return err
		}
		applyOwnership(cred, owner)
		if err := assertSharedNameFree(tx, name, 0); err != nil {
			return err
		}
		if err := tx.Create(cred).Error; err != nil {
			return credentialUniqueViolation(err, "建立憑證失敗")
		}
		version, verr := appendCredentialVersion(tx, cred.ID, secretType,
			passwordEnc, privateKeyEnc, model.CredentialVersionReasonManual,
			withVersionPublicKey(privateKeyPublic))
		if verr != nil {
			return verr
		}
		if err := setCredentialCurrentVersion(tx, cred.ID, version.ID); err != nil {
			return err
		}
		cred.CurrentVersionID = &version.ID
		if err := writeCredentialAudit(s.auditTx, tx, credentialAudit{
			CredentialID: cred.ID,
			Operation:    model.AccountOpCreate,
			Scope:        cred.Scope,
			Fields:       changedSecretFields(passwordEnc != "", privateKeyEnc != "", false),
			Ownership:    ownershipAudit(owner),
		}, userID, operator); err != nil {
			return err
		}
		return s.advanceOwnershipVersionTx(tx)
	})
	if txErr != nil {
		return nil, txErr
	}
	return s.writeResponseDTO(ctx, cred)
}

// Update 更新憑證的名稱、備註與（僅專用憑證的）登入帳號名。
//
// 秘密不在此更動：變更秘密一律產生新版本，走專屬的寫入路徑。
func (s *CredentialService) Update(ctx context.Context, id uint, req *UpdateCredentialRequest) (*CredentialDTO, error) {
	if req.Name != nil {
		if err := ValidateCredentialName(strings.TrimSpace(*req.Name)); err != nil {
			return nil, err
		}
	}
	if req.Note != nil {
		if err := validateAccountNote(*req.Note); err != nil {
			return nil, err
		}
	}
	if req.Username != nil {
		if err := ValidateAccountUsername(*req.Username); err != nil {
			return nil, err
		}
	}
	if err := ValidateCredentialOwnershipInput(req.Ownership); err != nil {
		return nil, err
	}
	// 能力判定先於任何查表：不具修改能力者對任何識別（含不存在）同為能力拒絕，
	// 不得以「無權」與「不存在」的差別探出範圍外憑證是否存在。帳號編輯能力依憑證範圍而定、
	// 改歸另有歸屬判定，兩者照舊在列鎖之後判
	if err := s.requireManagement(ctx, nil, CredOpUpdate, []string{CredCapUpdate},
		[]uint{id}, nil); err != nil {
		return nil, err
	}

	userID, operator := model.UserFromContext(ctx)
	var result *model.Credential
	err := database.DB.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		// 帶改歸時第一個動作取拓撲序列化鎖（其後 Begin），早於資產列與憑證列鎖
		if req.Ownership != nil {
			if err := s.beginOwnershipTx(tx); err != nil {
				return err
			}
		}
		// **全域鎖次序＝先資產列、後憑證列**（見 credential_binding.go 檔頭）。
		// 改名要同步掛載列上的帳號名副本，那是資產帳號集合的寫入，故受影響資產的
		// 列鎖必須在憑證列鎖之前取得；只有改名路徑會動到掛載，其餘欄位不必取
		if req.Username != nil {
			if err := lockAssetsOfCredential(tx, id); err != nil {
				return err
			}
		}
		cred, err := lockCredentialRow(tx, id)
		if err != nil {
			return err
		}
		// 中繼資料修改：影響集合是憑證及全部掛載；專用憑證改登入帳號名時，另驗唯一
		// 掛載的帳號編輯能力。此路徑不接受任何秘密欄位，不能夾帶 SetSecret
		caps := []string{CredCapUpdate}
		if req.Username != nil && cred.Scope == model.CredentialScopeDedicated {
			caps = append(caps, CredCapAccountEdit)
		}
		if err := s.requireBoundManagement(ctx, tx, CredOpUpdate, cred.ID, caps...); err != nil {
			return err
		}
		if err := assertNoActiveRotation(cred); err != nil {
			return err
		}
		ownershipChanged := false
		if req.Ownership != nil {
			changed, oerr := s.updateOwnershipTx(ctx, tx, userID, operator, cred, *req.Ownership)
			if oerr != nil {
				return oerr
			}
			ownershipChanged = changed
		}

		updates := map[string]interface{}{}
		fields := make([]string, 0, 3)

		if req.Name != nil {
			name := strings.TrimSpace(*req.Name)
			if cred.Scope == model.CredentialScopeShared {
				if name == "" {
					return ErrCredentialNameRequired
				}
				if cred.Name == nil || *cred.Name != name {
					if err := assertSharedNameFree(tx, name, cred.ID); err != nil {
						return err
					}
					updates["name"] = name
					fields = append(fields, "name")
				}
			}
			// 專用憑證的名稱是計算值：送來的名稱一律忽略，不落庫、不報錯——
			// 前端把整份表單回填送回時不該因為一個唯讀欄位而整筆失敗
		}
		if req.Note != nil && *req.Note != cred.Note {
			updates["note"] = *req.Note
			fields = append(fields, "note")
		}
		if req.Username != nil && *req.Username != cred.Username {
			if cred.Scope == model.CredentialScopeShared {
				return ErrCredentialUsernameImmutable
			}
			if err := s.renameDedicatedCredential(tx, cred, *req.Username); err != nil {
				return err
			}
			updates["username"] = *req.Username
			fields = append(fields, "username")
		}
		if len(updates) == 0 {
			result = cred
			if !ownershipChanged {
				return nil
			}
			var reloaded model.Credential
			if err := tx.Where("id = ?", cred.ID).First(&reloaded).Error; err != nil {
				return fmt.Errorf("重讀憑證失敗: %w", err)
			}
			result = &reloaded
			return s.advanceOwnershipVersionTx(tx)
		}
		res := tx.Model(&model.Credential{}).Where("id = ?", cred.ID).Updates(updates)
		if res.Error != nil {
			return credentialUniqueViolation(res.Error, "更新憑證失敗")
		}
		if res.RowsAffected == 0 {
			// 交易內重讀後仍零列＝該列於本交易可見範圍外被移除，寧可回錯不假成功
			return ErrCredentialNotFound
		}
		var reloaded model.Credential
		if err := tx.Where("id = ?", cred.ID).First(&reloaded).Error; err != nil {
			return fmt.Errorf("重讀憑證失敗: %w", err)
		}
		result = &reloaded
		if err := writeCredentialAudit(s.auditTx, tx, credentialAudit{
			CredentialID: cred.ID,
			Operation:    model.AccountOpUpdate,
			Scope:        cred.Scope,
			Fields:       fields,
		}, userID, operator); err != nil {
			return err
		}
		if !ownershipChanged {
			return nil
		}
		return s.advanceOwnershipVersionTx(tx)
	})
	if err != nil {
		return nil, err
	}
	return s.writeResponseDTO(ctx, result)
}

// renameDedicatedCredential 專用憑證改名：於其唯一掛載所屬的資產內重驗不撞名，
// 並同步掛載列上過渡期的帳號名副本。
//
// 撞名判定在**資產列鎖之內**——「同資產同帳號名只掛一次」是跨表條件，DB 層沒有
// 單一唯一鍵表達得了它，序列化的責任在服務層。
//
// 此處的資產列鎖是**再取一次**：呼叫端已在取憑證列鎖之前先鎖過同一批資產
// （lockAssetsOfCredential），全域鎖次序由那一步保證；同一交易內重取同一列是無操作。
func (s *CredentialService) renameDedicatedCredential(tx *gorm.DB, cred *model.Credential, username string) error {
	var bindings []model.AssetAccount
	if err := tx.Where("credential_id = ?", cred.ID).Find(&bindings).Error; err != nil {
		return fmt.Errorf("查詢憑證掛載失敗: %w", err)
	}
	for i := range bindings {
		b := &bindings[i]
		if err := lockAssetForAccountMutation(tx, b.AssetID); err != nil {
			return err
		}
		if err := assertUsernameFreeOnAsset(tx, b.AssetID, username, b.ID); err != nil {
			return err
		}
		if err := tx.Model(&model.AssetAccount{}).Where("id = ?", b.ID).
			Update("username", username).Error; err != nil {
			return accountUniqueViolation(err, "同步掛載帳號名失敗")
		}
	}
	return nil
}

// List 列出憑證（範圍、秘密型別、帳號名、顯示名搜尋）。
//
// 搜尋比對的是**畫面上看得到的那個名字**：共用憑證是落庫的名稱，專用憑證是
// 「資產名 / 帳號名」的計算值。後者的 name 欄是空的，只比對 name 會讓每一筆專用
// 憑證都搜不到，而搜不到不會有任何錯誤——使用者只會以為那筆憑證不存在。
func (s *CredentialService) List(ctx context.Context, filter CredentialFilter) ([]*CredentialDTO, error) {
	decision, err := s.mgmt.require(ctx, nil, CredentialManagementRequest{
		Operation: CredOpView, Capabilities: []string{CredCapView},
	})
	if err != nil {
		return nil, err
	}
	view, err := s.scopeView(ctx)
	if err != nil {
		return nil, err
	}
	if decision.ScopeNarrowingRequired && view == nil {
		// 只因節點範圍來源放行的列表必須套檢視集合；投影來源未注入或主體不構成範圍化檢視者時拒絕，不回全量
		return nil, fmt.Errorf("%w: 範圍化列表缺投影", ErrCredentialAuthzUnavailable)
	}
	q := database.DB.Model(&model.Credential{})
	// 範圍條件與其他篩選一起在查詢內先套用；rotation_state 篩選與切頁在呼叫端其後
	if view != nil {
		if q, err = view.ApplyVisible(q); err != nil {
			return nil, err
		}
	}
	if filter.Ownership != "" {
		switch filter.Ownership {
		case model.CredentialOwnerGlobal, model.CredentialOwnerAsset, model.CredentialOwnerNode:
		default:
			return nil, ErrCredentialOwnershipInvalid
		}
		q = q.Where("credentials.owner_kind = ?", filter.Ownership)
	}
	if filter.OwnerNodeID != nil {
		q = q.Where("credentials.owner_kind = ? AND credentials.owner_node_id = ?",
			model.CredentialOwnerNode, *filter.OwnerNodeID)
	}
	if filter.Scope != "" {
		if !model.IsCredentialScope(filter.Scope) {
			return nil, ErrCredentialScopeInvalid
		}
		q = q.Where("scope = ?", filter.Scope)
	}
	if filter.SecretType != "" {
		if filter.SecretType != model.ChangeSecretTypePassword &&
			filter.SecretType != model.ChangeSecretTypeSSHKey {
			return nil, ErrCredentialSecretTypeInvalid
		}
		q = q.Where("secret_type = ?", filter.SecretType)
	}
	if filter.ProtocolFamily != "" {
		if !model.IsProtocolFamily(filter.ProtocolFamily) {
			return nil, ErrCredentialProtocolFamilyInvalid
		}
		q = q.Where("protocol_family = ?", filter.ProtocolFamily)
	}
	if filter.Username != "" {
		q = q.Where("username = ?", filter.Username)
	}
	if filter.ExactName != nil {
		q = q.Where("credentials.name = ?", *filter.ExactName)
	}
	if filter.Search != "" {
		pattern := "%" + strings.ToLower(filter.Search) + "%"
		// 編號比對：輸入為純數字或「#數字」時同時比對憑證 id（批次匯入填的就是這個編號）。
		// 非數字輸入以 0 帶入，id 恆不為 0，該條件不會命中
		idTerm := credentialSearchID(filter.Search)
		q = q.Where(`LOWER(credentials.name) LIKE ? OR LOWER(credentials.username) LIKE ?
			OR credentials.id = ?
			OR (credentials.scope = ? AND credentials.id IN (
				SELECT aa.credential_id FROM asset_accounts aa
				JOIN assets a ON a.id = aa.asset_id AND a.deleted_at IS NULL
				WHERE aa.deleted_at IS NULL AND LOWER(a.name) LIKE ?))`,
			pattern, pattern, idTerm, model.CredentialScopeDedicated, pattern)
	}
	var creds []model.Credential
	if err := q.Order("scope ASC, username ASC, id ASC").Find(&creds).Error; err != nil {
		return nil, fmt.Errorf("查詢憑證失敗: %w", err)
	}
	out := make([]*CredentialDTO, 0, len(creds))
	ids := make([]uint, 0, len(creds))
	for i := range creds {
		dto, err := credentialDTOFrom(database.DB, &creds[i])
		if err != nil {
			return nil, err
		}
		// 列表只含呼叫者看得到的憑證（全域檢視或已套檢視集合），指紋直接帶
		dto.discloseFingerprint()
		out = append(out, dto)
		ids = append(ids, creds[i].ID)
	}
	// 用途整批一次查（不隨筆數增加查詢次數）
	purposes, err := credentialPurposes(database.DB, ids)
	if err != nil {
		return nil, err
	}
	for i, dto := range out {
		dto.Purpose = purposes[creds[i].ID]
	}
	if view != nil {
		if err := s.decorateScoped(database.DB, view, creds, out); err != nil {
			return nil, err
		}
	}
	// 清單仍按原有檢視範圍列出。僅替可作專用帳號的候選項補佈署資訊。
	for i, dto := range out {
		if dto.Scope != model.CredentialScopeShared || dto.ProtocolFamily != model.ProtocolFamilySSH ||
			(dto.Purpose != model.AccountPurposeExecutor && (dto.Purpose != "" || dto.BindingCount != 0)) {
			continue
		}
		if bind, ok := dto.Actions["bind"]; ok && !bind.Allowed {
			continue
		}
		d := executorDeployment(&creds[i], dto.availablePublicKey)
		dto.ExecutorDeployment = &d
	}
	return out, nil
}

// Get 憑證詳情：基本資料＋掛載清單（每台帶其就位版本與特權標記）。
func (s *CredentialService) Get(ctx context.Context, id uint) (*CredentialDetailDTO, error) {
	if err := s.requireManagement(ctx, nil, CredOpView, []string{CredCapView}, []uint{id}, nil); err != nil {
		return nil, err
	}
	cred, err := loadCredential(database.DB, id)
	if err != nil {
		return nil, err
	}
	base, err := s.credentialDTO(database.DB, cred)
	if err != nil {
		return nil, err
	}
	// 詳情已通過檢視判定（本方法開頭），指紋直接帶
	base.discloseFingerprint()
	bindings, err := credentialBindingDTOs(database.DB, cred)
	if err != nil {
		return nil, err
	}
	unsettled, err := unsettledRotationID(database.DB, cred)
	if err != nil {
		return nil, err
	}
	view, err := s.scopeView(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.requireFullWhenUnscoped(ctx, view); err != nil {
		return nil, err
	}
	if view != nil {
		// 掛載清單只列範圍內資產；範圍外只給台數與旗標
		if err := s.decorateScoped(database.DB, view, []model.Credential{*cred}, []*CredentialDTO{base}); err != nil {
			return nil, err
		}
		if bindings, _, err = filterBindingsInView(database.DB, view, bindings); err != nil {
			return nil, err
		}
	}
	if err := projectBindingNodes(database.DB, view, bindings); err != nil {
		return nil, err
	}
	return &CredentialDetailDTO{CredentialDTO: *base, Bindings: bindings, UnsettledRotationID: unsettled}, nil
}

// writeResponseDTO 寫入回應的憑證投影：公鑰指紋另經檢視判定才帶（見 discloseFingerprintIfViewable）。
func (s *CredentialService) writeResponseDTO(ctx context.Context, cred *model.Credential) (*CredentialDTO, error) {
	dto, err := s.credentialDTO(database.DB, cred)
	if err != nil {
		return nil, err
	}
	s.discloseFingerprintIfViewable(ctx, dto)
	return dto, nil
}

// ConvertScope 顯式的範圍轉換。
//
// 兩個方向都**不動任何密文版本、就位版本與遠端主機**：範圍講的是「這組秘密被幾台
// 機器共用」，改變的是管理語義而不是秘密本身。轉換後各掛載仍以轉換前的就位版本連線。
func (s *CredentialService) ConvertScope(ctx context.Context, id uint, req *ConvertCredentialScopeRequest) (*CredentialDTO, error) {
	if !model.IsCredentialScope(req.Scope) {
		return nil, ErrCredentialScopeInvalid
	}
	name := strings.TrimSpace(req.Name)
	if req.Scope == model.CredentialScopeShared {
		if name == "" {
			return nil, ErrCredentialSharedRequiresName
		}
		if err := ValidateCredentialName(name); err != nil {
			return nil, err
		}
	}
	// 專用憑證的歸屬恆為隨資產，請求不得指定
	if err := ValidateCredentialOwnershipInput(req.Ownership); err != nil ||
		(req.Ownership != nil && req.Scope != model.CredentialScopeShared) {
		return nil, ErrCredentialOwnershipInvalid
	}
	// 能力判定先於任何查表（同修改）：交易內以掛載與轉換目標再判一次照舊
	if err := s.requireManagement(ctx, nil, CredOpConvertScope, []string{CredCapConvertScope},
		[]uint{id}, nil); err != nil {
		return nil, err
	}

	userID, operator := model.UserFromContext(ctx)
	var result *model.Credential
	err := database.DB.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		// 拓撲序列化鎖在憑證列鎖之前（歸屬寫入與節點刪除同一序列化點）
		if err := s.beginOwnershipTx(tx); err != nil {
			return err
		}
		cred, err := lockCredentialRow(tx, id)
		if err != nil {
			return err
		}
		// 範圍轉換改的是整組的管理語義，後果落在全部掛載上：驗轉換能力與全部影響集合
		// 範圍化主體：憑證在範圍內，且轉專用時唯一掛載的資產也須在範圍內（不把管理權轉到範圍外資產）
		var convertTargets []uint
		if req.Scope == model.CredentialScopeDedicated && cred.Scope == model.CredentialScopeShared {
			bound, berr := credentialBoundAssetIDs(tx, cred.ID)
			if berr != nil {
				return berr
			}
			if len(bound) == 1 {
				convertTargets = bound
			}
		}
		if err := s.requireOwnedManagement(ctx, tx, CredOpConvertScope, cred.ID, convertTargets, CredCapConvertScope); err != nil {
			return err
		}
		// 輪替狀態在關卡之後才看：範圍外與不存在同形，不經進行中的拒絕外露憑證存在與其輪替狀態
		if err := assertNoActiveRotation(cred); err != nil {
			return err
		}
		if cred.Scope == req.Scope {
			result = cred
			return nil
		}

		updates := map[string]interface{}{"scope": req.Scope}
		owner := dedicatedOwnership()
		switch req.Scope {
		case model.CredentialScopeShared:
			o, oerr := resolveSharedOwnershipTx(ctx, tx, s.ownership, userID, CredCapConvertScope, req.Ownership)
			if oerr != nil {
				return oerr
			}
			owner = o
			if err := assertSharedNameFree(tx, name, cred.ID); err != nil {
				return err
			}
			updates["name"] = name
		default:
			// 專用憑證**恰有一個**掛載：多掛載與零掛載都不成立。判定寫成
			// 「不是多掛載就放行」會讓零掛載那一格靜默通過，而它產出的是一筆
			// 沒有顯示名也沒有人能用的憑證——那一格在畫面上看不出任何差別
			count, cerr := credentialBindingCount(tx, cred.ID)
			if cerr != nil {
				return cerr
			}
			if count > 1 {
				return ErrCredentialToDedicatedMultiBinding
			}
			if count == 0 {
				return ErrCredentialToDedicatedNoBinding
			}
			// 專用憑證的名稱是計算值，同交易清空——留著舊名會讓顯示名有兩個來源
			updates["name"] = nil
		}
		for k, v := range ownershipColumns(owner) {
			updates[k] = v
		}
		res := tx.Model(&model.Credential{}).Where("id = ?", cred.ID).Updates(updates)
		if res.Error != nil {
			return credentialUniqueViolation(res.Error, "轉換憑證範圍失敗")
		}
		if res.RowsAffected == 0 {
			return ErrCredentialNotFound
		}
		var reloaded model.Credential
		if err := tx.Where("id = ?", cred.ID).First(&reloaded).Error; err != nil {
			return fmt.Errorf("重讀憑證失敗: %w", err)
		}
		result = &reloaded
		if err := writeCredentialAudit(s.auditTx, tx, credentialAudit{
			CredentialID: cred.ID,
			Operation:    credentialOpScope,
			Scope:        req.Scope,
			Fields:       []string{"scope"},
			Ownership:    ownershipAudit(owner),
		}, userID, operator); err != nil {
			return err
		}
		return s.advanceOwnershipVersionTx(tx)
	})
	if err != nil {
		return nil, err
	}
	return s.writeResponseDTO(ctx, result)
}

// SetCredentialSecretRequest 對既有憑證直接寫入新密文（補登遠端現況用）。
type SetCredentialSecretRequest struct {
	Password   string `json:"password"`
	PrivateKey string `json:"private_key"`
	// ImpactConfirmationID 範圍外影響確認（見 credential_impact.go）；範圍外集合為空時不看此欄
	ImpactConfirmationID string `json:"impact_confirmation_id"`
}

// SetSecret 直接寫入新密文：建立一筆新版本並立即生效，**不觸碰遠端**。
//
// 這是操作者宣告的密文——他說的是「這組秘密現在長這樣」，那句話的射程是整組，
// 故同一交易把憑證的現行版本與**全部掛載**的就位版本一併指向新版本。只改其中
// 一台會讓其餘各台停在舊版，而畫面上看不出任何差別。
//
// 未被本次更動的那一欄自現行版本原樣帶過來（密文原樣搬、不解密）：只補登密碼
// 不得順手清掉私鑰——使用者的操作裡沒有任何一步表達過這個意思。
func (s *CredentialService) SetSecret(ctx context.Context, id uint, req *SetCredentialSecretRequest) (*CredentialDTO, error) {
	if req == nil || (req.Password == "" && req.PrivateKey == "") {
		return nil, ErrCredentialSecretRequired
	}
	// 只驗本次帶來的私鑰；私鑰為空＝自現行版本原樣帶過（公鑰跟著同一版搬），不重驗庫內既有的
	privateKeyPublic, err := ValidatePrivateKey(req.PrivateKey)
	if err != nil {
		return nil, err
	}
	// 能力判定先於任何查表（同修改）：交易內以全部影響集合再判一次照舊
	if err := s.requireManagement(ctx, nil, CredOpSetSecret, []string{CredCapSetSecret},
		[]uint{id}, nil); err != nil {
		return nil, err
	}
	var passwordEnc, privateKeyEnc string
	if req.Password != "" {
		enc, err := s.crypto.EncryptFor(ctx, keyvault.RefCredentialVersionPassword, req.Password)
		if err != nil {
			return nil, fmt.Errorf("加密密碼失敗: %w", err)
		}
		passwordEnc = enc
	}
	if req.PrivateKey != "" {
		enc, err := s.crypto.EncryptFor(ctx, keyvault.RefCredentialVersionPrivateKey, req.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("加密私鑰失敗: %w", err)
		}
		privateKeyEnc = enc
	}

	userID, operator := model.UserFromContext(ctx)
	correlationID, cerr := newAssetCorrelationID()
	if cerr != nil {
		return nil, cerr
	}
	var result *model.Credential
	err = database.DB.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		// 第一個動作取拓撲序列化鎖，其後才取憑證列鎖：與改歸、節點刪除承接同一序列化點，
		// 範圍外影響集合的重算不會與歸屬或拓撲變更交錯
		if err := s.assets.lockTopologyTx(tx); err != nil {
			return err
		}
		cred, err := lockCredentialRow(tx, id)
		if err != nil {
			return err
		}
		// 操作者宣告的密文射程是整組：新版本會同時就位到每一台，故驗宣告能力與全部影響集合
		if err := s.requireBoundManagement(ctx, tx, CredOpSetSecret, cred.ID, CredCapSetSecret); err != nil {
			return err
		}
		// 輪替狀態在關卡之後才看：範圍外與不存在同形
		if err := assertNoActiveRotation(cred); err != nil {
			return err
		}
		// 範圍外掛載須先確認：在寫入任何版本之前重算並消耗，失敗整筆回滾
		impact, err := impactGuard{scope: s.scope}.enforce(ctx, tx, cred.ID,
			model.CredentialImpactOpSetSecret, req.ImpactConfirmationID)
		if err != nil {
			return err
		}
		next := versionSecret{PasswordEnc: passwordEnc, PrivateKeyEnc: privateKeyEnc}
		if privateKeyEnc != "" {
			next.PublicKey = privateKeyPublic
		}
		if cred.CurrentVersionID != nil {
			var cerr error
			next, cerr = carryOverVersionSecret(tx, cred.ID, *cred.CurrentVersionID, next)
			if cerr != nil {
				return cerr
			}
		}
		secretType := credentialSecretTypeFor(next.PasswordEnc != "", next.PrivateKeyEnc != "")
		version, verr := appendCredentialVersion(tx, cred.ID, secretType,
			next.PasswordEnc, next.PrivateKeyEnc, model.CredentialVersionReasonManual,
			withVersionPublicKey(next.PublicKey))
		if verr != nil {
			return verr
		}
		if err := setCredentialCurrentVersion(tx, cred.ID, version.ID); err != nil {
			return err
		}
		if cred.SecretType != secretType {
			if err := tx.Model(&model.Credential{}).Where("id = ?", cred.ID).
				Update("secret_type", secretType).Error; err != nil {
				return fmt.Errorf("更新憑證秘密型別失敗: %w", err)
			}
		}
		if err := setAllBindingsEffectiveVersion(tx, cred.ID, version.ID); err != nil {
			return err
		}
		// 上一輪尚未收斂時，這句宣告是**取代**而不是與它並存：同一交易清掉待生效
		// 版本並收束該輪未就位的成員，否則一次補跑就會把遠端改回上一輪的秘密
		if err := supersedePendingRotation(tx, cred); err != nil {
			return err
		}
		var reloaded model.Credential
		if err := tx.Where("id = ?", cred.ID).First(&reloaded).Error; err != nil {
			return fmt.Errorf("重讀憑證失敗: %w", err)
		}
		result = &reloaded
		if err := writeCredentialAudit(s.auditTx, tx, credentialAudit{
			CredentialID:  cred.ID,
			Operation:     model.AccountOpSetSecret,
			Scope:         cred.Scope,
			Fields:        changedSecretFields(req.Password != "", req.PrivateKey != "", false),
			CorrelationID: correlationID,
			SecretSource:  secretSourceCustom,
			Extra:         impact.auditDetails(),
		}, userID, operator); err != nil {
			return err
		}
		// 同交易系統告警：本地變更、服務審計與告警列全有或全無；遠端零 I/O
		return raiseCustomSecretUsed(s.alerts, tx, customSecretEvent{
			Entry: customSecretEntryFor(CredOpSetSecret), CredentialID: cred.ID,
			CorrelationID: correlationID, UserID: userID, Username: operator,
		})
	})
	if err != nil {
		return nil, err
	}
	return s.writeResponseDTO(ctx, result)
}

// Delete 軟刪憑證（引用檢查）。
//
// 仍有掛載時拒刪並回掛載資產名單：靜默連帶刪除掛載等於讓一句「刪除憑證」把幾台
// 機器變成沒有身分可連的死資產，而操作者在按下去的當下看不到那個後果。
// 零掛載且無未決候選者可刪，軟刪即釋放名稱（共用名稱的唯一索引只涵蓋未軟刪者）。
func (s *CredentialService) Delete(ctx context.Context, id uint) error {
	// 能力判定先於任何查表（同修改）：交易內以全部影響集合再判一次照舊
	if err := s.requireManagement(ctx, nil, CredOpDelete, []string{CredCapDelete},
		[]uint{id}, nil); err != nil {
		return err
	}
	userID, operator := model.UserFromContext(ctx)
	view, err := s.scopeView(ctx)
	if err != nil {
		return err
	}
	if err := s.requireFullWhenUnscoped(ctx, view); err != nil {
		return err
	}
	// 仍有掛載時交易內只記下名單，範圍內外的區分在交易結束後做：檢視範圍的查詢走讀取連線，
	// 不在持有憑證列鎖的交易內另開連線
	var inUse *CredentialInUseError
	var bound []boundAsset
	err = database.DB.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		cred, err := lockCredentialRow(tx, id)
		if err != nil {
			return err
		}
		// 逐台驗權先於引用檢查：名單本身是共用拓撲的一部分，先回名單再談權限
		// 等於讓無權者以一次必然失敗的刪除，問出這組秘密還用在哪幾台
		if err := s.requireBoundManagement(ctx, tx, CredOpDelete, cred.ID, CredCapDelete); err != nil {
			return err
		}
		// 輪替狀態同理在關卡之後才看：範圍外與不存在同形
		if err := assertNoActiveRotation(cred); err != nil {
			return err
		}
		if bound, err = credentialBoundAssets(tx, cred.ID); err != nil {
			return err
		}
		if len(bound) > 0 {
			inUse = &CredentialInUseError{}
			return inUse
		}
		pending, err := credentialPendingCandidates(tx, cred.ID)
		if err != nil {
			return err
		}
		if pending > 0 {
			return ErrCredentialHasPendingCandidate
		}
		res := tx.Delete(&model.Credential{}, cred.ID)
		if res.Error != nil {
			return fmt.Errorf("刪除憑證失敗: %w", res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrCredentialNotFound
		}
		// 範圍外影響確認列隨憑證軟刪同交易清除（確認只對存在的憑證有意義）
		if err := tx.Where("credential_id = ?", cred.ID).
			Delete(&model.CredentialImpactConfirmation{}).Error; err != nil {
			return fmt.Errorf("清除影響確認失敗: %w", err)
		}
		return writeCredentialAudit(s.auditTx, tx, credentialAudit{
			CredentialID: cred.ID,
			Operation:    model.AccountOpDelete,
			Scope:        cred.Scope,
		}, userID, operator)
	})
	if inUse == nil || err != error(inUse) {
		return err
	}
	return fillCredentialInUse(inUse, view, bound)
}

// fillCredentialInUse 刪除被掛載擋下時的名單：範圍化檢視者只含範圍內資產名，範圍外只給台數。
func fillCredentialInUse(inUse *CredentialInUseError, view CredentialScopeView, bound []boundAsset) error {
	if view == nil {
		for _, b := range bound {
			inUse.Assets = append(inUse.Assets, b.name)
		}
		return inUse
	}
	ids := make([]uint, 0, len(bound))
	for _, b := range bound {
		ids = append(ids, b.id)
	}
	inView, err := view.AssetsInView(ids)
	if err != nil {
		return err
	}
	inUse.Scoped = true
	for _, b := range bound {
		if inView[b.id] {
			inUse.Assets = append(inUse.Assets, b.name)
		} else {
			inUse.OutOfScopeAssets++
		}
	}
	return inUse
}

// --- 共同判定 ---

// assertSharedNameFree 共用名稱唯一性的服務層判定（exceptID 為自身，改名時排除）。
//
// **不只靠 DB 的 partial unique index**：那條索引只存在於正式庫的 DDL，服務層要在
// 唯一違反之前就給出可辨識的錯誤；索引則是並行下的最後一道網（credentialUniqueViolation
// 把它翻回同一個哨兵）。
func assertSharedNameFree(tx *gorm.DB, name string, exceptID uint) error {
	if name == "" {
		return ErrCredentialNameRequired
	}
	q := tx.Model(&model.Credential{}).
		Where("scope = ? AND name = ?", model.CredentialScopeShared, name)
	if exceptID != 0 {
		q = q.Where("id <> ?", exceptID)
	}
	var dup int64
	if err := q.Count(&dup).Error; err != nil {
		return fmt.Errorf("檢查憑證名稱失敗: %w", err)
	}
	if dup > 0 {
		return ErrCredentialNameExists
	}
	return nil
}

// credentialSearchID 搜尋字串為純數字或「#數字」時回傳該編號，否則回 0
func credentialSearchID(search string) uint64 {
	term := strings.TrimPrefix(strings.TrimSpace(search), "#")
	if term == "" {
		return 0
	}
	id, err := strconv.ParseUint(term, 10, 32)
	if err != nil {
		return 0
	}
	return id
}

// assertNoActiveRotation 輪替進行中一律拒絕操作者宣告與管理類寫入路徑。
func assertNoActiveRotation(cred *model.Credential) error {
	if cred != nil && cred.ActiveRotationID != nil && *cred.ActiveRotationID != 0 {
		return ErrCredentialRotationActive
	}
	return nil
}

// credentialBindingCount 掛載此憑證的（未軟刪）掛載列數。
func credentialBindingCount(db *gorm.DB, credentialID uint) (int64, error) {
	var count int64
	if err := db.Model(&model.AssetAccount{}).
		Where("credential_id = ?", credentialID).Count(&count).Error; err != nil {
		return 0, fmt.Errorf("查詢憑證掛載數失敗: %w", err)
	}
	return count, nil
}

// credentialBoundAssetNames 掛載此憑證的資產名單（拒刪時回給操作者處置）。
func credentialBoundAssetNames(db *gorm.DB, credentialID uint) ([]string, error) {
	var bindings []model.AssetAccount
	if err := db.Where("credential_id = ?", credentialID).
		Order("asset_id ASC").Find(&bindings).Error; err != nil {
		return nil, fmt.Errorf("查詢憑證掛載失敗: %w", err)
	}
	names := make([]string, 0, len(bindings))
	for i := range bindings {
		var asset model.Asset
		if err := db.Where("id = ?", bindings[i].AssetID).First(&asset).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				continue
			}
			return nil, fmt.Errorf("查詢資產失敗: %w", err)
		}
		names = append(names, asset.Name)
	}
	return names, nil
}

type boundAsset struct {
	id   uint
	name string
}

// credentialBoundAssets 掛載此憑證的資產（識別與名稱；與 credentialBoundAssetNames 同口徑，已刪除資產不計）。
func credentialBoundAssets(db *gorm.DB, credentialID uint) ([]boundAsset, error) {
	var bindings []model.AssetAccount
	if err := db.Where("credential_id = ?", credentialID).
		Order("asset_id ASC").Find(&bindings).Error; err != nil {
		return nil, fmt.Errorf("查詢憑證掛載失敗: %w", err)
	}
	out := make([]boundAsset, 0, len(bindings))
	for i := range bindings {
		var a model.Asset
		if err := db.Where("id = ?", bindings[i].AssetID).First(&a).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				continue
			}
			return nil, fmt.Errorf("查詢資產失敗: %w", err)
		}
		out = append(out, boundAsset{id: a.ID, name: a.Name})
	}
	return out, nil
}

// credentialPendingCandidates 指向此憑證的未決候選秘密數。
//
// 候選表在部分測試裝配中不存在（該裝配不涉及改密）：表不存在時視為零，
// 而不是讓一個與改密無關的刪除操作因為缺表而失敗。
func credentialPendingCandidates(db *gorm.DB, credentialID uint) (int64, error) {
	if db.Migrator() != nil && !db.Migrator().HasTable(&model.ChangeSecretCandidate{}) {
		return 0, nil
	}
	var count int64
	if err := db.Model(&model.ChangeSecretCandidate{}).
		Where("credential_id = ?", credentialID).Count(&count).Error; err != nil {
		return 0, fmt.Errorf("查詢未決候選失敗: %w", err)
	}
	return count, nil
}

// credentialUniqueViolation 憑證表的唯一索引衝突分流。
func credentialUniqueViolation(err error, wrapMsg string) error {
	if !dberr.IsUniqueViolation(err) {
		return fmt.Errorf("%s: %w", wrapMsg, err)
	}
	if strings.Contains(err.Error(), "idx_credentials_shared_name") {
		return ErrCredentialNameExists
	}
	return fmt.Errorf("%s: %w", wrapMsg, err)
}
