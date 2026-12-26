package asset

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
)

// 工作的逐台判定：這一台會不會執行、不執行的原因、用哪個登入帳號、來源限定寫什麼。預檢與送出共用同一份
// 判定，差別只在送出是在交易內、以當下的狀態重做一次。只讀資料庫，不連線。

// hostPlanItem 一台的判定結果。
type hostPlanItem struct {
	asset model.Asset
	// skip 略過原因碼；空字串表示會執行
	skip string
	// login 登入帳號；沒有時為 nil。origin 記它取自預設或操作者指定
	login  *model.AssetAccount
	origin string
	exec   *model.AssetAccount
	prov   *model.ExecutorHostProvision

	firstContact bool
	// connects 會執行，而且會連到主機。移除工作裡主機上已移除、只剩清除平台設定的不連主機
	connects bool
	// sourceState 目前的來源限定（只在重新佈署選「維持」時判定）；sourceApplied 這次怎麼處理
	sourceState, sourceApplied string
	sourceCount                int
	sourceOutdated             bool
	// restriction 這次要寫進公鑰行的來源清單
	restriction string
	// steps 重試時沿用的已完成步驟；rewrite 表示主機那一步仍要重寫，見 hostRetryItem.resume
	steps   []model.ExecutorHostStepResult
	rewrite bool
	// target 移除時主機上要移除這一台的專用帳號；主機上已移除、只剩清除平台設定的不是。這次會被略過的也照實標示
	target bool
	// mounts 執行時會新掛一個專用帳號
	mounts bool
	// resumes 接續已登錄、主機還沒確認完成的專用帳號：用的是已登錄的那一筆憑證，不產生也不新掛
	resumes bool
	// execShared 已登錄的專用帳號用的是共用憑證
	execShared bool
}

func (i *hostPlanItem) runs() bool { return i.skip == "" }

// firstConnection 這次執行會是第一次連到這台主機。預檢的台數、工作列與項目上的標記都用這一個判斷。
func (i *hostPlanItem) firstConnection() bool { return i.connects && i.firstContact }

func (p *hostJobPlan) firstConnections() (n int) {
	for i := range p.items {
		if p.items[i].firstConnection() {
			n++
		}
	}
	return n
}

// 預檢回報的來源限定狀態。
const (
	hostSourceRestricted   = "restricted"
	hostSourceUnrestricted = "unrestricted"
	hostSourceUnknown      = "unknown"
)

// hostJobPlan 整批的判定結果。items 只含範圍內的資產，依請求的順序。
type hostJobPlan struct {
	items       []hostPlanItem
	unavailable int
	// policySources 安全政策現在的來源位址清單
	policySources []string
	// sharedTotal 這批完成後共用鑰匙作為專用帳號的總台數；沒有用到共用鑰匙時為 nil
	sharedTotal *int
}

func (p *hostJobPlan) newMounts() (n int) {
	for i := range p.items {
		if p.items[i].runs() && p.items[i].mounts {
			n++
		}
	}
	return n
}

// removesHost 移除時主機上會真的執行移除。
func (i *hostPlanItem) removesHost() bool { return i.runs() && i.target }

// removal 主機上會執行移除的對象。
func (p *hostJobPlan) removal() ExecutorHostRemoveSummary {
	var n hostRemoval
	for idx := range p.items {
		if i := &p.items[idx]; i.removesHost() {
			n.add(i.asset.ID, i.exec, i.prov)
		}
	}
	return n.summary()
}

// retryRemovals 重試時選到的各組要在主機上移除的對象，一組一個，沒有對象的組也有；含這次會被略過的那幾台，與畫面上
// 分組的算法相同。只看這份判定，不看先前讀過的分組：確認的內容要等於接著寫進項目的內容。
func (p *hostJobPlan) retryRemovals(r *hostJobRetry) []ExecutorHostRemoveSummary {
	groups := map[ExecutorHostRetryKey]*hostRemoval{}
	for _, item := range r.items {
		groups[item.group] = &hostRemoval{}
	}
	for idx := range p.items {
		if i := &p.items[idx]; i.target {
			groups[r.items[i.asset.ID].group].add(i.asset.ID, i.exec, i.prov)
		}
	}
	out := make([]ExecutorHostRemoveSummary, 0, len(groups))
	for _, n := range groups {
		out = append(out, n.summary())
	}
	return out
}

// hostRemoval 一批要移除的對象：台數依來源分開，另記各台是哪一份佈署紀錄。
type hostRemoval struct {
	created, adopted int
	targets          []string
}

func (n *hostRemoval) add(assetID uint, exec *model.AssetAccount, prov *model.ExecutorHostProvision) {
	if prov.Origin == model.ExecutorHostOriginAdopted {
		n.adopted++
	} else {
		n.created++
	}
	n.targets = append(n.targets, prov.Origin+" "+provisionRef(assetID, exec, prov))
}

// summary 確認值是整批對象的雜湊，與次序無關；一台都沒有時也有固定的值。
func (n *hostRemoval) summary() ExecutorHostRemoveSummary {
	slices.Sort(n.targets)
	return ExecutorHostRemoveSummary{Created: n.created, Adopted: n.adopted, Confirmation: hexDigest(strings.Join(n.targets, "\n"))}
}

// provisionRef 這一份佈署紀錄的摘要：移除後重新建立會有新的標記，所以不同；改密與金鑰輪替不影響它。
// 帳號名與標記都不含空白。標記只以雜湊的形式離開佈署紀錄。
func provisionRef(assetID uint, exec *model.AssetAccount, prov *model.ExecutorHostProvision) string {
	return hexDigest(fmt.Sprintf("%d %s %s", assetID, exec.Username, prov.Marker))
}

// executorRef 專用帳號的摘要：掛載與帳號名。同一筆掛載可以改帳號名，而主機動作認的是名字，所以兩者都記。
// 改密與金鑰輪替不影響它。
func executorRef(assetID uint, exec *model.AssetAccount) string {
	return hexDigest(fmt.Sprintf("%d %d %s", assetID, exec.ID, exec.Username))
}

func hexDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// resume 會執行的全部是接續、而且登錄的是同一種鑰匙時，回改以已登錄的憑證記錄的請求；否則回 nil。
// 夾雜新建立的，或各台登錄的鑰匙沒有辦法用一個工作的欄位表示的，都照請求的內容判定。
func (p *hostJobPlan) resume(spec *hostJobSpec) *hostJobSpec {
	var first *hostPlanItem
	for idx := range p.items {
		i := &p.items[idx]
		if !i.runs() {
			continue
		}
		if !i.resumes || first != nil && !first.sameRegistration(i) {
			return nil
		}
		if first == nil {
			first = i
		}
	}
	if first == nil {
		return nil
	}
	out := *spec
	out.keySource, out.sharedCredentialID, out.accountName = model.ExecutorHostKeySourceGenerate, 0, first.exec.Username
	if first.execShared {
		out.keySource, out.sharedCredentialID, out.accountName = model.ExecutorHostKeySourceShared, first.exec.CredentialID, ""
	}
	out.sharedName, out.ownership = "", nil
	return &out
}

func (i *hostPlanItem) sameRegistration(o *hostPlanItem) bool {
	if i.execShared != o.execShared {
		return false
	}
	if i.execShared {
		return i.exec.CredentialID == o.exec.CredentialID
	}
	return i.exec.Username == o.exec.Username
}

func splitSources(list string) []string {
	if list == "" {
		return nil
	}
	return strings.Split(list, ",")
}

// sameSources 兩份已正規化的清單是否相同，不看順序。
func sameSources(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// hostPlanFacts 判定要用的現況，一次批次讀齊。
type hostPlanFacts struct {
	assets   map[uint]model.Asset
	accounts map[uint][]model.AssetAccount
	creds    map[uint]*model.Credential
	versions map[uint]hostVersionFact
	rotating map[uint]bool
	provs    map[uint]model.ExecutorHostProvision
	active   map[uint]bool
	hostKeys map[uint]model.AssetHostKey
	known    map[string]bool
	// removed 主機上已移除、平台還沒清除的專用帳號；只在重試移除時載入
	removed map[uint]removedExecutor
}

// hostVersionFact 秘密版本的非機密欄位。
type hostVersionFact struct {
	ID        uint
	PublicKey string
	HasSecret bool
}

func hostKeyAddr(host string, port int) string { return fmt.Sprintf("%s|%d", host, port) }

func loadHostPlanFacts(db *gorm.DB, ids []uint, extraCredentials ...uint) (*hostPlanFacts, error) {
	f := &hostPlanFacts{assets: map[uint]model.Asset{}, accounts: map[uint][]model.AssetAccount{},
		versions: map[uint]hostVersionFact{}, rotating: map[uint]bool{}, provs: map[uint]model.ExecutorHostProvision{},
		active: map[uint]bool{}, hostKeys: map[uint]model.AssetHostKey{}, known: map[string]bool{}}
	// 未結束的項目最先讀：讀完之後才結束的仍算未結束，這一台就略過；讀到已結束的，它寫進佈署紀錄的內容下面一定讀得到。
	// 反過來讀，會拿完成之前的來源限定當成現在的
	var active []uint
	if err := db.Model(&model.ExecutorHostJobItem{}).Where("asset_id IN ? AND status IN ?", ids, hostItemUnfinished).
		Pluck("asset_id", &active).Error; err != nil {
		return nil, fmt.Errorf("查詢未結束的項目失敗: %w", err)
	}
	for _, id := range active {
		f.active[id] = true
	}
	var assets []model.Asset
	var accounts []model.AssetAccount
	if err := db.Where("id IN ?", ids).Find(&assets).Error; err != nil {
		return nil, fmt.Errorf("查詢資產失敗: %w", err)
	}
	if err := db.Where("asset_id IN ?", ids).Order("asset_id, id").Find(&accounts).Error; err != nil {
		return nil, fmt.Errorf("查詢資產帳號失敗: %w", err)
	}
	accountIDs, versionIDs := make([]uint, 0, len(accounts)), make([]uint, 0, len(accounts))
	credIDs := slices.Clone(extraCredentials)
	for _, a := range accounts {
		f.accounts[a.AssetID] = append(f.accounts[a.AssetID], a)
		accountIDs, credIDs = append(accountIDs, a.ID), append(credIDs, a.CredentialID)
		if a.EffectiveVersionID != nil {
			versionIDs = append(versionIDs, *a.EffectiveVersionID)
		}
	}
	var err error
	if f.creds, err = credentialsByID(db, credIDs); err != nil {
		return nil, err
	}
	for _, id := range extraCredentials {
		if c := f.creds[id]; c != nil && c.CurrentVersionID != nil {
			versionIDs = append(versionIDs, *c.CurrentVersionID)
		}
	}
	if err := f.loadVersions(db, versionIDs); err != nil {
		return nil, err
	}
	if len(accountIDs) > 0 {
		var pending []uint
		if err := db.Model(&model.ChangeSecretCandidate{}).Where("account_id IN ?", accountIDs).
			Distinct().Pluck("account_id", &pending).Error; err != nil {
			return nil, fmt.Errorf("查詢候選秘密失敗: %w", err)
		}
		for _, id := range pending {
			f.rotating[id] = true
		}
		var provs []model.ExecutorHostProvision
		if err := db.Where("asset_account_id IN ?", accountIDs).Find(&provs).Error; err != nil {
			return nil, fmt.Errorf("查詢佈署紀錄失敗: %w", err)
		}
		for _, p := range provs {
			f.provs[p.AssetAccountID] = p
		}
	}
	return f, f.loadHostKeys(db, ids, assets)
}

func (f *hostPlanFacts) loadVersions(db *gorm.DB, ids []uint) error {
	if len(ids) == 0 {
		return nil
	}
	var rows []hostVersionFact
	if err := db.Model(&model.CredentialSecretVersion{}).Where("id IN ?", ids).
		Select("id, public_key, (password_enc <> '' OR private_key_enc <> '') AS has_secret").Scan(&rows).Error; err != nil {
		return fmt.Errorf("查詢憑證版本失敗: %w", err)
	}
	for _, v := range rows {
		f.versions[v.ID] = v
	}
	return nil
}

func (f *hostPlanFacts) loadHostKeys(db *gorm.DB, ids []uint, assets []model.Asset) error {
	var own, addressed []model.AssetHostKey
	if err := db.Where("asset_id IN ?", ids).Find(&own).Error; err != nil {
		return fmt.Errorf("查詢主機指紋失敗: %w", err)
	}
	for _, k := range own {
		f.hostKeys[k.AssetID] = k
	}
	var hosts []string
	for i := range assets {
		f.assets[assets[i].ID] = assets[i]
		if h, _, ok := assets[i].HostKeyAddress(); ok {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return nil
	}
	if err := db.Select("host", "port").Where("host IN ? AND reset_pending = ? AND fingerprint <> ?", hosts, false, "").
		Find(&addressed).Error; err != nil {
		return fmt.Errorf("查詢同位址的主機指紋失敗: %w", err)
	}
	for _, k := range addressed {
		f.known[hostKeyAddr(k.Host, k.Port)] = true
	}
	return nil
}

// firstContact 這台還沒有主機指紋紀錄：與撥號時的比對同一套次序（自身列、同位址列）。
func (f *hostPlanFacts) firstContact(a *model.Asset) bool {
	if own, ok := f.hostKeys[a.ID]; ok {
		return own.ResetPending
	}
	host, port, ok := a.HostKeyAddress()
	return !ok || !f.known[hostKeyAddr(host, port)]
}

func (f *hostPlanFacts) account(assetID uint, match func(*model.AssetAccount) bool) *model.AssetAccount {
	for i := range f.accounts[assetID] {
		if a := &f.accounts[assetID][i]; match(a) {
			return a
		}
	}
	return nil
}

func (f *hostPlanFacts) version(id *uint) hostVersionFact {
	if id == nil {
		return hostVersionFact{}
	}
	return f.versions[*id]
}

// busy 這個掛載的憑證正在改密，或有還沒驗證的候選秘密。
func (f *hostPlanFacts) busy(a *model.AssetAccount) bool {
	c := f.creds[a.CredentialID]
	return f.rotating[a.ID] || c != nil && c.ActiveRotationID != nil && *c.ActiveRotationID != 0
}

// loginUsable 登入帳號有帳號名、憑證未刪除、有就位的秘密。
func (f *hostPlanFacts) loginUsable(a *model.AssetAccount) bool {
	c := f.creds[a.CredentialID]
	return a.Username != "" && c != nil && !c.DeletedAt.Valid && f.version(a.EffectiveVersionID).HasSecret
}

// nameTaken 平台上這台已有同名的帳號（憑證與掛載列兩處，與登錄時的檢查相同）。
func (f *hostPlanFacts) nameTaken(assetID uint, name string) bool {
	return f.account(assetID, func(a *model.AssetAccount) bool {
		c := f.creds[a.CredentialID]
		return a.Username == name || c != nil && !c.DeletedAt.Valid && c.Username == name
	}) != nil
}

func usablePublicKey(line string) bool {
	return len(strings.Fields(line)) >= 2 && PrivateKeyFingerprint(line) != ""
}

// planHostJob 對範圍內的資產逐台判定。allowed 為主體可管理的資產。
func planHostJob(db *gorm.DB, spec *hostJobSpec, allowed map[uint]bool, policySources string) (*hostJobPlan, error) {
	ids := make([]uint, 0, len(spec.assetIDs))
	for _, id := range spec.assetIDs {
		if allowed[id] {
			ids = append(ids, id)
		}
	}
	p := &hostJobPlan{unavailable: len(spec.assetIDs) - len(ids), policySources: splitSources(policySources)}
	if spec.appliesSourceList() && len(p.policySources) == 0 {
		return nil, ErrExecutorHostSourceListEmpty
	}
	var extra []uint
	if spec.sharedCredentialID != 0 && !spec.attachResumeOnly() {
		extra = append(extra, spec.sharedCredentialID)
	}
	f, err := loadHostPlanFacts(db, ids, extra...)
	if err != nil {
		return nil, err
	}
	if spec.retry != nil && spec.action == model.ExecutorHostActionRemove {
		if f.removed, err = removedOnHosts(db, ids, 0); err != nil {
			return nil, err
		}
	}
	var shared *model.Credential
	if spec.sharedCredentialID != 0 && !spec.attachResumeOnly() {
		shared = f.creds[spec.sharedCredentialID]
		if err := checkSharedExecutorCredential(db, shared, spec.action); err != nil {
			return nil, err
		}
	}
	for _, id := range ids {
		a, ok := f.assets[id]
		if !ok {
			p.unavailable++
			continue
		}
		item := hostPlanItem{asset: a}
		if err := item.judge(f, spec, shared, p.policySources, policySources); err != nil {
			return nil, err
		}
		p.items = append(p.items, item)
	}
	if spec.usesSharedKey() && !spec.attachResumeOnly() {
		total, err := sharedExecutorTotal(db, spec, p)
		if err != nil {
			return nil, err
		}
		p.sharedTotal = &total
	}
	return p, nil
}

// checkSharedExecutorCredential 所選共用憑證能不能當這批的專用帳號。掛載只需可用的 SSH 憑證，不要求可以在主機建立同名帳號。
func checkSharedExecutorCredential(db *gorm.DB, c *model.Credential, action string) error {
	if c == nil || c.DeletedAt.Valid {
		return ErrCredentialNotFound
	}
	if c.Scope != model.CredentialScopeShared || c.ProtocolFamily != model.ProtocolFamilySSH {
		return hostJobField("shared_credential_id")
	}
	if action == model.ExecutorHostActionAttach {
		if c.SecretType != model.ChangeSecretTypePassword && c.SecretType != model.ChangeSecretTypeSSHKey {
			return hostJobField("shared_credential_id")
		}
	} else if executorhost.ValidateAccountName(c.Username) != nil {
		return hostJobField("shared_credential_id")
	}
	return assertCredentialPurpose(db, c.ID, model.AccountPurposeExecutor)
}

// judge 判定這一台。成立多個略過原因時只取第一個，次序與畫面的說明一致：平台、已有未結束的項目、專用帳號的
// 狀態、名稱被佔用、來源限定、登入帳號、憑證正在改密。
func (i *hostPlanItem) judge(f *hostPlanFacts, spec *hostJobSpec, shared *model.Credential, policySources []string, policyList string) error {
	a := &i.asset
	i.firstContact = f.firstContact(a)
	i.exec = f.account(a.ID, func(v *model.AssetAccount) bool { return v.Purpose == model.AccountPurposeExecutor })
	if i.exec != nil {
		if p, ok := f.provs[i.exec.ID]; ok {
			i.prov = &p
		}
	}
	retry := spec.retryItem(a.ID)
	if i.exec != nil {
		i.steps, i.rewrite = retry.resume(spec.action, spec.sourceMode, a.ID,
			hostAssetState{exec: i.exec, prov: i.prov, removed: f.removed[a.ID].is(a.ID, i.exec, i.prov)})
	}
	i.target = spec.action == model.ExecutorHostActionRemove && i.steps == nil && i.prov != nil
	hostDone := i.steps != nil && !i.rewrite
	if err := i.pickLogin(f, spec, retry); err != nil {
		return err
	}
	supported := inventoryPlatformSupported(a)
	i.judgeSource(f, spec, supported, policySources, policyList, hostDone)
	switch {
	case !supported:
		i.skip = model.ExecutorHostSkipPlatformUnsupported
	case f.active[a.ID]:
		i.skip = model.ExecutorHostSkipItemActive
	default:
		i.skip = i.judgeExecutor(f, spec, shared, hostDone)
	}
	if i.skip == "" && !hostDone && i.sourceState == hostSourceUnknown && spec.unknownMode == model.ExecutorHostSourceSkip {
		i.skip = model.ExecutorHostSkipSourceUnknown
	}
	if i.skip == "" && !hostDone && spec.action != model.ExecutorHostActionVerify && spec.action != model.ExecutorHostActionAttach {
		switch {
		case i.login != nil && i.exec != nil && i.login.ID == i.exec.ID:
			i.skip = model.ExecutorHostSkipLoginIsExecutor
		case i.login == nil || !f.loginUsable(i.login):
			i.skip = model.ExecutorHostSkipNoLoginAccount
		case f.busy(i.login):
			i.skip = model.ExecutorHostSkipCredentialRotating
		}
	}
	if i.skip == "" && (i.exec != nil && f.busy(i.exec) || i.mounts && sharedCredentialBusy(shared)) {
		i.skip = model.ExecutorHostSkipCredentialRotating
	}
	i.connects = i.runs() && (spec.action != model.ExecutorHostActionRemove || i.target)
	if spec.action == model.ExecutorHostActionAttach {
		i.connects = i.runs() && spec.runInventory && !hostStepDone(i.steps, model.ExecutorHostStepInventory)
		i.firstContact = i.connects && i.firstContact
	}
	if i.skip != "" {
		i.sourceApplied, i.restriction, i.steps = "", "", nil
	}
	return nil
}

func sharedCredentialBusy(c *model.Credential) bool {
	return c != nil && (assertNoActiveRotation(c) != nil || c.PendingVersionID != nil && *c.PendingVersionID != 0)
}

// pickLogin 決定登入帳號。操作者指定的沿用指定的那一個；沒有指定就取當下的預設登入帳號，重試也一樣。
func (i *hostPlanItem) pickLogin(f *hostPlanFacts, spec *hostJobSpec, retry hostRetryItem) error {
	if spec.action == model.ExecutorHostActionVerify || spec.action == model.ExecutorHostActionAttach {
		i.origin = model.ExecutorHostAccountOriginSpecified
		return nil
	}
	id := spec.loginAccountID
	if id == 0 {
		id = retry.loginAccountID
	}
	if id == 0 {
		i.origin = model.ExecutorHostAccountOriginDefault
		i.login = f.account(i.asset.ID, func(a *model.AssetAccount) bool { return a.IsDefault })
		return nil
	}
	i.origin = model.ExecutorHostAccountOriginSpecified
	i.login = f.account(i.asset.ID, func(a *model.AssetAccount) bool { return a.ID == id })
	if i.login == nil && spec.loginAccountID != 0 {
		return hostJobField("login_account_id")
	}
	return nil
}

// judgeExecutor 專用帳號現在的狀態適不適用這個動作。
func (i *hostPlanItem) judgeExecutor(f *hostPlanFacts, spec *hostJobSpec, shared *model.Credential, hostDone bool) string {
	switch spec.action {
	case model.ExecutorHostActionAttach:
		if spec.retryItem(i.asset.ID).resumed(spec.action) {
			if i.exec == nil {
				return model.ExecutorHostSkipNoExecutor
			}
			return ""
		}
		if i.exec != nil {
			return model.ExecutorHostSkipExecutorExists
		}
		if f.nameTaken(i.asset.ID, shared.Username) {
			return model.ExecutorHostSkipAccountNameTaken
		}
		i.mounts = true
		return ""
	case model.ExecutorHostActionProvision:
		if retry := spec.retryItem(i.asset.ID); retry.resumed(spec.action) {
			if i.exec == nil {
				return model.ExecutorHostSkipNoExecutor
			}
			if executorRef(i.asset.ID, i.exec) != retry.executorRef {
				// 已經換掉：照樣排入，執行時在連線之前停下
				return ""
			}
		}
		if hostDone {
			return ""
		}
		if i.rewrite {
			return i.executorKey(f)
		}
		if i.exec != nil {
			// 上一次登錄了、主機還沒確認完成的，接著做
			if i.prov == nil || i.prov.State != model.ExecutorHostStatePending || i.otherAccount(spec) {
				return model.ExecutorHostSkipExecutorExists
			}
			c := f.creds[i.exec.CredentialID]
			i.resumes, i.execShared = true, c != nil && c.Scope == model.CredentialScopeShared
			return i.executorKey(f)
		}
		i.mounts = true
		name := spec.accountName
		if shared != nil {
			name = shared.Username
			if !executorDeployment(shared, usablePublicKey(f.version(shared.CurrentVersionID).PublicKey)).Deployable {
				return model.ExecutorHostSkipPublicKeyMissing
			}
		}
		if f.nameTaken(i.asset.ID, name) {
			return model.ExecutorHostSkipAccountNameTaken
		}
		return ""
	case model.ExecutorHostActionRedeploy:
		if i.exec == nil {
			return model.ExecutorHostSkipNoExecutor
		}
		return i.executorKey(f)
	case model.ExecutorHostActionRemove:
		if i.exec == nil {
			return model.ExecutorHostSkipNoExecutor
		}
		if i.prov == nil {
			return model.ExecutorHostSkipNoProvisionRecord
		}
		return ""
	}
	if i.exec == nil {
		return model.ExecutorHostSkipNoExecutor
	}
	return ""
}

// otherAccount 請求指定的憑證或帳號名不是已登錄的那一個。接續只會寫入已登錄的鑰匙，照請求記錄就與主機上的不符，
// 所以當成已有專用帳號：要換的先更換或清除。
func (i *hostPlanItem) otherAccount(spec *hostJobSpec) bool {
	return spec.sharedCredentialID != 0 && spec.sharedCredentialID != i.exec.CredentialID ||
		spec.accountName != "" && spec.accountName != i.exec.Username
}

func (i *hostPlanItem) executorKey(f *hostPlanFacts) string {
	if c := f.creds[i.exec.CredentialID]; c == nil || c.SecretType != model.ChangeSecretTypeSSHKey {
		return model.ExecutorHostSkipNotKeyExecutor
	}
	if !usablePublicKey(f.version(i.exec.EffectiveVersionID).PublicKey) {
		return model.ExecutorHostSkipPublicKeyMissing
	}
	return ""
}

// judgeSource 來源限定：算出這一台要寫的清單。只有紀錄為已佈署、又沒有標為不確定時，才算知道目前的設定。
func (i *hostPlanItem) judgeSource(f *hostPlanFacts, spec *hostJobSpec, supported bool, policySources []string, policyList string, hostDone bool) {
	mode := spec.sourceMode
	if mode == model.ExecutorHostSourceKeep {
		if !supported || i.exec == nil || i.executorKey(f) != "" {
			return
		}
		if i.prov != nil && i.prov.State == model.ExecutorHostStateDeployed && !i.prov.SourceUncertain {
			i.sourceApplied, i.restriction = model.ExecutorHostSourceKeep, i.prov.SourceRestriction
			current := splitSources(i.prov.SourceRestriction)
			i.sourceState, i.sourceCount = hostSourceUnrestricted, len(current)
			if len(current) > 0 {
				i.sourceState, i.sourceOutdated = hostSourceRestricted, !sameSources(current, policySources)
			}
			return
		}
		i.sourceState = hostSourceUnknown
		mode = spec.unknownMode
	}
	if hostDone && i.prov != nil {
		// 主機那一步不會再做，照紀錄填
		i.restriction = i.prov.SourceRestriction
		return
	}
	switch mode {
	case model.ExecutorHostSourceApply:
		i.sourceApplied, i.restriction = mode, policyList
	case model.ExecutorHostSourceNone:
		i.sourceApplied = mode
	}
}

// sharedExecutorTotal 這批完成後，這把共用鑰匙作為專用帳號的總台數：現在掛著的、這批會新掛的，以及其他還沒
// 結束的工作裡等著掛這一把的，同一台只算一次。把其他工作算進來，是因為兩個人各自確認的數字若都不含對方，
// 最後的台數就沒有任何人確認過。
func sharedExecutorTotal(db *gorm.DB, spec *hostJobSpec, p *hostJobPlan) (int, error) {
	seen := map[uint]bool{}
	for i := range p.items {
		if p.items[i].runs() && p.items[i].mounts {
			seen[p.items[i].asset.ID] = true
		}
	}
	var exclude uint
	if spec.retry != nil {
		exclude = spec.retry.jobID
	}
	return executorTotal(db, spec.sharedCredentialID, exclude, seen, 0)
}

// executorTotal 用同一個查詢快照讀現掛和排定，避免認領完成時兩邊都沒讀到。
// 匯入只建新資產，尚無 ID 的列與既有集合必定不相交。
func executorTotal(db *gorm.DB, credentialID, exclude uint, seen map[uint]bool, created int) (int, error) {
	if credentialID == 0 {
		return len(seen) + created, nil
	}
	mounted := db.Model(&model.AssetAccount{}).Select("asset_id").Where("credential_id = ? AND purpose = ?", credentialID, model.AccountPurposeExecutor)
	queued := db.Model(&model.ExecutorHostJobItem{}).Select("executor_host_job_items.asset_id").
		Joins("JOIN executor_host_jobs ON executor_host_jobs.id = executor_host_job_items.job_id").
		Where("executor_host_jobs.shared_credential_id = ? AND executor_host_jobs.action IN ? AND executor_host_job_items.status IN ?", credentialID, []string{model.ExecutorHostActionProvision, model.ExecutorHostActionAttach}, hostItemUnfinished).
		Where("executor_host_job_items.asset_id NOT IN (?)", db.Model(&model.AssetAccount{}).Select("asset_id").Where("purpose = ?", model.AccountPurposeExecutor))
	if exclude != 0 {
		queued = queued.Where("executor_host_job_items.job_id <> ?", exclude)
	}
	var ids []uint
	if err := db.Raw("? UNION ?", mounted, queued).Scan(&ids).Error; err != nil {
		return 0, fmt.Errorf("計算共用台數失敗: %w", err)
	}
	for _, id := range ids {
		seen[id] = true
	}
	return len(seen) + created, nil
}

// policySourceList 安全政策現在的來源位址清單（已正規化）。
func policySourceList(r InventoryPolicyReader) string {
	if r == nil {
		return ""
	}
	return r.Get(policy.PolicyExecutorSourceAddresses)
}
