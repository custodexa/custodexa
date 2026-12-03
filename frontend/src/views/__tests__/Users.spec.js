import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import Users from '../Users.vue'
import { isExternalAccount, accountActionStates } from '../users/accountActionStates'
import { deleteAccount, disableAccountMfa } from '../users/accountActionHandlers'
import UserAccountForm from '../users/components/UserAccountForm.vue'
import UserAccountDialogs from '../users/components/UserAccountDialogs.vue'
import ApproverScopeForm from '../../components/ApproverScopeForm.vue'

// 本檔掛載 19 次且從不卸載，殘留元件在 document 上累積使單測耗時隨測試序上升
// ——全量並行時末幾格逼近 5s 上限而轉紅（單跑全綠）。與 Assets／AuditLogs／
// MainLayout 同型根因，治法相同：逐測卸載使成本不隨測試序遞增。
enableAutoUnmount(afterEach)

const formVm = (w) => w.findComponent(UserAccountForm).vm
const dlgVm = (w) => w.findComponent(UserAccountDialogs).vm

// happy-dom 的 MutationObserver 與 el-table key-render-helper 不相容（同 MyConnections）
class MutationObserverStub {
  observe() {}
  disconnect() {}
  takeRecords() {
    return []
  }
}
vi.stubGlobal('MutationObserver', MutationObserverStub)

const getUserListMock = vi.fn()
const updateUserStatusMock = vi.fn()
const getRoleListMock = vi.fn()
// 角色來源（兩份集合）的事實源是 /users/:id；預設回一份只有管理者指派的集合，
// 個別題例要驗映射時自行覆寫
const getUserDetailMock = vi.fn().mockResolvedValue({
  data: {},
  role_sets: { manual: [], mapped: [] },
})
const pinUserRoleMock = vi.fn()
const assignRolesMock = vi.fn().mockResolvedValue({ role_sets: { manual: [], mapped: [] } })
const getApproverScopesMock = vi.fn()
const createApproverScopeMock = vi.fn()
const deleteApproverScopeMock = vi.fn()
const getExternalIdentitiesMock = vi.fn().mockResolvedValue({ data: [], total: 0 })
const checkSourcePolicyMock = vi.fn()
const updateUserMock = vi.fn()
const createUserMock = vi.fn()
const getCurrentUserMock = vi.fn()

// 允許來源網段的「你目前的來源」走 /auth/me（僅供顯示，不參與判定）
vi.mock('@/api/auth', () => ({
  getCurrentUser: (...a) => getCurrentUserMock(...a),
}))

vi.mock('@/api/assets', () => ({
  getAssetList: vi.fn().mockResolvedValue({ data: [{ id: 1, name: '測試 SSH 伺服器' }] }),
  getAssetGroups: vi.fn().mockResolvedValue({ data: [{ id: 9, name: 'Prod' }] }),
}))

vi.mock('@/api/accessRequests', () => ({
  getApproverScopes: (...a) => getApproverScopesMock(...a),
  createApproverScope: (...a) => createApproverScopeMock(...a),
  deleteApproverScope: (...a) => deleteApproverScopeMock(...a),
}))

vi.mock('@/api/userGroups', () => ({
  getUserGroups: vi.fn().mockResolvedValue({ data: [{ id: 3, name: 'SRE' }] }),
}))

vi.mock('@/api/user', () => ({
  getUserList: (...a) => getUserListMock(...a),
  getUserDetail: (...a) => getUserDetailMock(...a),
  getRoleList: (...a) => getRoleListMock(...a),
  pinUserRole: (...a) => pinUserRoleMock(...a),
  createUser: (...a) => createUserMock(...a),
  updateUser: (...a) => updateUserMock(...a),
  deleteUser: vi.fn(),
  assignRoles: (...a) => assignRolesMock(...a),
  addUserRole: vi.fn(),
  updateUserStatus: (...a) => updateUserStatusMock(...a),
  changePassword: vi.fn(),
  adminDisableMFA: vi.fn(),
  unlockUser: vi.fn(),
  setInactivityExempt: vi.fn(),
  checkSourcePolicy: (...a) => checkSourcePolicyMock(...a),
  // 外部身分面板同源於 @/api/user，
  // 缺這幾個 export 會讓抽屜內的元件在載入期就取到 undefined
  getExternalIdentities: (...a) => getExternalIdentitiesMock(...a),
  bindExternalIdentity: vi.fn(),
  unbindExternalIdentity: vi.fn(),
  unbindExternalIdentityAndDisable: vi.fn(),
}))

const getUserApiTokensMock = vi.fn().mockResolvedValue({ data: [] })
vi.mock('@/api/apiTokens', () => ({
  getUserApiTokens: (...a) => getUserApiTokensMock(...a),
}))

vi.mock('@/api/oidc', () => ({
  getOIDCProviders: vi.fn().mockResolvedValue({ data: [] }),
}))

const sampleUsers = {
  data: [
    {
      id: 7,
      username: 'carol',
      email: 'carol@example.com',
      active: true,
      roles: [{ name: 'user' }],
      created_at: '2026-07-01T10:00:00+08:00',
    },
  ],
  total: 1,
}

const mountView = () =>
  mount(Users, {
    global: { plugins: [ElementPlus] },
  })

describe('Users 用戶管理：啟停開關欄位契約', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getUserListMock.mockResolvedValue(sampleUsers)
    getRoleListMock.mockResolvedValue({
      data: [
        { id: 1, name: 'admin' },
        { id: 2, name: 'user' },
        { id: 3, name: 'auditor' },
        { id: 4, name: 'approver' },
      ],
    })
  })

  it('啟停切換以 row.active 呼叫 API（switch v-model 已翻新值後 @change 觸發）', async () => {
    updateUserStatusMock.mockResolvedValue({})
    const wrapper = mountView()
    await flushPromises()

    // 模擬 switch 已把 v-model 翻為停用後觸發 change handler
    const row = { id: 7, active: false, _statusLoading: false }
    await wrapper.vm.handleStatusChange(row)
    await flushPromises()

    expect(updateUserStatusMock).toHaveBeenCalledWith(7, false)
    expect(row.active).toBe(false)
  })

  it('更新失敗時回滾 row.active，switch 顯示還原', async () => {
    updateUserStatusMock.mockRejectedValue(new Error('boom'))
    const wrapper = mountView()
    await flushPromises()

    const row = { id: 7, active: false, _statusLoading: false }
    await wrapper.vm.handleStatusChange(row)
    await flushPromises()

    expect(updateUserStatusMock).toHaveBeenCalledWith(7, false)
    // 失敗回滾：切換前為啟用（true）
    expect(row.active).toBe(true)
    expect(row._statusLoading).toBe(false)
  })
})

// 列表的角色來源標示。**失敗方向是靜默的**：讀不到來源時若預設標成「手動」，
// 管理者會在本頁反覆嘗試移除一個只有目錄側改得動的角色
describe('Users 列表角色來源標示', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getRoleListMock.mockResolvedValue({ data: [] })
  })

  it('沒有群組觀測快照的帳號一律標為手動，且不為此多發一次讀取', async () => {
    getUserListMock.mockResolvedValue(sampleUsers)
    const wrapper = mountView()
    await flushPromises()

    const row = wrapper.vm.userList[0]
    expect(wrapper.vm.roleSourceOf(row, 'user')).toBe('manual')
    expect(getUserDetailMock).not.toHaveBeenCalled()
  })

  it('有群組觀測快照的帳號讀兩份集合，並存態標為 both', async () => {
    getUserListMock.mockResolvedValue({
      data: [{
        id: 9,
        username: 'ldapuser',
        active: true,
        roles: [{ name: 'user' }, { name: 'auditor' }, { name: 'approver' }],
        group_snapshot_at: '2026-09-09T01:00:00Z',
        created_at: '2026-07-01T10:00:00+08:00',
      }],
      total: 1,
    })
    getUserDetailMock.mockResolvedValue({
      data: {},
      role_sets: { manual: ['user', 'auditor'], mapped: ['auditor', 'approver'] },
    })
    const wrapper = mountView()
    await flushPromises()

    const row = wrapper.vm.userList[0]
    expect(getUserDetailMock).toHaveBeenCalledWith(9)
    expect(wrapper.vm.roleSourceOf(row, 'user')).toBe('manual')
    expect(wrapper.vm.roleSourceOf(row, 'auditor')).toBe('both')
    expect(wrapper.vm.roleSourceOf(row, 'approver')).toBe('mapped')
    expect(wrapper.vm.needsApproverScope(row)).toBe(true)
  })

  it('讀不到兩份集合時不標來源（不猜成手動）', async () => {
    getUserListMock.mockResolvedValue({
      data: [{
        id: 9,
        username: 'ldapuser',
        active: true,
        roles: [{ name: 'user' }],
        group_snapshot_at: '2026-09-09T01:00:00Z',
        created_at: '2026-07-01T10:00:00+08:00',
      }],
      total: 1,
    })
    getUserDetailMock.mockRejectedValue(new Error('boom'))
    const wrapper = mountView()
    await flushPromises()

    const row = wrapper.vm.userList[0]
    expect(wrapper.vm.roleSourceOf(row, 'user')).toBe('')
    expect(wrapper.vm.needsApproverScope(row)).toBe(false)
  })
})

// 帳號來源欄與外部憑證鎖定。
// 兩個都是「靜默錯了也看不出來」的欄位：來源若由 is_ldap 推導，OIDC 帳號會被
// 顯示成本地帳號；修改密碼若不鎖，管理員會按下一個必被後端擋的按鈕
describe('Users 帳號來源與外部憑證鎖定', () => {
  const externalUsers = {
    data: [
      {
        id: 1,
        username: 'local-admin',
        active: true,
        roles: [{ name: 'admin' }],
        provisioning_origin: 'local',
        external_credential: false,
        is_ldap: false,
        created_at: '2026-07-01T10:00:00+08:00',
      },
      {
        id: 2,
        username: 'ldap-user',
        active: true,
        roles: [{ name: 'user' }],
        provisioning_origin: 'ldap',
        external_credential: true,
        is_ldap: true,
        created_at: '2026-07-01T10:00:00+08:00',
      },
      {
        id: 3,
        username: 'oidc-user',
        active: true,
        roles: [{ name: 'user' }],
        // OIDC 供應帳號的 is_ldap 為 false——只認該欄即誤判為本地
        provisioning_origin: 'oidc',
        external_credential: true,
        is_ldap: false,
        created_at: '2026-07-01T10:00:00+08:00',
      },
    ],
    total: 3,
  }

  beforeEach(() => {
    vi.clearAllMocks()
    getUserListMock.mockResolvedValue(externalUsers)
    getRoleListMock.mockResolvedValue({ data: [{ id: 1, name: 'admin' }, { id: 2, name: 'user' }] })
  })

  it('來源欄以 provisioning_origin 為準（OIDC 不因 is_ldap=false 被顯示成本地）', async () => {
    const wrapper = mountView()
    await flushPromises()

    const rows = wrapper.findAll('.el-table__row')
    expect(rows[0].text()).toContain('本地')
    expect(rows[1].text()).toContain('LDAP')
    expect(rows[2].text()).toContain('OIDC')
  })

  it('未知來源值原樣顯示，不吞成「本地」', async () => {
    const wrapper = mountView()
    await flushPromises()
    // 未知值不吞成「本地」，但也不輸出裸機器碼（i18n 規範）
    expect(wrapper.vm.sourceLabel({ provisioning_origin: 'saml' })).toBe('其他（saml）')
    // 舊後端未回該欄時退回 is_ldap 推導
    expect(wrapper.vm.sourceLabel({ is_ldap: true })).toBe('LDAP')
    expect(wrapper.vm.sourceLabel({})).toBe('本地')
  })

  it('外部憑證帳號的「修改密碼」停用並就地說明原因；本地帳號可按', async () => {
    // 入口自欄寬重排起收進「更多」選單（操作欄改為不 fixed、總寬守在
    // 1280 可視寬內），故改為比對各列選單內該項目的停用狀態
    document.body.innerHTML = ''
    mountView()
    await flushPromises()

    const items = Array.from(document.querySelectorAll('.el-dropdown__popper')).map((menu) =>
      Array.from(menu.querySelectorAll('.el-dropdown-menu__item')).find((li) =>
        li.textContent.includes('修改密碼')
      )
    )
    expect(items).toHaveLength(3)
    expect(items.every(Boolean)).toBe(true)
    expect(items[0].classList.contains('is-disabled')).toBe(false)
    expect(items[1].classList.contains('is-disabled')).toBe(true)
    expect(items[2].classList.contains('is-disabled')).toBe(true)
    // 停用項在 EP 下不觸發 tooltip，原因必須寫在項目裡
    expect(items[1].textContent).toContain('由外部身分提供者管理')
  })

  it('external_credential 為權威旗標，缺欄時退回 is_ldap', async () => {
    mountView()
    await flushPromises()

    expect(isExternalAccount({ external_credential: true })).toBe(true)
    expect(isExternalAccount({ external_credential: false, is_ldap: true })).toBe(false)
    expect(isExternalAccount({ is_ldap: true })).toBe(true)
    expect(isExternalAccount({})).toBe(false)
  })
})

describe('Users 審核範圍對話框', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getUserListMock.mockResolvedValue(sampleUsers)
    getRoleListMock.mockResolvedValue({ data: [{ id: 4, name: 'approver' }] })
    getApproverScopesMock.mockResolvedValue({
      data: [
        { id: 11, approver_id: 8, asset_id: 1, asset: { name: '測試 SSH 伺服器' } },
        { id: 12, approver_id: 99, asset_group_id: 9, asset_group: { name: 'Prod' } },
      ],
      total: 2,
    })
  })

  it('開窗載入並僅顯示該使用者的範圍；掛載共用 ApproverScopeForm', async () => {
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleManageScopes({ id: 8, username: 'appr', roles: [{ name: 'approver' }] })
    await flushPromises()

    expect(getApproverScopesMock).toHaveBeenCalled()
    // 全量回應過濾出 approver_id=8 的範圍
    expect(wrapper.vm.userScopes.map((sc) => sc.id)).toEqual([11])

    // 新增表單收斂至共用組件（payload 契約測試在
    // ApproverScopeForm.spec.js，本頁只驗掛載與預選審核方傳遞）
    const form = wrapper.findComponent(ApproverScopeForm)
    expect(form.exists()).toBe(true)
    expect(form.props('presetActor')).toEqual({ type: 'user', id: 8 })
  })

  it('移除範圍：確認後呼叫 delete 並重載', async () => {
    const { ElMessageBox } = await import('element-plus')
    const confirmSpy = vi.spyOn(ElMessageBox, 'confirm').mockResolvedValue('confirm')
    deleteApproverScopeMock.mockResolvedValue({})
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleManageScopes({ id: 8, username: 'appr', roles: [{ name: 'approver' }] })
    await flushPromises()
    getApproverScopesMock.mockClear()

    await wrapper.vm.handleRemoveScope({ id: 11, asset: { name: '測試 SSH 伺服器' } })
    await flushPromises()

    expect(confirmSpy).toHaveBeenCalled()
    expect(deleteApproverScopeMock).toHaveBeenCalledWith(11)
    expect(getApproverScopesMock).toHaveBeenCalled()
    confirmSpy.mockRestore()
  })

  it('僅 approver 列顯示審核範圍入口', async () => {
    getUserListMock.mockResolvedValue({
      data: [
        { id: 8, username: 'appr', active: true, roles: [{ name: 'user' }, { name: 'approver' }], created_at: '2026-07-01T10:00:00+08:00' },
        { id: 7, username: 'carol', active: true, roles: [{ name: 'user' }], created_at: '2026-07-01T10:00:00+08:00' },
      ],
      total: 2,
    })
    // 同檔前面的測試會在 body 留下已 teleport 的選單節點，先清乾淨
    document.body.innerHTML = ''
    const wrapper = mountView()
    await flushPromises()

    // 入口收進「更多」選單（操作欄 470→280，避免 fixed
    // 欄蓋住來源／Email），故改為比對兩列的選單內容：兩列各一個選單，
    // 只有 approver 那一列帶「審核範圍」
    const menus = Array.from(document.querySelectorAll('.el-dropdown__popper')).map(
      (el) => el.textContent
    )
    expect(menus).toHaveLength(2)
    expect(menus.filter((m) => m.includes('審核範圍'))).toHaveLength(1)
    expect(menus.every((m) => m.includes('分配角色') && m.includes('刪除'))).toBe(true)

    // 選單命令仍直達原 handler
    wrapper.vm.handleManageScopes({ id: 8, username: 'appr' })
    await flushPromises()
    expect(wrapper.vm.scopeDialogVisible).toBe(true)
  })
})

describe('Users 帳號來源欄與篩選', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getRoleListMock.mockResolvedValue({ data: [{ id: 2, name: 'user' }] })
  })

  it('來源欄列出全部 provider 實例名，不只第一個', async () => {
    // 只顯示第一個會讓管理者誤以為「解綁這一個就切斷了此人的全部 SSO 途徑」
    getUserListMock.mockResolvedValue({
      data: [
        {
          id: 11,
          username: 'sso-both',
          active: true,
          roles: [{ name: 'user' }],
          provisioning_origin: 'oidc',
          external_credential: true,
          auth_provider_names: ['Azure AD', 'Okta'],
        },
      ],
      total: 1,
    })
    const wrapper = mountView()
    await flushPromises()

    const text = wrapper.text()
    expect(text).toContain('Azure AD')
    expect(text).toContain('Okta')
  })

  it('本地帳號不顯示任何 provider 實例名', async () => {
    getUserListMock.mockResolvedValue({
      data: [
        {
          id: 12,
          username: 'local-user',
          active: true,
          roles: [{ name: 'user' }],
          provisioning_origin: 'local',
        },
      ],
      total: 1,
    })
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.text()).not.toContain('Azure AD')
  })

  it('來源篩選走伺服端參數 provisioning_origin，重設後不再帶', async () => {
    // 列表是分頁的：在前端篩當頁會讓使用者看到「第 2 頁明明有 oidc 帳號，
    // 篩選後卻說沒有」，故必須是伺服端參數
    getUserListMock.mockResolvedValue({ data: [], total: 0 })
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.filterForm.provisioningOrigin = 'oidc'
    await wrapper.vm.handleFilter()
    await flushPromises()
    expect(getUserListMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ provisioning_origin: 'oidc' })
    )

    await wrapper.vm.handleResetFilter()
    await flushPromises()
    expect(getUserListMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ provisioning_origin: undefined })
    )
  })
})

// 外部身分管理入口：後端四端點齊備但前端零表面，
// 使 UA-1 的「admin SHALL 可檢視／綁定／解除」與純 UI 的 scenario 全數無從成立。
// 入口必須對**每個**帳號開放——本地帳號亦可由 admin 綁定外部身分
describe('Users 外部身分管理入口', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getRoleListMock.mockResolvedValue({ data: [{ id: 2, name: 'user' }] })
    getUserListMock.mockResolvedValue({
      data: [
        {
          id: 7,
          username: 'carol',
          active: true,
          roles: [{ name: 'user' }],
          provisioning_origin: 'local',
          external_credential: false,
        },
      ],
      total: 1,
    })
  })

  it('每一列都有外部身分入口（本地帳號亦可由 admin 綁定）', async () => {
    const wrapper = mountView()
    await flushPromises()

    const rows = wrapper.findAll('.el-table__row')
    expect(rows[0].findAll('button').map((b) => b.text())).toContain('外部身分')
  })

  it('開啟入口時把整列傳給面板（username 與外部憑證旗標是後果文案的依據）', async () => {
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.openIdentities({
      id: 7,
      username: 'carol',
      external_credential: false,
    })
    await flushPromises()

    expect(dlgVm(wrapper).identityDrawerVisible).toBe(true)
    expect(dlgVm(wrapper).identityUser).toMatchObject({
      id: 7,
      username: 'carol',
      external_credential: false,
    })
  })

  it('面板操作後列表刷新失敗時標記狀態過期，不以舊列表回填抽屜', async () => {
    // fetchUserList 吞掉錯誤並保留舊列表；把它當成一定成功，
    // external-only 轉換成功後畫面仍會顯示「具本地密碼、可轉換」
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.openIdentities({
      id: 7,
      username: 'carol',
      external_credential: false,
    })
    await flushPromises()
    expect(dlgVm(wrapper).identityRefreshFailed).toBe(false)

    getUserListMock.mockRejectedValueOnce(new Error('network down'))
    await dlgVm(wrapper).handleIdentitiesChanged()
    await flushPromises()

    expect(dlgVm(wrapper).identityRefreshFailed).toBe(true)
    // 舊列表的那一列不得被拿去回填（回填即宣稱「這是操作後的現況」）
    expect(dlgVm(wrapper).identityUser.external_credential).toBe(false)

    // 刷新成功後旗標清除並以新資料回填
    getUserListMock.mockResolvedValueOnce({
      data: [{ id: 7, username: 'carol', active: true, external_credential: true }],
      total: 1,
    })
    await dlgVm(wrapper).handleIdentitiesChanged()
    await flushPromises()
    expect(dlgVm(wrapper).identityRefreshFailed).toBe(false)
    expect(dlgVm(wrapper).identityUser.external_credential).toBe(true)
  })

  it('其他使用者（stale 面板）的 changed 事件一律忽略，不刷新目前抽屜', async () => {
    // 面板可在確認框開著期間被換人／卸載，舊實例的成功事件仍會抵達；
    // 拿它去刷新目前抽屜等於用別人的操作驅動這個帳號的狀態
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.openIdentities({ id: 7, username: 'carol', external_credential: false })
    await flushPromises()
    getUserListMock.mockClear()

    await dlgVm(wrapper).handleIdentitiesChanged(999)
    await flushPromises()

    expect(getUserListMock).not.toHaveBeenCalled()
    expect(dlgVm(wrapper).identityRefreshFailed).toBe(false)
  })

  it('較舊的刷新結果不得覆蓋較新的（父層序號防護）', async () => {
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.openIdentities({ id: 7, username: 'carol', external_credential: false })
    await flushPromises()

    // 第一次刷新緩慢且最終失敗；第二次刷新先成功落地
    let rejectSlow
    getUserListMock.mockImplementationOnce(
      () => new Promise((_, reject) => { rejectSlow = reject })
    )
    const stale = dlgVm(wrapper).handleIdentitiesChanged(7)
    getUserListMock.mockResolvedValueOnce({
      data: [{ id: 7, username: 'carol', active: true, external_credential: true }],
      total: 1,
    })
    await dlgVm(wrapper).handleIdentitiesChanged(7)
    await flushPromises()
    expect(dlgVm(wrapper).identityRefreshFailed).toBe(false)
    expect(dlgVm(wrapper).identityUser.external_credential).toBe(true)

    rejectSlow(new Error('network down'))
    await stale
    await flushPromises()

    // 舊刷新的失敗不得把新刷新的成功結論改寫成「狀態過期」
    expect(dlgVm(wrapper).identityRefreshFailed).toBe(false)
    expect(dlgVm(wrapper).identityUser.external_credential).toBe(true)
  })

  it('刷新成功但目標使用者不在結果集時維持過期旗標', async () => {
    // 篩選條件、分頁或操作本身（例如帳號被停用而退出 active 篩選）都會讓目標
    // 缺席；此時抽屜上的帳號狀態同樣是舊值，清掉旗標等於重新開放不可逆入口
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.openIdentities({ id: 7, username: 'carol', external_credential: false })
    await flushPromises()

    getUserListMock.mockResolvedValueOnce({
      data: [{ id: 99, username: 'dave', active: true, external_credential: false }],
      total: 1,
    })
    await dlgVm(wrapper).handleIdentitiesChanged(7)
    await flushPromises()

    expect(dlgVm(wrapper).identityRefreshFailed).toBe(true)
    expect(dlgVm(wrapper).identityUser.external_credential).toBe(false)
  })
})

// —— 允許來源網段（來源限定功能）——
//
// 這一組守的是三件「錯了就把管理者鎖在門外、或把限制靜默清空」的事：
// 1) 更新請求的 presence 語義——沒動過清單就**不送**該欄位；
// 2) 落入判定一律來自端點回覆，前端不自算（自算與強制點分歧＝警告說謊）；
// 3) 警告是 warning 級，**不阻擋儲存**（管理者可能刻意設一個尚未切過去的網段）。
describe('Users：允許來源網段', () => {
  const withPolicy = (over = {}) => ({
    data: [
      {
        id: 7,
        username: 'carol',
        email: 'carol@example.com',
        active: true,
        roles: [{ name: 'user' }],
        created_at: '2026-07-01T10:00:00+08:00',
        allowed_cidrs: [],
        allowed_cidrs_status: 'unrestricted',
        ...over,
      },
    ],
    total: 1,
  })

  const okCheck = (over = {}) => ({
    valid: true,
    items: [],
    normalized: [],
    status: 'restricted',
    source: { address: '203.0.113.9', reason: 'request' },
    allowed: true,
    ...over,
  })

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    getUserListMock.mockResolvedValue(withPolicy())
    getRoleListMock.mockResolvedValue({ data: [{ name: 'user' }, { name: 'admin' }] })
    getApproverScopesMock.mockResolvedValue({ data: [] })
    getCurrentUserMock.mockResolvedValue({ id: 7, source_ip: '203.0.113.9' })
    checkSourcePolicyMock.mockResolvedValue(okCheck())
    updateUserMock.mockResolvedValue({})
    createUserMock.mockResolvedValue({})
  })

  // 三態消費伺服端衍生的 allowed_cidrs_status。**不以陣列非空推算**：
  // 清單含 0.0.0.0/0 時實際全部放行，標成「已限定」是把放行呈為受限
  it('列表三態：不限不標、已限定標 info、等同不限標 warning', async () => {
    getUserListMock.mockResolvedValue(withPolicy())
    let wrapper = mountView()
    await flushPromises()
    expect(wrapper.find('[data-test="source-restricted-tag"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="source-effective-tag"]').exists()).toBe(false)
    wrapper.unmount()

    getUserListMock.mockResolvedValue(
      withPolicy({ allowed_cidrs: ['10.0.0.0/8'], allowed_cidrs_status: 'restricted' })
    )
    wrapper = mountView()
    await flushPromises()
    expect(wrapper.find('[data-test="source-restricted-tag"]').text()).toContain(
      '已限定來源'
    )
    // 內容不展開（清單本身不進列表）
    expect(wrapper.find('[data-test="source-restricted-tag"]').text()).not.toContain(
      '10.0.0.0/8'
    )
    wrapper.unmount()

    getUserListMock.mockResolvedValue(
      withPolicy({
        allowed_cidrs: ['0.0.0.0/0'],
        allowed_cidrs_status: 'effectively_unrestricted',
        // User 物件的家族欄是 allowed_cidrs_families；判定端點回應才叫 families
        allowed_cidrs_families: ['v4'],
      })
    )
    wrapper = mountView()
    await flushPromises()
    const tag = wrapper.find('[data-test="source-effective-tag"]')
    expect(tag.exists()).toBe(true)
    expect(tag.text()).toContain('等同不限')
    // tooltip 取的是 User 列上的 allowed_cidrs_families，不是端點回應的 families
    expect(tag.attributes('title') ?? '').not.toContain('undefined')
    expect(wrapper.vm.userList[0].allowed_cidrs_families).toEqual(['v4'])
    expect(
      wrapper.vm.effectiveUnrestrictedText(wrapper.vm.userList[0].allowed_cidrs_families)
    ).toContain('IPv4')
    // 錯欄名（families）在 User 列上恆為 undefined → 文案會空掉，守住這一點
    expect(wrapper.vm.effectiveUnrestrictedText(wrapper.vm.userList[0].families)).toBe('')
  })

  it('編輯時沒動清單 → 更新請求不帶 allowed_cidrs（缺欄＝保留現值）', async () => {
    getUserListMock.mockResolvedValue(
      withPolicy({ allowed_cidrs: ['10.0.0.0/8'], allowed_cidrs_status: 'restricted' })
    )
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0])
    await flushPromises()
    formVm(wrapper).form.email = 'carol2@example.com'
    await formVm(wrapper).handleSubmit()
    await flushPromises()

    expect(updateUserMock).toHaveBeenCalledTimes(1)
    const body = updateUserMock.mock.calls[0][1]
    expect(body.email).toBe('carol2@example.com')
    expect('allowed_cidrs' in body).toBe(false)
    // 沒動過就不必打判定端點
    expect(checkSourcePolicyMock).not.toHaveBeenCalled()
  })

  it('把清單清空 → 送空陣列（`[]` 才是「清除為不限」）', async () => {
    getUserListMock.mockResolvedValue(
      withPolicy({ allowed_cidrs: ['10.0.0.0/8'], allowed_cidrs_status: 'restricted' })
    )
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0])
    await flushPromises()
    formVm(wrapper).removeCidr(0)
    await formVm(wrapper).handleSubmit()
    await flushPromises()

    expect(updateUserMock.mock.calls[0][1].allowed_cidrs).toEqual([])
  })

  it('格式層就近紅字：明顯不是位址的輸入不進清單', async () => {
    const wrapper = mountView()
    await flushPromises()
    wrapper.vm.handleCreate()
    await flushPromises()

    formVm(wrapper).cidrDraft = 'gateway.example'
    formVm(wrapper).addCidr()
    await flushPromises()
    expect(formVm(wrapper).cidrDraftError).toContain('gateway.example')
    expect(formVm(wrapper).form.allowed_cidrs).toEqual([])

    // 後端才拒的邊界不預先擋（判定權在後端）
    formVm(wrapper).cidrDraft = '10.0.0.999/24'
    formVm(wrapper).addCidr()
    await flushPromises()
    expect(formVm(wrapper).form.allowed_cidrs).toEqual(['10.0.0.999/24'])
  })

  it('逐項錯誤與正規化預覽都來自端點回覆', async () => {
    checkSourcePolicyMock.mockResolvedValue(
      okCheck({
        valid: false,
        items: [{ input: '10.0.0.999/24', error_code: 'invalid' }],
        normalized: [],
      })
    )
    const wrapper = mountView()
    await flushPromises()
    wrapper.vm.handleCreate()
    formVm(wrapper).form.allowed_cidrs = ['10.0.0.999/24']
    await formVm(wrapper).runSourcePolicyCheck()
    await flushPromises()

    expect(formVm(wrapper).itemErrors).toHaveLength(1)
    expect(formVm(wrapper).itemErrors[0].text).toContain('10.0.0.999/24')

    checkSourcePolicyMock.mockResolvedValue(
      okCheck({ normalized: ['10.0.0.0/8'], items: [{ input: '10.1.2.3/8' }] })
    )
    formVm(wrapper).form.allowed_cidrs = ['10.1.2.3/8']
    await formVm(wrapper).runSourcePolicyCheck()
    await flushPromises()
    expect(formVm(wrapper).itemErrors).toHaveLength(0)
    expect(formVm(wrapper).normalizedPreview).toBe('10.0.0.0/8')
  })

  it('正規化結果與輸入一致時不顯示預覽（一模一樣時那行是噪音）', async () => {
    checkSourcePolicyMock.mockResolvedValue(okCheck({ normalized: ['10.0.0.0/8'] }))
    const wrapper = mountView()
    await flushPromises()
    wrapper.vm.handleCreate()
    formVm(wrapper).form.allowed_cidrs = ['10.0.0.0/8']
    await formVm(wrapper).runSourcePolicyCheck()
    await flushPromises()
    expect(formVm(wrapper).normalizedPreview).toBe('')
  })

  it('端點回 effectively_unrestricted → 顯示「等同不限」並指出家族', async () => {
    checkSourcePolicyMock.mockResolvedValue(
      okCheck({ status: 'effectively_unrestricted', families: ['v4'] })
    )
    const wrapper = mountView()
    await flushPromises()
    wrapper.vm.handleCreate()
    formVm(wrapper).form.allowed_cidrs = ['0.0.0.0/0']
    await formVm(wrapper).runSourcePolicyCheck()
    await flushPromises()
    expect(formVm(wrapper).effectiveUnrestrictedLine).toContain('等同不限')
    expect(formVm(wrapper).effectiveUnrestrictedLine).toContain('IPv4')
  })

  it('自鎖警告：編輯本人且端點回 allowed=false 才出現，且帶本次來源', async () => {
    localStorage.setItem('user', JSON.stringify({ id: 7, roles: ['admin'] }))
    checkSourcePolicyMock.mockResolvedValue(okCheck({ allowed: false }))
    getUserListMock.mockResolvedValue(withPolicy())
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0])
    formVm(wrapper).form.allowed_cidrs = ['10.0.0.0/8']
    formVm(wrapper).cidrTouched = true
    await formVm(wrapper).runSourcePolicyCheck()
    await flushPromises()
    expect(formVm(wrapper).selfLockLine).toContain('203.0.113.9')
    expect(formVm(wrapper).selfLockLine).toContain('無法登入')
  })

  it('編輯他人時不出現自鎖警告（那不是他的來源）', async () => {
    localStorage.setItem('user', JSON.stringify({ id: 1, roles: ['admin'] }))
    checkSourcePolicyMock.mockResolvedValue(okCheck({ allowed: false }))
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0])
    formVm(wrapper).form.allowed_cidrs = ['10.0.0.0/8']
    await formVm(wrapper).runSourcePolicyCheck()
    await flushPromises()
    expect(formVm(wrapper).selfLockLine).toBe('')
  })

  it('來源取不到時自鎖警告改說「取不到來源」，不假裝有位址', async () => {
    localStorage.setItem('user', JSON.stringify({ id: 7, roles: ['admin'] }))
    checkSourcePolicyMock.mockResolvedValue(
      okCheck({ allowed: false, source: { address: null, reason: 'unresolvable' } })
    )
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0])
    formVm(wrapper).form.allowed_cidrs = ['10.0.0.0/8']
    await formVm(wrapper).runSourcePolicyCheck()
    await flushPromises()
    expect(formVm(wrapper).selfLockLine).toContain('取不到')
    expect(formVm(wrapper).selfLockLine).not.toContain('null')
  })

  it('警告不阻擋儲存：自鎖狀態下仍送出，且儲存前再判定一次', async () => {
    localStorage.setItem('user', JSON.stringify({ id: 7, roles: ['admin'] }))
    checkSourcePolicyMock.mockResolvedValue(okCheck({ allowed: false }))
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0])
    formVm(wrapper).cidrDraft = '10.0.0.0/8'
    formVm(wrapper).addCidr()
    await flushPromises()
    const before = checkSourcePolicyMock.mock.calls.length

    await formVm(wrapper).handleSubmit()
    await flushPromises()
    expect(checkSourcePolicyMock.mock.calls.length).toBeGreaterThan(before)
    expect(updateUserMock).toHaveBeenCalledTimes(1)
    expect(updateUserMock.mock.calls[0][1].allowed_cidrs).toEqual(['10.0.0.0/8'])
  })

  it('判定端點失敗只說「無法確認」，不得渲染成允許', async () => {
    localStorage.setItem('user', JSON.stringify({ id: 7, roles: ['admin'] }))
    checkSourcePolicyMock.mockRejectedValue(new Error('boom'))
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0])
    formVm(wrapper).form.allowed_cidrs = ['10.0.0.0/8']
    await formVm(wrapper).runSourcePolicyCheck()
    await flushPromises()
    expect(formVm(wrapper).cidrCheckFailed).toBe(true)
    // 三種端點驅動的提示一律不出現——取不到結果不是「沒問題」
    expect(formVm(wrapper).selfLockLine).toBe('')
    expect(formVm(wrapper).effectiveUnrestrictedLine).toBe('')
    expect(formVm(wrapper).normalizedPreview).toBe('')
  })

  it('「你目前的來源」取自 /auth/me，取不到時整行不出現', async () => {
    getCurrentUserMock.mockResolvedValue({ id: 7 })
    const wrapper = mountView()
    await flushPromises()
    wrapper.vm.handleCreate()
    await flushPromises()
    expect(formVm(wrapper).currentSourceIp).toBe('')
    expect(formVm(wrapper).currentSourceLine).toBe('')
  })

  // 那個位址是**管理者自己**的。擺在別人的允許清單旁邊，會被讀成
  // 「這個帳號的來源」而照著填——與自鎖警告同一道把關
  it('「你目前的來源」只在編輯自己的帳號時出現', async () => {
    localStorage.setItem('user', JSON.stringify({ id: 7, roles: ['admin'] }))
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0]) // 對象 id 7＝自己
    await flushPromises()
    expect(formVm(wrapper).currentSourceLine).toContain('203.0.113.9')
  })

  it('編輯他人與新增帳號時都不顯示管理者自己的來源位址', async () => {
    localStorage.setItem('user', JSON.stringify({ id: 1, roles: ['admin'] }))
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0]) // 對象 id 7≠自己（id 1）
    await flushPromises()
    expect(formVm(wrapper).currentSourceIp).toBe('203.0.113.9') // 取得到，但不該渲染
    expect(formVm(wrapper).currentSourceLine).toBe('')

    wrapper.vm.handleCreate()
    await flushPromises()
    expect(formVm(wrapper).currentSourceLine).toBe('')
  })

  // 打完網段直接點「確定」，第一次點不會送出（實測三次全重現）：
  // 按下按鈕使輸入框失焦 → 就地觸發判定 → 「檢查中」那行插進對話框內容裡，
  // 把整個頁尾往下推一行 → 放開時按鈕已離開游標 → 瀏覽器不產生 click。
  // 對使用者而言是主要儲存路徑「按了沒反應」且零回饋。
  //
  // 兩件事一起守，少一件就會復發：
  // (1) 頁尾按下時不奪走輸入框的焦點（mousedown 被 preventDefault）＝不重排；
  // (2) 送出自己收攏還停在輸入框裡的那一項，不倚賴失焦的副作用。
  // 判定端點仍要被呼叫（自鎖警告與「等同不限」靠它），且**只呼叫一次**
  // ——收攏時排的 debounce 必須被送出前的那次吃掉，不得變成兩次請求。
  it('輸入後直接點「確定」：一次點擊即送出，且不因按下而失焦', async () => {
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.handleEdit(wrapper.vm.userList[0])
    await flushPromises()

    await wrapper.find('[data-test="cidr-input"]').setValue('10.0.0.0/8')
    await flushPromises()
    expect(formVm(wrapper).cidrDraft).toBe('10.0.0.0/8')
    expect(formVm(wrapper).form.allowed_cidrs).toEqual([]) // 還沒按 Enter，仍停在輸入框裡

    const submit = wrapper.find('[data-test="user-dialog-submit"]').element
    const down = new MouseEvent('mousedown', { bubbles: true, cancelable: true })
    submit.dispatchEvent(down)
    expect(down.defaultPrevented).toBe(true)

    submit.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))
    await flushPromises()
    await flushPromises()

    expect(updateUserMock).toHaveBeenCalledTimes(1)
    expect(updateUserMock.mock.calls[0][1].allowed_cidrs).toEqual(['10.0.0.0/8'])
    expect(checkSourcePolicyMock).toHaveBeenCalledTimes(1)
    expect(checkSourcePolicyMock.mock.calls[0][0].allowed_cidrs).toEqual(['10.0.0.0/8'])
  })
})

describe('Users 刪除／停用 MFA 確認框依帳號類型講後果', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getUserListMock.mockResolvedValue(sampleUsers)
    getRoleListMock.mockResolvedValue({ data: [] })
    getCurrentUserMock.mockResolvedValue({ id: 1, username: 'admin' })
  })

  const confirmText = async (handler, row) => {
    const { ElMessageBox } = await import('element-plus')
    // 取消：只驗確認框內容，不走到刪除／停用 API
    const confirmSpy = vi.spyOn(ElMessageBox, 'confirm').mockRejectedValue('cancel')
    mountView()
    await flushPromises()
    await handler(row)
    await flushPromises()
    expect(confirmSpy).toHaveBeenCalledTimes(1)
    const [message] = confirmSpy.mock.calls[0]
    confirmSpy.mockRestore()
    return mount({ render: () => message }).text()
  }

  it('已綁外部身分的帳號：刪除框講一併解除綁定，並引導改用停用 MFA', async () => {
    const text = await confirmText(deleteAccount, {
      id: 9,
      username: 'dave',
      provisioning_origin: 'local',
      external_credential: false,
      auth_provider_names: ['Azure AD'],
    })
    expect(text).toContain('一併解除綁定')
    expect(text).toContain('停用 MFA')
    expect(text).toContain('Azure AD')
  })

  it('有可用的 API token：刪除框寫出幾把會一併失效；agent 不查詢', async () => {
    getUserApiTokensMock.mockResolvedValueOnce({ data: [{ status: 'active' }, { status: 'expiring_soon' }, { status: 'revoked' }] })
    const text = await confirmText(deleteAccount, { id: 9, username: 'dave', provisioning_origin: 'local', external_credential: false })
    expect(getUserApiTokensMock).toHaveBeenCalledWith(9)
    expect(text).toContain('這個帳號的 2 個可用 API token 會一併失效')

    getUserApiTokensMock.mockClear()
    const agentText = await confirmText(deleteAccount, { id: 8, username: 'bot', kind: 'agent' })
    expect(getUserApiTokensMock).not.toHaveBeenCalled()
    expect(agentText).not.toContain('API token')
  })

  it('讀不到 API token：照原本的刪除框，不擋刪除', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    getUserApiTokensMock.mockRejectedValueOnce(new Error('500'))
    const text = await confirmText(deleteAccount, { id: 9, username: 'dave', provisioning_origin: 'local', external_credential: false })
    expect(text).toContain('刪除後無法復原')
    expect(text).not.toContain('API token')
  })

  it('經身分提供者建立的帳號：停用 MFA 框不說「只需密碼」', async () => {
    const text = await confirmText(disableAccountMfa, {
      id: 10,
      username: 'erin',
      provisioning_origin: 'oidc',
      external_credential: true,
      auth_provider_names: ['Azure AD'],
    })
    expect(text).toContain('經身分提供者登入')
    expect(text).not.toContain('只需密碼')
  })
})

describe('Users 展開列：API token 摘要', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    getUserListMock.mockResolvedValue(sampleUsers)
    getRoleListMock.mockResolvedValue({ data: [] })
  })

  it('第一次展開時讀一次，列出可用把數與最近使用；再次展開不重讀', async () => {
    getUserApiTokensMock.mockResolvedValue({
      data: [
        { status: 'active', last_used_at: '2026-11-13T05:58:02Z' },
        { status: 'revoked', last_used_at: '2025-09-29T00:12:19Z' },
      ],
    })
    const w = mountView()
    await flushPromises()
    const row = sampleUsers.data[0]
    w.vm.onExpandChange(row, [row])
    await flushPromises()
    w.vm.onExpandChange(row, [row])
    await flushPromises()
    expect(getUserApiTokensMock).toHaveBeenCalledTimes(1)
    expect(w.vm.tokenInfo[7]).toMatchObject({ state: 'ok', total: 2, usable: 1, lastUsed: '2026-11-13T05:58:02Z' })
  })

  it('收合、agent 不讀；讀取失敗記為失敗，展開列不顯示這一項', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const w = mountView()
    await flushPromises()
    w.vm.onExpandChange({ id: 7 }, [])
    w.vm.onExpandChange({ id: 8, kind: 'agent' }, [{ id: 8, kind: 'agent' }])
    expect(getUserApiTokensMock).not.toHaveBeenCalled()
    getUserApiTokensMock.mockRejectedValueOnce(new Error('500'))
    const row = { id: 11, kind: 'human' }
    w.vm.onExpandChange(row, [row])
    await flushPromises()
    expect(w.vm.tokenInfo[11]).toEqual({ state: 'failed' })
  })
})

// 展開列的畫面層：點開箭頭後摘要真的出現在展開區塊裡，失敗時該項不出現但展開區塊其他內容照常
describe('Users 展開列：API token 摘要的畫面呈現', () => {
  const human = { id: 7, username: 'carol', kind: 'human', active: true, roles: [{ name: 'user' }], created_at: '2026-07-01T10:00:00+08:00' }
  const agent = { id: 8, username: 'bot', kind: 'agent', active: true, roles: [] }
  beforeEach(() => {
    vi.clearAllMocks()
    getRoleListMock.mockResolvedValue({ data: [] })
    getUserApiTokensMock.mockReset()
    getUserApiTokensMock.mockResolvedValue({ data: [] })
  })
  // 本組改過讀取替身的實作，結束時放回預設，避免影響後面的測試組
  afterEach(() => {
    getUserApiTokensMock.mockReset()
    getUserApiTokensMock.mockResolvedValue({ data: [] })
  })

  const expandFirst = async (w, index = 0) => {
    await w.findAll('.el-table__expand-icon')[index].trigger('click')
    await flushPromises()
  }
  const squash = (text) => text.replace(/[\s\u00a0\u202f]+/g, ' ').trim()

  it('點開箭頭：展開區塊出現 API token 一行，寫出可用把數、最近使用與查看連結', async () => {
    getUserListMock.mockResolvedValue({ data: [human], total: 1 })
    getUserApiTokensMock.mockResolvedValue({
      data: [
        { id: 1, status: 'active', access: 'read', last_used_at: '2026-11-13T05:58:02Z' },
        { id: 2, status: 'expiring_soon', access: 'read_write', last_used_at: null },
        { id: 3, status: 'revoked', access: 'read_write', last_used_at: '2025-09-29T00:12:19Z' },
      ],
    })
    const w = mountView()
    await flushPromises()
    expect(w.find('[data-test="row-api-tokens"]').exists()).toBe(false)
    await expandFirst(w)
    expect(getUserApiTokensMock).toHaveBeenCalledWith(7)
    const item = w.get('[data-test="row-api-tokens"]')
    expect(item.text()).toContain('API token')
    // 摘要句含時間與連結，佔滿一整列才不會在窄格裡拆行
    expect(item.classes()).toContain('row-detail__item--wide')
    const value = squash(w.get('[data-test="row-api-tokens-value"]').text())
    // 括號只數可用的那幾把：已撤銷的讀寫不算
    expect(value).toContain('2 把可用（唯讀 1、讀寫 1） · 最近使用')
    expect(value).not.toBe('')
    const link = w.get('[data-test="row-api-tokens-link"]')
    expect(link.text()).toBe('查看與撤銷')
    expect(link.attributes('href')).toBe('/users/7?tab=apiTokens')
  })

  it('從沒用過：寫尚未使用；沒有任何 token：寫無且不給連結', async () => {
    getUserListMock.mockResolvedValue({ data: [human, { ...human, id: 9, username: 'dave' }], total: 2 })
    getUserApiTokensMock.mockImplementation(async (id) =>
      id === 7 ? { data: [{ id: 1, status: 'active', access: 'read_write', last_used_at: null }] } : { data: [] })
    const w = mountView()
    await flushPromises()
    await expandFirst(w, 0)
    await expandFirst(w, 1)
    const items = w.findAll('[data-test="row-api-tokens"]')
    expect(items).toHaveLength(2)
    expect(squash(items[0].text())).toContain('1 把可用（全部讀寫） · 尚未使用')
    expect(squash(items[1].get('.row-detail__value').text())).toBe('無')
    expect(items[1].find('[data-test="row-api-tokens-link"]').exists()).toBe(false)
  })

  it('讀取失敗：展開區塊照常顯示其他項，API token 一行不出現；收合再展開會重讀並顯示', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    getUserListMock.mockResolvedValue({ data: [human], total: 1 })
    getUserApiTokensMock.mockRejectedValueOnce(new Error('500'))
    const w = mountView()
    await flushPromises()
    await expandFirst(w)
    expect(w.find('.row-detail').exists()).toBe(true)
    expect(w.find('[data-test="row-api-tokens"]').exists()).toBe(false)
    getUserApiTokensMock.mockResolvedValueOnce({ data: [{ id: 1, status: 'active', access: 'read', last_used_at: null }] })
    await expandFirst(w)
    await expandFirst(w)
    expect(getUserApiTokensMock).toHaveBeenCalledTimes(2)
    expect(squash(w.get('[data-test="row-api-tokens-value"]').text())).toBe('1 把可用（全部唯讀） · 尚未使用')
  })

  it('三種總結都有：依唯讀、部分讀寫、讀寫的順序列出不為 0 者；沒有可用的不帶括號', async () => {
    getUserListMock.mockResolvedValue({ data: [human, { ...human, id: 9, username: 'dave' }], total: 2 })
    getUserApiTokensMock.mockImplementation(async (id) =>
      id === 7
        ? { data: [
            { id: 1, status: 'active', access: 'read_write', last_used_at: null },
            { id: 2, status: 'active', access: 'mixed', last_used_at: null },
            { id: 3, status: 'expiring_soon', access: 'read', last_used_at: null },
            { id: 4, status: 'active', access: 'read_write', last_used_at: null },
          ] }
        : { data: [{ id: 5, status: 'expired', access: 'read_write', last_used_at: null }] })
    const w = mountView()
    await flushPromises()
    await expandFirst(w, 0)
    await expandFirst(w, 1)
    const values = w.findAll('[data-test="row-api-tokens-value"]').map((v) => squash(v.text()))
    expect(values[0]).toBe('4 把可用（唯讀 1、部分讀寫 1、讀寫 2） · 尚未使用')
    expect(values[1]).toBe('0 把可用 · 尚未使用')
  })

  it('AI agent 列：展開不讀也不顯示 API token 一行', async () => {
    getUserListMock.mockResolvedValue({ data: [agent], total: 1 })
    const w = mountView()
    await flushPromises()
    await expandFirst(w)
    expect(getUserApiTokensMock).not.toHaveBeenCalled()
    expect(w.find('[data-test="row-api-tokens"]').exists()).toBe(false)
  })
})

// 帳號動作抽成共用元件後的行為基準：每個動作的可見性與停用條件與抽出前相同，
// 列表頁不帶保護分類，狀態只由列本身決定（不是全部可按）。
describe('Users 帳號動作：抽出前後可見性與停用條件相同', () => {
  const rows = [
    { id: 8, username: 'bot', kind: 'agent', active: true, totp_enabled: false, roles: [] },
    {
      id: 9, username: 'ext', kind: 'human', active: true, totp_enabled: true,
      external_credential: true, provisioning_origin: 'oidc', roles: [{ name: 'user' }],
    },
    {
      id: 10, username: 'loc', kind: 'human', active: false, totp_enabled: false,
      external_credential: false, provisioning_origin: 'local', roles: [{ name: 'user' }],
    },
  ]
  beforeEach(() => {
    vi.clearAllMocks()
    getUserListMock.mockResolvedValue({ data: rows, total: 3 })
    getRoleListMock.mockResolvedValue({ data: [] })
  })

  const menuItems = (menu) => Array.from(menu.querySelectorAll('.el-dropdown-menu__item'))
  const find = (menu, text) => menuItems(menu).find((li) => li.textContent.includes(text))

  it('agent 列不出現外部身分管理與修改密碼；外部人類帳號的修改密碼停用並有說明；未啟用 MFA 不出現停用 MFA', async () => {
    document.body.innerHTML = ''
    const wrapper = mountView()
    await flushPromises()

    const tableRows = wrapper.findAll('.el-table__row')
    const buttons = tableRows.map((r) => r.findAll('button').map((b) => b.text()))
    expect(buttons[0]).not.toContain('外部身分')
    expect(tableRows[0].find('[data-test="open-agent-tokens"]').exists()).toBe(true)
    expect(buttons[1]).toContain('外部身分')
    expect(buttons[2]).toContain('外部身分')

    const menus = Array.from(document.querySelectorAll('.el-dropdown__popper'))
    expect(menus).toHaveLength(3)
    expect(find(menus[0], '修改密碼')).toBeUndefined()
    expect(find(menus[1], '修改密碼').classList.contains('is-disabled')).toBe(true)
    expect(find(menus[1], '修改密碼').textContent).toContain('由外部身分提供者管理')
    expect(find(menus[2], '修改密碼').classList.contains('is-disabled')).toBe(false)
    expect(find(menus[0], '停用 MFA')).toBeUndefined()
    expect(find(menus[1], '停用 MFA')).toBeDefined()
    expect(find(menus[2], '停用 MFA')).toBeUndefined()
  })

  it('已停用帳號出現啟用（開關為關），未帶保護分類時各動作狀態等於既有條件', async () => {
    const wrapper = mountView()
    await flushPromises()
    const switches = wrapper.findAll('.el-table__row .el-switch')
    expect(switches.map((sw) => sw.classes('is-checked'))).toEqual([true, true, false])

    const agent = accountActionStates(rows[0])
    const ext = accountActionStates(rows[1])
    const loc = accountActionStates(rows[2])
    expect(agent.set_password.visible).toBe(false)
    expect(agent.bind_identity.visible).toBe(false)
    expect(ext.set_password).toMatchObject({ visible: true, disabled: true })
    expect(ext.disable_mfa).toMatchObject({ visible: true, disabled: false })
    expect(loc.disable_mfa.visible).toBe(false)
    expect(loc.enable).toMatchObject({ visible: true, disabled: false })
    expect(loc.disable.visible).toBe(false)
    // 沒有保護分類時沒有任何動作帶通知或被保護停用
    for (const states of [agent, ext, loc]) {
      for (const [key, s] of Object.entries(states)) {
        expect(s.notify, key).toBe(false)
        if (key !== 'set_password') expect(s.disabled, key).toBe(false)
      }
    }
  })

  it('編輯對話框已抽出：Users.vue 只剩審核範圍一個對話框模板', async () => {
    const src = await import('../Users.vue?raw')
    expect((src.default.match(/<el-dialog/g) || []).length).toBe(1)
    expect(src.default).not.toContain('roleDialogVisible')
  })
})

// passkey 加入後：停用 MFA 的可見條件改為「有任一種第二因子」；
// 能管理其他使用者、只有 passkey 的帳號在清單上標示
describe('Users 列表：passkey 與停用 MFA', () => {
  const rows = [
    {
      id: 16, username: 'chen.wei', kind: 'human', active: true, totp_enabled: false, passkey_count: 2,
      totp_required_missing: false, provisioning_origin: 'local', roles: [{ name: 'user' }],
    },
    {
      id: 22, username: 'ops.lead', full_name: '周立', kind: 'human', active: true, totp_enabled: false,
      passkey_count: 1, totp_required_missing: true, provisioning_origin: 'local', roles: [{ name: 'user' }],
    },
    {
      id: 30, username: 'none', kind: 'human', active: true, totp_enabled: false, passkey_count: 0,
      totp_required_missing: false, provisioning_origin: 'local', roles: [{ name: 'user' }],
    },
  ]
  beforeEach(() => {
    vi.clearAllMocks()
    getUserListMock.mockResolvedValue({ data: rows, total: rows.length })
    getRoleListMock.mockResolvedValue({ data: [] })
  })

  it('H-1 只有 passkey 的帳號也出現「停用 MFA」；沒有任何第二因子不出現', async () => {
    document.body.innerHTML = ''
    mountView()
    await flushPromises()
    const menus = Array.from(document.querySelectorAll('.el-dropdown__popper'))
    const has = (menu) => Array.from(menu.querySelectorAll('.el-dropdown-menu__item')).some((li) => li.textContent.includes('停用 MFA'))
    expect(menus.map(has)).toEqual([true, true, false])
    expect(accountActionStates(rows[0]).disable_mfa.visible).toBe(true)
    expect(accountActionStates(rows[2]).disable_mfa.visible).toBe(false)
    // 舊後端沒有 passkey_count：只看驗證器 App
    expect(accountActionStates({ id: 1, kind: 'human', totp_enabled: false }).disable_mfa.visible).toBe(false)
    expect(accountActionStates({ id: 1, kind: 'human', totp_enabled: true }).disable_mfa.visible).toBe(true)
  })

  it('H-7 只有 totp_required_missing 為真的列在帳號名下方有黃色標籤，其餘不標', async () => {
    const wrapper = mountView()
    await flushPromises()
    const tags = wrapper.findAll('[data-test="totp-required-missing"]')
    expect(tags).toHaveLength(1)
    expect(tags[0].text()).toBe('管理者尚未綁定驗證器 App')
    const row = wrapper.findAll('.el-table__row')[1]
    expect(row.text()).toContain('ops.lead')
    expect(row.find('[data-test="totp-required-missing"]').exists()).toBe(true)
  })

  it('清單缺 totp_required_missing（查詢失敗時欄位缺席）不標示', async () => {
    getUserListMock.mockResolvedValue({ data: [{ ...rows[1], totp_required_missing: undefined }], total: 1 })
    const wrapper = mountView()
    await flushPromises()
    expect(wrapper.find('[data-test="totp-required-missing"]').exists()).toBe(false)
  })
})

// 清單的「管理者尚未綁定驗證器 App」標籤排成一行，使用者名稱欄只在這一頁有標籤時放寬
describe('Users 列表：標籤不折行的欄寬', () => {
  const base = { kind: 'human', active: true, totp_enabled: false, provisioning_origin: 'local', roles: [{ name: 'user' }] }
  afterEach(async () => {
    const { setLanguage } = await import('@/i18n')
    setLanguage('zh-TW')
  })

  it('這一頁沒有標籤：使用者名稱欄維持 180', async () => {
    getUserListMock.mockResolvedValue({ data: [{ ...base, id: 1, username: 'a', totp_required_missing: false }], total: 1 })
    const wrapper = mountView()
    await flushPromises()
    expect(wrapper.vm.usernameColWidth).toBe(180)
    expect(wrapper.vm.kindColWidth).toBe(190)
  })

  it('有標籤：繁中與日文放寬到 190、英文 230（是否排成一行以截圖量測確認）', async () => {
    const { setLanguage } = await import('@/i18n')
    getUserListMock.mockResolvedValue({ data: [{ ...base, id: 22, username: 'ops.lead', passkey_count: 1, totp_required_missing: true }], total: 1 })
    const wrapper = mountView()
    await flushPromises()
    expect(wrapper.vm.usernameColWidth).toBe(190)
    expect(wrapper.vm.kindColWidth).toBe(180)
    setLanguage('en-US')
    await flushPromises()
    expect(wrapper.vm.usernameColWidth).toBe(230)
    expect(wrapper.vm.kindColWidth).toBe(140)
    setLanguage('ja-JP')
    await flushPromises()
    expect(wrapper.vm.usernameColWidth).toBe(190)
  })
})
