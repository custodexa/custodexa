import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { computed } from 'vue'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { createRouter, createMemoryHistory } from 'vue-router'
import ElementPlus, { ElMessage, ElMessageBox } from 'element-plus'
import Assets from '../Assets.vue'
import { getAssetGroups, createAsset, updateAsset, testAssetConnection } from '@/api/assets'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import { grantFor } from '@/composables/__tests__/capabilityFixtures'
import i18n from '@/i18n'
import { riskLabel } from '@/utils/transportDisplay'

// happy-dom 的 MutationObserver 與 el-table key-render-helper 不相容，
// 以 no-op stub 取代（與 MyConnections.spec.js 同法）
class MutationObserverStub {
  observe() {}
  disconnect() {}
  takeRecords() {
    return []
  }
}
vi.stubGlobal('MutationObserver', MutationObserverStub)

// el-table 真渲染在 happy-dom 下極慢（欄寬計算／observer／sticky 機械），本檔每測
// 掛整頁曾達 3s 貼近 5s 上限，並行時隨機超時＝全量 flaky 唯一根因。
// 故以 stub 取代，但**保留欄位模板執行**：表頭出 <th>、每列跑 #default slot 並帶
// row scope，欄內渲染斷言（chips 收納、狀態 badge、風險標記、描述次行）驗證力不變。
// 注意：不採 KeyManagement.spec.js 的「整列 JSON」stub——本檔有「標籤只顯示前 2 個」
// 這類斷言，若把整列資料倒成文字，被收納的標籤反而會出現在 wrapper.text() 而假綠。
// 本檔每測掛整頁且從不卸載，殘留元件在 document 上累積，單測耗時隨進度單調上升
// （實測首測 0.3s、末測 12s）。逐測卸載使成本不隨測試序遞增。
enableAutoUnmount(afterEach)

// 全量高負載下偶發單測 5s 逾時（單跑穩綠）——負載型 flake 治標，非本檔測試不穩
// （慣例同 SessionDetail/AuditLogs/Alerts.spec.js）
vi.setConfig({ testTimeout: 20_000 })

const STUB_ROWS = Symbol('stubTableRows')

const tableStub = {
  name: 'ElTable',
  props: ['data'],
  provide() {
    return { [STUB_ROWS]: computed(() => this.data || []) }
  },
  template: `<div class="table-stub">
    <slot />
    <div v-if="!(data || []).length" class="table-empty-stub"><slot name="empty" /></div>
  </div>`,
}

const tableColumnStub = {
  name: 'ElTableColumn',
  props: ['label', 'prop', 'className'],
  inject: { stubRows: { from: STUB_ROWS, default: null } },
  computed: {
    // Options API 的 inject 會淺解 ref，故此處同時容忍「已解出的陣列」與「computed ref」
    rows() {
      const injected = this.stubRows
      if (!injected) return []
      return Array.isArray(injected) ? injected : injected.value || []
    },
  },
  template: `<div class="col-stub" :class="className">
    <th>{{ label }}</th>
    <div v-for="(row, i) in rows" :key="i" class="cell-stub">
      <slot :row="row" :column="{}" :$index="i">{{ prop ? row[prop] : '' }}</slot>
    </div>
  </div>`,
}

const tableStubs = { ElTable: tableStub, ElTableColumn: tableColumnStub }

const getAssetListMock = vi.fn()
const getAssetMock = vi.fn()

const getAssetTagsMock = vi.fn()

vi.mock('@/api/assets', () => ({
  getAssetNodeTree: vi.fn().mockResolvedValue({ data: [] }),
  getAssetList: (...args) => getAssetListMock(...args),
  getAsset: (...args) => getAssetMock(...args),
  createAsset: vi.fn(),
  updateAsset: vi.fn(),
  deleteAsset: vi.fn(),
  getAssetHostKey: vi.fn(),
  resetAssetHostKey: vi.fn(),
  adoptAssetHostKey: vi.fn(),
  testAssetConnection: vi.fn(),
  getAssetGroups: vi.fn().mockResolvedValue({ data: [], total: 0 }),
  createAssetGroup: vi.fn(),
  updateAssetGroup: vi.fn(),
  deleteAssetGroup: vi.fn(),
  getAssetTags: (...args) => getAssetTagsMock(...args),
  renameAssetTag: vi.fn(),
  deleteAssetTag: vi.fn(),
}))

// 編輯抽屜內嵌帳號表：它會自己去問帳號與憑證狀態。
// 不替身就會在單測裡打真 API（回 401 並拖慢每一案），且斷言與這些資料無關
vi.mock('@/api/assetAccounts', () => ({
  listAssetAccounts: vi.fn().mockResolvedValue({ data: [] }),
  createAssetAccount: vi.fn(),
  updateAssetAccount: vi.fn(),
  deleteAssetAccount: vi.fn(),
  setDefaultAssetAccount: vi.fn(),
}))

vi.mock('@/api/credentials', () => ({
  listCredentials: vi.fn().mockResolvedValue({ data: [], total: 0 }),
  rebindAccountCredential: vi.fn(),
  detachCredentialBinding: vi.fn(),
  createCredential: vi.fn(),
  updateCredential: vi.fn(),
}))

const getExecutorMock = vi.fn()
const deleteExecutorMock = vi.fn()
const getExecutorCheckMock = vi.fn()
vi.mock('@/api/assetExecutor', () => ({
  getAssetExecutor: (...a) => getExecutorMock(...a),
  deleteAssetExecutor: (...a) => deleteExecutorMock(...a),
  putAssetExecutor: vi.fn(),
  exportAssetExecutorPublicKey: vi.fn(),
  getExecutorLoginCheck: (...a) => getExecutorCheckMock(...a),
  runExecutorLoginCheck: vi.fn(),
}))

vi.mock('@/api/authorizations', () => ({
  getEffectiveUsers: vi.fn().mockResolvedValue({ users: [] }),
  // 節點樹在持授權能力時載入可授權節點候選
  getAuthorizationTargetOptions: vi.fn().mockResolvedValue({ data: [], total: 0 }),
}))

// 分組對話框開啟時查全域預設段位（唯讀回顯帶「目前：X」文案）
const getSecurityPoliciesMock = vi.fn()
vi.mock('@/api/securityPolicies', () => ({
  getSecurityPolicies: (...args) => getSecurityPoliciesMock(...args),
}))

const breakGlassConnectMock = vi.fn()
vi.mock('@/api/accessRequests', () => ({
  createAccessRequest: vi.fn(),
  breakGlassConnect: (...args) => breakGlassConnectMock(...args),
}))

const sampleAssets = {
  data: [
    {
      id: 1,
      name: 'ssh-server',
      protocol: 'ssh',
      host: 'ssh-test',
      port: 2222,
      username: 'testuser',
      active: true,
      permission: 'connect',
    },
    {
      id: 2,
      name: 'view-only-server',
      protocol: 'rdp',
      host: 'rdp-test',
      port: 3389,
      username: 'rdpuser',
      active: true,
      permission: 'view',
    },
  ],
  total: 2,
  page: 1,
  page_size: 20,
}

const setUserRoles = (roles) => {
  localStorage.setItem('user', JSON.stringify({ id: 7, username: 'tester', roles }))
  grantFor(roles)
}

const mountView = (extraStubs = {}) =>
  mount(Assets, {
    global: {
      plugins: [ElementPlus],
      stubs: { ...tableStubs, ...extraStubs },
    },
  })

describe('Assets 沒有資產檢視權限', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    getAssetListMock.mockResolvedValue(sampleAssets)
  })

  it('不發任何列表請求（含掛載後的篩選處理），只顯示說明，沒有副標與重新整理', async () => {
    setCapabilitiesForTests(['authorization:manage'])
    const wrapper = mountView()
    await flushPromises()
    wrapper.vm.handleFilter()
    wrapper.vm.handlePageChange()
    await wrapper.vm.fetchAssetList()
    await flushPromises()

    expect(getAssetListMock).not.toHaveBeenCalled()
    const text = wrapper.text()
    expect(text).toContain('你的角色沒有資產檢視權限')
    expect(text).toContain('一般使用者')
    expect(text).not.toContain('目前沒有你可以使用的主機')
    expect(text).not.toContain('你可以使用或管理的資產')
    expect(wrapper.find('.filter-bar').exists()).toBe(false)
    expect(wrapper.find('.tree-table-layout').exists()).toBe(false)
    expect(text).not.toContain('重新整理')
  })

  it('持 asset:view 時行為不變', async () => {
    setCapabilitiesForTests(['asset:view'])
    const wrapper = mountView()
    await flushPromises()

    expect(getAssetListMock).toHaveBeenCalled()
    expect(wrapper.find('.filter-bar').exists()).toBe(true)
    expect(wrapper.text()).not.toContain('你的角色沒有資產檢視權限')
  })
})

describe('Assets 授權狀態欄按角色顯示', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    getAssetListMock.mockResolvedValue(sampleAssets)
  })

  it('一般 user 顯示授權狀態欄，等級來自列表回應 permission 欄位', async () => {
    setUserRoles(['user'])
    const wrapper = mountView()
    await flushPromises()

    const text = wrapper.text()
    expect(text).toContain('授權狀態')
    // connect → 「連線」、view → 「檢視」（等級文字映射）
    expect(text).toContain('連線')
    expect(text).toContain('檢視')
    expect(text).not.toContain('未授權')
  })

  it('permission 欄位缺失時顯示「未授權」（防伺服端欄位缺漏靜默）', async () => {
    setUserRoles(['user'])
    getAssetListMock.mockResolvedValue({
      data: [{ id: 3, name: 'no-perm-server', protocol: 'ssh', host: 'h', port: 22, active: true }],
      total: 1,
      page: 1,
      page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.text()).toContain('未授權')
  })

  it.each([['admin'], ['auditor']])('%s 不顯示授權狀態欄', async (role) => {
    setUserRoles([role])
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.text()).not.toContain('授權狀態')
  })

  it('過濾表單不含 authorized_only（授權過濾由伺服端強制）', async () => {
    setUserRoles(['user'])
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.text()).not.toContain('僅已授權')
    const [params] = getAssetListMock.mock.calls[0]
    expect(params).not.toHaveProperty('authorized_only')
  })
})

describe('Assets 破窗緊急連線入口', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
  })

  const approvalAsset = (extra = {}) => ({
    data: [{
      id: 5, name: 'db-prod', protocol: 'ssh', host: 'h', port: 22,
      active: true, permission: 'connect', access_state: 'approval_required', ...extra,
    }],
    total: 1, page: 1, page_size: 20,
  })

  it('伺服端標註 break_glass_available 時，申請對話框內出現緊急連線次入口', async () => {
    setUserRoles(['user'])
    getAssetListMock.mockResolvedValue(approvalAsset({ break_glass_available: true }))
    const wrapper = mountView()
    await flushPromises()

    // 開申請對話框
    wrapper.vm.openApplyDialog(wrapper.vm.assetList[0])
    await flushPromises()
    expect(wrapper.text()).toContain('緊急連線（無法等待審核時）')
  })

  it('未標註 break_glass_available 時不出現緊急入口（藏入口）', async () => {
    setUserRoles(['user'])
    getAssetListMock.mockResolvedValue(approvalAsset({ break_glass_available: false }))
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.openApplyDialog(wrapper.vm.assetList[0])
    await flushPromises()
    expect(wrapper.text()).not.toContain('緊急連線（無法等待審核時）')
  })

  it('送出緊急連線帶 asset_id 與事由（不帶時長）', async () => {
    setUserRoles(['user'])
    getAssetListMock.mockResolvedValue(approvalAsset({ break_glass_available: true }))
    breakGlassConnectMock.mockResolvedValue({ id: 20, status: 'approved' })
    const openSpy = vi.fn()
    vi.stubGlobal('open', openSpy)

    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.openBreakGlassDialog(wrapper.vm.assetList[0])
    wrapper.vm.breakGlassReason = '線上服務中斷需立即處理'
    await flushPromises()
    await wrapper.vm.submitBreakGlass()

    expect(breakGlassConnectMock).toHaveBeenCalledWith({
      asset_id: 5,
      reason: '線上服務中斷需立即處理',
    })
    expect(openSpy).toHaveBeenCalledWith('/workspace?asset=5', '_blank')
  })
})

describe('Assets 節點樹與資產表單', () => {
  // el-dialog teleport 到 body，happy-dom 下 wrapper.text() 撈不到——
  // inline stub 讓對話框內容留在元件樹內供斷言
  const dialogStub = {
    props: ['modelValue'],
    template: '<div v-if="modelValue" class="dialog-stub"><slot /></div>',
  }
  // el-tree-select（teleported popper）happy-dom 下炸 render——stub 為占位
  const treeSelectStub = {
    name: 'ElTreeSelect',
    props: ['modelValue', 'data'],
    template: '<div class="tree-select-stub" />',
  }

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue(sampleAssets)
    getAssetGroups.mockResolvedValue({
      data: [
        { id: 15, name: '高敏審核組', parent_id: null, path: '高敏審核組', assets: [{ id: 1 }] },
        { id: 18, name: '一般組', parent_id: null, path: '一般組', assets: [] },
      ],
      total: 2,
    })
    getSecurityPoliciesMock.mockResolvedValue({
      data: [{ key: 'access_policy_default', type: 'enum', value: 'open' }],
    })
  })

  it('左樹取代分組對話框：頁面掛節點樹、無管理分組入口', async () => {
    const wrapper = mountView({
      'el-dialog': dialogStub,
      'el-tree-select': treeSelectStub,
      RouterLink: { template: '<a class="router-link-stub"><slot /></a>' },
    })
    await flushPromises()

    // 樹組件在（虛擬項「全部資產/未分組」由樹渲染）
    expect(wrapper.findComponent({ name: 'AssetNodeTree' }).exists()).toBe(true)
    expect(wrapper.text()).toContain('全部資產')
    // 舊分組管理對話框已移除（節點 CRUD 收斂於左樹）
    expect(wrapper.text()).not.toContain('管理分組')
    expect(wrapper.text()).not.toContain('資產分組管理')
  }, 15000)

  it('資產表單含掛載節點多選與連線政策，繼承選項帶目前全域值文案', async () => {
    const wrapper = mountView({
      'el-dialog': dialogStub,
      'el-tree-select': treeSelectStub,
      'el-select': {
        name: 'ElSelect',
        props: ['modelValue'],
        template: '<div class="select-stub"><slot /></div>',
      },
      'el-option': {
        name: 'ElOption',
        props: ['label', 'value'],
        template: '<div class="option-stub">{{ label }}</div>',
      },
      RouterLink: { template: '<a><slot /></a>' },
    })
    await flushPromises()

    // 開啟新增資產表單（dialogVisible watch 觸發全域政策載入）
    wrapper.vm.handleCreate()
    await flushPromises()

    const text = wrapper.text()
    expect(text).toContain('掛載節點')
    expect(text).toContain('連線政策')
    expect(text).toContain('跟隨全域設定（目前：不需申請）')
    expect(text).toContain('需審核人核准')
    // 表單掛載節點走 el-tree-select 多選
    expect(wrapper.findComponent({ name: 'ElTreeSelect' }).exists()).toBe(true)
  }, 15000)

  it('點選節點過濾右表（含子樹預設開）與未分組過濾', async () => {
    const wrapper = mountView({
      'el-dialog': dialogStub,
      'el-tree-select': treeSelectStub,
      RouterLink: { template: '<a><slot /></a>' },
    })
    await flushPromises()
    getAssetListMock.mockClear()

    // 點節點：帶 node_id、含子樹預設開（不送 include_subtree=false）
    wrapper.vm.handleNodeSelect({ id: 15, name: '高敏審核組', path: '高敏審核組' })
    await flushPromises()
    let params = getAssetListMock.mock.calls.at(-1)[0]
    expect(params.node_id).toBe(15)
    expect(params.include_subtree).toBeUndefined()
    expect(wrapper.text()).toContain('含子樹')

    // 顯式關含子樹
    wrapper.vm.includeSubtree = false
    await flushPromises()
    params = getAssetListMock.mock.calls.at(-1)[0]
    expect(params.include_subtree).toBe(false)

    // 未分組虛擬節
    wrapper.vm.handleNodeSelect('ungrouped')
    await flushPromises()
    params = getAssetListMock.mock.calls.at(-1)[0]
    expect(params.ungrouped).toBe(true)
    expect(params.node_id).toBeUndefined()
  }, 15000)

  it('建立資產未選任何節點時，成功訊息提示已置於未分組', async () => {
    createAsset.mockResolvedValue({ id: 9 })
    const successSpy = vi.spyOn(ElMessage, 'success').mockImplementation(() => {})

    const wrapper = mountView({
      'el-dialog': dialogStub,
      'el-tree-select': treeSelectStub,
      RouterLink: { template: '<a><slot /></a>' },
    })
    await flushPromises()

    wrapper.vm.handleCreate()
    await flushPromises()
    Object.assign(wrapper.vm.form, {
      name: 'new-asset',
      protocol: 'ssh',
      host: 'ssh-test',
      port: 22,
      username: 'testuser',
    })
    await wrapper.vm.handleSubmit()

    expect(createAsset).toHaveBeenCalled()
    expect(successSpy).toHaveBeenCalledWith('已新增資產，已置於未分組')
    successSpy.mockRestore()
  }, 15000)
})


describe('Assets 資產標籤', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    getAssetListMock.mockResolvedValue(sampleAssets)
    getAssetTagsMock.mockResolvedValue({
      data: [
        { name: 'DBA', count: 2 },
        { name: '生產', count: 1 },
      ],
    })
  })

  it('admin 顯示標籤篩選下拉；標籤欄 chips 最多 2＋「+N」收納、空顯示「—」', async () => {
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue({
      data: [
        { id: 1, name: 'tagged', protocol: 'ssh', host: 'h', port: 22, active: true, tags: 'a1,b2,c3,d4' },
        { id: 2, name: 'untagged', protocol: 'ssh', host: 'h', port: 22, active: true, tags: '' },
      ],
      total: 2, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.find('.tag-filter-select').exists()).toBe(true)
    const text = wrapper.text()
    expect(text).toContain('a1')
    expect(text).toContain('b2')
    expect(text).toContain('+2')
    expect(text).toContain('—')
    // 標籤清單端點已載入（篩選/表單/治理共用）
    expect(getAssetTagsMock).toHaveBeenCalled()
  })

  it('admin 掛載時能力尚未載入、之後才載入：載入後取標籤字典', async () => {
    resetCapabilities()
    const wrapper = mountView()
    await flushPromises()
    expect(getAssetTagsMock).not.toHaveBeenCalled()

    setUserRoles(['admin'])
    await flushPromises()
    expect(getAssetTagsMock).toHaveBeenCalled()
    expect(wrapper.exists()).toBe(true)
  })

  it('一般 user 不渲染標籤篩選下拉、不打標籤清單端點（伺服端 400/403 防護）', async () => {
    setUserRoles(['user'])
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.find('.tag-filter-select').exists()).toBe(false)
    expect(getAssetTagsMock).not.toHaveBeenCalled()
  })

  it('表單標籤含半形逗號拒絕建立（in-band 注入防護）', async () => {
    setUserRoles(['admin'])
    const warnSpy = vi.spyOn(ElMessage, 'warning').mockImplementation(() => {})
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.form.tagList = ['正常', 'a,b']
    await wrapper.vm.handleFormTagChange(['正常', 'a,b'])

    expect(wrapper.vm.form.tagList).toEqual(['正常'])
    expect(warnSpy).toHaveBeenCalledWith('標籤不得含逗號')
    warnSpy.mockRestore()
  })

  it('建立相似標籤時確認引導使用既有（Dba → 既有 DBA）', async () => {
    setUserRoles(['admin'])
    const confirmSpy = vi.spyOn(ElMessageBox, 'confirm').mockResolvedValue('confirm')
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.form.tagList = ['Dba']
    await wrapper.vm.handleFormTagChange(['Dba'])
    await flushPromises()

    expect(confirmSpy).toHaveBeenCalled()
    expect(wrapper.vm.form.tagList).toEqual(['DBA'])
    confirmSpy.mockRestore()
  })

  it('相似確認選「仍要建立」保留使用者輸入', async () => {
    setUserRoles(['admin'])
    const confirmSpy = vi.spyOn(ElMessageBox, 'confirm').mockRejectedValue('cancel')
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.form.tagList = ['DBA專用']
    await wrapper.vm.handleFormTagChange(['DBA專用'])
    await flushPromises()

    expect(wrapper.vm.form.tagList).toEqual(['DBA專用'])
    confirmSpy.mockRestore()
  })

  it('標籤篩選以逗號串接進列表參數（admin）', async () => {
    setUserRoles(['admin'])
    const wrapper = mountView()
    await flushPromises()
    getAssetListMock.mockClear()

    wrapper.vm.filterForm.tags = ['生產', 'DBA']
    wrapper.vm.handleFilter()
    await flushPromises()

    expect(getAssetListMock).toHaveBeenCalledWith(
      expect.objectContaining({ tags: '生產,DBA', page: 1 })
    )
  })
})

describe('Assets 資訊分層', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    getAssetTagsMock.mockResolvedValue({ data: [] })
  })

  it('admin 預設六欄：使用者/所屬節點/連測/傳輸不在預設集，狀態合併呈現', async () => {
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue({
      data: [{
        id: 1, name: 'pg-server', protocol: 'postgres', host: 'db-host', port: 5432,
        username: 'pguser', active: true, last_test_status: 'reachable',
        last_test_latency_ms: 12, last_test_at: '2026-07-20T00:00:00Z',
        node_paths: ['Prod / DB'],
      }],
      total: 1, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    const headers = wrapper.findAll('.list-panel th').map((th) => th.text())
    expect(headers).toContain('名稱')
    expect(headers).toContain('協議')
    expect(headers).toContain('主機')
    expect(headers).toContain('標籤')
    expect(headers).toContain('狀態')
    expect(headers).not.toContain('使用者')
    expect(headers).not.toContain('所屬節點')
    expect(headers).not.toContain('連測')
    expect(headers).not.toContain('傳輸')

    // 協議 chip 完整（class 掛專用 padding）＋連測結果併入狀態欄
    expect(wrapper.text()).toContain('POSTGRES')
    expect(wrapper.find('.protocol-col').exists()).toBe(true)
    expect(wrapper.find('.conn-badge.ok').text()).toContain('12ms')
  })

  it('狀態欄三態：>9999ms 短格式、不可達、未測佔位、測試中 spinner', async () => {
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue({
      data: [
        { id: 1, name: 'slow', protocol: 'ssh', host: 'h', port: 22, active: true, last_test_status: 'reachable', last_test_latency_ms: 12000, last_test_at: '2026-07-20T00:00:00Z' },
        { id: 2, name: 'down', protocol: 'ssh', host: 'h', port: 22, active: true, last_test_status: 'unreachable', last_test_at: '2026-07-20T00:00:00Z' },
        { id: 3, name: 'never', protocol: 'ssh', host: 'h', port: 22, active: true },
      ],
      total: 3, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.find('.conn-badge.ok').text()).toContain('>9s')
    expect(wrapper.find('.conn-badge.fail').text()).toContain('不可達')
    expect(wrapper.find('.conn-badge.muted').exists()).toBe(true)

    wrapper.vm.testingIds.add(3)
    await flushPromises()
    expect(wrapper.find('.conn-badge.testing').text()).toContain('測試中')
  })

  // 測試中態逐列獨立
  it('測試中態逐列獨立：兩列可同時 spinner，只禁用自己的測試入口', async () => {
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue({
      data: [
        { id: 1, name: 'a', protocol: 'ssh', host: 'h', port: 22, active: true },
        { id: 2, name: 'b', protocol: 'mysql', host: 'h', port: 3306, active: true },
      ],
      total: 2, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    wrapper.vm.testingIds.add(1)
    wrapper.vm.testingIds.add(2)
    await flushPromises()
    expect(wrapper.findAll('.conn-badge.testing').length).toBe(2)

    // 只有進行中的列被禁用；另一列的入口仍可點
    wrapper.vm.testingIds.delete(2)
    await flushPromises()
    expect(wrapper.vm.isTesting(1)).toBe(true)
    expect(wrapper.vm.isTesting(2)).toBe(false)
  })

  // DB 可達徽章須標明僅埠可達
  it('DB 協議可達徽章 tooltip 明示僅連接埠可達；非 DB 協議不加註', async () => {
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue({
      data: [
        { id: 1, name: 'pg', protocol: 'postgres', host: 'h', port: 5432, active: true, last_test_status: 'reachable', last_test_latency_ms: 12, last_test_at: '2026-07-20T00:00:00Z' },
        { id: 2, name: 'sshbox', protocol: 'ssh', host: 'h', port: 22, active: true, last_test_status: 'reachable', last_test_latency_ms: 12, last_test_at: '2026-07-20T00:00:00Z' },
      ],
      total: 2, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    const contents = wrapper.findAllComponents({ name: 'ElTooltip' })
      .map((c) => c.props('content'))
      .filter((c) => typeof c === 'string' && c.includes('測於'))
    expect(contents.some((c) => c.includes('僅代表連接埠可達'))).toBe(true)
    // 非 DB 協議維持原文案（不得全面加註而誤述 ssh 的驗證深度）
    expect(contents.some((c) => c.includes('12ms') && !c.includes('僅代表連接埠可達'))).toBe(true)
  })

  // 撥測失敗以撥測機器碼呈現，不得退化為「網路錯誤」
  it('撥測失敗顯示機器碼譯文；未收到回應顯示撥測未完成', async () => {
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue({
      data: [{ id: 1, name: 'pg', protocol: 'postgres', host: 'h', port: 5432, active: true }],
      total: 1, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    const warnSpy = vi.spyOn(ElMessage, 'warning').mockImplementation(() => {})
    testAssetConnection.mockResolvedValueOnce({
      success: false, code: 'RULE_ASSET_TEST_PROTOCOL_UNSUPPORTED', error_code: 'protocol_unsupported',
    })
    await wrapper.vm.handleTest({ id: 1 })
    await flushPromises()
    expect(warnSpy.mock.calls[0][0]).toContain('此協議尚未支援連線測試')
    expect(warnSpy.mock.calls[0][0]).not.toContain('網路錯誤')

    // 無 response（傳輸中斷／用戶端逾時）→ 撥測未完成，非通用網路錯誤
    const errSpy = vi.spyOn(ElMessage, 'error').mockImplementation(() => {})
    testAssetConnection.mockRejectedValueOnce(Object.assign(new Error('timeout of 35000ms exceeded'), { request: {} }))
    await wrapper.vm.handleTest({ id: 1 })
    await flushPromises()
    expect(errSpy.mock.calls[0][0]).toContain('撥測未完成')
    expect(errSpy.mock.calls[0][0]).not.toContain('網路錯誤')
  })

  it('一般 user：無狀態欄、停用資產顯示已停用且連線/申請入口封閉', async () => {
    setUserRoles(['user'])
    getAssetListMock.mockResolvedValue({
      data: [
        { id: 1, name: 'disabled-a', protocol: 'ssh', host: 'h', port: 22, active: false, permission: 'connect', access_state: 'connectable' },
        { id: 2, name: 'ok-a', protocol: 'ssh', host: 'h', port: 22, active: true, permission: 'connect', access_state: 'approval_required', break_glass_available: false },
      ],
      total: 2, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    const headers = wrapper.findAll('.list-panel th').map((th) => th.text())
    expect(headers).not.toContain('狀態')
    expect(headers).toContain('授權狀態')
    expect(wrapper.text()).toContain('已停用')

    // 停用資產（access_state=connectable 也不可連——active 優先）
    expect(wrapper.vm.canConnect({ active: false, access_state: 'connectable', permission: 'connect' })).toBe(false)
    expect(wrapper.vm.needsRequest({ active: false, access_state: 'approval_required' })).toBe(false)
    expect(wrapper.vm.isPendingRequest({ active: false, access_state: 'pending' })).toBe(false)
  })

  const APPLY_LABEL = '申請連線'
  it('只有檢視權的列：無申請按鈕、不顯示可申請狀態，連線入口提示只有檢視權限', async () => {
    setUserRoles(['user'])
    getAssetListMock.mockResolvedValue({
      data: [
        { id: 1, name: 'view-only-a', protocol: 'ssh', host: 'h', port: 22, active: true, permission: 'view' },
        { id: 2, name: 'needs-request-a', protocol: 'ssh', host: 'h', port: 22, active: true, permission: 'connect', access_state: 'approval_required' },
      ],
      total: 2, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    const viewOnly = { id: 1, active: true, permission: 'view' }
    expect(wrapper.vm.needsRequest(viewOnly)).toBe(false)
    expect(wrapper.vm.isPendingRequest(viewOnly)).toBe(false)
    expect(wrapper.vm.canConnect(viewOnly)).toBe(false)
    expect(wrapper.vm.connectTooltipContent(viewOnly)).toContain('只有這台主機的檢視權限')

    // 兩列都渲染，申請入口只出現在需申請的那一列（整頁恰一個）
    const text = wrapper.text()
    expect(text).toContain('view-only-a')
    expect(text).toContain('needs-request-a')
    expect(text.split(APPLY_LABEL).length - 1).toBe(1)
  })

  it('傳輸風險常駐行內標記：任何角色、不受欄位自訂影響', async () => {
    setUserRoles(['user'])
    getAssetListMock.mockResolvedValue({
      data: [{
        id: 1, name: 'risky', protocol: 'rdp', host: 'h', port: 3389, active: true,
        permission: 'connect',
        transmission_risks: [{ key: 'rdp_nocert', label: 'RDP 未驗憑證' }],
      }],
      total: 1, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.find('.host-risk').text()).toContain('風險 1')
  })

  it('齒輪加欄即時生效＋localStorage 角色分域持久化＋還原預設', async () => {
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue(sampleAssets)
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.findAll('.list-panel th').map((th) => th.text())).not.toContain('所屬節點')

    wrapper.vm.optionalColumns = ['nodes']
    await flushPromises()
    expect(wrapper.findAll('.list-panel th').map((th) => th.text())).toContain('所屬節點')
    expect(JSON.parse(localStorage.getItem('ot-assets-columns-admin-v1'))).toEqual(['nodes'])

    // 重新掛載讀回（持久化）
    const wrapper2 = mountView()
    await flushPromises()
    expect(wrapper2.findAll('.list-panel th').map((th) => th.text())).toContain('所屬節點')

    // 還原預設
    wrapper2.vm.resetColumnPrefs()
    await flushPromises()
    expect(wrapper2.findAll('.list-panel th').map((th) => th.text())).not.toContain('所屬節點')
    expect(localStorage.getItem('ot-assets-columns-admin-v1')).toBe(null)
  }, 20000)

  it('localStorage 壞值容錯回預設、user 角色 key 分域不吃 admin 偏好', async () => {
    localStorage.setItem('ot-assets-columns-admin-v1', '{bad json')
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue(sampleAssets)
    const wrapper = mountView()
    await flushPromises()
    expect(wrapper.vm.optionalColumns).toEqual([])

    // admin 存好偏好後，user 登入不受影響（角色分域）
    localStorage.setItem('ot-assets-columns-admin-v1', JSON.stringify(['username', 'nodes']))
    localStorage.clear()
    resetCapabilities()
    localStorage.setItem('ot-assets-columns-admin-v1', JSON.stringify(['username', 'nodes']))
    setUserRoles(['user'])
    const wrapper2 = mountView()
    await flushPromises()
    expect(wrapper2.vm.optionalColumns).toEqual([])
    // user 池不含 username：即使壞資料寫入 user key 也被池過濾
    localStorage.setItem('ot-assets-columns-user-v1', JSON.stringify(['username', 'nodes']))
    const wrapper3 = mountView()
    await flushPromises()
    expect(wrapper3.vm.optionalColumns).toEqual(['nodes'])
  }, 20000)

  it('名稱欄描述為空不渲染次行', async () => {
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue({
      data: [
        { id: 1, name: 'no-desc', protocol: 'ssh', host: 'h', port: 22, active: true, description: '' },
        { id: 2, name: 'with-desc', protocol: 'ssh', host: 'h', port: 22, active: true, description: '有描述' },
      ],
      total: 2, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.findAll('.asset-desc').length).toBe(1)
  }, 15000)
})

// 改密通道側車（資產表單）。
//
// 斷言重心：子欄的顯隱鏈（通道 → 連線方式 → 憑證驗證 → PEM）、編輯回填不逼人重貼
// CA、切協議清欄，以及送出 payload 的清空語義——WinRM 子欄在通道改離時必須送空值，
// 否則伺服端不會清殘值（它只在協議不相容時清空）。
describe('Assets 改密通道側車', () => {
  const dialogStub = {
    props: ['modelValue'],
    template: '<div v-if="modelValue" class="dialog-stub"><slot /></div>',
  }
  const treeSelectStub = {
    name: 'ElTreeSelect',
    props: ['modelValue', 'data'],
    template: '<div class="tree-select-stub" />',
  }
  const selectStub = {
    name: 'ElSelect',
    props: ['modelValue'],
    template: '<div class="select-stub"><slot /></div>',
  }
  const optionStub = {
    name: 'ElOption',
    props: ['label', 'value'],
    template: '<div class="option-stub">{{ label }}</div>',
  }

  const mountForm = async () => {
    const wrapper = mountView({
      'el-dialog': dialogStub,
      'el-tree-select': treeSelectStub,
      'el-select': selectStub,
      'el-option': optionStub,
      RouterLink: { template: '<a><slot /></a>' },
    })
    await flushPromises()
    return wrapper
  }

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue(sampleAssets)
    getAssetTagsMock.mockResolvedValue({ data: [] })
    getAssetGroups.mockResolvedValue({ data: [], total: 0 })
    getSecurityPoliciesMock.mockResolvedValue({
      data: [{ key: 'access_policy_default', type: 'enum', value: 'open' }],
    })
  })

  it('rdp 選 WinRM 才展開子欄；HTTPS 才顯示憑證驗證；指定 CA 才顯示 PEM', async () => {
    const wrapper = await mountForm()
    wrapper.vm.handleCreate()
    wrapper.vm.form.protocol = 'rdp'
    wrapper.vm.handleProtocolChange('rdp')
    await flushPromises()

    // rdp 預設「未設定」：入口在、子欄不在
    expect(wrapper.find('[data-test="rotation-channel-item"]').exists()).toBe(true)
    expect(wrapper.vm.form.rotation_channel).toBe('none')
    expect(wrapper.find('[data-test="winrm-scheme-item"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="rotation-ssh-port-item"]').exists()).toBe(false)

    wrapper.vm.form.rotation_channel = 'windows_winrm'
    await flushPromises()
    expect(wrapper.find('[data-test="winrm-scheme-item"]').exists()).toBe(true)
    expect(wrapper.find('[data-test="winrm-target-requirements"]').text()).toContain('AllowUnencrypted=false')
    // 預設 HTTPS＋系統信任：憑證驗證在、PEM 不在
    expect(wrapper.vm.form.winrm_scheme).toBe('https')
    expect(wrapper.find('[data-test="winrm-tls-mode-item"]').exists()).toBe(true)
    expect(wrapper.find('[data-test="winrm-ca-cert-item"]').exists()).toBe(false)

    wrapper.vm.form.winrm_tls_mode = 'ca'
    await flushPromises()
    expect(wrapper.find('[data-test="winrm-ca-cert-item"]').exists()).toBe(true)
    expect(wrapper.text()).toContain('只信任此 CA 簽發的伺服器憑證')

    // 切到 HTTP：憑證驗證與 PEM 一起收起，埠跟著換成 5985
    wrapper.vm.form.winrm_scheme = 'http'
    wrapper.vm.handleWinrmSchemeChange('http')
    await flushPromises()
    expect(wrapper.find('[data-test="winrm-tls-mode-item"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="winrm-ca-cert-item"]').exists()).toBe(false)
    expect(wrapper.vm.form.winrm_port).toBe(5985)

    // 改成 SSH → PowerShell：WinRM 子欄收起、改密 SSH 埠出現
    wrapper.vm.form.rotation_channel = 'windows_ssh'
    await flushPromises()
    expect(wrapper.find('[data-test="winrm-scheme-item"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="rotation-ssh-port-item"]').exists()).toBe(true)
  })

  it('連線方式切換只在埠仍是預設值時推導；使用者自填的埠不動', async () => {
    const wrapper = await mountForm()
    wrapper.vm.handleCreate()
    wrapper.vm.form.protocol = 'rdp'
    wrapper.vm.handleProtocolChange('rdp')
    wrapper.vm.form.rotation_channel = 'windows_winrm'
    wrapper.vm.form.winrm_port = 15986
    wrapper.vm.form.winrm_scheme = 'http'
    wrapper.vm.handleWinrmSchemeChange('http')
    expect(wrapper.vm.form.winrm_port).toBe(15986)

    wrapper.vm.form.winrm_port = 0
    wrapper.vm.form.winrm_scheme = 'https'
    wrapper.vm.handleWinrmSchemeChange('https')
    expect(wrapper.vm.form.winrm_port).toBe(5986)
  })

  it('編輯回填：has_winrm_ca_cert 時 PEM 欄顯示「已設定」且留空不擋送出', async () => {
    const wrapper = await mountForm()
    wrapper.vm.handleEdit({
      id: 9,
      name: 'win-app-01',
      protocol: 'rdp',
      host: '192.0.2.17',
      port: 3389,
      username: 'Administrator',
      active: true,
      rotation_channel: 'windows_winrm',
      effective_rotation_channel: 'windows_winrm',
      winrm_scheme: 'https',
      winrm_port: 5986,
      winrm_tls_mode: 'ca',
      has_winrm_ca_cert: true,
    })
    await flushPromises()

    expect(wrapper.vm.form.rotation_channel).toBe('windows_winrm')
    expect(wrapper.vm.form.winrm_tls_mode).toBe('ca')
    // 本體不回顯，只提示已設定
    expect(wrapper.vm.form.winrm_ca_cert).toBe('')
    expect(wrapper.find('[data-test="winrm-ca-cert-item"]').text()).toContain('已設定')
    expect(wrapper.find('[data-test="winrm-ca-cert-item"]').text()).toContain('留空')
    // 留空＝維持既有：payload 不帶 winrm_ca_cert 鍵（伺服端視為不動）
    const payload = wrapper.vm.buildRotationChannelPayload()
    expect(payload.rotation_channel).toBe('windows_winrm')
    expect(payload.winrm_tls_mode).toBe('ca')
    expect('winrm_ca_cert' in payload).toBe(false)
    // 貼入新內容即替換
    wrapper.vm.form.winrm_ca_cert = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
    expect(wrapper.vm.buildRotationChannelPayload().winrm_ca_cert).toContain('BEGIN CERTIFICATE')
  })

  it('新建時指定 CA 而 PEM 留空：表單驗證擋下（編輯態已有憑證不擋）', async () => {
    const wrapper = await mountForm()
    wrapper.vm.handleCreate()
    wrapper.vm.form.protocol = 'rdp'
    wrapper.vm.handleProtocolChange('rdp')
    wrapper.vm.form.rotation_channel = 'windows_winrm'
    wrapper.vm.form.winrm_tls_mode = 'ca'
    await flushPromises()

    const rule = wrapper.vm.formRules.winrm_ca_cert[0]
    const errors = []
    rule.validator({}, '', (e) => e && errors.push(e.message))
    expect(errors).toEqual(['指定 CA 時須提供 CA 憑證（PEM）'])

    // 編輯態已有憑證：留空放行
    wrapper.vm.isEdit = true
    wrapper.vm.form.has_winrm_ca_cert = true
    const errors2 = []
    rule.validator({}, '', (e) => e && errors2.push(e.message))
    expect(errors2).toEqual([])
  })

  it('切協定清欄：WinRM 設定在改離 rdp 時回出廠值，回到 rdp 是「未設定」而非殘值', async () => {
    const wrapper = await mountForm()
    wrapper.vm.handleCreate()
    wrapper.vm.form.protocol = 'rdp'
    wrapper.vm.handleProtocolChange('rdp')
    wrapper.vm.form.rotation_channel = 'windows_winrm'
    wrapper.vm.form.winrm_scheme = 'http'
    wrapper.vm.form.winrm_port = 15985
    wrapper.vm.form.winrm_ca_cert = 'PEM'
    wrapper.vm.form.rotation_ssh_port = 2222

    wrapper.vm.form.protocol = 'vnc'
    wrapper.vm.handleProtocolChange('vnc')
    await flushPromises()
    expect(wrapper.vm.form.rotation_channel).toBe('')
    expect(wrapper.vm.form.winrm_scheme).toBe('https')
    expect(wrapper.vm.form.winrm_port).toBe(5986)
    expect(wrapper.vm.form.winrm_ca_cert).toBe('')
    expect(wrapper.vm.form.rotation_ssh_port).toBe(22)
    expect(wrapper.find('[data-test="rotation-channel-item"]').exists()).toBe(false)

    wrapper.vm.form.protocol = 'rdp'
    wrapper.vm.handleProtocolChange('rdp')
    await flushPromises()
    expect(wrapper.vm.form.rotation_channel).toBe('none')
    expect(wrapper.find('[data-test="winrm-scheme-item"]').exists()).toBe(false)
  })

  it('送出 payload：通道非 WinRM 時 WinRM 子欄送空值；http 不送 TLS 模式；非 ca 不送 PEM', async () => {
    const wrapper = await mountForm()
    wrapper.vm.handleCreate()
    wrapper.vm.form.protocol = 'rdp'
    wrapper.vm.handleProtocolChange('rdp')

    // http：TLS 模式與 PEM 送空
    wrapper.vm.form.rotation_channel = 'windows_winrm'
    wrapper.vm.form.winrm_scheme = 'http'
    wrapper.vm.form.winrm_port = 5985
    wrapper.vm.form.winrm_tls_mode = 'ca'
    wrapper.vm.form.winrm_ca_cert = 'PEM'
    expect(wrapper.vm.buildRotationChannelPayload()).toEqual({
      rotation_channel: 'windows_winrm',
      winrm_scheme: 'http',
      winrm_port: 5985,
      winrm_tls_mode: '',
      winrm_ca_cert: '',
      rotation_ssh_port: 0,
    })

    // https＋ca：PEM 照送
    wrapper.vm.form.winrm_scheme = 'https'
    wrapper.vm.form.winrm_port = 5986
    expect(wrapper.vm.buildRotationChannelPayload()).toMatchObject({
      winrm_tls_mode: 'ca',
      winrm_ca_cert: 'PEM',
    })

    // 改成 SSH → PowerShell：WinRM 四欄全送空值（讓伺服端清殘值），改密 SSH 埠照送
    wrapper.vm.form.rotation_channel = 'windows_ssh'
    wrapper.vm.form.rotation_ssh_port = 2222
    expect(wrapper.vm.buildRotationChannelPayload()).toEqual({
      rotation_channel: 'windows_ssh',
      winrm_scheme: '',
      winrm_port: 0,
      winrm_tls_mode: '',
      winrm_ca_cert: '',
      rotation_ssh_port: 2222,
    })

    // 未設定：全部清空
    wrapper.vm.form.rotation_channel = 'none'
    expect(wrapper.vm.buildRotationChannelPayload()).toEqual({
      rotation_channel: 'none',
      winrm_scheme: '',
      winrm_port: 0,
      winrm_tls_mode: '',
      winrm_ca_cert: '',
      rotation_ssh_port: 0,
    })
  })

  it('ssh 資產：Windows 開關＝通道 windows_ssh，關閉送空字串（依協議推導 POSIX）', async () => {
    const wrapper = await mountForm()
    wrapper.vm.handleCreate()
    await flushPromises()
    expect(wrapper.find('[data-test="windows-ssh-item"]').exists()).toBe(true)
    expect(wrapper.find('[data-test="rotation-channel-item"]').exists()).toBe(false)
    expect(wrapper.vm.windowsSshEnabled).toBe(false)
    expect(wrapper.vm.buildRotationChannelPayload().rotation_channel).toBe('')

    wrapper.vm.windowsSshEnabled = true
    expect(wrapper.vm.form.rotation_channel).toBe('windows_ssh')
    expect(wrapper.vm.buildRotationChannelPayload()).toMatchObject({
      rotation_channel: 'windows_ssh',
      // ssh 資產沿主埠，不送改密 SSH 埠
      rotation_ssh_port: 0,
    })

    // 編輯回填：有效通道 windows_ssh 的 ssh 資產開關為開
    wrapper.vm.handleEdit({
      id: 3, name: 'win-jump', protocol: 'ssh', host: 'h', port: 22, username: 'ops', active: true,
      effective_rotation_channel: 'windows_ssh',
    })
    await flushPromises()
    expect(wrapper.vm.windowsSshEnabled).toBe(true)
    wrapper.vm.handleEdit({
      id: 1, name: 'ssh-server', protocol: 'ssh', host: 'h', port: 22, username: 'u', active: true,
      effective_rotation_channel: 'posix_ssh',
    })
    expect(wrapper.vm.windowsSshEnabled).toBe(false)
  })

  const winrm = {
    rotation_channel: 'windows_winrm', winrm_scheme: 'https', winrm_port: 15986,
    winrm_tls_mode: 'ca', has_winrm_ca_cert: true,
  }
  const editChannel = async (asset, change) => {
    updateAsset.mockResolvedValue({ data: { code: 0, data: {} } })
    const wrapper = await mountForm()
    wrapper.vm.handleEdit({
      id: 31, name: 'server', protocol: 'ssh', host: 'server.example', port: 22,
      username: 'ops', active: true, ...asset,
    })
    await flushPromises()
    change(wrapper.vm)
    await flushPromises()
    await wrapper.vm.handleSubmit()
    expect(updateAsset).toHaveBeenCalledTimes(1)
    return updateAsset.mock.calls[0][1]
  }

  it.each([
    ['SSH WinRM', winrm],
    ['SSH none', { rotation_channel: 'none' }],
    ['SSH Windows OpenSSH', { rotation_channel: 'windows_ssh' }],
    ['RDP WinRM', { ...winrm, protocol: 'rdp', port: 3389 }],
  ])('只改名稱保留原通道與連線設定：%s', async (_, asset) => {
    const payload = await editChannel(asset, ({ form }) => { form.name = 'renamed' })
    expect(payload.name).toBe('renamed')
    for (const field of ['rotation_channel', 'winrm_scheme', 'winrm_port', 'winrm_tls_mode', 'winrm_ca_cert', 'rotation_ssh_port']) {
      expect(payload).not.toHaveProperty(field)
    }
  })

  it.each([
    [winrm, true, 'windows_ssh'],
    [{ rotation_channel: 'windows_ssh' }, false, ''],
  ])('編輯 SSH 切換 Windows 開關時送出通道並清除舊設定 %o', async (asset, enabled, channel) => {
    const payload = await editChannel(asset, (vm) => { vm.windowsSshEnabled = enabled })
    expect(payload).toMatchObject({
      rotation_channel: channel, winrm_scheme: '', winrm_port: 0,
      winrm_tls_mode: '', winrm_ca_cert: '', rotation_ssh_port: 0,
    })
  })

  it('編輯 RDP 只改改密 SSH 埠也送出通道與新埠', async () => {
    const payload = await editChannel(
      { protocol: 'rdp', port: 3389, rotation_channel: 'windows_ssh', rotation_ssh_port: 2222 },
      ({ form }) => { form.rotation_ssh_port = 2201 },
    )
    expect(payload).toMatchObject({ rotation_channel: 'windows_ssh', rotation_ssh_port: 2201 })
  })

  it('編輯 RDP 改成 SSH，通道從不改密重設為依協議推導', async () => {
    const payload = await editChannel({ protocol: 'rdp', port: 3389, rotation_channel: 'none' }, (vm) => {
      vm.form.protocol = 'ssh'
      vm.handleProtocolChange('ssh')
    })
    expect(payload).toMatchObject({
      protocol: 'ssh', rotation_channel: '', winrm_scheme: '', winrm_port: 0,
      winrm_tls_mode: '', winrm_ca_cert: '', rotation_ssh_port: 0,
    })
  })

  it('編輯 RDP 改成 SSH 後選回同一通道，仍清掉 RDP 專用的改密埠', async () => {
    const payload = await editChannel({ protocol: 'rdp', port: 3389, rotation_channel: 'windows_ssh' }, (vm) => {
      vm.form.protocol = 'ssh'
      vm.handleProtocolChange('ssh')
      vm.windowsSshEnabled = true
    })
    expect(payload).toMatchObject({ protocol: 'ssh', rotation_channel: 'windows_ssh', rotation_ssh_port: 0 })
  })

  it.each([
    { winrm_port: 25986 },
    { winrm_tls_mode: 'system', winrm_ca_cert: '' },
    { winrm_ca_cert: 'replacement-ca' },
  ])('編輯 RDP 只改 WinRM 子欄仍送出新設定 %o', async (change) => {
    const payload = await editChannel({ ...winrm, protocol: 'rdp', port: 3389 }, ({ form }) => {
      Object.assign(form, change)
    })
    expect(payload).toMatchObject({ rotation_channel: 'windows_winrm', winrm_scheme: 'https', ...change })
    if (!('winrm_ca_cert' in change)) expect(payload).not.toHaveProperty('winrm_ca_cert')
  })

  it('資料庫資產編輯儲存：已設 db_native 只改名稱時照送 db_native；未設通道者不帶通道欄位', async () => {
    updateAsset.mockResolvedValue({ data: { code: 0, data: {} } })
    const wrapper = await mountForm()
    wrapper.vm.handleEdit({
      id: 21, name: 'mysql-app', protocol: 'mssql', host: 'db.example', port: 1433,
      username: 'app', active: true,
      rotation_channel: 'db_native', effective_rotation_channel: 'db_native',
    })
    await flushPromises()
    expect(wrapper.vm.form.rotation_channel).toBe('db_native')
    wrapper.vm.form.name = 'mysql-app-renamed'
    await wrapper.vm.handleSubmit()

    expect(updateAsset).toHaveBeenCalled()
    const [id, payload] = updateAsset.mock.calls.at(-1)
    expect(id).toBe(21)
    expect(payload.name).toBe('mysql-app-renamed')
    expect(payload.rotation_channel).toBe('db_native')
    expect(Object.keys(payload)).not.toContain('winrm_scheme')

    // 從未設定通道的資料庫資產：維持不帶欄位，伺服端不動
    wrapper.vm.handleEdit({
      id: 22, name: 'pg-report', protocol: 'postgres', host: 'db.example', port: 5432,
      username: 'ro', active: true, effective_rotation_channel: 'none',
    })
    await flushPromises()
    wrapper.vm.form.name = 'pg-report-renamed'
    await wrapper.vm.handleSubmit()
    const [, payload2] = updateAsset.mock.calls.at(-1)
    expect(Object.keys(payload2)).not.toContain('rotation_channel')
  })
})

// 資料庫資產的改密通道選擇與未加密提示（斷言以 i18n 鍵與 data-test 為準）
describe('Assets 資料庫帳號自行改密', () => {
  const dialogStub = {
    props: ['modelValue'],
    template: '<div v-if="modelValue" class="dialog-stub"><slot /></div>',
  }
  const treeSelectStub = {
    name: 'ElTreeSelect',
    props: ['modelValue', 'data'],
    template: '<div class="tree-select-stub" />',
  }
  // 可聚焦的 select 替身：focus() 把焦點交給內部 input，供「前往 TLS 模式」斷言
  const selectStub = {
    name: 'ElSelect',
    props: ['modelValue'],
    template: '<div class="select-stub"><input class="select-stub__input" /><slot /></div>',
    methods: {
      focus() {
        this.$el.querySelector('input').focus()
      },
    },
  }
  const optionStub = {
    name: 'ElOption',
    props: ['label', 'value'],
    template: '<div class="option-stub">{{ label }}</div>',
  }

  const mountForm = async () => {
    const wrapper = mountView({
      'el-dialog': dialogStub,
      'el-tree-select': treeSelectStub,
      'el-select': selectStub,
      'el-option': optionStub,
      RouterLink: { template: '<a><slot /></a>' },
    })
    await flushPromises()
    return wrapper
  }

  const createDB = async (protocol, extra = {}) => {
    const wrapper = await mountForm()
    wrapper.vm.handleCreate()
    Object.assign(wrapper.vm.form, {
      name: 'orders-db', protocol, host: '10.20.1.15', port: 3306, username: 'app', password: 'pw',
      ...extra,
    })
    await flushPromises()
    return wrapper
  }

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    setUserRoles(['admin'])
    getAssetListMock.mockResolvedValue(sampleAssets)
    getAssetGroups.mockResolvedValue({ data: [], total: 0 })
    getSecurityPoliciesMock.mockResolvedValue({
      data: [{ key: 'access_policy_default', type: 'enum', value: 'open' }],
    })
  })

  it('mysql 出現改密通道選單，位置在 TLS 模式之後、允許資料庫清單之前；redis 與 vnc 不出現', async () => {
    const wrapper = await createDB('mysql')
    const html = wrapper.html()
    const tls = html.indexOf('data-test="db-tls-mode-item"')
    const channel = html.indexOf('data-test="db-rotation-channel"')
    const allowed = html.indexOf('data-test="allowed-databases"')
    expect(tls).toBeGreaterThan(-1)
    expect(channel).toBeGreaterThan(tls)
    expect(allowed).toBeGreaterThan(channel)

    for (const protocol of ['redis', 'vnc']) {
      wrapper.vm.form.protocol = protocol
      await flushPromises()
      expect(wrapper.find('[data-test="db-rotation-channel"]').exists()).toBe(false)
    }
  })

  it('db_native＋TLS 預設：出現未加密警示，內文帶 TLS 預設檔位的既有文案', async () => {
    const tSpy = vi.spyOn(i18n.global, 't')
    const wrapper = await createDB('mysql', { db_tls_mode: '', rotation_channel: 'db_native' })
    expect(wrapper.find('[data-test="db-rotation-unencrypted"]').exists()).toBe(true)
    expect(wrapper.find('[data-test="db-rotation-encrypted"]').exists()).toBe(false)
    const bodyCall = tSpy.mock.calls.find(([key]) => key === 'assets.dbRotation.unencryptedBody')
    expect(bodyCall).toBeTruthy()
    expect(bodyCall[1]).toEqual({ mode: i18n.global.t('assets.tlsDefault') })
    expect(tSpy.mock.calls.some(([key]) => key === 'assets.tlsDefault')).toBe(true)
    tSpy.mockRestore()
  })

  it('TLS 模式空值：欄位顯示「預設」檔位名（與警示同一說法），不顯示佔位字；值仍為空字串', async () => {
    // 用真的 el-select：替身不會重現空字串被當成未選而顯示 placeholder
    const wrapper = mountView({
      'el-dialog': dialogStub,
      'el-tree-select': treeSelectStub,
      RouterLink: { template: '<a><slot /></a>' },
    })
    await flushPromises()
    wrapper.vm.handleCreate()
    Object.assign(wrapper.vm.form, {
      name: 'orders-db', protocol: 'mysql', host: '10.20.1.15', port: 3306, username: 'app', password: 'pw',
      db_tls_mode: '', rotation_channel: 'db_native',
    })
    await flushPromises()
    const tlsDefault = i18n.global.t('assets.tlsDefault')
    const tlsItem = wrapper.find('[data-test="db-tls-mode-item"]')
    expect(tlsItem.find('.el-select__placeholder').classes()).not.toContain('is-transparent')
    expect(tlsItem.find('.el-select__placeholder').text()).toBe(tlsDefault)
    expect(wrapper.find('[data-test="db-rotation-unencrypted-body"]').text()).toContain(tlsDefault)
    expect(wrapper.vm.form.db_tls_mode).toBe('')

    // 改密通道「不使用」的值也是空字串：同樣顯示選項名而非佔位字
    wrapper.vm.form.rotation_channel = ''
    await flushPromises()
    const channelItem = wrapper.find('[data-test="db-rotation-channel-item"]')
    expect(channelItem.find('.el-select__placeholder').text()).toBe(i18n.global.t('assets.dbRotation.optionNone'))
    expect(wrapper.vm.form.rotation_channel).toBe('')
  })

  it('TLS 改為加密檔位：警示消失、改為加密說明行（不經儲存）', async () => {
    const wrapper = await createDB('postgres', { db_tls_mode: '', rotation_channel: 'db_native' })
    expect(wrapper.find('[data-test="db-rotation-unencrypted"]').exists()).toBe(true)
    wrapper.vm.form.db_tls_mode = 'verify-ca'
    await flushPromises()
    expect(wrapper.find('[data-test="db-rotation-unencrypted"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="db-rotation-encrypted"]').exists()).toBe(true)
    expect(createAsset).not.toHaveBeenCalled()
  })

  it('按「前往 TLS 模式」：焦點移到 TLS 模式欄位，TLS 模式的值不變', async () => {
    const wrapper = await createDB('mysql', { db_tls_mode: 'disable', rotation_channel: 'db_native' })
    document.body.appendChild(wrapper.element)
    await wrapper.find('[data-test="db-rotation-go-tls"]').trigger('click')
    await flushPromises()
    const tlsItem = wrapper.find('[data-test="db-tls-mode-item"]').element
    expect(tlsItem.contains(document.activeElement)).toBe(true)
    expect(wrapper.vm.form.db_tls_mode).toBe('disable')
  })

  it('「這個方式的限制」預設收合，展開後五條皆渲染', async () => {
    const wrapper = await createDB('mssql', { rotation_channel: 'db_native' })
    expect(wrapper.find('[data-test="db-rotation-limits"]').exists()).toBe(true)
    for (let n = 1; n <= 5; n += 1) {
      expect(wrapper.find(`[data-test="db-rotation-limit-${n}"]`).exists()).toBe(false)
    }
    await wrapper.find('[data-test="db-rotation-limits-toggle"]').trigger('click')
    for (let n = 1; n <= 5; n += 1) {
      const li = wrapper.find(`[data-test="db-rotation-limit-${n}"]`)
      expect(li.exists()).toBe(true)
      expect(li.text()).toBe(i18n.global.t(`assets.dbRotation.limit${n}`))
    }
  })

  it('以未加密的 db_native 儲存：不跳確認框，payload 帶 db_native', async () => {
    createAsset.mockResolvedValue({ id: 31 })
    const confirmSpy = vi.spyOn(ElMessageBox, 'confirm')
    vi.spyOn(ElMessage, 'success').mockImplementation(() => {})
    const wrapper = await createDB('postgres', { port: 5432, db_tls_mode: 'disable', rotation_channel: 'db_native' })
    await wrapper.vm.handleSubmit()
    expect(createAsset).toHaveBeenCalled()
    expect(createAsset.mock.calls.at(-1)[0].rotation_channel).toBe('db_native')
    expect(confirmSpy).toHaveBeenCalledTimes(0)
    confirmSpy.mockRestore()
  })

  it('列表：資料庫改密未加密的風險項以 riskLabel 顯示在風險說明內', async () => {
    getAssetListMock.mockResolvedValue({
      data: [{
        id: 41, name: 'orders-db', protocol: 'mysql', host: 'h', port: 3306, active: true,
        permission: 'connect',
        transmission_risks: [{ key: 'db_tls_disabled' }, { key: 'db_rotation_unencrypted' }],
      }],
      total: 1, page: 1, page_size: 20,
    })
    const wrapper = mountView()
    await flushPromises()
    expect(wrapper.find('.host-risk').text()).toBe(i18n.global.t('assets.riskCount', 2))
    // 風險說明在 tooltip 的 content 插槽；就地展開插槽的 vnode 取文字
    const tip = wrapper.findAllComponents({ name: 'ElTooltip' }).find((c) => c.find('.host-risk').exists())
    expect(tip).toBeTruthy()
    const collect = (nodes) =>
      (Array.isArray(nodes) ? nodes : [nodes]).flatMap((n) => {
        if (n == null) return []
        if (typeof n === 'string') return [n.trim()]
        return typeof n.children === 'string' ? [n.children.trim()] : collect(n.children)
      })
    const texts = collect(tip.vm.$slots.content())
    expect(texts).toContain(riskLabel({ key: 'db_rotation_unencrypted' }))
  })
})

// 專用帳號區塊的動作即時生效，不經抽屜表單：動作後關抽屜不得出現放棄修改確認
describe('ExecutorSectionNotDirty', () => {
  const dialogStub = {
    props: ['modelValue'],
    template: '<div v-if="modelValue" class="dialog-stub"><slot /></div>',
  }

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    setUserRoles(['admin'])
    setCapabilitiesForTests(['asset:view', 'asset:update', 'credential:manage', 'asset:executor-manage'])
    getAssetListMock.mockResolvedValue(sampleAssets)
    getAssetGroups.mockResolvedValue({ data: [], total: 0 })
    getSecurityPoliciesMock.mockResolvedValue({
      data: [{ key: 'access_policy_default', type: 'enum', value: 'open' }],
    })
    getExecutorMock.mockResolvedValue({
      configured: true, account_id: 7, username: 'cx-exec', secret_type: 'ssh_key', source: 'generate',
      has_public_key: true, fingerprint: 'SHA256:x', credential: { credential_id: 31 },
    })
    deleteExecutorMock.mockResolvedValue({})
  })

  it('清除專用帳號後取消抽屜：不跳確認框，抽屜關閉', async () => {
    const confirmSpy = vi.spyOn(ElMessageBox, 'confirm')
    const wrapper = mountView({ 'el-dialog': dialogStub, RouterLink: { template: '<a><slot /></a>' } })
    await flushPromises()
    wrapper.vm.handleEdit({
      id: 1, name: 'ssh-server', protocol: 'ssh', host: 'h', port: 22, username: 'u', active: true,
    })
    await flushPromises()
    expect(wrapper.vm.drawerVisible).toBe(true)
    getExecutorMock.mockResolvedValue({ configured: false })
    await wrapper.get('[data-test="executor-clear"]').trigger('click')
    await wrapper.get('[data-test="executor-clear-confirm-btn"]').trigger('click')
    await flushPromises()
    expect(deleteExecutorMock).toHaveBeenCalledTimes(1)
    wrapper.findComponent({ name: 'AssetEditDrawerContent' }).vm.$emit('cancel')
    await flushPromises()
    expect(confirmSpy).toHaveBeenCalledTimes(0)
    expect(wrapper.vm.drawerVisible).toBe(false)
    confirmSpy.mockRestore()
  })
})

// 編輯深連結：?edit 與 ?focus 依落點表捲動，結束後兩個參數都清掉
describe('EditFocusTargets', () => {
  const dialogStub = {
    props: ['modelValue'],
    template: '<div v-if="modelValue" class="dialog-stub"><slot /></div>',
  }
  let scrollSpy

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    setUserRoles(['admin'])
    setCapabilitiesForTests(['asset:view', 'asset:update', 'credential:manage', 'asset:executor-manage'])
    getAssetListMock.mockResolvedValue(sampleAssets)
    getAssetGroups.mockResolvedValue({ data: [], total: 0 })
    getSecurityPoliciesMock.mockResolvedValue({
      data: [{ key: 'access_policy_default', type: 'enum', value: 'open' }],
    })
    getAssetMock.mockResolvedValue({
      id: 5, name: 'ssh-server', protocol: 'ssh', host: 'h', port: 22, username: 'u', active: true,
    })
    getExecutorMock.mockResolvedValue({ configured: false })
    scrollSpy = vi.fn()
    Element.prototype.scrollIntoView = scrollSpy
  })

  const openWith = async (query) => {
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/assets', component: { template: '<div />' } }],
    })
    await router.push({ path: '/assets', query })
    await router.isReady()
    const wrapper = mount(Assets, {
      attachTo: document.body,
      global: {
        plugins: [ElementPlus, router],
        stubs: { ...tableStubs, 'el-dialog': dialogStub, RouterLink: { template: '<a><slot /></a>' } },
      },
    })
    await flushPromises()
    await new Promise((r) => setTimeout(r, 50))
    await flushPromises()
    return { wrapper, router }
  }

  it('?edit=5 捲到主機金鑰區塊（既有行為），結束後參數清掉', async () => {
    const { router } = await openWith({ edit: '5' })
    expect(getAssetMock).toHaveBeenCalledWith(5)
    expect(router.currentRoute.value.query).toEqual({})
  })

  it('?edit=5&focus=executor 捲到專用帳號區塊，結束後兩個參數都清掉', async () => {
    const { router } = await openWith({ edit: '5', focus: 'executor' })
    const targets = scrollSpy.mock.instances.map((el) => el.getAttribute?.('data-focus'))
    expect(targets).toContain('executor')
    expect(router.currentRoute.value.query).toEqual({})
  })

  it('新分頁深連結：能力比區塊晚載入時，區塊仍出現、捲到並聚焦區塊標題', async () => {
    resetCapabilities()
    const { router } = await openWith({ edit: '5', focus: 'executor' })
    expect(document.querySelector('[data-test="executor-section"]')).toBeNull()
    setCapabilitiesForTests(['asset:view', 'asset:update', 'credential:manage', 'asset:executor-manage'])
    await flushPromises()
    expect(document.querySelector('[data-test="executor-section"]')).not.toBeNull()
    // 落點等待以逾時收尾（測試環境的 MutationObserver 為替身）
    await new Promise((r) => setTimeout(r, 2100))
    await flushPromises()
    const targets = scrollSpy.mock.instances.map((el) => el.getAttribute?.('data-focus'))
    expect(targets).toContain('executor')
    expect(document.activeElement?.getAttribute('data-test')).toBe('executor-title')
    expect(router.currentRoute.value.query).toEqual({})
  }, 10000)

  it('?edit=5&focus=executor-test-login 捲到專用帳號區塊並聚焦「測試登入」鈕，兩個參數都清掉', async () => {
    getExecutorMock.mockResolvedValue({
      configured: true, account_id: 7, username: 'cx-exec', secret_type: 'ssh_key', source: 'generate',
      credential: { credential_id: 31, credential_name: 'x', shared_credential: false, binding_count: 1 },
      has_public_key: true, fingerprint: 'SHA256:abcd',
    })
    getExecutorCheckMock.mockResolvedValue({ tested: false, stale: false, success: false, code: '', method: '', inventory_read: '' })
    const { router } = await openWith({ edit: '5', focus: 'executor-test-login' })
    // 落點等待以逾時收尾（測試環境的 MutationObserver 為替身）
    await new Promise((r) => setTimeout(r, 5200))
    await flushPromises()
    const targets = scrollSpy.mock.instances.map((el) => el.getAttribute?.('data-focus'))
    expect(targets).toContain('executor')
    expect(document.activeElement?.getAttribute('data-focus')).toBe('executor-test-login')
    expect(router.currentRoute.value.query).toEqual({})
  }, 15000)

  it('同一資產關閉抽屜再開：專用帳號區塊重新讀取', async () => {
    const { wrapper } = await openWith({ edit: '5' })
    const calls = getExecutorMock.mock.calls.length
    expect(calls).toBeGreaterThan(0)
    wrapper.vm.drawerVisible = false
    await flushPromises()
    await wrapper.vm.handleEdit({ id: 5, name: 'ssh-server', protocol: 'ssh', host: 'h', port: 22, username: 'u', active: true })
    await flushPromises()
    expect(getExecutorMock.mock.calls.length).toBe(calls + 1)
  })

  it('未知的 focus 值退回主機金鑰，參數照清', async () => {
    const { router } = await openWith({ edit: '5', focus: 'nope' })
    const targets = scrollSpy.mock.instances.map((el) => el.getAttribute?.('data-focus'))
    expect(targets).not.toContain('executor')
    expect(router.currentRoute.value.query).toEqual({})
  })
})
