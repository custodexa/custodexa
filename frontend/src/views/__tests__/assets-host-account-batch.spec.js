import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { computed } from 'vue'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { createRouter, createMemoryHistory } from 'vue-router'
import ElementPlus from 'element-plus'
import Assets from '../Assets.vue'
import previewWrite from '@/directives/previewWrite'
import HostBatchWizard from '@/components/executor-host/HostBatchWizard.vue'
import SelectAllBar from '@/components/executor-host/SelectAllBar.vue'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'

// 資產頁的專用帳號批次：入口、跨頁選取、只有專用帳號管理權的人，以及列尾選單。

class ObserverStub {
  observe() {}
  disconnect() {}
  takeRecords() {
    return []
  }
}
vi.stubGlobal('MutationObserver', ObserverStub)
vi.stubGlobal('ResizeObserver', ObserverStub)
enableAutoUnmount(afterEach)
vi.setConfig({ testTimeout: 20_000 })

const STUB_ROWS = Symbol('invRows')
const tableStub = {
  name: 'ElTable',
  props: ['data'],
  provide() {
    return { [STUB_ROWS]: computed(() => this.data || []) }
  },
  template: '<div class="table-stub"><slot /></div>',
}
const tableColumnStub = {
  name: 'ElTableColumn',
  props: ['label', 'prop'],
  inject: { stubRows: { from: STUB_ROWS, default: null } },
  computed: {
    rows() {
      const v = this.stubRows
      if (!v) return []
      return Array.isArray(v) ? v : v.value || []
    },
  },
  template: `<div class="col-stub"><th>{{ label }}</th>
    <div v-for="(row, i) in rows" :key="i" class="cell-stub"><slot :row="row" :column="{}" :$index="i" /></div></div>`,
}
const stubs = {
  ElTable: tableStub,
  ElTableColumn: tableColumnStub,
  ElDropdown: { name: 'ElDropdown', emits: ['command'], template: '<div><slot /><slot name="dropdown" /></div>' },
  ElDropdownMenu: { template: '<div><slot /></div>' },
  ElDropdownItem: {
    props: ['disabled', 'command'],
    template: '<button type="button" :disabled="disabled"><slot /></button>',
  },
  'el-dialog': { props: ['modelValue'], template: '<div v-if="modelValue"><slot /><slot name="footer" /></div>' },
  'el-drawer': {
    props: ['modelValue'],
    template: '<div v-if="modelValue" class="drawer-stub"><slot name="header" /><slot /></div>',
  },
  'el-popover': { template: '<span><slot name="reference" /><span><slot /></span></span>' },
  'el-tooltip': { template: '<span><slot /></span>' },
  'el-collapse': { template: '<div><slot /></div>', props: ['modelValue'] },
  'el-collapse-item': { template: '<div><slot /></div>', props: ['title', 'name'] },
}

const getAssetListMock = vi.fn()
const getAssetMock = vi.fn()
const getInvMock = vi.fn()
vi.mock('@/api/assets', () => ({
  getAssetList: (...a) => getAssetListMock(...a),
  getAsset: (...a) => getAssetMock(...a),
  createAsset: vi.fn(),
  updateAsset: vi.fn(),
  deleteAsset: vi.fn(),
  getAssetHostKey: vi.fn().mockResolvedValue(null),
  resetAssetHostKey: vi.fn(),
  adoptAssetHostKey: vi.fn(),
  testAssetConnection: vi.fn(),
  getAssetGroups: vi.fn().mockResolvedValue({ data: [], total: 0 }),
  getAssetNodeTree: vi.fn().mockResolvedValue({ data: [] }),
  createAssetGroup: vi.fn(),
  updateAssetGroup: vi.fn(),
  deleteAssetGroup: vi.fn(),
  getAssetTags: vi.fn().mockResolvedValue({ data: [] }),
  renameAssetTag: vi.fn(),
  deleteAssetTag: vi.fn(),
}))
const getExecutorMock = vi.fn()
vi.mock('@/api/assetExecutor', () => ({
  getAssetExecutor: (...a) => getExecutorMock(...a),
  deleteAssetExecutor: vi.fn(),
  exportAssetExecutorPublicKey: vi.fn(),
  putAssetExecutor: vi.fn(),
}))
vi.mock('@/api/executorHostJobs', () => ({
  precheckHostJob: vi.fn(() => new Promise(() => {})),
  createHostJob: vi.fn(),
  getHostJob: vi.fn(),
  listHostJobItems: vi.fn(),
  cancelHostJob: vi.fn(),
}))
vi.mock('@/api/assetAccounts', () => ({
  listAssetAccounts: vi.fn().mockResolvedValue({ data: [{ id: 1, username: 'testuser', is_default: true }] }),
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
vi.mock('@/api/authorizations', () => ({ getEffectiveUsers: vi.fn().mockResolvedValue({ users: [] }) }))
vi.mock('@/api/securityPolicies', () => ({ getSecurityPolicies: vi.fn().mockResolvedValue({ data: [] }) }))
vi.mock('@/api/accessRequests', () => ({ createAccessRequest: vi.fn(), breakGlassConnect: vi.fn() }))
vi.mock('@/api/hostInventory', () => ({
  getAssetInventory: (...a) => getInvMock(...a),
  startInventoryScan: vi.fn(),
  reopenInventoryFinding: vi.fn(),
  ignoreInventoryFinding: vi.fn(),
}))

const sshRow = (o = {}) => ({
  id: 1, name: 'web-01', protocol: 'ssh', host: 'h1', port: 22, username: 'u', active: true,
  effective_rotation_channel: 'posix_ssh', ...o,
})
const body = (data) => ({
  data, total: data.length, page: 1, page_size: 20,
  management_scope: { effective_node_count: 1, inactive_node_count: 0, nodes: [] },
})

const openCalls = []
const dialogsStub = {
  name: 'HostSingleDialogs',
  props: ['assetId', 'host', 'executor'],
  emits: ['submitted'],
  methods: Object.fromEntries(['openProvision', 'openRedeploy', 'openRemove', 'openVerify'].map((m) => [m, function () {
    openCalls.push([m, this.assetId])
  }])),
  template: '<i />',
}

async function mountAt(url, perms, rows) {
  setCapabilitiesForTests(perms)
  getAssetListMock.mockResolvedValue(body(rows))
  const router = createRouter({ history: createMemoryHistory(), routes: ['/assets', '/executor-host-jobs/:id'].map((path) => ({ path, component: { template: '<i />' } })) })
  router.push(url)
  await router.isReady()
  const w = mount(Assets, {
    global: { plugins: [ElementPlus, router], stubs: { ...stubs, HostBatchWizard: true, HostSingleDialogs: dialogsStub }, directives: { 'preview-write': previewWrite } },
  })
  await flushPromises()
  return { w, router }
}

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear()
  resetCapabilities()
  getAssetMock.mockResolvedValue(sshRow())
  getInvMock.mockResolvedValue({ scan: null, coverage: [], fixed_notes: [], findings: [], total: 0, page: 1, page_size: 50 })
})
afterEach(() => resetCapabilities())

const PERMS = ['asset:view', 'asset:update', 'asset:executor-manage', 'ui:assets-global']
const rowsOf = (...ids) => ids.map((id) => sshRow({ id, name: `app-${id}` }))
const wizardIds = (w) => w.getComponent(HostBatchWizard).props('selectedIds')
const togglePage = async (w, on = true) => {
  w.vm.togglePage(on)
  await flushPromises()
}

describe('資產頁的專用帳號批次', () => {
  it('沒有管理專用帳號的權限：頁首鈕、批次列、列尾選單都沒有', async () => {
    const { w } = await mountAt('/assets', ['asset:view', 'asset:update'], rowsOf(1, 2))
    await togglePage(w)
    for (const id of ['host-batch-entry', 'host-batch-hint', 'batch-host-account', 'row-host-provision']) {
      expect(w.find(`[data-test="${id}"]`).exists(), id).toBe(false)
    }
  })

  it('沒有勾選時停用並寫下一步；勾選後可開精靈，帶入勾選的資產', async () => {
    const { w } = await mountAt('/assets', PERMS, rowsOf(1, 2, 3))
    expect(w.get('[data-test="host-batch-entry"]').attributes('disabled')).toBeDefined()
    expect(w.find('[data-test="host-batch-hint"]').exists()).toBe(true)
    w.vm.toggleRow({ id: 1 }, true)
    w.vm.toggleRow({ id: 3 }, true)
    await flushPromises()
    expect(w.find('[data-test="host-batch-hint"]').exists()).toBe(false)
    await w.get('[data-test="batch-host-account"]').trigger('click')
    expect(w.getComponent(HostBatchWizard).props('modelValue')).toBe(true)
    expect(wizardIds(w)).toEqual([1, 3])
  })

  it('只有專用帳號管理權的人也能勾選；搬移與刪除維持不可用', async () => {
    const { w } = await mountAt('/assets', ['asset:view', 'asset:executor-manage'], rowsOf(1, 2))
    await togglePage(w)
    expect(wizardIds(w)).toEqual([1, 2])
    expect(w.get('[data-test="batch-move"]').attributes('disabled')).toBeDefined()
    expect(w.get('[data-test="batch-delete"]').attributes('disabled')).toBeDefined()
  })

  it('選取篩選結果全部：逐頁讀、帶同一組篩選、去重；其他批次動作停用；改勾選就作廢', async () => {
    const { w } = await mountAt('/assets', PERMS, rowsOf(1, 2))
    const all = Array.from({ length: 150 }, (_, i) => i + 1)
    getAssetListMock.mockImplementation(({ page, page_size }) => Promise.resolve({
      ...body([]), data: rowsOf(...all.slice((page - 1) * page_size, page * page_size)), total: 150,
    }))
    w.vm.filterForm.search = 'app'
    await w.vm.fetchAssetList()
    await togglePage(w)
    getAssetListMock.mockClear()
    w.getComponent(SelectAllBar).vm.$emit('select-all')
    await flushPromises()
    expect(getAssetListMock.mock.calls.map(([p]) => [p.page, p.page_size, p.search])).toEqual([[1, 100, 'app'], [2, 100, 'app']])
    expect(wizardIds(w)).toEqual(all)
    expect(w.get('[data-test="batch-move"]').attributes('disabled')).toBeDefined()
    expect(w.get('[data-test="batch-delete"]').attributes('disabled')).toBeDefined()

    w.vm.toggleRow({ id: 1 }, false)
    await flushPromises()
    expect(wizardIds(w)).not.toContain(1)
    expect(wizardIds(w).length).toBeLessThan(150)
  })

  it('讀到一半失敗：寫明仍只選本頁，精靈只帶本頁', async () => {
    const { w } = await mountAt('/assets', PERMS, rowsOf(1, 2))
    getAssetListMock.mockResolvedValue({ ...body(rowsOf(1, 2)), total: 150 })
    await w.vm.fetchAssetList()
    await togglePage(w)
    getAssetListMock.mockRejectedValue(new Error('network'))
    w.getComponent(SelectAllBar).vm.$emit('select-all')
    await flushPromises()
    expect(w.get('[data-test="select-all-bar"]').attributes('data-state')).toBe('failed')
    expect(wizardIds(w)).toEqual([1, 2])
  })

  it('送出後到工作進度頁', async () => {
    const { w, router } = await mountAt('/assets', PERMS, rowsOf(1))
    w.getComponent(HostBatchWizard).vm.$emit('submitted', { id: 1300 })
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/executor-host-jobs/1300')
  })

  it('列尾選單：打開時讀那一列的狀態，已有專用帳號的可重新部署，按下開那一台的對話框', async () => {
    getExecutorMock.mockResolvedValue({
      configured: true, username: 'custodexa-exec', secret_type: 'ssh_key', source: 'generate', has_public_key: true, credential: {},
      deployment: { status: 'deployed', origin: 'created', source_state: 'unrestricted', source_count: 0 }, latest_host_item: null,
    })
    const { w } = await mountAt('/assets', PERMS, rowsOf(1, 2))
    expect(getExecutorMock).not.toHaveBeenCalled()
    await w.vm.openHostMenu(w.vm.assetList[1])
    await flushPromises()
    expect(getExecutorMock.mock.calls[0][0]).toBe(2)
    openCalls.length = 0
    w.vm.handleRowCommand('host:redeploy', w.vm.assetList[1])
    await flushPromises()
    expect(openCalls).toEqual([['openRedeploy', 2]])
  })
})
