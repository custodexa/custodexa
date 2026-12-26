import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { reactive } from 'vue'
import ElementPlus, { ElMessage, ElNotification } from 'element-plus'
import AuditLogs from '../AuditLogs.vue'
import zhTW from '@/i18n/locales/zh-TW.json'
import enUS from '@/i18n/locales/en-US.json'
import jaJP from '@/i18n/locales/ja-JP.json'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import { grantFor, permissionsFor } from '@/composables/__tests__/capabilityFixtures'

// 本檔每測掛整頁且從不卸載，殘留元件在 document 上累積，單測耗時隨進度單調
// 上升——全量並行時末幾格逼近 vitest 20s 上限而間歇轉紅（單跑穩綠）。
// 與 Assets.spec.js 同型根因，治法相同：逐測卸載使成本不隨測試序遞增。
enableAutoUnmount(afterEach)

// happy-dom 的 MutationObserver 與 el-table key-render-helper 不相容，
// 以 no-op stub 取代（不影響渲染結果驗證）
class MutationObserverStub {
  observe() {}
  disconnect() {}
  takeRecords() {
    return []
  }
}
vi.stubGlobal('MutationObserver', MutationObserverStub)

// 全量 ElementPlus + 多 el-table 掛載貼近預設 5s 上限，放寬本檔 timeout
vi.setConfig({ testTimeout: 20_000 })

// 由某個設定的記錄連結進頁時，網址上的篩選要被讀走。逐測改寫 query 即可。
// reactive：頁面監聽 route.query，同頁改網址（側欄徽章、抽屜連結）也要套用
const routeState = reactive({ query: {} })
const routerPushMock = vi.fn()
vi.mock('vue-router', () => ({
  useRoute: () => routeState,
  useRouter: () => ({ push: routerPushMock }),
}))

const getAuditLogsMock = vi.fn()
const createAuditExportJobMock = vi.fn()
const getDailyReviewsMock = vi.fn()
const getDailyReviewStatusMock = vi.fn()
const getDailyReviewPendingMock = vi.fn()
const getDailyReviewPendingCountMock = vi.fn()
const getDailyReviewDayMock = vi.fn()
const getDailyReviewStatsMock = vi.fn()
const getAuditFailuresMock = vi.fn()
const acceptPermissionStateMock = vi.fn()
const verifyAuditIntegrityMock = vi.fn()

const getAuditLogMock = vi.fn()
vi.mock('@/api/audit', () => ({
  getAuditLogs: (...args) => getAuditLogsMock(...args),
  getAuditLog: (...args) => getAuditLogMock(...args),
}))

vi.mock('@/api/auditExport', () => ({
  createAuditExportJob: (...args) => createAuditExportJobMock(...args),
}))

vi.mock('@/api/dailyReviews', () => ({
  getDailyReviews: (...args) => getDailyReviewsMock(...args),
  getDailyReviewStatus: (...args) => getDailyReviewStatusMock(...args),
  getDailyReviewPending: (...args) => getDailyReviewPendingMock(...args),
  getDailyReviewPendingCount: (...args) => getDailyReviewPendingCountMock(...args),
  getDailyReviewDay: (...args) => getDailyReviewDayMock(...args),
  getDailyReviewStats: (...args) => getDailyReviewStatsMock(...args),
  signDailyReview: vi.fn(),
}))

vi.mock('@/api/auditFailures', () => ({
  getAuditFailures: (...args) => getAuditFailuresMock(...args),
  acceptPermissionState: (...args) => acceptPermissionStateMock(...args),
}))

vi.mock('@/api/auditIntegrity', () => ({
  verifyAuditIntegrity: (...args) => verifyAuditIntegrityMock(...args),
}))

const sampleReviews = [
  {
    review_date: '2026-07-12T00:00:00Z',
    reviewer_name: 'auditor1',
    snapshot_json:
      '{"date":"2026-07-12","login_failures":2,"unreviewed_alerts":1,"high_risk_ops":3}',
    note: '無異常',
    created_at: '2026-07-12T09:30:00Z',
  },
]

const sampleFailures = [
  {
    mechanism: 'syslog',
    started_at: '2026-07-12T08:00:00Z',
    ended_at: null,
    cause: 'connection refused',
    details: 'dial tcp 10.0.0.9:514',
  },
  {
    mechanism: 'audit_db',
    started_at: '2026-07-10T02:00:00Z',
    ended_at: '2026-07-10T02:05:00Z',
    cause: 'disk full',
    details: '',
  },
]

const setUserRoles = (roles) => {
  localStorage.setItem('user', JSON.stringify({ username: 'tester', roles }))
  grantFor(roles)
}

const mountAuditLogs = () =>
  mount(AuditLogs, {
    global: {
      plugins: [ElementPlus],
    },
  })

describe('AuditLogs', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    routeState.query = {}
    getAuditLogsMock.mockResolvedValue({ data: [], total: 0 })
    getDailyReviewsMock.mockResolvedValue({ data: { items: [], total: 0 } })
    getDailyReviewStatusMock.mockResolvedValue({ data: { enabled: true, pending_count: 0, overdue_count: 0 } })
    getDailyReviewPendingMock.mockResolvedValue({ data: { items: [], total: 0 } })
    getDailyReviewPendingCountMock.mockResolvedValue({ data: { count: 0, overdue_count: 0 } })
    getDailyReviewStatsMock.mockResolvedValue({ data: null })
    getDailyReviewDayMock.mockResolvedValue({ data: { date: '2026-10-07', status: 'pending', unreviewed_alerts: [], login_failures: { total: 0, items: [] }, high_risk_ops: { total: 0, items: [] } } })
    getAuditFailuresMock.mockResolvedValue({ data: { items: [], total: 0 } })
  })

  const request = { id: 1, action: 'cancel', resource: 'executor_host_job', resource_id: 1290, status: 'success', created_at: '2026-12-20T08:00:00Z' }
  async function cancelRows(...rows) {
    setUserRoles(['auditor'])
    getAuditLogsMock.mockResolvedValue({ data: rows, total: rows.length })
    const wrapper = mountAuditLogs()
    await flushPromises()
    return wrapper
  }

  it('由人重試的稽核明細連回原工作查 token，無工作權限只顯示編號', async () => {
    const row = { ...request, action: 'update', details: { operation: 'executor_host_job_submit', job_id: 1302, retry_of_job_id: 1301, item_count: 2, action: 'provision' } }
    const w = await cancelRows(row)
    w.vm.showDetails(row)
    await flushPromises()
    const origin = w.get('[data-test="audit-host-retryOf"]')
    expect(origin.text()).toBe('#1301')
    expect(origin.find('button').exists()).toBe(false)
    setCapabilitiesForTests(['asset:executor-manage'])
    await flushPromises()
    await origin.get('button').trigger('click')
    expect(routerPushMock).toHaveBeenCalledWith('/executor-host-jobs/1301')
  })

  it('無明細的取消請求在列表和詳情顯示主機工作', async () => {
    const w = await cancelRows(request)
    expect(w.get('.audit-action-tag').text()).toBe('取消主機工作')
    expect(w.get('[data-test="audit-summary"]').text()).toBe('取消工作 #1290')
    w.vm.showDetails(request)
    await flushPromises()
    expect(w.get('.el-descriptions').text()).toContain('取消主機工作')
  })

  it('409 沒有排隊項目時請人核對狀態', async () => {
    const w = await cancelRows({ ...request, resource_id: 1294, status: 'failure', status_code: 409 })
    expect(w.get('[data-test="audit-summary"]').text()).toBe('工作 #1294 的取消請求失敗，請核對工作狀態')
  })

  it('提交後讀取失敗仍並列實際取消台數', async () => {
    const w = await cancelRows({ ...request, status: 'failure' }, {
      ...request, id: 2, action: 'update',
      details: JSON.stringify({ operation: 'executor_host_job_cancel', job_id: 1290, cancelled_count: 8 }),
    })
    expect(w.findAll('[data-test="audit-summary"]').map(n => n.text())).toEqual([
      '工作 #1290 的取消請求失敗，請核對工作狀態', '取消工作 #1290：排隊中的 8 台不再執行',
    ])
  })

  it('撤回連線申請維持原名與空摘要', async () => {
    const w = await cancelRows({ ...request, resource: 'access_request' })
    expect(w.get('.audit-action-tag').text()).toBe('撤回申請')
    expect(w.get('[data-test="audit-summary"]').text()).toBe('-')
  })

  it('首次記錄告警落地時帶操作與起訖時間', async () => {
    const params = { action: 'host_key_first_trust', start_time: '2026-12-23T05:00:00Z', end_time: '2026-12-24T00:00:00.000Z' }
    routeState.query = { tab: 'logs', ...params }
    await cancelRows()
    expect(getAuditLogsMock).toHaveBeenCalledWith(expect.objectContaining(params))
  })

  it('首次記錄工作背景 IP 與觸發方式出現在日誌', async () => {
    const row = { id: 7, action: 'host_key_first_trust', resource: 'asset', asset_id: 8, resource_id: 8, status: 'success',
      created_at: '2026-12-20T08:00:00Z', api_token_id: 3, api_token_name: 'deploy',
      details: JSON.stringify({ executor_host_job_id: 42, path: 'executor_host_provision', host: 'edge.example', port: 22,
        asset_name: 'edge-01', algorithm: 'ssh-ed25519', fingerprint: 'SHA256:example', account_id: 4, correlation_id: 'example' }) }
    const w = await cancelRows(row)
    expect(w.get('.el-table').text()).toContain('—（由工作在背景執行）')
    w.vm.showDetails(row)
    await flushPromises()
    expect(w.get('[data-test="audit-host-trigger"]').text()).toBe('由 API token 送出的工作')
    expect(w.get('[data-test="audit-host-asset"]').text()).toBe('edge-01')
  })

  it('不把物件原型當成網址操作值', async () => {
    routeState.query = { tab: 'logs', action: 'constructor' }
    await cancelRows()
    expect(getAuditLogsMock.mock.calls.at(-1)[0].action).not.toBe('constructor')
  })

  it('兩種取消共用篩選值', async () => {
    const w = await cancelRows(request)
    const option = w.findAllComponents({ name: 'ElOption' }).find(o => o.props('value') === 'cancel')
    expect(option.props('label')).toBe('撤回申請／取消主機工作')
    w.vm.filters.action = option.props('value')
    w.vm.handleSearch()
    await flushPromises()
    expect(getAuditLogsMock).toHaveBeenLastCalledWith(expect.objectContaining({ action: 'cancel' }))
  })

  // 擋：沒有變更明細的系統紀錄（保留清除等）只剩一個空的「變更詳情」標題
  it('沒有 changes 的紀錄列原因與格式化的詳細資訊，不列變更詳情', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()

    wrapper.vm.showDetails({
      id: 11,
      status: 'success',
      action: 'delete',
      resource: 'retention',
      created_at: '2026-10-07T01:00:00Z',
      details: '{"target":"audit_logs","deleted":42,"days":180}',
      reason_code: 'retention_purge',
      reason_params: { target: 'audit_logs', deleted: '42', days: '180' },
    })
    await flushPromises()

    const labels = wrapper.findAll('.el-descriptions__label').map((n) => n.text())
    expect(labels).toContain('原因')
    expect(labels).toContain('詳細資訊')
    expect(labels).not.toContain('變更詳情')
    expect(wrapper.find('[data-test="log-reason"]').text()).toBe('保留期限清除：操作日誌超過 180 天的資料，刪除 42 筆')
    expect(wrapper.find('[data-test="log-details-raw"]').text()).toBe('{\n  "target": "audit_logs",\n  "deleted": 42,\n  "days": 180\n}')
  })

  it('有 changes 的紀錄照舊列變更詳情，不列原因與詳細資訊', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()

    wrapper.vm.showDetails({
      id: 12,
      status: 'success',
      action: 'update',
      resource: 'asset',
      created_at: '2026-10-07T01:00:00Z',
      path: '/api/v1/assets/3',
      details: JSON.stringify({ changes: [{ field: 'name', old: 'web-1', new: 'web-2' }] }),
    })
    await flushPromises()

    const labels = wrapper.findAll('.el-descriptions__label').map((n) => n.text())
    expect(labels).toContain('變更詳情')
    expect(labels).not.toContain('原因')
    expect(labels).not.toContain('詳細資訊')
    expect(wrapper.find('.change-item').text()).toContain('web-1')
    expect(wrapper.find('.change-item').text()).toContain('web-2')
  })

  // 首用路徑實走發現：成功的操作也可能帶訊息，掛在「錯誤訊息」底下並塗紅，
  // 會讓一筆成功的紀錄在稽核眼裡讀成失敗
  it('成功的紀錄把訊息放在附註，失敗的仍是錯誤訊息', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()

    wrapper.vm.showDetails({
      id: 1,
      status: 'success',
      action: 'update',
      resource: 'security_policy',
      created_at: '2026-09-09T01:02:03Z',
      error_msg: '已改以備援管道送出',
    })
    await flushPromises()

    let labels = wrapper.findAll('.el-descriptions__label').map((n) => n.text())
    expect(labels).toContain('附註')
    expect(labels).not.toContain('錯誤訊息')
    expect(wrapper.find('.el-alert').classes()).toContain('el-alert--info')

    wrapper.vm.showDetails({
      id: 2,
      status: 'failure',
      action: 'update',
      resource: 'security_policy',
      created_at: '2026-09-09T01:02:03Z',
      error_msg: '寫入失敗',
    })
    await flushPromises()

    labels = wrapper.findAll('.el-descriptions__label').map((n) => n.text())
    expect(labels).toContain('錯誤訊息')
    expect(labels).not.toContain('附註')
    expect(wrapper.find('.el-alert').classes()).toContain('el-alert--error')
  })

  it('經由 API token 的紀錄：使用者欄第二行標示 token 名稱', async () => {
    setUserRoles(['auditor'])
    getAuditLogsMock.mockResolvedValue({
      data: [
        { id: 31, username: 'ops-chen', user_id: 57, action: 'create', resource: 'asset', status: 'success', created_at: '2026-11-13T05:58:02Z', api_token_id: 41, api_token_name: 'terraform-prod-apply' },
        { id: 32, username: 'ops-chen', user_id: 57, action: 'update', resource: 'asset', status: 'success', created_at: '2026-11-13T05:41:00Z' },
      ],
      total: 2,
    })
    const wrapper = mountAuditLogs()
    await flushPromises()
    const marks = wrapper.findAll('[data-test="audit-via-token"]')
    expect(marks).toHaveLength(1)
    expect(marks[0].text()).toContain('API token')
    expect(marks[0].text()).toContain('terraform-prod-apply')
  })

  it('經由 API token 的詳情：列出編號、授權角色、到期；帳號已刪除時註明名稱為當時紀錄', async () => {
    setUserRoles(['auditor'])
    // 與後端一致：詳情是列本身的欄位攤平在頂層，另加 api_token 物件（不包在 data 之下）
    getAuditLogMock.mockResolvedValue({
      id: 33,
      action: 'create',
      resource: 'asset',
      api_token_id: 9,
      api_token_name: 'ci-legacy',
      api_token: { id: 9, name: 'ci-legacy', granted_roles: [{ role_id: 5, name: '資產管理員', level: 'read_write' }], access: 'read_write', expires_at: null, owner_deleted: true },
    })
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails({ id: 33, status: 'success', action: 'create', resource: 'asset', created_at: '2026-11-13T05:58:02Z', user_id: 0, api_token_id: 9, api_token_name: 'ci-legacy' })
    await flushPromises()
    expect(getAuditLogMock).toHaveBeenCalledWith(33)
    expect(wrapper.find('[data-test="audit-detail-via-token"]').text()).toContain('API token「ci-legacy」')
    const meta = wrapper.find('[data-test="audit-detail-via-token-meta"]').text()
    expect(meta).toContain('API token 編號 9')
    expect(meta).not.toContain('授權角色')
    expect(meta).toContain('到期 永不到期')
    expect(wrapper.get('[data-test="audit-detail-via-token-access"]').text()).toBe('權限讀寫')
    expect(wrapper.get('[data-test="audit-detail-via-token-roles"]').text()).toBe('授權角色：資產管理員 讀寫')
    expect(meta).toContain('名稱為當時紀錄；帳號已刪除')
  })

  it('經由 API token 的詳情：內建角色名轉成譯名；token 列已不存在時不寫「永不到期」', async () => {
    setUserRoles(['auditor'])
    getAuditLogMock.mockResolvedValueOnce({
      id: 36,
      api_token_id: 41,
      api_token_name: 'terraform-prod-apply',
      api_token: { id: 41, name: 'terraform-prod-apply', granted_roles: [{ role_id: 1, name: 'admin', level: 'read_write' }, { role_id: 12, name: 'ci-reader', level: 'read' }], access: 'mixed', expires_at: '2027-02-11T15:59:59Z', owner_deleted: false },
    })
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails({ id: 36, status: 'success', action: 'create', resource: 'asset', created_at: '2026-11-13T05:58:02Z', user_id: 57, api_token_id: 41, api_token_name: 'terraform-prod-apply' })
    await flushPromises()
    // 「經由」拆成三行：編號與到期、權限總結、每個授權角色與它的層級
    expect(wrapper.get('[data-test="audit-detail-via-token-access"] [data-test="access-tag"]').text()).toBe('部分讀寫')
    const roleTags = wrapper.findAll('[data-test="audit-detail-via-token-roles"] .via-token__role')
    expect(roleTags.map((r) => r.text())).toEqual(['管理員 讀寫', 'ci-reader 唯讀'])

    getAuditLogMock.mockResolvedValueOnce({
      id: 37,
      api_token_id: 9,
      api_token_name: 'ci-legacy',
      api_token: { id: 9, name: 'ci-legacy', granted_roles: [], expires_at: null, owner_deleted: true },
    })
    wrapper.vm.showDetails({ id: 37, status: 'success', action: 'create', resource: 'asset', created_at: '2026-11-13T05:58:02Z', user_id: 0, api_token_id: 9, api_token_name: 'ci-legacy' })
    await flushPromises()
    const meta = wrapper.find('[data-test="audit-detail-via-token-meta"]').text()
    expect(meta).not.toContain('永不到期')
    expect(meta).toBe('API token 編號 9 · 名稱為當時紀錄；帳號已刪除')
    expect(wrapper.find('[data-test="audit-detail-via-token-access"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="audit-detail-via-token-roles"]').exists()).toBe(false)
  })

  it('建立 API token 的事件：變更詳情列出名稱、權限、每個授權角色與層級、到期，不另列原始 details', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails({
      id: 51,
      status: 'success',
      action: 'create',
      resource: 'api_token',
      resource_id: 52,
      created_at: '2026-11-27T02:12:40Z',
      user_id: 57,
      username: 'ops-chen',
      details: JSON.stringify({
        token_id: 52,
        token_name: 'terraform-prod-apply-2',
        owner_user_id: 57,
        owner_username: 'ops-chen',
        granted_roles: [
          { role_id: 5, name: '資產管理員', builtin_key: 'asset_admin', level: 'read_write' },
          { role_id: 9, name: '授權管理員', builtin_key: 'authz_admin', level: 'read' },
        ],
        expires_at: '2027-02-25T15:59:59Z',
        never_expires: false,
        privileged: false,
        access: 'mixed',
      }),
    })
    await flushPromises()
    const block = wrapper.get('[data-test="audit-detail-token-create"]')
    expect(block.text()).toContain('terraform-prod-apply-2')
    expect(block.get('[data-test="audit-detail-token-create-access"]').text()).toBe('部分讀寫')
    const roles = block.findAll('[data-test="audit-detail-token-create-roles"] .via-token__role').map((r) => r.text())
    expect(roles).toEqual(['資產管理員 讀寫', '授權管理員 唯讀'])
    expect(wrapper.find('[data-test="log-details-raw"]').exists()).toBe(false)
    // 這一列沒有原因碼：不得把請求路徑當成「原因」列出
    expect(wrapper.find('[data-test="log-reason"]').exists()).toBe(false)
    expect(wrapper.findAll('.el-descriptions__label').map((n) => n.text())).not.toContain('原因')
  })

  // 擋：唯讀 token 被拒與端點不開放的拒絕在詳情裡分不出來
  it('API token 在閘門被拒的紀錄：原因列分別寫出唯讀與端點不開放', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    const cases = [
      ['authz_api_token_read_only', 'read_only', '這個 API token 設為唯讀，不能執行會改變資料的操作'],
      ['authz_api_token_forbidden_route', 'forbidden_route', 'API token 不能使用這個功能'],
    ]
    for (const [code, basis, text] of cases) {
      wrapper.vm.showDetails({
        id: 60,
        status: 'denied',
        status_code: 403,
        method: 'POST',
        action: 'create',
        resource: 'asset',
        path: '/api/v1/assets',
        created_at: '2026-12-02T06:00:03Z',
        user_id: 57,
        username: 'ops-chen',
        api_token_id: 49,
        api_token_name: 'drift-check',
        details: JSON.stringify({ denial: 'api_token', basis }),
        reason_code: code,
      })
      await flushPromises()
      expect(wrapper.get('[data-test="log-reason"]').text()).toBe(text)
    }
  })

  it('撤銷 API token 的事件不帶權限：照舊列原始 details', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails({
      id: 52,
      status: 'success',
      action: 'api_token_revoked',
      resource: 'api_token',
      created_at: '2026-11-27T02:12:40Z',
      user_id: 57,
      details: JSON.stringify({ token_id: 52, token_name: 'terraform-prod-apply-2', owner_user_id: 57, owner_username: 'ops-chen', revoke_note: '' }),
    })
    await flushPromises()
    expect(wrapper.find('[data-test="audit-detail-token-create"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="log-details-raw"]').exists()).toBe(true)
  })

  it('資源是 API token 本身的列：本人的寫名稱、他人的寫所屬帳號／名稱；全部撤銷的列資源是使用者', async () => {
    setUserRoles(['auditor'])
    getAuditLogsMock.mockResolvedValue({
      data: [
        { id: 41, username: 'ops-chen', user_id: 57, action: 'create', resource: 'api_token', resource_id: 12, status: 'success', created_at: '2026-11-13T05:20:44Z', details: JSON.stringify({ token_id: 12, token_name: 'terraform-prod-apply-2', owner_user_id: 57, owner_username: 'ops-chen' }) },
        { id: 42, username: 'ops-lin', user_id: 3, action: 'api_token_revoked', resource: 'api_token', resource_id: 5, status: 'success', created_at: '2026-11-13T03:05:12Z', details: JSON.stringify({ token_id: 5, token_name: 'jenkins-legacy', owner_user_id: 57, owner_username: 'ops-chen', revoke_note: '' }) },
        { id: 43, username: 'ops-lin', user_id: 3, action: 'create', resource: 'user', resource_id: 57, status: 'success', created_at: '2026-11-13T03:00:00Z', path: '/api/v1/users/57/api-tokens/revoke-all' },
        { id: 44, username: 'ops-chen', user_id: 57, action: 'create', resource: 'api_token', status: 'failed', created_at: '2026-11-13T02:00:00Z' },
      ],
      total: 4,
    })
    const wrapper = mountAuditLogs()
    await flushPromises()
    const cells = wrapper.findAll('[data-test="audit-resource"]').map((c) => c.text())
    expect(cells[0]).toBe('API token · terraform-prod-apply-2')
    expect(cells[1]).toBe('API token · ops-chen／jenkins-legacy')
    expect(cells[2]).not.toContain('API token')
    expect(cells[3]).toBe('API token')

    wrapper.vm.showDetails({ id: 42, username: 'ops-lin', user_id: 3, action: 'api_token_revoked', resource: 'api_token', resource_id: 5, status: 'success', created_at: '2026-11-13T03:05:12Z', details: JSON.stringify({ token_name: 'jenkins-legacy', owner_username: 'ops-chen' }) })
    await flushPromises()
    expect(wrapper.find('[data-test="audit-detail-resource"]').text()).toBe('API token · ops-chen／jenkins-legacy')
  })

  it('親自登入操作的詳情：經由寫畫面操作，不另查詳情', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails({ id: 34, status: 'success', action: 'update', resource: 'asset', created_at: '2026-11-13T05:41:00Z', user_id: 57, username: 'ops-chen' })
    await flushPromises()
    expect(getAuditLogMock).not.toHaveBeenCalled()
    expect(wrapper.find('[data-test="audit-detail-via-session"]').text()).toBe('畫面操作（登入工作階段）')
  })

  it('詳情讀取失敗：仍顯示 token 名稱與編號', async () => {
    setUserRoles(['auditor'])
    vi.spyOn(console, 'error').mockImplementation(() => {})
    getAuditLogMock.mockRejectedValue(new Error('500'))
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails({ id: 35, status: 'success', action: 'create', resource: 'asset', created_at: '2026-11-13T05:58:02Z', user_id: 57, api_token_id: 41, api_token_name: 'terraform-prod-apply' })
    await flushPromises()
    expect(wrapper.find('[data-test="audit-detail-via-token-meta"]').text()).toBe('API token 編號 41')
  })

  it('fetches logs on mount and renders three tabs', async () => {
    setUserRoles(['auditor'])

    const wrapper = mountAuditLogs()
    await flushPromises()

    expect(getAuditLogsMock).toHaveBeenCalledWith({ page: 1, page_size: 20 })

    const tabLabels = wrapper.findAll('.el-tabs__item').map((tab) => tab.text())
    expect(tabLabels).toContain('操作日誌')
    expect(tabLabels).toContain('每日簽核')
    expect(tabLabels).toContain('失效事件')
    // 頁籤切換前不預載其他頁籤資料
    expect(getDailyReviewsMock).not.toHaveBeenCalled()
    expect(getAuditFailuresMock).not.toHaveBeenCalled()
  })

  // 每日簽核分頁的內容是工作區元件（清單、統計與抽屜的細節在元件自己的 spec）。
  // 頁面這一層要保證：切到分頁才掛載並取數，切回來會重取
  it('切到每日簽核分頁才掛載工作區並取數，再切回來會重取', async () => {
    setUserRoles(['auditor'])
    getDailyReviewsMock.mockResolvedValue({ data: { items: sampleReviews, total: 1 } })

    const wrapper = mountAuditLogs()
    await flushPromises()
    expect(wrapper.find('[data-test="dr-workspace"]').exists()).toBe(false)

    wrapper.vm.activeTab = 'reviews'
    wrapper.vm.handleTabChange('reviews')
    await flushPromises()

    expect(wrapper.find('[data-test="dr-workspace"]').exists()).toBe(true)
    expect(getDailyReviewsMock).toHaveBeenCalledWith({ page: 1, page_size: 20 })
    expect(getDailyReviewPendingMock).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('auditor1')

    wrapper.vm.activeTab = 'logs'
    wrapper.vm.handleTabChange('logs')
    await flushPromises()
    wrapper.vm.activeTab = 'reviews'
    wrapper.vm.handleTabChange('reviews')
    await flushPromises()
    expect(getDailyReviewPendingMock).toHaveBeenCalledTimes(2)
  })

  // cause_code 為權威表述，散文 cause 降為 fallback
  it('renders cause from cause_code lexicon, falling back to prose for unknown/absent codes', async () => {
    setUserRoles(['auditor'])
    getAuditFailuresMock.mockResolvedValue({
      data: {
        items: [
          {
            mechanism: 'syslog_forward',
            started_at: '2026-07-12T08:00:00Z',
            ended_at: null,
            cause_code: 'syslog_connect_failed',
            // 散文刻意與詞庫短語不同字，才驗得出「碼優先於散文」
            cause: '存量散文不應顯示',
            cause_params: { detail: 'dial tcp 10.0.0.9:514' },
            details: 'dial tcp 10.0.0.9:514',
          },
          {
            mechanism: 'audit_write',
            started_at: '2026-07-11T02:00:00Z',
            ended_at: '2026-07-11T02:05:00Z',
            cause_code: 'future_unmapped_cause',
            cause: '未來新增但前端未跟上的散文',
            details: '',
          },
          {
            mechanism: 'audit_write',
            started_at: '2026-07-10T02:00:00Z',
            ended_at: '2026-07-10T02:05:00Z',
            cause: '存量列只有散文',
            details: '',
          },
        ],
        total: 3,
      },
    })

    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.activeTab = 'failures'
    wrapper.vm.handleTabChange('failures')
    await flushPromises()

    const text = wrapper.text()
    // 已知碼：顯示詞庫短語，不顯裸碼、不顯後端散文
    expect(text).toContain('syslog 轉發連線失敗')
    expect(text).not.toContain('syslog_connect_failed')
    expect(text).not.toContain('存量散文不應顯示')
    // 未知碼／無碼：退回散文欄（不吞資訊、不顯裸碼）
    expect(text).toContain('未來新增但前端未跟上的散文')
    expect(text).not.toContain('future_unmapped_cause')
    expect(text).toContain('存量列只有散文')
  })

  it('renders audit failures distinguishing ongoing from recovered', async () => {
    setUserRoles(['auditor'])
    getAuditFailuresMock.mockResolvedValue({
      data: { items: sampleFailures, total: 2 },
    })

    const wrapper = mountAuditLogs()
    await flushPromises()

    wrapper.vm.activeTab = 'failures'
    wrapper.vm.handleTabChange('failures')
    await flushPromises()

    expect(getAuditFailuresMock).toHaveBeenCalledWith({ page: 1, page_size: 20 })
    const text = wrapper.text()
    expect(text).toContain('syslog')
    expect(text).toContain('connection refused')
    // 進行中（ended_at 為 null）標紅 tag；已結束顯示已恢復
    expect(text).toContain('進行中')
    expect(text).toContain('已恢復')
    expect(wrapper.find('.el-tag--danger').exists()).toBe(true)
    expect(wrapper.find('.el-tag--success').exists()).toBe(true)
  })

  it('offers the permission-state confirmation to admins only, on an open alert of that item only', async () => {
    const alert = (over) => ({
      id: 7, mechanism: 'principal_state_integrity', started_at: '2026-10-16T01:00:00Z', ended_at: null,
      cause_code: 'principal_state_mismatch', cause: '', details: '',
      cause_params: { table: 'permission_state' }, ...over,
    })
    getAuditFailuresMock.mockResolvedValue({
      data: { items: [alert({}), alert({ id: 8, cause_params: { table: 'principals' } }), alert({ id: 9, ended_at: '2026-10-16T02:00:00Z' })], total: 3 },
    })
    acceptPermissionStateMock.mockResolvedValue({ data: { op_id: 'x', event_seq: 3 } })

    // 稽核員：沒有確認欄
    setUserRoles(['auditor'])
    const auditorView = mountAuditLogs()
    await flushPromises()
    auditorView.vm.activeTab = 'failures'
    auditorView.vm.handleTabChange('failures')
    await flushPromises()
    expect(auditorView.find('[data-test="permission-accept-open"]').exists()).toBe(false)
    auditorView.unmount()

    // 超管：只有進行中的權限狀態告警那一列有鈕
    setUserRoles(['admin'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.activeTab = 'failures'
    wrapper.vm.handleTabChange('failures')
    await flushPromises()
    const openButtons = wrapper.findAll('[data-test="permission-accept-open"]')
    expect(openButtons).toHaveLength(1)

    // 原因為空不可送出；填原因後送出，帶原因呼叫 API 並重新載入列表
    wrapper.vm.openPermissionAccept()
    wrapper.vm.permissionAcceptReason = '   '
    await wrapper.vm.submitPermissionAccept()
    expect(acceptPermissionStateMock).not.toHaveBeenCalled()
    wrapper.vm.permissionAcceptReason = '  已與維運人員核對  '
    await wrapper.vm.submitPermissionAccept()
    expect(acceptPermissionStateMock).toHaveBeenCalledWith({ reason: '已與維運人員核對' })
    expect(wrapper.vm.permissionAcceptVisible).toBe(false)
    expect(getAuditFailuresMock.mock.calls.length).toBeGreaterThanOrEqual(2)

    // 比對無法完成的告警：同一入口，對話框改說「重設比對基準」
    wrapper.vm.openPermissionAccept(alert({ cause_params: { table: 'permission_state', actual_hash: 'unknown' } }))
    await flushPromises()
    expect(wrapper.vm.permissionAcceptRebase).toBe(true)
    for (const locale of [zhTW, enUS, jaJP]) {
      for (const key of ['titleUnknown', 'hintUnknown', 'successUnknown']) {
        expect(locale.auditLogs.permissionAccept[key]).toBeTruthy()
      }
    }
    wrapper.vm.openPermissionAccept(alert({}))
    expect(wrapper.vm.permissionAcceptRebase).toBe(false)
  })

  it.each([
    ['超管的完整投影：看得到', (admin) => admin, 1],
    // 連線豁免規則調整（拿掉 ui:connect-bypass）不影響超管
    ['超管拿掉連線豁免：看得到', (admin) => admin.filter((p) => p !== 'ui:connect-bypass'), 1],
    ['只有連線豁免、沒有超管身分點：看不到', (admin) => admin.filter((p) => p !== 'ui:super-admin'), 0],
    ['勾滿可指派權限的非超管：看不到', (admin) => admin.filter((p) => !p.startsWith('ui:')), 0],
  ])('ties the permission-state confirmation to the super-admin point, not to the connect bypass（%s）', async (_name, permsOf, count) => {
    getAuditFailuresMock.mockResolvedValue({
      data: {
        items: [{
          id: 7, mechanism: 'principal_state_integrity', started_at: '2026-10-16T01:00:00Z', ended_at: null,
          cause_code: 'principal_state_mismatch', cause: '', details: '', cause_params: { table: 'permission_state' },
        }],
        total: 1,
      },
    })
    resetCapabilities()
    setCapabilitiesForTests(permsOf(permissionsFor(['admin'])))
    const view = mountAuditLogs()
    await flushPromises()
    view.vm.activeTab = 'failures'
    view.vm.handleTabChange('failures')
    await flushPromises()
    expect(view.findAll('[data-test="permission-accept-open"]')).toHaveLength(count)
  })

  it('hides integrity verify button for non-admin users', async () => {
    // 按鈕依 audit:integrity_view 顯示；一般使用者範本不持有。auditor 範本持有該鍵
    //（後端 /audit-integrity/verify 本就放行），其顯示與否待裁決
    setUserRoles(['user'])

    const wrapper = mountAuditLogs()
    await flushPromises()

    const verifyButton = wrapper
      .findAll('button')
      .find((button) => button.text().includes('完整性驗證'))
    expect(verifyButton).toBeFalsy()
  })

  it('shows integrity verify button for admin and defaults range to last 7 days', async () => {
    setUserRoles(['admin'])

    const wrapper = mountAuditLogs()
    await flushPromises()

    const verifyButton = wrapper
      .findAll('button')
      .find((button) => button.text().includes('完整性驗證'))
    expect(verifyButton).toBeTruthy()

    await verifyButton.trigger('click')
    await flushPromises()

    expect(wrapper.vm.integrityDialogVisible).toBe(true)
    const range = wrapper.vm.integrityRange
    expect(range).toHaveLength(2)
    expect(range[0]).toMatch(/^\d{4}-\d{2}-\d{2}$/)
    expect(range[1]).toMatch(/^\d{4}-\d{2}-\d{2}$/)
    const spanDays =
      (new Date(range[1]) - new Date(range[0])) / (24 * 60 * 60 * 1000)
    expect(spanDays).toBe(6)
  })

  it('runs integrity verify and renders four counts with success state', async () => {
    setUserRoles(['admin'])
    verifyAuditIntegrityMock.mockResolvedValue({
      data: {
        from: '2026-07-07',
        to: '2026-07-13',
        checked: 15,
        passed: 2,
        mismatched: 0,
        mismatched_ids: [],
        legacy: 13,
      },
    })

    const wrapper = mountAuditLogs()
    await flushPromises()

    wrapper.vm.openIntegrityDialog()
    await wrapper.vm.runIntegrityVerify()
    await flushPromises()

    expect(verifyAuditIntegrityMock).toHaveBeenCalledWith({
      from: wrapper.vm.integrityRange[0],
      to: wrapper.vm.integrityRange[1],
    })
    const text = wrapper.text()
    expect(text).toContain('已檢查')
    expect(text).toContain('15')
    expect(text).toContain('通過')
    expect(text).toContain('歷史列')
    expect(text).toContain('13')
    expect(text).toContain('受檢列完整性驗證全數通過')
    // legacy 標註說明
    expect(text).toContain('無完整性標記')
  })

  it('shows red alert with mismatched ids when integrity check fails', async () => {
    setUserRoles(['admin'])
    verifyAuditIntegrityMock.mockResolvedValue({
      data: {
        from: '2026-07-07',
        to: '2026-07-13',
        checked: 10,
        passed: 8,
        mismatched: 2,
        mismatched_ids: [5, 9],
        legacy: 0,
      },
    })

    const wrapper = mountAuditLogs()
    await flushPromises()

    wrapper.vm.openIntegrityDialog()
    await wrapper.vm.runIntegrityVerify()
    await flushPromises()

    const text = wrapper.text()
    expect(text).toContain('發現 2 筆完整性不符')
    expect(text).toContain('5、9')
    expect(wrapper.find('.el-alert--error').exists()).toBe(true)
    expect(wrapper.find('.integrity-stat-danger').exists()).toBe(true)
  })

  // 儀表板每日審閱卡片的「歷次簽核」入口以 ?tab=reviews 連進本頁。落地若停在
  // 操作日誌分頁，使用者會以為沒有簽核記錄——入口形同不存在
  it('帶 ?tab=reviews 進頁即落在每日簽核分頁，且只取簽核資料', async () => {
    setUserRoles(['auditor'])
    routeState.query = { tab: 'reviews' }
    getDailyReviewsMock.mockResolvedValue({
      data: { items: sampleReviews, total: 1 },
    })

    const wrapper = mountAuditLogs()
    await flushPromises()

    expect(wrapper.vm.activeTab).toBe('reviews')
    expect(wrapper.find('.el-tabs__item.is-active').text()).toBe('每日簽核')
    // 分頁內容是每日簽核工作區
    expect(wrapper.find('[data-test="dr-workspace"]').exists()).toBe(true)
    expect(getDailyReviewsMock).toHaveBeenCalledWith({ page: 1, page_size: 20 })
    expect(getAuditLogsMock).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('auditor1')
  })

  // 防：側欄徽章與抽屜內的「在操作日誌查看全部」都是同頁改 query；
  // 只在掛載時讀一次網址的話，這些入口等於失效
  it('同頁改 query 切換分頁並開啟指定日抽屜', async () => {
    setUserRoles(['auditor'])
    routeState.query = { tab: 'logs' }

    const wrapper = mountAuditLogs()
    await flushPromises()
    expect(wrapper.vm.activeTab).toBe('logs')

    routeState.query = { tab: 'reviews', date: '2026-10-07' }
    await flushPromises()

    expect(wrapper.vm.activeTab).toBe('reviews')
    expect(wrapper.find('.el-tabs__item.is-active').text()).toContain('每日簽核')
    expect(getDailyReviewDayMock).toHaveBeenCalledWith('2026-10-07')

    // 格式錯的日期不開抽屜
    getDailyReviewDayMock.mockClear()
    routeState.query = { tab: 'reviews', date: '2026-1-7' }
    await flushPromises()
    expect(getDailyReviewDayMock).not.toHaveBeenCalled()
  })

  it('同頁帶入排他尾端並清除舊篩選', async () => {
    setUserRoles(['auditor'])
    routeState.query = { tab: 'logs', start_time: '2026-10-01T00:00:00+08:00', end_time: '2026-10-01T12:00:00+08:00' }

    const wrapper = mountAuditLogs()
    await flushPromises()
    expect(getAuditLogsMock).toHaveBeenLastCalledWith(expect.objectContaining({
      start_time: '2026-10-01T00:00:00+08:00',
      end_time: '2026-10-01T12:00:00+08:00',
    }))
    expect(wrapper.find('[data-test="end-before-tag"]').exists()).toBe(false)

    getAuditLogsMock.mockClear()
    routeState.query = {
      tab: 'logs',
      start_time: '2026-10-10T00:00:00+08:00',
      end_before: '2026-10-11T00:00:00+08:00',
    }
    await flushPromises()

    const params = getAuditLogsMock.mock.calls.at(-1)[0]
    expect(params.start_time).toBe('2026-10-10T00:00:00+08:00')
    expect(params.end_before).toBe('2026-10-11T00:00:00+08:00')
    expect(params).not.toHaveProperty('end_time')
    expect(wrapper.find('[data-test="end-before-tag"]').text()).toBe('不含結束時刻')

    // 手動改時間：回到含尾端的一般篩選，標示消失
    getAuditLogsMock.mockClear()
    wrapper.vm.timeRange = ['2026-10-10T00:00:00+08:00', '2026-10-10T12:00:00+08:00']
    wrapper.vm.onTimeRangeChange()
    await flushPromises()
    const manual = getAuditLogsMock.mock.calls.at(-1)[0]
    expect(manual.end_time).toBe('2026-10-10T12:00:00+08:00')
    expect(manual).not.toHaveProperty('end_before')
    expect(wrapper.find('[data-test="end-before-tag"]').exists()).toBe(false)
  })

  // 三步追證的最後一步：由設定名的記錄連結落地，這一頁要直接只看那個設定的變更。
  // 不預填的話連結會停在一份未篩選的日誌上，最後一步變成一場搜尋。
  it('帶 resource 與 key query 進頁即預填篩選並查詢', async () => {
    setUserRoles(['auditor'])
    routeState.query = { resource: 'security_policy', key: 'password_min_length' }

    const wrapper = mountAuditLogs()
    await flushPromises()

    expect(getAuditLogsMock).toHaveBeenCalledWith({
      page: 1,
      page_size: 20,
      resource: 'security_policy',
      key: 'password_min_length',
    })
    // 畫面要說得出現在只看什麼，否則使用者會以為日誌本來就只有這幾列
    expect(wrapper.find('.applied-filter').text()).toContain('密碼最小長度')
  })

  it('套用中的設定篩選可一鍵清除，清除後重新查詢且不再帶鍵', async () => {
    setUserRoles(['auditor'])
    routeState.query = { resource: 'security_policy', key: 'password_min_length' }

    const wrapper = mountAuditLogs()
    await flushPromises()
    getAuditLogsMock.mockClear()

    await wrapper.find('.applied-filter button').trigger('click')
    await flushPromises()

    expect(getAuditLogsMock).toHaveBeenCalledWith({ page: 1, page_size: 20 })
    expect(wrapper.find('.applied-filter').exists()).toBe(false)
  })

  // 第二個值刻意取物件原型上的名字：以 `in` 比對會誤判為命中，
  // 把一個不是分類的字串原樣送給端點
  it.each(['not_a_resource', 'constructor'])(
    '網址上的分類不在值域內就不採用（%s）',
    async (resource) => {
      setUserRoles(['auditor'])
      routeState.query = { resource, key: 'password_min_length' }

      mountAuditLogs()
      await flushPromises()

      expect(getAuditLogsMock).toHaveBeenCalledWith({
        page: 1,
        page_size: 20,
        key: 'password_min_length',
      })
    }
  )

  describe('授權分級標記與同一請求篩選', () => {
    const markedRows = [
      {
        id: 21, user_id: 5, username: 'ops-lee', action: 'update', resource: 'user', status: 'success',
        created_at: '2026-10-07T01:00:00Z', client_ip: '10.0.0.5', path: '/api/v1/users/9/roles',
        request_id: 'abcdef12-3456-7890-abcd-ef1234567890',
        details: '{"event":"grant_change_graded","grant_marks":["management_grant"]}',
        reason_code: 'event.grant_change_graded', reason_params: { marks: 'management_grant' },
      },
      {
        id: 22, user_id: 5, username: 'ops-lee', action: 'update', resource: 'user', status: 'success',
        created_at: '2026-10-07T01:00:01Z', client_ip: '10.0.0.5', path: '/api/v1/users/5/roles',
        request_id: 'ffffffff-0000-0000-0000-000000000000',
        details: '{"event":"grant_change_graded","grant_marks":["self_authorization"]}',
      },
      {
        id: 23, user_id: 5, username: 'ops-lee', action: 'read', resource: 'asset', status: 'success',
        created_at: '2026-10-07T01:00:02Z', client_ip: '10.0.0.5', path: '/api/v1/assets', details: '',
      },
    ]

    it('帶授權分級標記的列顯示標籤，沒有標記的列沒有標籤', async () => {
      setUserRoles(['auditor'])
      getAuditLogsMock.mockResolvedValue({ data: markedRows, total: 3 })
      const wrapper = mountAuditLogs()
      await flushPromises()

      const rows = wrapper.findAll('.el-table__body tbody tr')
      expect(rows).toHaveLength(3)
      expect(rows[0].findAll('[data-test="grant-mark"]').map((n) => n.text())).toEqual(['管理類發放'])
      expect(rows[1].findAll('[data-test="grant-mark"]').map((n) => n.text())).toEqual(['自我授權'])
      expect(rows[2].findAll('[data-test="grant-mark"]')).toHaveLength(0)
    })

    it('詳情的連結以 request_id 篩選，關閉標籤後不再帶參數', async () => {
      setUserRoles(['auditor'])
      getAuditLogsMock.mockResolvedValue({ data: markedRows, total: 3 })
      const wrapper = mountAuditLogs()
      await flushPromises()
      expect(getAuditLogsMock.mock.calls[0][0]).not.toHaveProperty('request_id')

      wrapper.vm.showDetails(markedRows[0])
      await flushPromises()
      getAuditLogsMock.mockClear()
      await wrapper.find('[data-test="same-request"]').trigger('click')
      await flushPromises()

      expect(getAuditLogsMock).toHaveBeenCalledWith({
        page: 1, page_size: 20, request_id: 'abcdef12-3456-7890-abcd-ef1234567890',
      })
      const chip = wrapper.find('[data-test="request-chip"]')
      expect(chip.text()).toBe('同一請求：abcdef12')

      getAuditLogsMock.mockClear()
      await chip.find('.el-tag__close').trigger('click')
      await flushPromises()
      expect(getAuditLogsMock).toHaveBeenCalledWith({ page: 1, page_size: 20 })
      expect(wrapper.find('[data-test="request-chip"]').exists()).toBe(false)
    })

    it('帶 ?request_id= 進頁時第一次請求即帶參數；過長的值忽略', async () => {
      setUserRoles(['auditor'])
      routeState.query = { request_id: 'abc' }
      mountAuditLogs()
      await flushPromises()
      expect(getAuditLogsMock.mock.calls[0][0]).toEqual({ page: 1, page_size: 20, request_id: 'abc' })

      getAuditLogsMock.mockClear()
      routeState.query = { request_id: 'x'.repeat(101) }
      mountAuditLogs()
      await flushPromises()
      expect(getAuditLogsMock.mock.calls[0][0]).not.toHaveProperty('request_id')
    })
  })

  // 證據包只走非同步 job：同步端點對證據包回 400，對話框要送 job 並導引到下載中心
  describe('匯出稽核證據包', () => {
    const RANGE = ['2026-10-01T00:00:00+08:00', '2026-10-08T00:00:00+08:00']

    const lastNotice = () => {
      const all = document.querySelectorAll('[data-test="export-queued-notice"]')
      return all[all.length - 1]
    }

    const submitWithTimeOnly = async () => {
      setUserRoles(['auditor'])
      const wrapper = mountAuditLogs()
      await flushPromises()
      wrapper.vm.openExportDialog()
      wrapper.vm.exportTimeRange = [...RANGE]
      await flushPromises()
      const submit = wrapper.findAll('button').find((b) => b.text() === '送出打包')
      expect(submit).toBeTruthy()
      await submit.trigger('click')
      await flushPromises()
      return wrapper
    }

    afterEach(() => {
      ElNotification.closeAll()
    })

    it('只填時間送出時以 job API 發起證據包（pack=evidence_bundle）並關閉對話框', async () => {
      createAuditExportJobMock.mockResolvedValue({ data: { id: 7 }, deduplicated: false })
      const wrapper = await submitWithTimeOnly()

      expect(createAuditExportJobMock).toHaveBeenCalledTimes(1)
      expect(createAuditExportJobMock.mock.calls[0][0]).toEqual({
        start_time: RANGE[0],
        end_time: RANGE[1],
        pack: 'evidence_bundle',
      })
      expect(wrapper.vm.exportDialogVisible).toBe(false)
    })

    it('成功提示「已送出打包」並附前往下載中心的連結', async () => {
      createAuditExportJobMock.mockResolvedValue({ data: { id: 8 }, deduplicated: false })
      await submitWithTimeOnly()

      const notice = lastNotice()
      expect(notice).toBeTruthy()
      expect(document.body.textContent).toContain('已送出打包')
      expect(notice.textContent).toContain('完成後可到下載中心取件')
      const link = notice.querySelector('[data-test="export-go-downloads"]')
      expect(link.textContent).toBe('前往下載中心')
      expect(link.getAttribute('href')).toBe('/audit/exports')
      link.click()
      expect(routerPushMock).toHaveBeenCalledWith('/audit/exports')
    })

    it('同範圍已有進行中的工作（deduplicated）時改提示不會重複打包', async () => {
      createAuditExportJobMock.mockResolvedValue({ data: { id: 8 }, deduplicated: true })
      await submitWithTimeOnly()

      const notice = lastNotice()
      expect(document.body.textContent).toContain('同一範圍已有打包中的工作')
      expect(notice.textContent).toContain('不會重複打包')
      expect(notice.querySelector('[data-test="export-go-downloads"]')).toBeTruthy()
    })

    it('400 時顯示後端回傳的錯誤文案、對話框保留', async () => {
      const errorSpy = vi.spyOn(ElMessage, 'error')
      createAuditExportJobMock.mockRejectedValue({
        response: { status: 400, data: { error: '時間窗起點須早於終點' } },
      })
      const wrapper = await submitWithTimeOnly()

      expect(createAuditExportJobMock.mock.calls[0][1]).toEqual({ skipErrorToast: true })
      expect(errorSpy).toHaveBeenCalledWith('時間窗起點須早於終點')
      expect(wrapper.vm.exportDialogVisible).toBe(true)
      errorSpy.mockRestore()
    })
  })
})

// passkey 加入後：列表的「摘要」欄分得出驗證碼還是 passkey、是哪一把、失敗是哪一類；
// 詳情列出第二步方式、passkey 名稱、第一步，失敗列寫原因類別與是否計入鎖定
describe('AuditLogs：兩步驟驗證與 passkey 的列', () => {
  const ROWS = [
    { id: 1, username: 'chen.wei', user_id: 16, action: 'create', resource: 'auth', status: 'success', created_at: '2026-12-01T06:36:12Z', client_ip: '172.19.0.5', path: '/api/v1/auth/passkeys/register/finish', resource_id: 5, details: '{"mfa_factor":"passkey","passkey_name":"出差用的第二把金鑰"}' },
    { id: 2, username: 'chen.wei', user_id: 16, action: 'login', resource: 'auth', status: 'success', created_at: '2026-12-01T06:31:40Z', client_ip: '172.19.0.5', path: '/api/v1/auth/mfa/passkey/verify', details: '{"mfa_factor":"passkey","passkey_name":"辦公室的金鑰"}' },
    { id: 3, username: '', user_id: 0, action: 'login', resource: 'auth', status: 'failure', created_at: '2026-12-01T06:30:58Z', client_ip: '172.19.0.5', path: '/api/v1/auth/mfa/passkey/verify', error_msg: 'passkey verification failed', details: '{"mfa_factor":"passkey","reason":"credential_not_owned"}' },
    { id: 4, username: 'lin.mei', user_id: 17, action: 'update', resource: 'auth', status: 'success', created_at: '2026-12-01T06:20:03Z', client_ip: '172.19.0.5', path: '/api/v1/auth/passkeys/3', resource_id: 3, details: '{"mfa_factor":"passkey","passkey_name":"我的 iPhone 15"}' },
    { id: 5, username: 'lin.mei', user_id: 17, action: 'delete', resource: 'auth', status: 'denied', created_at: '2026-12-01T06:12:47Z', client_ip: '172.19.0.5', path: '/api/v1/auth/passkeys/4', error_msg: 'confirmation required', details: '{"mfa_factor":"passkey"}' },
    { id: 6, username: 'admin', user_id: 1, action: 'update', resource: 'auth', status: 'success', created_at: '2026-12-01T05:58:30Z', client_ip: '172.19.0.5', path: '/api/v1/users/16/mfa/disable', resource_id: 16, details: '{"passkeys_removed":4,"totp_cleared":false}' },
    { id: 7, username: 'lin.mei', user_id: 17, action: 'login', resource: 'auth', status: 'success', created_at: '2026-12-01T05:40:05Z', client_ip: '172.19.0.5', path: '/api/v1/auth/mfa/verify', details: '{"mfa_factor":"totp"}' },
    { id: 8, username: 'ops', user_id: 2, action: 'update', resource: 'asset', status: 'success', created_at: '2026-12-01T05:30:00Z', client_ip: '172.19.0.5', path: '/api/v1/assets/9', details: '' },
  ]

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    routeState.query = {}
    getAuditLogsMock.mockResolvedValue({ data: ROWS, total: ROWS.length })
    getDailyReviewsMock.mockResolvedValue({ data: { items: [], total: 0 } })
    getDailyReviewStatusMock.mockResolvedValue({ data: { enabled: true, pending_count: 0, overdue_count: 0 } })
    getDailyReviewPendingMock.mockResolvedValue({ data: { items: [], total: 0 } })
    getDailyReviewPendingCountMock.mockResolvedValue({ data: { count: 0, overdue_count: 0 } })
    getDailyReviewStatsMock.mockResolvedValue({ data: null })
    getAuditFailuresMock.mockResolvedValue({ data: { items: [], total: 0 } })
  })

  it('欄位順序：IP 位址接在狀態之後、摘要接在 IP 位址之後（1440 寬不必橫捲就看得到 IP）', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    const heads = wrapper.findAll('.el-table__header th').map((th) => th.text())
    const at = (label) => heads.indexOf(label)
    expect(heads.slice(at('時間'), at('摘要') + 1)).toEqual(['時間', '使用者', '操作', '資源', '狀態', 'IP 位址', '摘要'])
    expect(at('耗時')).toBeGreaterThan(at('摘要'))
    expect(at('路徑')).toBeGreaterThan(at('耗時'))
  })

  it('I-1 列表多一欄「摘要」，每一種 passkey 相關的列各一句；其他列留「-」', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    expect(wrapper.findAll('.el-table__header th').map((th) => th.text())).toContain('摘要')
    expect(wrapper.findAll('[data-test="audit-summary"]').map((n) => n.text())).toEqual([
      '登錄 passkey「出差用的第二把金鑰」',
      '第二步：passkey「辦公室的金鑰」',
      '第二步 passkey 驗證失敗：這把 passkey 不屬於這個帳號',
      'passkey 改名為「我的 iPhone 15」',
      '刪除 passkey 被拒：沒有完成身分確認',
      '停用 使用者 16 的兩步驟驗證：移除 4 把 passkey',
      '第二步：驗證器 App 的驗證碼',
      '-',
    ])
  })

  it('I-2 以 passkey 完成登入的詳情：變更詳情列第二步方式、passkey 名稱、第一步，不另列原始 details', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails(ROWS[1])
    await flushPromises()
    const block = wrapper.find('[data-test="audit-detail-passkey"]')
    expect(block.exists()).toBe(true)
    expect(block.text()).toContain('第二步方式')
    expect(wrapper.find('[data-test="audit-detail-passkey-factor"]').text()).toBe('passkey')
    expect(wrapper.find('[data-test="audit-detail-passkey-name"]').text()).toBe('辦公室的金鑰')
    expect(wrapper.find('[data-test="audit-detail-passkey-first-step"]').text()).toBe('本地密碼')
    expect(wrapper.find('[data-test="log-details-raw"]').exists()).toBe(false)
  })

  it('I-3 passkey 驗證失敗的詳情：原因寫類別並註明計入鎖定；沒有變更詳情', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails(ROWS[2])
    await flushPromises()
    expect(wrapper.find('[data-test="audit-detail-passkey-reason"]').text()).toBe('第二步 passkey 驗證失敗：這把 passkey 不屬於這個帳號')
    expect(wrapper.find('[data-test="audit-detail-passkey-lock"]').text()).toBe('計入登入失敗次數（與密碼、驗證碼共用）')
    expect(wrapper.find('[data-test="audit-detail-passkey"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="log-details-raw"]').exists()).toBe(false)
  })

  it('管理端停用的詳情維持原始 details（沒有對應的欄名）', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails(ROWS[5])
    await flushPromises()
    expect(wrapper.find('[data-test="audit-detail-passkey"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="log-details-raw"]').text()).toContain('"passkeys_removed": 4')
  })
})

// 明細帶後加的鍵時，列表用完整句型；沒有可用驗證方式的列詳情寫原因類別、不標計入鎖定
describe('AuditLogs：兩步驟驗證列的完整句型', () => {
  const FULL = [
    { id: 11, username: 'chen.wei', user_id: 16, action: 'create', resource: 'auth', status: 'success', created_at: '2026-12-01T06:36:12Z', client_ip: '172.19.0.5', path: '/api/v1/auth/passkeys/register/finish', resource_id: 5, details: '{"mfa_factor":"passkey","passkey_name":"出差用的第二把 GoTrust 金鑰","confirmed_with":"totp"}' },
    { id: 12, username: 'lin.mei', user_id: 17, action: 'update', resource: 'auth', status: 'success', created_at: '2026-12-01T06:20:03Z', client_ip: '172.19.0.5', path: '/api/v1/auth/passkeys/3', resource_id: 3, details: '{"mfa_factor":"passkey","passkey_name":"我的 iPhone 15","old_name":"iPhone"}' },
    { id: 13, username: 'lin.mei', user_id: 17, action: 'delete', resource: 'auth', status: 'denied', created_at: '2026-12-01T06:12:47Z', client_ip: '172.19.0.5', path: '/api/v1/auth/passkeys/4', error_msg: 'confirmation required', details: '{"mfa_factor":"passkey","passkey_name":"YubiKey 5C NFC"}' },
    { id: 14, username: 'admin', user_id: 1, action: 'update', resource: 'auth', status: 'success', created_at: '2026-12-01T05:58:30Z', client_ip: '172.19.0.5', path: '/api/v1/users/16/mfa/disable', resource_id: 16, details: '{"passkeys_removed":4,"totp_cleared":false,"target_username":"chen.wei"}' },
    { id: 15, username: 'ops.lead', user_id: 22, action: 'login', resource: 'auth', status: 'failure', created_at: '2026-12-01T05:50:00Z', client_ip: '172.19.0.5', path: '/api/v1/auth/mfa/passkey/options', error_msg: 'no usable factor', details: '{"reason":"passkey_registered_elsewhere"}' },
  ]

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    routeState.query = {}
    getAuditLogsMock.mockResolvedValue({ data: FULL, total: FULL.length })
    getDailyReviewsMock.mockResolvedValue({ data: { items: [], total: 0 } })
    getDailyReviewStatusMock.mockResolvedValue({ data: { enabled: true, pending_count: 0, overdue_count: 0 } })
    getDailyReviewPendingMock.mockResolvedValue({ data: { items: [], total: 0 } })
    getDailyReviewPendingCountMock.mockResolvedValue({ data: { count: 0, overdue_count: 0 } })
    getDailyReviewStatsMock.mockResolvedValue({ data: null })
    getAuditFailuresMock.mockResolvedValue({ data: { items: [], total: 0 } })
  })

  it('I-1 完整句型：確認方式、舊名稱、被拒的名稱、帳號名、沒有可用的驗證方式', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    expect(wrapper.findAll('[data-test="audit-summary"]').map((n) => n.text())).toEqual([
      '登錄 passkey「出差用的第二把 GoTrust 金鑰」（以驗證碼確認）',
      'passkey 改名：「iPhone」改為「我的 iPhone 15」',
      '刪除 passkey「YubiKey 5C NFC」被拒：沒有完成身分確認',
      '停用 chen.wei 的兩步驟驗證：移除 4 把 passkey',
      '第二步 passkey 驗證失敗：沒有可用的驗證方式',
    ])
  })

  it('沒有可用驗證方式的詳情：原因寫類別、不標計入鎖定、不列原始 details', async () => {
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails(FULL[4])
    await flushPromises()
    expect(wrapper.find('[data-test="audit-detail-passkey-reason"]').text()).toBe('第二步 passkey 驗證失敗：沒有可用的驗證方式')
    expect(wrapper.find('[data-test="audit-detail-passkey-lock"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="audit-detail-passkey"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="log-details-raw"]').exists()).toBe(false)
  })

  // 第一步成功、明細帶沒有可用方式的 reason（沒有 mfa_factor）；沒有 reason 的第一步成功列維持原樣
  const FIRST_STEP = [
    { id: 21, username: 'ops.lead', user_id: 22, action: 'login', resource: 'auth', status: 'success', created_at: '2026-12-01T07:10:00Z', client_ip: '172.19.0.5', path: '/api/v1/auth/login', details: '{"auth_method":"local_password","reason":"passkey_registered_elsewhere"}' },
    { id: 22, username: 'lin.mei', user_id: 17, action: 'login', resource: 'auth', status: 'success', created_at: '2026-12-01T07:05:00Z', client_ip: '172.19.0.5', path: '/api/v1/auth/login', details: '{"auth_method":"local_password"}' },
  ]

  it('I-1 第一步通過但沒有可用的第二步方式：摘要寫明；沒有 reason 的第一步成功列沒有摘要', async () => {
    getAuditLogsMock.mockResolvedValue({ data: FIRST_STEP, total: FIRST_STEP.length })
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    expect(wrapper.findAll('[data-test="audit-summary"]').map((n) => n.text())).toEqual([
      '第一步通過，但沒有可用的第二步方式',
      '-',
    ])
  })

  it('I-3 第一步通過但沒有可用的第二步方式的詳情：原因寫類別、不標計入鎖定、不列原始 details', async () => {
    getAuditLogsMock.mockResolvedValue({ data: FIRST_STEP, total: FIRST_STEP.length })
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails(FIRST_STEP[0])
    await flushPromises()
    expect(wrapper.find('[data-test="audit-detail-passkey-reason"]').text()).toBe('沒有可用的驗證方式')
    expect(wrapper.find('[data-test="audit-detail-passkey-lock"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="audit-detail-passkey"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="log-details-raw"]').exists()).toBe(false)
  })

  it('沒有 reason 的第一步成功列：詳情維持原始 details', async () => {
    getAuditLogsMock.mockResolvedValue({ data: FIRST_STEP, total: FIRST_STEP.length })
    setUserRoles(['auditor'])
    const wrapper = mountAuditLogs()
    await flushPromises()
    wrapper.vm.showDetails(FIRST_STEP[1])
    await flushPromises()
    expect(wrapper.find('[data-test="audit-detail-passkey-reason"]').exists()).toBe(false)
    expect(wrapper.find('[data-test="log-details-raw"]').text()).toContain('"auth_method": "local_password"')
  })
})

describe('AuditLogs：檔案傳輸與連線建立的列', () => {
  const D = { session_id: 8421, asset_name: 'win-app-06', via: 'rdp-shared' }
  const file = (id, action, status, path, details) => ({
    id, username: 'lin.mei', user_id: 27, action, resource: 'file', resource_id: 36, status, created_at: '2026-12-23T07:11:52Z', client_ip: '10.20.8.40', path, details: JSON.stringify({ ...D, ...details }),
  })
  const ROWS = [
    file(1, 'file_download', 'success', '/app-error.log', { phase: 'completed', stream: 'download:8', size: 61236838, sha256: 'EXAMPLE' }),
    file(2, 'file_download', 'success', '/app-error.log', { phase: 'started', stream: 'download:8', size: 61236838 }),
    file(3, 'file_download', 'unknown', '/db.tar.gz', { phase: 'unknown', stream: 'download:3', reason: 'interrupted' }),
    file(4, 'file_download', 'denied', '/a.csv', { reason: 'global_policy' }),
    { id: 5, username: 'lin.mei', user_id: 27, action: 'create', resource: 'session', resource_id: 8436, status: 'success', created_at: '2026-12-23T08:06:44Z', client_ip: '10.20.8.40', path: '/ws', details: '{"session_id":8436,"shared_drive":"low_space"}' },
  ]

  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    routeState.query = {}
    getAuditLogsMock.mockResolvedValue({ data: ROWS, total: ROWS.length })
    getDailyReviewsMock.mockResolvedValue({ data: { items: [], total: 0 } })
    getDailyReviewStatusMock.mockResolvedValue({ data: { enabled: true, pending_count: 0, overdue_count: 0 } })
    getDailyReviewPendingMock.mockResolvedValue({ data: { items: [], total: 0 } })
    getDailyReviewPendingCountMock.mockResolvedValue({ data: { count: 0, overdue_count: 0 } })
    getDailyReviewStatsMock.mockResolvedValue({ data: null })
    getAuditFailuresMock.mockResolvedValue({ data: { items: [], total: 0 } })
  })

  const open = async (log, roles = ['auditor']) => {
    setUserRoles(roles)
    const wrapper = mountAuditLogs()
    await flushPromises()
    if (log) {
      wrapper.vm.showDetails(log)
      await flushPromises()
    }
    return wrapper
  }
  const cell = (wrapper, name) => {
    const n = wrapper.find(`[data-test="${name}"]`)
    return n.exists() ? n.text() : null
  }

  it('列表：操作名稱帶階段、準備下載不顯示成功、摘要兩行', async () => {
    const wrapper = await open()
    const body = wrapper.findAll('.el-table__body tr')
    expect(body[0].text()).toContain('檔案下載（下載完成）')
    expect(body[0].text()).toContain('成功')
    expect(body[1].text()).toContain('檔案下載（準備下載）')
    expect(body[1].text()).toContain('已登記')
    expect(body[1].text()).not.toContain('成功')
    expect(body[2].text()).toContain('檔案下載（下載結果不確定）')
    expect(body[2].text()).toContain('結果不確定')
    expect(body[2].find('.el-tag--warning').exists()).toBe(true)
    const summaries = wrapper.findAll('[data-test="audit-summary"]').map((n) => n.text().replace(/\s+/g, ' '))
    expect(summaries).toEqual([
      'app-error.log，58.4 MB win-app-06，連線 #8421 的第 8 次傳輸',
      'app-error.log win-app-06，連線 #8421 的第 8 次傳輸',
      'db.tar.gz，重新啟動後查無結果，已送出多少不確定 win-app-06，連線 #8421 的第 3 次傳輸',
      'a.csv，安全政策不允許 win-app-06，連線 #8421',
      'Shared 沒有提供，伺服器空間不足',
    ])
  })

  it('下載完成的詳情：資產、連線、大小、傳輸識別、階段說明；原始詳細資訊照舊', async () => {
    const wrapper = await open(ROWS[0])
    expect(cell(wrapper, 'log-file-asset')).toBe('win-app-06')
    expect(cell(wrapper, 'log-file-session')).toBe('#8421')
    expect(cell(wrapper, 'log-file-size')).toBe('58.4 MB')
    expect(cell(wrapper, 'log-file-sent')).toBeNull()
    expect(cell(wrapper, 'log-file-transfer')).toContain('第 8 次傳輸')
    expect(cell(wrapper, 'log-download-phase')).toContain('內容已全部送往瀏覽器')
    expect(cell(wrapper, 'log-file-reason')).toBeNull()
    expect(cell(wrapper, 'log-details-raw')).toContain('"sha256": "EXAMPLE"')
  })

  it('路徑裡的控制與雙向字元：列表與詳情都換成底線，保存的原始值不變；縮短過的在詳情列完整路徑', async () => {
    const raw = '/in\nvoice\u202Efdp.exe'
    const bidi = file(6, 'file_download', 'success', raw, { phase: 'completed', stream: 'download:9', size: 1 })
    getAuditLogsMock.mockResolvedValue({ data: [bidi], total: 1 })
    const wrapper = await open(bidi)
    const listed = wrapper.find('.el-table__body tr').text()
    expect(listed).toContain('/in_voice_fdp.exe')
    expect(listed).not.toContain('\u202E')
    expect(cell(wrapper, 'log-request-path')).toBe('/in_voice_fdp.exe')
    expect(wrapper.vm.selectedLog.path).toBe(raw)
    wrapper.vm.showDetails(file(7, 'file_download', 'success', '/a…/c.txt', { phase: 'completed', full_path: '/a/b\u202E/c.txt' }))
    await flushPromises()
    // 換一筆時說明清單就地更新，只換文字、不換 data-test，所以看畫面上的文字
    expect(wrapper.text()).toContain('/a/b_/c.txt')
  })

  it('「檢視連線」只給有連線檢視權限的人，點了前往該連線', async () => {
    const wrapper = await open(ROWS[0])
    await wrapper.find('[data-test="log-file-session-link"]').trigger('click')
    expect(routerPushMock).toHaveBeenCalledWith({ name: 'SessionDetail', params: { id: 8421 } })
    setCapabilitiesForTests(permissionsFor(['auditor']).filter((p) => p !== 'session:view'))
    await flushPromises()
    expect(wrapper.find('[data-test="log-file-session-link"]').exists()).toBe(false)
    expect(cell(wrapper, 'log-file-session')).toBe('#8421')
  })

  it('連線建立的詳情列出 Shared；沒有這個欄位的舊紀錄不列', async () => {
    expect(cell(await open(ROWS[4]), 'log-file-shared')).toBe('沒有提供，伺服器空間不足')
    expect(cell(await open({ ...ROWS[4], details: '{"session_id":1}' }), 'log-file-shared')).toBeNull()
  })

  it('後端已給原因碼時不重複列「原因」', async () => {
    const wrapper = await open({ ...ROWS[3], reason_code: 'whatever' })
    expect(cell(wrapper, 'log-reason')).not.toBeNull()
    expect(cell(wrapper, 'log-file-reason')).toBeNull()
  })

  it('狀態篩選有「結果不確定」', async () => {
    const wrapper = await open()
    const options = wrapper.findAllComponents({ name: 'ElOption' }).map((o) => o.props())
    expect(options.find((o) => o.value === 'unknown')?.label).toBe('結果不確定')
  })
})
