import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { reactive } from 'vue'
import ElementPlus from 'element-plus'
import AuditLogs from '../AuditLogs.vue'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import { grantFor } from '@/composables/__tests__/capabilityFixtures'
import { getAuditLog, getAuditLogs } from '@/api/audit'

// 操作日誌上主機部署工作的列：摘要一句、詳情逐欄、背景寫入的列沒有客戶端位址。
enableAutoUnmount(afterEach)
vi.setConfig({ testTimeout: 20_000 })

class ObserverStub {
  observe() {}
  disconnect() {}
  takeRecords() { return [] }
}
vi.stubGlobal('MutationObserver', ObserverStub)

const routeState = reactive({ query: {} })
vi.mock('vue-router', () => ({ useRoute: () => routeState, useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/api/audit', () => ({ getAuditLogs: vi.fn(), getAuditLog: vi.fn() }))
vi.mock('@/api/auditExport', () => ({ createAuditExportJob: vi.fn() }))
vi.mock('@/api/dailyReviews', () => ({
  getDailyReviews: vi.fn().mockResolvedValue({ data: { items: [], total: 0 } }),
  getDailyReviewStatus: vi.fn().mockResolvedValue({ data: { enabled: true, pending_count: 0, overdue_count: 0 } }),
  getDailyReviewPending: vi.fn().mockResolvedValue({ data: { items: [], total: 0 } }),
  getDailyReviewPendingCount: vi.fn().mockResolvedValue({ data: { count: 0, overdue_count: 0 } }),
  getDailyReviewDay: vi.fn(),
  getDailyReviewStats: vi.fn().mockResolvedValue({ data: null }),
  signDailyReview: vi.fn(),
}))
vi.mock('@/api/auditFailures', () => ({
  getAuditFailures: vi.fn().mockResolvedValue({ data: { items: [], total: 0 } }), acceptPermissionState: vi.fn(),
}))
vi.mock('@/api/auditIntegrity', () => ({ verifyAuditIntegrity: vi.fn() }))

const row = (id, over, details) => ({
  id, username: 'alice.admin', user_id: 3, action: 'update', resource: 'asset', resource_id: 11, status: 'success',
  created_at: '2026-12-21T01:52:10Z', client_ip: '', path: '', details: JSON.stringify(details), ...over,
})
const host = (over = {}) => ({ action: 'provision', login_username: 'sysops', source_restricted: false, ...over })
const ROWS = [
  row(1, { action: 'create', resource: 'executor_host_job', resource_id: 1293, client_ip: '192.0.2.7' }, {
    operation: 'executor_host_job_submit', job_id: 1293, action: 'provision', item_count: 500, key_source: 'shared',
    shared_credential_id: 40, confirmed_total: 512, account_name: 'custodexa-exec', source_mode: 'none',
  }),
  row(2, { status: 'failure', reason_code: 'generic', reason_params: { action: 'update', resource: 'asset' } }, {
    operation: 'executor_host_done', executor_host_job_id: 1293, asset_name: 'app-11', account_username: 'custodexa-exec',
    host_action: host({ step: 'host', reason_code: 'EXECUTOR_HOST_RULE_WRITE_FAILED' }),
  }),
  row(3, { status: 'unknown' }, {
    operation: 'executor_host_done', executor_host_job_id: 1293, account_username: 'custodexa-exec', host_action: host({ step: 'host' }),
  }),
  row(4, { resource: 'executor_host_job', resource_id: 1293, client_ip: '192.0.2.7' }, {
    operation: 'executor_host_job_cancel', job_id: 1293, action: 'provision', cancelled_count: 373,
  }),
  row(5, { resource: 'security_policy', client_ip: '192.0.2.7' }, {
    changes: [{ field: 'executor_source_addresses', old: '192.0.2.10,192.0.2.11', new: '192.0.2.10,192.0.2.11,192.0.2.12' }], old_count: 2, new_count: 3,
  }),
]

async function open() {
  localStorage.setItem('user', JSON.stringify({ username: 'tester', roles: ['auditor'] }))
  grantFor(['auditor'])
  const w = mount(AuditLogs, { global: { plugins: [ElementPlus] } })
  await flushPromises()
  return w
}
const show = async (w, r) => {
  w.vm.showDetails(r)
  await flushPromises()
}

beforeEach(() => {
  localStorage.clear()
  resetCapabilities()
  vi.mocked(getAuditLogs).mockResolvedValue({ data: ROWS, total: ROWS.length })
})

describe('操作日誌：主機部署的列', () => {
  it('每一列有摘要；結果不確定的不寫成失敗；背景寫入的列位址留橫線', async () => {
    const w = await open()
    const lines = w.findAll('[data-test="audit-summary"]').map((n) => n.text())
    expect(lines[0]).toContain('#1293')
    expect(lines[1]).toContain('app-11')
    expect(lines[2]).toContain('資產 #11')
    expect(lines[2]).toContain('不確定')
    expect(lines[2]).not.toContain('失敗')
    expect(lines[3]).toContain('373')
    const ips = w.findAll('.el-table__body tr').map((tr) => tr.text())
    expect(ips[0]).toContain('192.0.2.7')
    expect(ips[1]).toContain('—')
  })

  it('送出的詳情：共用憑證只寫編號，不另列原始明細', async () => {
    const w = await open()
    await show(w, ROWS[0])
    expect(w.get('[data-test="audit-host-key"]').text()).toContain('共用憑證 #40')
    expect(w.get('[data-test="audit-host-confirmed"]').text()).toBe('512')
    expect(w.find('[data-test="log-details-raw"]').exists()).toBe(false)
  })

  it('失敗的詳情只有一個原因：後端另帶的通用原因碼不再列一次', async () => {
    const w = await open()
    await show(w, ROWS[1])
    expect(w.get('[data-test="audit-host-reason"]').text()).not.toBe('')
    expect(w.find('[data-test="log-reason"]').exists()).toBe(false)
  })

  it.each([['done', '已完成'], ['incomplete', '沒有做完'], ['skipped', '沒有執行']])('拿不到 root 的詳情只寫查詢的狀態：%s', async (probe, text) => {
    const w = await open()
    await show(w, row(6, { status: 'failure' }, {
      operation: 'executor_host_done', executor_host_job_id: 1293, asset_name: 'app-11', account_username: 'custodexa-exec',
      host_action: host({ step: 'connect', reason_code: 'EXECUTOR_HOST_ESCALATION_DENIED', probe }),
    }))
    expect(w.get('[data-test="audit-host-stoppedAt"]').text()).toBe('連線並取得 root')
    expect(w.get('[data-test="audit-host-probe"]').text()).toBe(text)
  })

  it('沒有查詢狀態、或不認得時不列這一欄', async () => {
    const w = await open()
    await show(w, ROWS[1])
    expect(w.find('[data-test="audit-host-probe"]').exists()).toBe(false)
    await show(w, row(6, { status: 'failure' }, { ...JSON.parse(ROWS[1].details), host_action: host({ step: 'connect', probe: 'later' }) }))
    expect(w.find('[data-test="audit-host-probe"]').exists()).toBe(false)
  })

  it('匯出偵錯資訊：動作名稱、摘要與詳情寫明哪個工作、幾台；沒有交出檔案的讀取不說匯出', async () => {
    const log = row(20, { action: 'read', resource: 'executor_host_job', resource_id: 1321 }, {
      operation: 'executor_host_job_debug_export', job_id: 1321, action: 'provision', exported_count: 20,
    })
    const bare = row(21, { action: 'read', resource: 'executor_host_job', resource_id: 1321, status: 'failure' }, {})
    vi.mocked(getAuditLogs).mockResolvedValue({ data: [log, bare], total: 2 })
    const w = await open()
    const rows = w.findAll('.el-table__body tr').map((tr) => tr.text())
    expect(rows[0]).toContain('匯出偵錯資訊')
    expect(rows[1]).not.toContain('匯出偵錯資訊')
    expect(w.find('.el-table__body tr .el-tag').classes()).toContain('el-tag--info')
    expect(w.findAll('[data-test="audit-summary"]').map((n) => n.text())).toEqual(['匯出工作 #1321 的偵錯資訊，20 台', '-'])
    await show(w, log)
    const field = (key) => w.get(`[data-test="audit-host-${key}"]`).text()
    expect([field('job'), field('action'), field('count')]).toEqual(['#1321', '在主機上建立', '20'])
  })

  it('政策變更只寫前後項數，不列位址', async () => {
    const w = await open()
    await show(w, ROWS[4])
    const change = w.get('.change-item').text()
    expect(change).toContain('2 項')
    expect(change).toContain('3 項')
    expect(change).not.toContain('192.0.2')
    expect(w.find('[data-test="log-details-raw"]').exists()).toBe(false)
  })
})

it('來源被擋有拒絕結果，查看 token 依權限顯示', async () => {
  const w = await open()
  const blocked = row(70, { action: 'login', status: 'denied', api_token_id: 61, client_ip: '192.0.2.1' },
    { event: 'auth_rejected', reason: 'source_not_allowed' })
  await show(w, blocked)
  const link = () => w.find('[data-test="audit-view-token"]')
  expect(w.get('[data-test=audit-host-result]').text()).toBe('已拒絕，沒有執行任何操作')
  expect(link().exists()).toBe(false)
  setCapabilitiesForTests(['audit:view', 'user:manage'])
  await flushPromises()
  expect(link().text()).toContain('查看 alice.admin 的 API token')
  await show(w, { ...blocked, user_id: 0 })
  expect(link().exists()).toBe(false)
})

it.each(['REVOKED', 'EXPIRED'])('停止詳情區分撤銷與到期並標明如何重試 %s', async (reason) => {
  vi.mocked(getAuditLog).mockResolvedValue({ api_token: { expires_at: '2027-03-31T12:00:00Z' } })
  const w = await open()
  await show(w, row(91, { api_token_id: 37, api_token_name: 'demo', resource: 'executor_host_job' }, {
    operation: 'executor_host_job_stop', job_id: 1312, action: 'provision',
    reason_code: 'EXECUTOR_HOST_TOKEN_' + reason, cancelled_count: 88, running_count: 2,
  }))
  const meta = w.get('[data-test="audit-detail-via-token-meta"]').text()
  expect.soft(meta.includes('已撤銷')).toBe(reason === 'REVOKED')
  expect.soft(meta.includes('2027')).toBe(reason !== 'REVOKED')
  expect(w.get('[data-test="audit-host-cancelled"]').text()).toBe('88 台（還沒開始，沒有連線）')
  expect(w.get('[data-test="audit-host-next"]').text()).toContain('取消的台數預設不選')
})
