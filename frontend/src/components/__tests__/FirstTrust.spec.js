import { describe, it, expect, vi, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n, { t } from '@/i18n'
import { hostAuditSummary, hostAuditFields, hostClientIP, isHostBackgroundRow } from '@/utils/executorHostAudit'
import { summaryText } from '@/components/audit/timelineSummary'
import { listHostJobItems } from '@/api/executorHostJobs'
import { firstTrustAlert, trustLogLink } from '@/components/system-alert/firstTrustAlert'
import JobFirstTrust from '@/components/executor-host/JobFirstTrust.vue'

vi.mock('@/api/executorHostJobs', () => ({ listHostJobItems: vi.fn() }))
enableAutoUnmount(afterEach)
const record = { host: 'demo.example', port: 22, algorithm: 'ssh-ed25519', fingerprint: 'SHA256:example', address_token_name: 'address-demo', address_token_id: 3 }
const single = { ...record, path: 'credential_rotation', account_id: 10, correlation_id: 'abc', address_token_owner: 'owner', address_set_at: '2026-12-23T05:00:00Z' }
const trust = { ...single, path: 'executor_host_provision', executor_host_job_id: 42 }
const counts = { no_record: 0, first: 0, pending: 0, reused: 0, mismatch: 0, no_key: 0, not_contacted: 0, late: 0, out_of_scope_asset_count: 0 }
afterEach(() => { i18n.global.locale.value = 'zh-TW' })
const log = (action, details) => ({ action, resource: 'asset', asset_id: 8, details: JSON.stringify(details) })

describe('首次信任與稽核', () => {
  it.each(['host_key_first_trust', 'host_key_reused'])('%s 摘要與指紋', (action) => {
    const row = log(action, trust)
    expect(hostAuditSummary(row)).toContain('demo.example:22')
    expect(hostAuditFields(row).map(f => f.value)).toContain(trust.fingerprint)
    expect(summaryText({ summary_code: 'timeline.audit_log.' + action })).toBe(action === 'host_key_reused' ? '沿用主機金鑰紀錄' : '首次記錄主機金鑰')
  })
  it('分清設定者與發起者', () => {
    const row = log('host_key_first_trust', { ...trust, after_submit: true })
    expect(hostAuditSummary(row)).toContain('送出後才成為第一次連線')
    expect(hostAuditSummary(row)).toContain('address-demo')
    expect(hostAuditSummary({ ...row, api_token_id: 3 })).toContain('位址由這把 API token 設定')
  })
  it('連續驗證失敗停下，另列執行中台數', () => {
    const row = log('update', { operation: 'executor_host_job_stop', job_id: 7, reason_code: 'EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES', cancelled_count: 8, running_count: 2 })
    expect(hostAuditSummary(row)).toContain('8 台已取消，沒有連線；當時還有 2 台正在執行')
  })
  it.each(['failed', 'skipped', 'interrupted'])('沒有連線 %s', (item_status) => {
    const row = log('update', { operation: 'executor_host_done', executor_host_job_id: 7, host_action: { item_status, not_connected: true } })
    expect(hostAuditSummary(row)).toContain(t('executorHost.itemStatus.' + item_status) + '，沒有連線')
  })
  it('管理頁分開說明互動式連線與平台連線', () => {
    expect(t('apiTokens.desc')).toContain('不能開啟互動式連線')
    expect(t('apiTokens.form.summaryPlatformConnect')).toContain('保存的憑證')
  })
})
const submitted = '2026-12-23T05:00:00Z'
function alertFor(scenario, extra = {}) {
  const job = scenario.includes('job')
  const late = scenario.endsWith('_late')
  const params = { scenario }
  if (scenario.startsWith('token_')) Object.assign(params, { token_id: '9', token_name: 'call-demo' })
  if (job) Object.assign(params, { job_id: '42', action: 'provision', item_count: '10', after_submit: String(late) })
  else params.path = 'executor_login_check'
  if (job && !late) Object.assign(params, { asset_count: '6', address_asset_count: '4', address_token_count: scenario === 'user_job_many' ? '2' : '1' })
  else Object.assign(params, { asset_name: 'web', address_set_at: submitted })
  if (scenario !== 'user_job_many') Object.assign(params, { address_token_id: '3', address_token_name: 'address-demo', address_token_owner: 'owner' })
  return { alert_type: 'api_token_host_key_first_trust', target_kind: job ? 'executor_host_job' : 'asset', target_id: '42', params: { ...params, ...extra }, actor: 'operator' }
}
it.each(['token_call', 'address_setter', 'token_job', 'token_job_late', 'user_job', 'user_job_many', 'user_job_late'])('告警 %s', (scenario) => {
  const job = scenario.includes('job')
  const d = alertFor(scenario)
  const a = firstTrustAlert(d, true, true)
  expect(a.summary).toContain(job ? '#42' : 'web')
  expect(a.summary).not.toContain('{')
  expect(a.summary.includes('call-demo')).toBe(scenario.startsWith('token'))
  expect(a.link.path).toBe(job ? '/executor-host-jobs/42' : '/assets')
  if (scenario === 'user_job_many') expect(a.summary).toContain('2 把 API token 設定')
})
it('日誌時間取送出到點擊，缺漏或錯誤不猜測', () => {
  for (const value of [null, '', '2026-02-30T00:00:00Z', '2026-01-01']) expect(trustLogLink(value)).toBeNull()
  const now = new Date('2026-12-24T00:00:00Z')
  expect(trustLogLink(submitted, now).query).toEqual({ tab: 'logs', action: 'host_key_first_trust', start_time: submitted, end_time: now.toISOString() })
})
it('只列有台數的類別、範圍外與送出後首次記錄，清單用當時快照', async () => {
  listHostJobItems.mockResolvedValue({ data: [{ id: 1, asset: { name: 'web' }, first_trust: { ...record, at: submitted, after_submit: true } }], total: 1 })
  const job = { id: 42, first_trust: { ...counts, no_record: 2, first: 0, pending: 2, late: 1, out_of_scope_asset_count: 3 } }
  const w = mount(JobFirstTrust, { props: { job }, global: { plugins: [ElementPlus] } })
  await flushPromises()
  expect(listHostJobItems).toHaveBeenCalledWith(42, expect.objectContaining({ first_trust: true }))
  for (const word of ['還在進行 2 台', '送出後才成為第一次連線 1 台', '另有 3 台', 'address-demo', 'demo.example:22', trust.fingerprint]) expect(w.text()).toContain(word)
  expect(w.text()).not.toContain('金鑰不符')
})

it('若清單讀取失敗，保留總數並可重讀；下一頁維持首次記錄篩選', async () => {
  const result = { data: [{ id: 1, asset: { name: 'web' }, first_trust: { ...record, at: submitted } }], total: 52 }
  listHostJobItems.mockRejectedValueOnce(new Error('offline')).mockResolvedValue(result)
  const job = { id: 7, first_trust: { ...counts, no_record: 52, first: 52, late: 0 } }
  const w = mount(JobFirstTrust, { props: { job }, global: { plugins: [ElementPlus] } })
  await flushPromises()
  expect(w.get('[role="alert"]').text()).toContain('52 台')
  await w.get('button').trigger('click')
  await flushPromises()
  expect(w.get('table').text()).toContain('web')
  w.getComponent({ name: 'JobPager' }).vm.$emit('update:page', 2)
  await flushPromises()
  expect(listHostJobItems).toHaveBeenLastCalledWith(7, { page: 2, page_size: 20, first_trust: true })
})

it('工作由人送出時，不把設定位址的 token 當成發起者', () => {
  const alert = alertFor('user_job')
  const a = firstTrustAlert(alert, false, true, true)
  expect(a.link).toBeNull()
  expect(a.noAccess).toBe(true)
  expect(a.rows.map(r => r.label)).not.toContain('經由 API token')
  expect(a.rows.map(r => r.value).join()).toContain('address-demo')
  expect(a.showLogs).toBe(false)
  expect(a.accessNote).toContain('操作日誌只有位址由 API token 設定的那幾台；其餘請有專用帳號管理權限的人到工作頁核對')
})

const mountSummary = (summary, status = 'completed', scope = {}) => mount(JobFirstTrust, {
  props: { job: { id: 42, status, ...scope, first_trust: { ...counts, ...summary } } },
  global: { plugins: [ElementPlus] },
})
it.each(['queued', 'running', 'completed'])('全有紀錄，%s 都不保證相符', status => {
  const w = mountSummary({}, status, { out_of_scope_asset_count: 0 })
  expect(w.get('strong').text()).toBe(t('executorHost.firstTrust.empty'))
  expect(w.text()).not.toContain('你的管理範圍內')
  expect(w.text()).toContain('送出時每一台都已有主機金鑰紀錄，沒有首次記錄。連線時的核對結果見各台進度。')
  expect(w.text()).not.toContain('核對相符')
})
it('沒有取得主機金鑰仍要列出', () => {
  expect(mountSummary({ no_record: 2, no_key: 2 }).text()).toContain('沒有取得主機金鑰 2 台')
})
it('有金鑰不符不套用空清單', () => {
  const w = mountSummary({ no_record: 1, mismatch: 1 })
  expect(w.text()).toContain('金鑰不符 1 台')
  expect(w.find('strong').exists()).toBe(false)
})
it('IPv6 位址與埠可分辨', () => {
  expect(hostAuditSummary(log('host_key_first_trust', { ...single, host: '2001:db8::1' }))).toContain('[2001:db8::1]:22')
})
it.each(['3', '9'])('第二則區分同把、不同把 %s', token_id => {
  const a = firstTrustAlert(alertFor('token_job_late', { token_id }), true, true)
  const row = a.rows.find(r => r.label === '位址設定者')
  expect(row.value).toContain('address-demo')
  if (token_id === '3') expect(row.note).toBeUndefined()
  else expect(row.note).toContain('與送出工作的不是同一把')
})
it.each(['zh-TW', 'en-US', 'ja-JP'])('單次沿用與輪替 %s', locale => {
  i18n.global.locale.value = locale
  const summary = hostAuditSummary(log('host_key_reused', single))
  expect(summary).not.toMatch(/工作|Job|ジョブ/)
  expect(summary).toContain('demo.example:22')
  expect(hostAuditSummary(log('host_key_first_trust', single))).not.toMatch(/排程|scheduled|スケジュール/)
})
it.each(['en-US', 'ja-JP'])('進行中句尾 %s', locale => {
  i18n.global.locale.value = locale
  expect(t('executorHost.firstTrust.part.pending', { count: 2 })).toMatch(/[.。]$/)
})
it('憑證輪替不推測排程', () => {
  expect(firstTrustAlert(alertFor('address_setter', { path: 'credential_rotation' }), true, true).summary).toContain('憑證輪替第一次')
})
it.each(['host_key_first_trust', 'host_key_reused'])('%s 資產只取當時名稱或編號', action => {
  const old = { ...log(action, trust), asset_name: 'current' }
  expect(hostAuditSummary(old)).toContain('資產 #8')
  const named = log(action, { ...trust, asset_name: 'snapshot' })
  expect(hostAuditSummary(named)).toContain('snapshot')
  expect(hostAuditFields(named).find(r => r.key === 'asset').value).toBe('snapshot')
})
it.each(['host_key_first_trust', 'host_key_reused'])('%s 工作 IP 和觸發方式', action => {
  const row = { ...log(action, trust), api_token_id: 9 }
  expect(isHostBackgroundRow(row)).toBe(true)
  expect(hostClientIP(row)).toBe('—（由工作在背景執行）')
  expect(hostAuditFields(row).find(r => r.key === 'trigger').value).toBe('由 API token 送出的工作')
})
it('改密計劃可手動執行，不由計劃編號推測排程', () => {
  const row = log('host_key_first_trust', single)
  expect(hostClientIP(log(row.action, { ...single, path: 'credential_change', connection_ref: 'change_secret_plan:8' }))).toBe('—')
  expect(hostClientIP(row)).toBe('—')
  expect(hostClientIP({ ...row, client_ip: '192.0.2.1' })).toBe('192.0.2.1')
})
it('位址設定者不是發起者', () => {
  const fields = hostAuditFields(log('host_key_first_trust', single))
  expect(fields.find(r => r.key === 'setter').value).toContain('這次連線不是由它發起')
  expect(fields.find(r => r.key === 'trigger').value).toBe('憑證輪替')
})
it('欄名與英文句中大小寫', () => {
  i18n.global.locale.value = 'en-US'
  expect(firstTrustAlert(alertFor('token_call'), true, true).summary).toContain('started a test sign-in')
  const a = firstTrustAlert(alertFor('address_setter', { path: 'terminal' }), true, true)
  expect(a.rows.at(-1).value).toBe('Terminal')
  expect(a.summary).toContain('When a terminal')
})
it.each(['token_job_late', 'user_job_late', 'user_job_many'])('無權限時不指路 %s', scenario => {
  const a = firstTrustAlert(alertFor(scenario), false, false, false)
  expect([a.summary, a.accessNote, a.warnBody, ...a.rows.map(r => r.note)].join()).not.toMatch(/工作頁|操作日誌/)
})
it('金鑰不符只在確定拒絕且沒有送出憑證時顯示', () => {
  const d = { path: 'executor_login_check', outcome: 'refused', credentials: 'not_sent', account_id: 10, host: 'demo.example', port: 22,
    recorded_fingerprint: 'SHA256:old', observed_fingerprint: 'SHA256:new', observed_algorithm: 'ssh-ed25519', record_source: 'own', correlation_id: 'example' }
  expect(hostAuditSummary(log('host_key_mismatch', d))).toBe('測試登入時，資產 #8 的主機金鑰與記錄不符，沒有送出憑證')
  expect(hostAuditSummary(log('host_key_mismatch', { ...d, outcome: 'allowed', credentials: 'about_to_be_sent' }))).toBe('')
})

it.each([
  ['zh-TW', '你的管理範圍內'],
  ['en-US', 'within your scope'],
  ['ja-JP', '管理範囲内'],
])('空清單以工作範圍為準，範圍不明時也限定範圍 %s', (locale, qualifier) => {
  i18n.global.locale.value = locale
  for (const scope of [{ out_of_scope_asset_count: 2 }, {}, { out_of_scope_asset_count: null }, { out_of_scope_asset_count: '0' }]) {
    const w = mountSummary({}, 'running', scope)
    expect(w.get('strong').text().toLowerCase()).toContain(qualifier)
    expect(w.get('p').text().toLowerCase()).toContain(qualifier)
    expect(w.get('p').text()).not.toBe(t('executorHost.firstTrust.emptyHint'))
  }
  const all = mountSummary({}, 'completed', { out_of_scope_asset_count: 0 })
  expect(all.get('p').text()).toBe(t('executorHost.firstTrust.emptyHint'))
})
it('金鑰不符沒有來源 IP 時列表與明細顯示破折號，保留實際 IP', () => {
  const row = log('host_key_mismatch', { path: 'credential_rotation', outcome: 'refused', credentials: 'not_sent' })
  for (const detail of [true, false]) {
    expect(hostClientIP(row, detail)).toBe('—')
    expect(hostClientIP({ ...row, client_ip: '' }, detail)).toBe('—')
    expect(hostClientIP({ ...row, client_ip: '192.0.2.4' }, detail)).toBe('192.0.2.4')
  }
})
// 故意每次只抽掉其中一個證據，防止把欄位不完整的舊列寫成未送憑證。
it.each([
  ['outcome', { credentials: 'not_sent' }],
  ['credentials', { outcome: 'refused' }],
])('金鑰不符缺少 %s 不宣稱未送憑證', (_, evidence) => {
  expect(hostAuditSummary(log('host_key_mismatch', { path: 'executor_login_check', ...evidence }))).toBe('')
})
