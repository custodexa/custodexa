import * as entries from '@/router/entryRules'
import { stepTrack } from '@/utils/executorHostText'
import { resultView } from '@/utils/executorHostSingle'
import TimelineEvents from '@/components/audit/TimelineEvents.vue'
import { describe, it, expect, afterEach, vi } from 'vitest'
import { mount, enableAutoUnmount, flushPromises } from '@vue/test-utils'
import { t, te, setLanguage } from '@/i18n'
import { jobStatusView } from '@/constants/executorHostJobs'
import { jobMeta, retryGroupTitle, retrySummary } from '@/utils/executorHostJobView'
import { itemExplain } from '@/utils/executorHostItem'
import { hostAuditFields, hostAuditSummary } from '@/utils/executorHostAudit'
import { summaryText } from '@/components/audit/timelineSummary'
import { reasonText } from '@/components/daily-review/auditReason'
import { executorLink, executorSecretAlert } from '@/components/system-alert/executorSecretAlert'
import { firstTrustAlert, trustLogLink } from '@/components/system-alert/firstTrustAlert'
import JobNotices from '@/components/executor-host/JobNotices.vue'
import Card from '@/components/asset/HostInventoryStatusCard.vue'
import { getAuditLog } from '@/api/audit'

vi.mock('@/api/audit', () => ({ getAuditLog: vi.fn() }))
enableAutoUnmount(afterEach)
const at = '2026-12-25T09:12:30Z'
const api_token = { id: 61, name: 'ci-deploy' }
const codes = ['REVOKED', 'EXPIRED', 'OWNER_DISABLED', 'RESTORED', 'SCOPE_LOST'].map((k) => 'EXECUTOR_HOST_TOKEN_' + k)
const actions = ['provision', 'redeploy', 'verify', 'remove']
const names = ['撤銷', '到期', '停用或刪除', '還原失效', '有效權限']
const job = {
  id: 1301,
  action: 'provision',
  status: 'completed',
  initiated_by_name: 'alice.admin',
  api_token,
  run_inventory: true,
  counts: { succeeded: 7, cancelled: 12 },
}
const mountNotice = (props) => mount(JobNotices, { props: { job: props }, global: { stubs: { RouterLink: true } } })
describe('整批停下', () => {
  for (const [i, reason_code] of codes.slice(0, 4).entries())
    for (const action of actions) {
      it.each(['running', 'allOk', 'failed', 'interrupted', 'none'])(reason_code + ' ' + action + ' %s', (state) => {
        const running = state === 'running' ? 1 : 0
        const counts = { ...job.counts, running, interrupted: state === 'interrupted' ? 1 : 0 }
        const data = {
          ...job,
          action,
          counts,
          status: running ? 'running' : 'completed',
          stop_reason: reason_code,
          token_stop: {
            reason_code,
            at,
            cancelled_count: 12,
            in_flight_count: state === 'none' ? 0 : 2,
            in_flight_failed: state === 'failed' ? 1 : 0,
          },
        }
        const w = mountNotice(data)
        const s = w.get('[data-test=job-token-stop]').text()
        expect(jobStatusView(data).key).toBe('tokenStopped')
        expect(s).toContain(names[i])
        expect(s).toContain('12 台已取消')
        expect(s.includes('盤點')).toBe(['provision', 'verify'].includes(action))
        expect(s).toContain(
          { verify: '沒有寫入任何主機', provision: '帳號與公鑰', redeploy: '帳號與公鑰', remove: '設定都已移除' }[
            action
          ]
        )
        if (state === 'none') expect(s).not.toContain('停止當時')
        else
          expect(s).toContain(
            { running: '有 2 台正在執行', allOk: '結果都成功', failed: '其中 1 台沒有成功', interrupted: '中斷' }[state]
          )
        if (state !== 'allOk') expect(s).not.toContain('都成功')
      })
    }
})
it('範圍外沒有取消細節仍標示停下，scope lost 單列黃框', () => {
  const w = mountNotice({
    ...job,
    stop_reason: codes[0],
    token_stop: null,
    reasons: [{ status: 'cancelled', reason_code: codes[4], count: 3 }],
  })
  expect(w.find('[data-test=job-token-stop]').exists()).toBe(false)
  expect(w.text()).toContain('3 台已取消')
  expect(w.text()).toContain('alice.admin')
  expect(w.text()).not.toContain('都成功')
})
it('由人送出的名稱不變，token 工作和重試明示發起者', () => {
  expect(jobMeta({ ...job, api_token: null })[0].value).toBe('alice.admin')
  expect(jobMeta(job)[0].value).toContain('ci-deploy')
  expect(
    retrySummary(job, [])
      .map((x) => x.text)
      .join('')
  ).toContain('發起者是你')
})
for (const action of actions) {
  it.each(['success', 'inventory_cancelled', 'cancelled', 'retry'])(action + ' %s', (scenario) => {
    const cancelled = ['cancelled', 'retry'].includes(scenario)
    const item = {
      status: cancelled ? 'cancelled' : 'succeeded',
      host_origin: 'created',
      reason_code: cancelled ? codes[0] : '',
      inventory_cancelled: scenario === 'inventory_cancelled' ? { reason_code: codes[1], at } : null,
      inventory_scan_id: 5120,
    }
    const result = itemExplain(item, { ...job, action, retry_of_job_id: scenario === 'retry' ? 12 : null })
    const s = [result.title, ...result.lines].join('')
    if (cancelled) {
      expect(s).toContain('已取消：發起的 API token 已被撤銷')
      expect(s).toContain('連線')
      if (scenario === 'retry') expect(s).not.toContain('維持沒有')
    } else if (['provision', 'verify'].includes(action)) {
      expect(s).toContain(scenario === 'success' ? '已開始盤點' : '盤點沒有執行')
      if (item.inventory_cancelled) expect(s).not.toContain('已開始盤點')
    } else expect(s).not.toContain('盤點')
    if (action === 'verify') expect(s).not.toContain('已建立')
  })
}
it('執行中判斷含開始邊界，不含結束邊界', () => {
  const view = (ended_at) =>
    itemExplain({ status: 'succeeded', started_at: at, ended_at }, { ...job, token_stop: { at } }).title
  expect(view(at)).not.toContain('停止當時')
  expect(view('2026-12-25T09:12:31Z')).toContain('停止當時')
})
for (const [i, reason_code] of codes.entries())
  it('盤點卡與重試 ' + reason_code, () => {
    const w = mount(Card, {
      props: {
        scan: {
          api_token,
          status: 'cancelled',
          identity_mode: 'executor',
          initiated_by_name: 'alice',
          started_at: at,
          failure_reason: reason_code,
        },
      },
      global: { stubs: { ElTag: { template: '<span><slot/></span>' }, ElButton: true } },
    })
    expect(w.get('[data-test="inv-lastrun"]').text()).toMatch(/^這次：/)
    expect(w.get('[data-test="inv-token"]').text()).toBe('API token')
    for (const s of ['已取消', 'ci-deploy', '沒有登入主機', '先前的結果不變', names[i]]) expect(w.text()).toContain(s)
    expect(retryGroupTitle({ category: 'not_started', reason_code }, [])).toContain('沒有開始')
  })
const audit = (action, details) => ({
  action,
  details,
  username: 'alice',
  api_token_id: 61,
  api_token_name: 'ci-deploy',
  client_ip: '203.0.113.9',
  status: 'denied',
})
const cases = [
  [
    'update',
    { operation: 'executor_host_job_stop', job_id: 1301, reason_code: codes[0], cancelled_count: 12, running_count: 2 },
    '12 台已取消',
  ],
  [
    'update',
    {
      operation: 'executor_host_done',
      executor_host_job_id: 1301,
      asset_name: 'web',
      host_action: { item_status: 'cancelled', not_connected: true, reason_code: codes[4] },
    },
    '有效權限',
  ],
  ['inventory_scan_done', { status: 'cancelled', failure_reason: codes[2] }, '沒有連線'],
  ['login', { event: 'auth_rejected', reason: 'source_not_allowed' }, '203.0.113.9'],
  [
    'login',
    { event: 'auth_rejected_aggregate', reason: 'source_not_allowed', count: 19, first_at: at, last_at: at },
    '19',
  ],
]
it.each(cases)('日誌與工作台 %s %j', (action, d, expected) => {
  const log = audit(action, d)
  expect(hostAuditSummary(log)).toContain(expected)
  expect(hostAuditFields(log).length).toBeGreaterThan(0)
  expect(summaryText({ summary_code: 'timeline.audit_log.' + action, params: {}, ...log })).toContain(expected)
})
it('來源被擋只認 token，合併列不顯示原碼', () => {
  const log = audit('login', cases[3][1])
  expect(hostAuditSummary({ ...log, api_token_id: null })).toBe('')
  expect(
    hostAuditFields(log)
      .map((f) => f.value)
      .join('')
  ).toContain('可能已外流')
  for (const event of ['auth_rejected', 'auth_rejected_aggregate'])
    expect(
      reasonText({ reason_code: 'event.' + event, reason_params: { reason: 'source_not_allowed', count: 2 } })
    ).toContain('允許')
})
it('時間軸沒有 details，按需讀取原始稽核列', async () => {
  const { default: Detail } = await import('@/components/audit/TokenAuditDetail.vue')
  getAuditLog.mockResolvedValue(audit('login', cases[3][1]))
  const w = mount(Detail, {
    props: {
      event: {
        type: 'audit_log',
        api_token_id: 61,
        id: 'audit_log:33',
        summary_code: 'timeline.audit_log.login',
        params: { status: 'denied' },
      },
    },
  })
  await w.get('button').trigger('click')
  await flushPromises()
  expect(getAuditLog).toHaveBeenCalledWith(33)
  expect(w.text()).toContain('可能已外流')
})
it.each(['zh-TW', 'en-US', 'ja-JP'])('清冊 %s', (lang) => {
  setLanguage(lang)
  for (const code of codes)
    for (const k of [
      'executorHost.reason.' + code + '.title',
      'executorHost.reason.' + code + '.detail',
      'hostInventory.failure.' + code,
    ])
      expect(te(k), k).toBe(true)
  expect(t('apiError.AUTH_API_TOKEN_SOURCE_NOT_ALLOWED', { source_ip: '203.0.113.9' })).toContain('203.0.113.9')
})
it('依契約用 UTC 工作送出時間，兩種稽核保留資產快照', () => {
  const params = {
    scenario: 'token_job',
    job_id: '1301',
    job_submitted_at: '2026-12-25T09:10:02Z',
    asset_count: '6',
    action: 'provision',
    token_name: 'ci-deploy',
    item_count: '20',
  }
  const alert = firstTrustAlert(
    {
      alert_type: 'api_token_host_key_first_trust',
      target_kind: 'executor_host_job',
      target_id: '1301',
      params,
      actor: 'alice',
    },
    false,
    false,
    true
  )
  expect(alert.showLogs).toBeTruthy()
  expect(trustLogLink(params.job_submitted_at, new Date(at)).query).toMatchObject({
    start_time: params.job_submitted_at,
    action: 'host_key_first_trust',
  })
  for (const action of ['host_key_first_trust', 'host_key_reused'])
    expect(
      hostAuditSummary(audit(action, { host: 'host', port: 22, asset_name: 'web-01', executor_host_job_id: 1301 }))
    ).toContain('web-01')
})

it('時間軸還沒讀到原始列時，不把已拒絕的 token 呼叫寫成登入成功', () => {
  setLanguage('zh-TW')
  const event = {
    type: 'audit_log',
    api_token_id: 61,
    summary_code: 'timeline.audit_log.login',
    params: { status: 'denied' },
  }
  expect(summaryText(event)).toContain(t('enum.auditStatus.denied'))
})
it('契約最小單台失權列不猜是否接管，也不露出 undefined', () => {
  const fields = hostAuditFields(audit('update', cases[1][1]))
  expect(fields.map((f) => f.value).join('')).not.toContain('undefined')
  expect(fields.some((f) => f.key === 'adopt')).toBe(false)
})

it.each(['zh-TW', 'en-US', 'ja-JP'])('每一種秘密來源的密碼、私鑰與匯入 %s', (lang) => {
  setLanguage(lang)
  for (const scenario of ['inline', 'convert', 'shared_credential', 'host_job', 'import']) {
    for (const secret_type of scenario === 'import' ? [undefined] : ['password', 'private_key']) {
      const params = {
        scenario,
        secret_type,
        source: ['host_job', 'import'].includes(scenario) ? 'shared_credential' : scenario,
        token_name: 'ci-deploy',
        asset_name: 'web',
        credential_name: 'ops',
        account_name: 'deploy',
        change: scenario === 'import' ? 'import' : 'replace',
        asset_count: '3',
        credential_count: '2',
        action: 'provision',
        job_id: '1301',
      }
      const alert = executorSecretAlert({ alert_type: 'api_token_executor_own_secret', actor: 'alice', params })
      expect(alert.summary).toContain('ci-deploy')
      expect(JSON.stringify(alert)).not.toMatch(/systemAlerts\.detail\.|undefined|\{\w+\}/)
      if (secret_type) expect(alert.warnTitle).toContain(t('systemAlerts.detail.inlineSecretTypes.' + secret_type))
      if (scenario === 'import')
        expect(alert.rows.some((row) => row.label === t('systemAlerts.detail.inlineSecretType'))).toBe(false)
    }
  }
})

describe('停下與稽核', () => {
  const token_stop = { at, reason_code: codes[0], cancelled_count: 1, in_flight_count: 2, in_flight_failed: 1 }
  const stopped = { ...job, initiated_by: 3, stop_reason: codes[0], token_stop }
  const reasons = [{ status: 'cancelled', reason_code: codes[4], count: 1 }]
  const event = { id: 'audit_log:31', type: 'audit_log', ts: at, api_token_id: 61, summary_code: 'timeline.audit_log.login', params: { status: 'denied' } }
  const item = { status: 'succeeded', inventory_cancelled: { reason_code: codes[0], at } }
  afterEach(() => {
    vi.restoreAllMocks()
    setLanguage('zh-TW')
  })
  it('停下之後才開始，不屬於停止當時執行中的那批', () => {
    expect(itemExplain({ ...item, started_at: '2026-12-25T09:12:31Z' }, stopped).title).not.toContain('停止當時')
  })
  it('單台結果不能宣稱盤點已開始', () => {
    expect(resultView({ item, job: stopped }).inventory).toBe(false)
  })
  it.each(['verify', 'provision', 'attach'])('%s 已完成的步驟仍完成，取消的盤點是空心點', action => {
    const track = stepTrack(item, action)
    expect(track.at(-1)).toMatchObject({ key: 'inventory', state: 'pending' })
    expect(track.slice(0, -1).every(s => s.state === 'done')).toBe(true)
    expect(stepTrack({ status: 'succeeded' }, action).at(-1).state).toBe('done')
  })
  it('其他拒絕不套來源被擋', () => {
    const log = audit('login', { event: 'auth_rejected', reason: 'AUTH_TOKEN_INVALID' })
    expect(hostAuditFields(log)).toEqual([])
    expect(hostAuditSummary(log)).toBe('')
  })
  it.each([
    ['host_job', { target_id: 2, target_kind: 'executor_host_job', params: { job_id: '2' } }],
    ['inline', { target_id: 2, target_kind: 'asset' }],
    ['import', { request_id: 'request-a' }],
  ])('%s 沒有入口權限不給連結', (scenario, data) => {
    const gate = vi.spyOn(entries, 'canEnter').mockReturnValue(false)
    expect(executorLink(data, scenario)).toBeNull()
    gate.mockReturnValue(true)
    expect(executorLink(data, scenario)).toBeTruthy()
  })
  it('工作目標與參數編號不一致', () => {
    vi.spyOn(entries, 'canEnter').mockReturnValue(true)
    expect(executorLink({ target_kind: 'executor_host_job', target_id: 2, params: { job_id: '3' } }, 'host_job')).toBeNull()
  })
  it('查看 token 需要管理使用者權限', () => {
    const gate = vi.spyOn(entries, 'canEnter').mockReturnValue(false)
    expect(mountNotice(stopped).find('router-link-stub').exists()).toBe(false)
    gate.mockReturnValue(true)
    expect(mountNotice(stopped).find('router-link-stub').exists()).toBe(true)
  })
  it('部分範圍不出完整結論，另有停下說明', () => {
    const w = mountNotice({ ...stopped, token_stop: null, item_count: 3, counts: { succeeded: 3 }, out_of_scope_asset_count: 7 })
    expect(w.find('[data-test=job-end]').exists()).toBe(false)
    expect(w.text()).toContain('請洽有完整範圍的管理員')
    expect(w.text()).not.toContain('停止當時')
  })
  it('正常登入沒有被拒的敘述', () => {
    const success = { ...event, params: { status: 'success' } }
    expect(summaryText(success)).toBe(summaryText({ ...success, api_token_id: null }))
  })
  it('工作台展開需要操作日誌權限', () => {
    const gate = vi.spyOn(entries, 'canEnter').mockReturnValue(false)
    const timeline = () => mount(TimelineEvents, {
      props: { events: [event], from: at, to: '2026-12-25T10:12:30Z' },
      global: { stubs: { ElTag: true, RouterLink: true, SourceAddressCell: true } },
    })
    expect(timeline().find('.token-audit').exists()).toBe(false)
    gate.mockReturnValue(true)
    expect(timeline().find('.token-audit').exists()).toBe(true)
  })
  it('時間軸詳情另起一列，不和標題排在同一列', () => {
    vi.spyOn(entries, 'canEnter').mockReturnValue(true)
    const w = mount(TimelineEvents, {
      props: { events: [event], from: at, to: '2026-12-25T10:12:30Z' },
      global: { stubs: { ElTag: true, RouterLink: true, SourceAddressCell: true } },
    })
    expect(w.find('.event-summary + .token-audit').exists()).toBe(true)
  })
  it('工作仍在進行且沒有停下時，失權提示說明其餘台數照常執行', () => {
    expect(mountNotice({ ...job, status: 'running', reasons }).text()).toContain('照常執行')
  })
  it('其餘台數已經做完且沒有整批停下時，失權提示只留處理方法', () => {
    const text = mountNotice({ ...job, status: 'completed', reasons }).text()
    expect(text).toContain('要處理這 1 台')
    expect(text).not.toContain('照常執行')
  })
  it('工作正在收尾，部分範圍只看得到停下原因時不承諾照常執行', () => {
    const text = mountNotice({ ...stopped, status: 'running', token_stop: null, out_of_scope_asset_count: 1, reasons }).text()
    expect(text).toContain('要處理這 1 台')
    expect(text).not.toContain('照常執行')
  })
  it('看得到完整停下說明時不顯示部分範圍提示', () => {
    const w = mountNotice(stopped)
    expect(w.find('[data-test=job-token-stop]').exists()).toBe(true)
    expect(w.find('[data-test=job-token-partial]').exists()).toBe(false)
  })
  it.each([
    ['en-US', 'were cancelled as a result'],
    ['ja-JP', 'このジョブは API token', 'ジョブ全体の状況'],
  ])('部分範圍的停下說明沿用同頁用詞 %s', (locale, ...phrases) => {
    setLanguage(locale)
    const text = mountNotice({ ...stopped, token_stop: null }).get('[data-test=job-token-partial]').text()
    for (const phrase of phrases) expect(text).toContain(phrase)
  })
  it('整批停下，失權提示只留處理方法', () => {
    const text = mountNotice({ ...stopped, reasons }).text()
    expect(text).not.toContain('照常執行')
    expect(text).toContain('要處理這 1 台')
  })
  it('空名稱改列編號', () => {
    const text = mountNotice({ ...stopped, reasons, api_token: { id: 61, name: '' } }).text()
    expect(text).not.toContain('「」')
    expect(text).toContain('#61')
  })
  it('失敗數以停下當時執行中的台數為母數', () => {
    const text = mountNotice({ ...stopped, counts: { interrupted: 1, succeeded: 1 } }).text()
    expect(text).toContain('停止當時正在執行的那幾台裡，1 台沒有成功')
  })
  it('單台失權分開說明結果、原因、可能原因與之後', () => {
    const fields = hostAuditFields(audit('update', cases[1][1]))
    expect(fields.slice(-4).map(f => f.key)).toEqual(['result', 'reason', 'possible', 'next'])
    expect(fields.at(-3).value).not.toContain('結果')
    expect(fields.at(-4).value).toContain('沒有連線')
  })
  it('合併拒絕的中文摘要沒有多餘空白', () => {
    expect(hostAuditSummary(audit('login', cases[4][1]))).not.toContain('。 ')
  })
  it('英文重試每列以大寫開頭', () => {
    setLanguage('en-US')
    for (const code of codes) expect(t('executorHost.token.notStarted.' + code)).toMatch(/^[A-Z]/)
  })
})
