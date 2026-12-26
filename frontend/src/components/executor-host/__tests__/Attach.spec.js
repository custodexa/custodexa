import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { setCapabilitiesForTests, resetCapabilities } from '@/composables/useCapabilities'
import { listCredentials } from '@/api/credentials'
import { retryHostJob, precheckHostJob, createHostJob } from '@/api/executorHostJobs'
import { hostMenuItems } from '@/utils/executorHostMenu'
import { itemExplain } from '@/utils/executorHostItem'
import { attachStop, attachEnd, failureNotes } from '@/utils/executorHostAttach'
import { tokenStopText, jobMeta } from '@/utils/executorHostJobView'
import { TOKEN_REASONS } from '@/constants/executorHostJobs'
import { hostAuditInfo, hostAuditSummary, hostAuditFields, hostClientIP } from '@/utils/executorHostAudit'
import { LOCALES, httpError, makeJob, retryGroup, setLocale, stubObservers } from './fixture'
import AttachOptions from '../AttachOptions.vue'
import AttachResults from '../AttachResults.vue'
import HostBatchWizard from '../HostBatchWizard.vue'
import JobNotices from '../JobNotices.vue'
import JobRetryDialog from '../JobRetryDialog.vue'
import HostItemProgress from '../HostItemProgress.vue'

vi.mock('@/api/executorHostJobs', () => ({ retryHostJob: vi.fn(), precheckHostJob: vi.fn(), createHostJob: vi.fn() }))
vi.mock('@/api/credentials', () => ({ listCredentials: vi.fn() }))
enableAutoUnmount(afterEach)
afterEach(resetCapabilities)
const classes = ['REGISTER_FAILED', 'LOGIN_CHECK_FAILED', 'INVENTORY_NOT_ACCEPTED', 'INTERRUPTED']
const counts = ['attach_count', 'check_only_count', 'inventory_only_count', 'already_accepted_count']
const groups = classes.map((c, i) =>
  retryGroup(i === 1 ? 'credential_check' : 'ready', 'EXECUTOR_HOST_' + c, i + 1, {
    host_write_count: 0,
    [counts[i]]: i + 1,
  })
)
const job = (extra = {}) =>
  makeJob({
    action: 'attach',
    run_login_check: true,
    confirmed_total: 15,
    retry_groups: groups,
    shared_credential: { id: 41, name: 'Ops' },
    attach_credential: { secret_type: 'password' },
    ...extra,
  })
const by = (id) => document.querySelector('[data-test="' + id + '"]')
const click = async (id) => {
  by(id).click()
  await flushPromises()
}
const toggle = (i) => click('retry-group-' + groups[i].category + '-' + groups[i].reason_code)
const open = async (component, props) => {
  const w = mount(component, {
    props: { modelValue: true, ...props },
    global: { plugins: [ElementPlus, i18n], stubs: { CredentialOwnershipSelect: true } },
    attachTo: document.body,
  })
  await flushPromises()
  return w
}
beforeEach(() => {
  stubObservers()
  setLocale('zh-TW')
  setCapabilitiesForTests(['asset:executor-manage', 'credential:bind'])
  vi.clearAllMocks()
  retryHostJob.mockReset()
  listCredentials.mockResolvedValue({
    data: [
      {
        scope: 'shared',
        id: 41,
        name: 'Ops',
        username: 'ops',
        secret_type: 'password',
        deployable: false,
        deploy_block_reason: 'password',
        binding_count: 0,
      },
    ],
  })
})
it('掛載選項的帳號與台數正確，每個標籤各自指向唯讀欄位', async () => {
  setLocale('en-US')
  const credential = { id: 41, username: 'ops', binding_count: 2 }
  const first = await open(AttachOptions, { credential })
  const second = await open(AttachOptions, { credential })
  for (const panel of [first, second]) {
    expect(panel.get('p').text()).toContain('Account ops · used on 2 hosts')
    const input = panel.get('[data-test="attach-account"]').element
    expect(panel.get('label[for]').element.control).toBe(input)
  }
})

it('已受理的盤點按中斷台數選句', async () => {
  setLocale('en-US')
  const panel = await open(AttachResults, {
    job: job({ attach_counts: { inventory_started: 3 }, inventory_interrupted: 2 }),
  })
  expect(panel.get('[data-test="result-inventory_started"]').text()).toContain('2 of them were interrupted')
})

it.each(['password', 'private_key'])(
  '4.2 %s 重試保留選取，改選後總台數確認作廢，再確認才送新數字',
  async (secret_type) => {
    retryHostJob
      .mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_SHARED_HOST_COUNT', { count: 17 }))
      .mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_SHARED_HOST_COUNT', { count: 19 }))
      .mockResolvedValue({ data: { id: 99 } })
    await open(JobRetryDialog, { job: job({ attach_credential: { secret_type } }) })
    await click('retry-submit')
    expect(by('total-confirm').textContent).toContain(secret_type === 'password' ? '這組密碼' : '這把金鑰')
    await click('total-check')
    await toggle(1)
    expect(by('total-check')).toBeNull()
    await click('retry-submit')
    expect(retryHostJob.mock.calls[1][1]).not.toHaveProperty('confirmed_total')
    expect(by('retry-submit').disabled).toBe(true)
    await click('total-check')
    await click('retry-submit')
    expect(retryHostJob.mock.calls[2][1].confirmed_total).toBe(19)
  }
)
it('4.2 密碼被拒不預選，四句互斥加總 10 台，只選盤點未受理不重做登入', async () => {
  await open(JobRetryDialog, { job: job() })
  expect(by('retry-group-credential_check-' + groups[1].reason_code).querySelector('input').checked).toBe(false)
  expect(by('retry-submit').textContent).toContain('8 台')
  await toggle(1)
  const text = () => by('retry-summary').textContent
  for (const line of ['1 台先在平台掛上', '2 台只重做測試登入與盤點', '3 台只重新發起盤點', '4 台的盤點先前已受理'])
    expect(text()).toContain(line)
  expect(by('retry-submit').textContent).toContain('10 台')
  for (const i of [0, 1, 3]) await toggle(i)
  expect(text()).toContain('3 台只重新發起盤點，不重做測試登入')
  expect(text()).not.toContain('台只重做測試登入')
})
it.each([false, true])('4.2、7.4 精靈 run_login_check=%s，總台數、首次連線與請求', async (run) => {
  precheckHostJob.mockImplementation(async () => ({
    data: {
      selected_count: 2,
      run_count: 2,
      unavailable_count: 0,
      skip_count: 0,
      first_contact_count: run ? 2 : null,
      shared_key_total: 12,
      items: [],
      source_list_count: 2,
    },
  }))
  createHostJob.mockResolvedValue({ data: { id: 12, item_count: 2, counts: { queued: 2 } } })
  await open(HostBatchWizard, { selectedIds: [101, 102] })
  await click('choice-attach')
  await click('attach-select')
  expect(document.querySelectorAll('[data-test^=attach-choice-]')).toHaveLength(1)
  expect(by('executor-option')).toBeNull()
  await click('attach-choice-41')
  const account = by('attach-account')
  expect(account.readOnly).toBe(true)
  expect(account.value).toBe('ops')
  if (!run) await click('attach-check')
  await click('wizard-to-check')
  const body = { action: 'attach', asset_ids: [101, 102], shared_credential_id: 41, run_login_check: run }
  expect(precheckHostJob.mock.calls.at(-1)[0]).toEqual(body)
  if (run) expect(by('check-first').textContent).toContain('密碼')
  else expect(by('check-firstContact')).toBeNull()
  await click('wizard-to-confirm')
  expect(by('wizard-submit').disabled).toBe(true)
  expect(!!by('attach-password')).toBe(run)
  expect(by('total-confirm').textContent).toContain(`含這批 ${body.asset_ids.length} 台`)
  expect(by('total-confirm').textContent).toContain('建議改用平台產生的金鑰')
  await click('total-check')
  await click('wizard-submit')
  expect(createHostJob.mock.calls[0][0]).toEqual({ ...body, confirmed_total: 12 })
})
it('4.2 已掛上而排隊取消仍顯示先前已掛上', () => {
  const w = mount(HostItemProgress, {
    global: { plugins: [ElementPlus, i18n] },
    props: {
      job: job(),
      item: { status: 'cancelled', attach_result: 'untested', steps: [{ step: 'register', result: 'ok' }] },
    },
  })
  expect(w.text()).toContain('專用帳號先前已掛上，這次沒有連線')
  expect(w.text()).not.toContain('還沒有掛上')
})
it.each([true, false])('7.5 token 停下接著測試=%s，盤點取消寫已掛上', (run) => {
  const j = job({
    run_login_check: run,
    run_inventory: run,
    counts: { succeeded: 2 },
    token_stop: { reason_code: 'EXECUTOR_HOST_TOKEN_REVOKED', at: '2026-12-25T00:00:00Z' },
  })
  const body = tokenStopText(j).lines.join('')
  expect(body).toContain('已掛上的 2 台')
  expect(body.includes('第一次連線時記下的主機金鑰')).toBe(run)
  const item = itemExplain(
    { status: 'succeeded', inventory_cancelled: run ? { reason_code: 'EXECUTOR_HOST_TOKEN_REVOKED' } : null },
    j
  )
  expect(item.title).toContain('已掛上')
  expect(item.lines.join('').includes('盤點沒有執行')).toBe(run)
})
it('操作日誌掛載摘要和是否連線', () => {
  const log = {
    action: 'create',
    resource: 'executor_host_job',
    details: {
      operation: 'executor_host_job_submit',
      action: 'attach',
      job_id: 1301,
      item_count: 4,
      queued: 3,
      skipped: 1,
      shared_credential_id: 41,
      confirmed_total: 5,
      run_login_check: false,
    },
  }
  expect(hostAuditSummary(log)).toContain('掛上共用憑證，4 台')
  expect(hostAuditFields(log)).toContainEqual(expect.objectContaining({ key: 'attachConfirmed', value: '5' }))
  expect(hostAuditFields(log).map((x) => x.value)).toContain('不會：只在平台上掛上')
})
it('已受理後中斷不能建議重送，先前已掛上的登入被拒仍寫已掛上', () => {
  const j = job({ account_name: 'ops' })
  const done = itemExplain({ status: 'interrupted', inventory_scan_id: 1, attach_result: 'inventory_started' }, j)
  expect(done.lines.join('')).toContain('重試不會再發起一次')
  const rejected = itemExplain(
    {
      status: 'failed',
      executor_username: 'ops',
      attach_result: 'login_failed',
      login_check: { code: 'RULE_EXECUTOR_CHECK_LOGIN_FAILED' },
    },
    job({ attach_credential: { deploy_block_reason: 'password' } })
  )
  expect(rejected.lines.join('')).toContain('專用帳號已掛上')
})
it.each(['attach', 'import'])('設定稽核 %s 不覆蓋普通單台設定', (source) => {
  const details = {
    operation: 'executor_set',
    account_username: 'ops',
    credential_id: 41,
    ...(source === 'attach' ? { executor_host_job_id: 7, host_count: 12 } : { import_id: 'batch-9', import_count: 4 }),
    executor_source: source,
  }
  expect(hostAuditSummary({ details })).toContain(source === 'attach' ? '工作 #7' : '匯入時設定')
  expect(hostAuditSummary({ details: { ...details, executor_source: undefined } })).toBe('')
})

it('匯入保留批次識別與台數，不顯示工作確認台數', () => {
  const log = {
    action: 'update',
    resource: 'asset',
    details: JSON.stringify({
      operation: 'executor_set', executor_source: 'import', account_username: 'ops', credential_id: 41,
      correlation_id: 'batch-9', import_id: 'batch-9', import_count: 4, host_count: 12,
    }),
  }
  expect(hostAuditInfo(log).d.import_id).toBe('batch-9')
  expect(hostAuditFields(log).map(({ key, value }) => [key, value])).toEqual([
    ['method', '匯入資產時設定'], ['accountName', 'ops'], ['credential', '#41'], ['importBatch', '共 4 台'],
  ])
})
it.each(Object.keys(LOCALES))('%s 測試登入結束的摘要與明細沿用工作中的取消原因', (lang) => {
  setLocale(lang)
  const end = (result) => ({
    action: 'executor_login_check_done', resource: 'asset_executor', status: 'success',
    details: JSON.stringify({ executor_host_job_id: 7, correlation_id: 'check-1', result, method: '', inventory_read: '' }),
  })
  for (const code of [...Object.keys(TOKEN_REASONS), 'EXECUTOR_HOST_AUTHORIZATION_REVOKED']) {
    const title = LOCALES[lang].executorHost.reason[code].title
    expect(title).not.toContain(code)
    expect.soft(hostAuditSummary(end(code))).toBe(title)
    expect.soft(hostAuditFields(end(code))).toContainEqual(expect.objectContaining({ key: 'result', value: title }))
  }
  expect(hostAuditSummary(end('busy'))).toBe('')
  expect(hostAuditSummary({ ...end('EXECUTOR_HOST_TOKEN_EXPIRED'), action: 'executor_login_check' })).toBe('')
})

it('從分類另開精靈僅帶該類 ID，來源必選，取消不送工作', async () => {
  precheckHostJob.mockResolvedValue({ data: { source_list_count: 3 } })
  const w = await open(AttachResults, {
    job: job({
      attach_counts: { untested: 2, login_failed: 1 },
      attach_assets: { untested: [110, 112], login_failed: [111] },
      attach_credential: { deployable: true },
    }),
  })
  await click('attach-redeploy-untested')
  expect(w.getComponent(HostBatchWizard).props('selectedIds')).toEqual([110, 112])
  expect(by('choice-keep')).toBeNull()
  expect(by('wizard-to-check').disabled).toBe(true)
  await click('choice-none')
  expect(by('wizard-to-check').disabled).toBe(false)
  await click('wizard-cancel')
  expect(createHostJob).not.toHaveBeenCalled()
  expect(by('attach-verify-login_failed')).toBeTruthy()
})
it('只掛載重試不會連線，沒有主機寫入與盤點字樣', async () => {
  await open(JobRetryDialog, { job: job({ run_login_check: false, retry_groups: [groups[0]] }) })
  const body = by('retry-summary').textContent
  expect(body).toContain('在平台掛上，不測試登入，也不會連到主機')
  expect(body).not.toMatch(/寫入主機|盤點/)
})

it('單台資產列尾維持四個主機動作，掛載只在批次精靈', () => {
  const menu = hostMenuItems({ protocol: 'ssh' }, 'ready', { configured: false })
  expect(menu.map((item) => item.action)).toEqual(['provision', 'redeploy', 'remove', 'verify'])
})

it('只列非零分類，資產清單不完整時沒有接續按鈕', async () => {
  await open(AttachResults, {
    job: job({ attach_counts: { untested: 2, login_failed: 0 }, attach_assets: { untested: [1] } }),
  })
  expect(by('result-login_failed')).toBeNull()
  expect(by('attach-verify-untested')).toBeNull()
})
it('部分範圍不宣稱整批掛上，失敗與盤點未受理也不使用成功色', () => {
  const all = job({
    account_name: 'ops',
    counts: { succeeded: 5 },
    run_login_check: false,
    item_count: 5,
    attach_counts: { untested: 5 },
  })
  expect(attachEnd(all).title).toContain('都已掛上')
  expect(attachEnd({ ...all, out_of_scope_asset_count: 1 }).title).not.toBe(attachEnd(all).title)
  expect.soft(attachEnd({ ...all, attach_counts: { untested: 3, attach_failed: 2 } }).title).toContain('掛上失敗 2 台')
  expect(attachEnd({ ...all, run_login_check: true, attach_counts: { inventory_not_accepted: 5 } }).tone).not.toBe(
    'success'
  )
})
it.each([
  [null, '結果看下方分類'],
  [0, '也都沒有通過'],
  [1, '其中 1 台'],
  [2, '其中 2 台'],
])('停下時的登入通過數 %s 不從失敗數反推', (passed, expected) => {
  expect(
    attachStop(
      job({
        status: 'completed',
        auto_stop: { cancelled_count: 3, in_flight_count: 2, in_flight_failed: 2, in_flight_passed: passed },
      })
    ).next
  ).toContain(expected)
})
it.each(Object.entries(LOCALES))('%s 來源限定必選提示引用實際欄位標題', (_, { executorHost }) => {
  expect(executorHost.attach.sourceRequired).toContain(executorHost.source.label)
})

it('不能重新部署的憑證只列登入失敗原因，不說明重新部署效果', () => {
  const notes = failureNotes(
    job({
      account_name: 'ops',
      attach_credential: { secret_type: 'password', deployable: false, deploy_block_reason: 'password' },
      attach_login_failures: { RULE_EXECUTOR_CHECK_LOGIN_FAILED: 2 },
    })
  )
  expect(notes).toContain('主機拒絕了 ops 的登入 2 台')
  expect(notes).not.toContain('重新部署')
})

it('自動停下時還有主機執行中，不提前宣告已做完', () => {
  const stop = attachStop(
    job({
      status: 'running',
      auto_stop: { cancelled_count: 3, in_flight_count: 2, in_flight_passed: null },
    })
  )
  expect(stop.next).toContain('2 台正在執行')
  expect(stop.next).not.toContain('已做完')
})

it('掛載以外的工作自動停下時維持紅色提示', async () => {
  const w = await open(JobNotices, {
    job: makeJob({
      action: 'provision',
      stop_reason: 'EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES',
      auto_stop: { threshold: 5, cancelled_count: 3, in_flight_count: 0, in_flight_failed: 0 },
    }),
  })
  expect(w.get('[data-test="job-auto-stop"]').classes()).toContain('is-danger')
})

it('金鑰被拒單獨或與連線失敗並列時都解釋原因與部署', () => {
  const failures = { RULE_EXECUTOR_CHECK_LOGIN_FAILED: 4 }
  const explain = () =>
    failureNotes(job({ account_name: 'ops', attach_credential: { deployable: true }, attach_login_failures: failures }))
  expect(explain()).toContain('平台分不出是哪一種')
  failures.RULE_EXECUTOR_CHECK_CONNECTION_FAILED = 2
  expect(explain()).toContain('連不到主機 2 台')
  expect(explain()).toContain('寫好規則與公鑰')
})
it('混合取消不歸因於單一原因，略過說明涵蓋未結束工作與改密', async () => {
  await open(AttachResults, {
    job: job({
      attach_counts: { cancelled: 2, precheck_skipped: 3 },
      reasons: [
        { status: 'cancelled', reason_code: 'EXECUTOR_HOST_TOKEN_SCOPE_LOST', count: 1 },
        { status: 'cancelled', reason_code: 'EXECUTOR_HOST_CANCELLED_BY_USER', count: 1 },
      ],
    }),
  })
  expect.soft(by('result-cancelled').textContent).not.toContain('API token')
  expect(by('result-precheck_skipped').textContent).toMatch(/未結束的工作.*改密/)
})
it('工作頁與日誌顯示共用憑證編號、背景來源與確認台數', () => {
  expect.soft(jobMeta(job()).find((r) => r.key === 'credential').value).toBe('#41 Ops')
  const log = {
    action: 'update',
    resource: 'asset',
    client_ip: '192.0.2.1',
    details: {
      operation: 'executor_set',
      executor_source: 'attach',
      executor_host_job_id: 1,
      credential_id: 41,
      account_username: 'ops',
      host_count: 12,
    },
  }
  expect.soft(hostClientIP(log)).toContain('背景')
  expect.soft(hostAuditFields(log)).toContainEqual(expect.objectContaining({ key: 'attachConfirmed', value: '12' }))
  const submit = {
    action: 'create',
    resource: 'executor_host_job',
    details: {
      operation: 'executor_host_job_submit',
      action: 'attach',
      job_id: 1,
      account_name: 'ops',
      queued: 3,
      skipped: 0,
    },
  }
  expect(hostAuditFields(submit).map((r) => r.value)).toEqual(expect.arrayContaining(['ops', '3', '0']))
})
it.each(['untested', 'login_failed'])('從 %s 重新部署說明沿用公鑰、同名帳號與第一次連線', async (key) => {
  precheckHostJob.mockResolvedValue({
    data: {
      selected_count: 2,
      run_count: 2,
      skip_count: 0,
      unavailable_count: 0,
      first_contact_count: 2,
      source_list_count: 2,
      items: [],
    },
  })
  await open(AttachResults, {
    job: job({
      account_name: 'ops',
      attach_credential: { deployable: true },
      attach_counts: { [key]: 2 },
      attach_assets: { [key]: [1, 2] },
    }),
  })
  await click('attach-redeploy-' + key)
  expect.soft(document.body.textContent).toContain('共用憑證 #41 的公鑰')
  expect.soft(document.body.textContent).not.toContain('都沒有平台部署紀錄')
  await click('choice-none')
  await click('wizard-to-check')
  expect.soft(document.body.textContent).toContain('已有同名帳號')
  expect.soft(by('check-first').textContent.includes('上次連不到')).toBe(key === 'login_failed')
  await click('wizard-to-confirm')
  expect(by('wizard-summary').textContent).toMatch(/#41.*ops/)
  expect(document.body.textContent).toContain('按下「送出」之後才會連到主機')
})
it('密碼只做測試登入不可用取消盤點避免傳送密碼', async () => {
  precheckHostJob.mockResolvedValue({
    data: { selected_count: 1, run_count: 1, skip_count: 0, unavailable_count: 0, first_contact_count: 1, items: [] },
  })
  await open(AttachResults, { job: job({ attach_counts: { login_failed: 1 }, attach_assets: { login_failed: [1] } }) })
  await click('attach-verify-login_failed')
  await click('wizard-to-check')
  expect(by('check-first').textContent).not.toContain('取消勾選')
  expect(by('check-first').textContent).toContain('密碼')
})
