import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { reactive } from 'vue'
import { enableAutoUnmount, flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import ElementPlus, { ElMessage } from 'element-plus'
import i18n from '@/i18n'
import { assetRef, deferred, httpError, makeCounts, makeDebugExport, makeFailedItem, makeItem, makeJob, retryGroup, setLocale, stubObservers } from '@/components/executor-host/__tests__/fixture'
import { cancelHostJob, getHostJob, listHostJobItems, retryHostJob } from '@/api/executorHostJobs'
import ExecutorHostJobDetail from '../ExecutorHostJobDetail.vue'

const nav = vi.hoisted(() => ({ route: null, push: vi.fn() }))
vi.mock('vue-router', () => ({ useRouter: () => ({ push: nav.push }), useRoute: () => nav.route }))
vi.mock('@/api/executorHostJobs', () => ({ getHostJob: vi.fn(), listHostJobItems: vi.fn(), cancelHostJob: vi.fn(), retryHostJob: vi.fn() }))
enableAutoUnmount(afterEach)

const DENIED = 'EXECUTOR_HOST_ESCALATION_DENIED'
const WRITE = 'EXECUTOR_HOST_RULE_WRITE_FAILED'
const STOPPED = 'EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES'
const items = (rows, total = rows.length) => ({ data: rows, total, page: 1, page_size: 50 })
const runningJob = (over = {}) => makeJob({
  id: 1296, status: 'running', ended_at: null, can_cancel: true, can_retry: false,
  counts: makeCounts({ succeeded: 118, failed: 6, running: 3, queued: 373 }),
  reasons: [{ status: 'failed', reason_code: DENIED, count: 6 }], ...over,
})
const byTest = (id) => document.body.querySelector(`[data-test="${id}"]`)
const has = (id) => !!byTest(id)
const text = (id) => byTest(id).textContent.replace(/\s+/g, ' ').trim()
const click = async (id) => {
  byTest(id).click()
  await flushPromises()
}
const lastQuery = () => vi.mocked(listHostJobItems).mock.calls.at(-1)[1]
async function open(job, rows = [makeItem()], total) {
  if (job) vi.mocked(getHostJob).mockResolvedValue({ data: job })
  if (rows) vi.mocked(listHostJobItems).mockResolvedValue(items(rows, total))
  const w = mount(ExecutorHostJobDetail, {
    global: { plugins: [ElementPlus, i18n], stubs: { RouterLink: RouterLinkStub } }, attachTo: document.body,
  })
  await flushPromises()
  return w
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  stubObservers()
  setLocale('zh-TW')
  nav.route = reactive({ params: { id: '1296' } })
  nav.push.mockReset()
  for (const fn of [getHostJob, listHostJobItems, cancelHostJob, retryHostJob]) vi.mocked(fn).mockReset()
})
afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('匯出偵錯資訊的入口', () => {
  it('不是發起者、沒有重試時仍在；掛上共用憑證與測試登入的工作沒有這一列', async () => {
    const w = await open(makeJob({ id: 1296, can_retry: false, debug_export: makeDebugExport() }))
    expect([has('job-retry'), has('debug-export-open')]).toEqual([false, true])
    w.unmount()
    for (const action of ['verify', 'attach']) {
      const other = await open(makeJob({ id: 1296, action, can_retry: false, debug_export: null }))
      expect(has('debug-export-open')).toBe(false)
      other.unmount()
    }
  })

  it('進行中不能按；結束後自動改成可以按', async () => {
    await open(runningJob({ debug_export: makeDebugExport({ exportable_count: 0, by_reason: [], unavailable_reason: 'not_ended' }) }))
    expect(text('debug-export-reason')).toBe('工作結束後，有偵錯資訊時可匯出')
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ id: 1296, debug_export: makeDebugExport() }) })
    await vi.advanceTimersByTimeAsync(3000)
    expect(has('debug-export-reason')).toBe(false)
    expect(byTest('debug-export-open').hasAttribute('aria-disabled')).toBe(false)
  })
})

describe('進行中', () => {
  it('台數、進度與摘要取自伺服器；重新開啟頁面就是目前的狀態', async () => {
    await open(runningJob())
    expect(text('job-progress')).toContain('已有結果 124 台，還有 376 台')
    expect(text('tile-queued')).toBe('373排隊中')
    expect(text('tile-running')).toBe('3執行中')
    expect(text('job-status')).toBe('進行中')
    expect(text('meta-login')).toBe('登入帳號每台用各自的預設帳號')
    expect(text('meta-key')).toBe('金鑰各台各自產生一把金鑰')
    expect(has('meta-ended')).toBe(false)
    expect(has('job-end')).toBe(false)
    expect(has('job-retry')).toBe(false)
  })

  it('每 3 秒更新，兩個回應都到才套用；結束後停止', async () => {
    await open(runningJob())
    const slow = deferred()
    vi.mocked(getHostJob).mockResolvedValue({ data: runningJob({ counts: makeCounts({ succeeded: 500 }), status: 'completed' }) })
    vi.mocked(listHostJobItems).mockReturnValueOnce(slow.promise)
    await vi.advanceTimersByTimeAsync(3000)
    expect(text('tile-succeeded')).toBe('118成功')
    await vi.advanceTimersByTimeAsync(9000)
    expect(getHostJob).toHaveBeenCalledTimes(2)
    slow.resolve(items([makeItem()]))
    await flushPromises()
    expect(text('tile-succeeded')).toBe('500成功')
    expect(text('job-end')).toContain('500 台全部成功')
    await vi.advanceTimersByTimeAsync(60000)
    expect(getHostJob).toHaveBeenCalledTimes(2)
  })

  it('摘要說結束時，逐台結果是結束之後讀的', async () => {
    let ended = false
    const row = () => (ended ? makeItem() : makeItem({ status: 'running', current_step: 'host', ended_at: null }))
    await open(runningJob())
    // 摘要的回應途中工作才結束：同時送出的逐台讀取拿到的還是執行中
    vi.mocked(getHostJob).mockImplementation(async () => {
      await Promise.resolve()
      ended = true
      return { data: makeJob({ id: 1296, item_count: 1, counts: makeCounts({ succeeded: 1 }) }) }
    })
    vi.mocked(listHostJobItems).mockImplementation(async () => items([row()]))
    await vi.advanceTimersByTimeAsync(3000)
    await flushPromises()
    expect(text('job-status')).toBe('已完成')
    expect(text('job-items')).toContain('成功')
    expect(text('job-items')).not.toContain('執行中')
  })

  it('離開頁面後不再讀取', async () => {
    const w = await open(runningJob())
    w.unmount()
    await vi.advanceTimersByTimeAsync(60000)
    expect(getHostJob).toHaveBeenCalledTimes(1)
  })

  it('換到另一個工作：先前工作晚到的結果不會蓋上來', async () => {
    await open(runningJob())
    const old = deferred()
    vi.mocked(getHostJob).mockReturnValueOnce(old.promise)
    await vi.advanceTimersByTimeAsync(3000)
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ id: 1300, action: 'remove' }) })
    nav.route.params.id = '1300'
    await flushPromises()
    old.resolve({ data: runningJob() })
    await flushPromises()
    expect(document.body.textContent).toContain('工作 #1300')
    expect(document.body.textContent).not.toContain('工作 #1296')
  })

  it('換篩選：先前篩選晚到的結果不會蓋上來', async () => {
    await open(runningJob())
    const old = deferred()
    vi.mocked(listHostJobItems).mockReturnValueOnce(old.promise)
    await click('tile-succeeded')
    vi.mocked(listHostJobItems).mockResolvedValue(items([makeFailedItem({ asset: assetRef(22) })]))
    await click('tile-failed')
    expect(lastQuery()).toMatchObject({ status: 'failed', page: 1, page_size: 50 })
    old.resolve(items([makeItem({ asset: assetRef(33) })]))
    await flushPromises()
    expect(text('job-items')).toContain('app-22')
    expect(text('job-items')).not.toContain('app-33')
  })

  it.each([['排隊中', 'queued'], ['執行中', 'running']])('停在%s的篩選時工作結束：回到全部', async (_, name) => {
    await open(runningJob())
    await click(`tile-${name}`)
    expect(lastQuery().status).toBe(name)
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob() })
    await vi.advanceTimersByTimeAsync(3000)
    await flushPromises()
    expect(lastQuery().status).toBe('')
    expect(byTest('tile-all').getAttribute('aria-pressed')).toBe('true')
  })

  it('頁次因為台數變少而不存在：退回最後一頁', async () => {
    const w = await open(runningJob(), [makeItem()], 120)
    vi.mocked(listHostJobItems).mockResolvedValueOnce(items([], 60)).mockResolvedValue(items([makeItem()], 60))
    w.getComponent({ name: 'JobPager' }).vm.$emit('update:page', 3)
    await flushPromises()
    expect(lastQuery().page).toBe(2)
    expect(text('pager-range')).toBe('第 51–51 筆，共 60 筆')
  })
})

describe('讀取失敗', () => {
  it('第一次就讀不到：不顯示台數；重新讀取', async () => {
    vi.mocked(getHostJob).mockRejectedValueOnce(httpError(500, 'INTERNAL_EXECUTOR_HOST_JOB')).mockResolvedValue({ data: runningJob() })
    await open(null)
    expect(text('state-failed')).toContain('讀不到這個工作')
    expect(has('tile-all')).toBe(false)
    await click('job-reload')
    expect(has('tile-all')).toBe(true)
  })

  it('不存在或看不到：不說工作仍在背景繼續', async () => {
    vi.mocked(getHostJob).mockRejectedValue(httpError(404, 'NOTFOUND_EXECUTOR_HOST_JOB'))
    await open(null)
    expect(text('state-failed')).toContain('找不到這個工作')
    expect(text('state-failed')).not.toContain('背景繼續')
  })

  it('看到一半更新失敗：保留內容並寫明時間；現在更新', async () => {
    await open(runningJob())
    vi.mocked(getHostJob).mockRejectedValueOnce(httpError(502))
    await vi.advanceTimersByTimeAsync(3000)
    expect(text('job-stale')).toMatch(/下面是 .+ 讀到的結果/)
    expect(text('job-items')).toContain('app-11')
    await click('job-update-now')
    expect(has('job-stale')).toBe(false)
  })

  it('換篩選時讀不到：不留著上一個篩選的列', async () => {
    await open(runningJob())
    vi.mocked(listHostJobItems).mockRejectedValue(httpError(500))
    await click('tile-failed')
    expect(text('state-failed')).toContain('讀不到逐台結果')
    expect(has('job-items')).toBe(false)
  })

  it('篩選後沒有符合的：寫目前的篩選，清除後回到全部', async () => {
    await open(makeJob())
    vi.mocked(listHostJobItems).mockResolvedValueOnce(items([])).mockResolvedValue(items([makeItem()]))
    await click('tile-interrupted')
    expect(text('state-empty')).toContain('目前的篩選：中斷、所有原因。')
    await click('job-clear-filters')
    expect(has('job-items')).toBe(true)
  })
})

describe('已結束', () => {
  const ended = (over = {}) => makeJob({
    reasons: [{ status: 'failed', reason_code: DENIED, count: 18 }, { status: 'failed', reason_code: WRITE, count: 3 }],
    retry_groups: [
      retryGroup('ready', DENIED, 18), retryGroup('ready', WRITE, 16, { not_ready_count: 1 }),
      retryGroup('host_check', WRITE, 2, { not_ready_count: 2 }), retryGroup('credential_check', 'EXECUTOR_HOST_ESCALATION_PASSWORD_REJECTED', 3),
    ],
    notices: {
      rule_restore_failed: { count: 7, assets: [1, 2, 3, 4, 5].map((n) => assetRef(n)) },
      rule_file_kept: { count: 0, assets: [] },
      not_ready: { count: 6, host_failed: 3, interrupted: 2, login_check_failed: 1 },
    },
    ...over,
  })

  it('有沒完成的不用成功色；先規則檔、再還不能用；兩個台數分開', async () => {
    await open(ended())
    expect(text('job-end')).toContain('工作已結束：461 台成功、37 台失敗、2 台中斷')
    expect(byTest('job-end').className).not.toContain('is-success')
    expect(text('job-end')).toContain('平台沒有更動各台用來建立的登入帳號')
    expect(text('job-restore-failed')).toContain('app-1、app-2、app-3、app-4、app-5 等 7 台')
    expect(text('job-not-ready')).toContain('3 台寫入失敗、2 台中斷、1 台測試登入沒通過')
    expect(byTest('job-restore-failed').compareDocumentPosition(byTest('job-not-ready')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(text('job-retry-note')).toBe('39 台沒有完成，其中 34 台排除原因後可重試、5 台要先確認密碼或檢查主機。按下後選要重試哪幾類。')
    expect(has('tile-queued')).toBe(false)
  })

  it('同一個原因分在兩類：各一列，只看其中一類時同時帶類別與原因', async () => {
    await open(ended())
    expect(text(`reason-host_check-${WRITE}`)).toContain('不建議直接重試')
    expect(text(`reason-host_check-${WRITE}`)).toContain('改密與盤點暫時不可用')
    expect(text(`reason-ready-${WRITE}`)).not.toContain('不建議直接重試')
    byTest(`reason-host_check-${WRITE}`).querySelector('[data-test="reason-only"]').click()
    await flushPromises()
    expect(lastQuery()).toEqual({ page: 1, page_size: 50, status: '', reason_code: WRITE, category: 'host_check' })
    await click('tile-failed')
    expect(lastQuery()).toMatchObject({ status: 'failed', category: '' })
  })

  it('公鑰沒有放好：第一次建立寫規則還沒有寫入，重新部署不寫那一句', async () => {
    const groups = { retry_groups: [retryGroup('ready', 'EXECUTOR_HOST_KEY_WRITE_FAILED', 1)] }
    const first = await open(ended(groups))
    expect(text('reason-ready-EXECUTOR_HOST_KEY_WRITE_FAILED')).toContain('免密碼規則還沒有寫入')
    first.unmount()
    await open(ended({ ...groups, action: 'redeploy' }))
    const row = text('reason-ready-EXECUTOR_HOST_KEY_WRITE_FAILED')
    expect(row).toContain('公鑰沒有放好')
    expect(row).not.toContain('免密碼規則還沒有寫入')
  })

  it('不認得的原因碼有說明與代碼', async () => {
    await open(ended({ retry_groups: [retryGroup('ready', 'EXECUTOR_HOST_BRAND_NEW', 1)] }))
    const row = text('reason-ready-EXECUTOR_HOST_BRAND_NEW')
    expect(row).toContain('沒有完成，原因還沒有對應的說明')
    expect(row).toContain('EXECUTOR_HOST_BRAND_NEW')
  })

  it('自動停下：主要動作是確認密碼，不是重試；台數相等才說也都失敗', async () => {
    const stop = { at: '2026-12-20T17:33:00+08:00', threshold: 5, cancelled_count: 493, in_flight_count: 2, in_flight_failed: 2 }
    const job = makeJob({ stop_reason: STOPPED, auto_stop: stop, counts: makeCounts({ failed: 7, cancelled: 493 }),
      retry_groups: [retryGroup('credential_check', 'EXECUTOR_HOST_LOGIN_FAILED', 7), retryGroup('not_started', STOPPED, 493)] })
    const w = await open(job)
    expect(text('job-auto-stop')).toContain('最近完成的 5 台都因為登入被拒')
    expect(text('job-auto-stop')).toContain('停下時正在進行的 2 台已做完，也都失敗。')
    expect(has('job-end')).toBe(false)
    const link = byTest('job-open-credentials')
    expect(link.className).toContain('el-button--primary')
    expect([link.getAttribute('href'), link.getAttribute('target')]).toEqual(['/credentials', '_blank'])
    expect(byTest('job-retry').className).not.toContain('el-button--primary')
    w.unmount()
    await open({ ...job, auto_stop: { ...stop, in_flight_failed: 1 } })
    expect(text('job-auto-stop')).toContain('其中 1 台失敗')
    expect(text('job-auto-stop')).not.toContain('也都失敗')
  })

  it('已取消的移除：列出規則檔留著的主機，重試寫沒有連線過的台數', async () => {
    await open(makeJob({
      action: 'remove', status: 'cancelled', key_source: '', source_mode: '', run_inventory: false, item_count: 12,
      counts: makeCounts({ succeeded: 4, cancelled: 8 }), retry_groups: [retryGroup('not_started', 'EXECUTOR_HOST_CANCELLED_BY_USER', 8)],
      notices: { rule_restore_failed: { count: 0, assets: [] }, rule_file_kept: { count: 2, assets: [assetRef(1), assetRef(2)] }, not_ready: { count: 0 } },
    }))
    expect(text('job-rule-kept')).toContain('app-1、app-2')
    expect(text('job-rule-kept')).not.toContain('等 2 台')
    expect(text('job-retry-note')).toBe('8 台已取消，沒有連線過。')
    expect(byTest('job-retry').className).not.toContain('el-button--primary')
    expect(has('job-reasons')).toBe(false)
    expect(has('meta-key')).toBe(false)
  })

  it('有範圍外的台數：看得到的都成功也不說全部成功', async () => {
    await open(makeJob({ item_count: 1, out_of_scope_asset_count: 1, counts: makeCounts({ succeeded: 1 }) }))
    expect(text('job-status')).toBe('已結束')
    expect(text('job-end')).toContain('工作已結束：1 台成功')
    expect(text('job-end')).not.toContain('全部成功')
    expect(byTest('job-end').className).not.toContain('is-success')
    expect(text('job-out-of-scope')).toContain('另有 1 台不在你的管理範圍內')
  })

  it('範圍外的台數另外說明；看不到的共用憑證不寫成各自產生', async () => {
    await open(makeJob({ out_of_scope_asset_count: 214, key_source: 'shared', shared_credential: null, shared_credential_hidden: true }))
    expect(text('job-out-of-scope')).toContain('另有 214 台不在你的管理範圍內')
    expect(text('meta-key')).toBe('金鑰一把共用金鑰')
  })

  it('指定登入帳號：名稱由項目讀，換篩選後仍在', async () => {
    await open(makeJob({ login_account_origin: 'specified' }), [makeItem({ login_account: { id: 9, username: 'deploy', origin: 'specified' } })])
    expect(text('meta-login')).toBe('登入帳號deploy')
    vi.mocked(listHostJobItems).mockResolvedValue(items([]))
    await click('tile-skipped')
    expect(text('meta-login')).toBe('登入帳號deploy')
  })

  it('重試移除時內容已變：重新讀取完成之前，對話框不收輸入', async () => {
    const CLEARED = 'EXECUTOR_HOST_CANCELLED_BY_USER'
    const job = (remove) => makeJob({ action: 'remove', counts: makeCounts({ cancelled: 2 }), retry_groups: [retryGroup('not_started', CLEARED, 2, { default_selected: true, remove })] })
    vi.mocked(retryHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 1, adopted: 1 }))
    await open(job({ created: 2, adopted: 0 }))
    await click('job-retry')
    const input = () => (byTest('remove-type').matches('input') ? byTest('remove-type') : byTest('remove-type').querySelector('input'))
    input().value = '2'
    input().dispatchEvent(new Event('input'))
    await flushPromises()
    const again = deferred()
    vi.mocked(getHostJob).mockReturnValue(again.promise)
    await click('retry-submit')
    expect(retryHostJob).toHaveBeenCalledTimes(1)
    expect(input().disabled).toBe(true)
    again.resolve({ data: job({ created: 0, adopted: 2 }) })
    await flushPromises()
    expect(input().disabled).toBe(false)
    expect(text('retry-error')).toContain('現在是由平台建立 0 台、接管而來 2 台')
  })

  it('重試送出後開啟新工作', async () => {
    const toast = vi.spyOn(ElMessage, 'success').mockImplementation(() => {})
    vi.mocked(retryHostJob).mockResolvedValue({ data: { id: 1295, item_count: 34 } })
    await open(ended())
    await click('job-retry')
    await click('retry-submit')
    expect(toast).toHaveBeenCalledWith('已開出新的工作 #1295（34 台），正在開啟。')
    expect(nav.push).toHaveBeenCalledWith('/executor-host-jobs/1295')
  })
})

describe('取消', () => {
  it('寫明排隊與進行中的台數；回應前不重送；完成後更新', async () => {
    const toast = vi.spyOn(ElMessage, 'success').mockImplementation(() => {})
    const d = deferred()
    vi.mocked(cancelHostJob).mockReturnValue(d.promise)
    await open(runningJob())
    expect(text('job-cancel')).toBe('取消排隊中的 373 台')
    await click('job-cancel')
    expect(document.body.textContent).toContain('還沒開始的 373 台不會連線。正在進行的 3 台會做完並照常記下結果。')
    expect(text('confirm-cancel')).toBe('不取消')
    await click('confirm-submit')
    await click('confirm-submit')
    expect(cancelHostJob).toHaveBeenCalledTimes(1)
    d.resolve({ data: { id: 1296, status: 'running', cancelled_count: 372, running_count: 4 } })
    await flushPromises()
    expect(toast).toHaveBeenCalledWith('已取消排隊中的 372 台；正在進行的 4 台做完後，工作就會結束。')
    expect(getHostJob).toHaveBeenCalledTimes(2)
  })

  it('送出取消後離開頁面：回應晚到不再讀取', async () => {
    vi.spyOn(ElMessage, 'success').mockImplementation(() => {})
    const d = deferred()
    vi.mocked(cancelHostJob).mockReturnValue(d.promise)
    const w = await open(runningJob())
    await click('job-cancel')
    await click('confirm-submit')
    w.unmount()
    d.resolve({ data: { id: 1296, status: 'running', cancelled_count: 372, running_count: 4 } })
    await flushPromises()
    await vi.advanceTimersByTimeAsync(60000)
    expect(getHostJob).toHaveBeenCalledTimes(1)
  })

  it('已經沒有排隊中的：提示並更新，不當成錯誤', async () => {
    const info = vi.spyOn(ElMessage, 'info').mockImplementation(() => {})
    vi.mocked(cancelHostJob).mockRejectedValue(httpError(409, 'RULE_EXECUTOR_HOST_JOB_NOTHING_QUEUED'))
    await open(runningJob())
    await click('job-cancel')
    await click('confirm-submit')
    expect(info).toHaveBeenCalledWith('已經沒有排隊中的主機可以取消，畫面已更新。')
  })

  it('沒有收到回應：不說沒有取消', async () => {
    vi.mocked(cancelHostJob).mockRejectedValue(new Error('Network Error'))
    await open(runningJob())
    await click('job-cancel')
    await click('confirm-submit')
    expect(text('confirm-error')).toContain('不確定有沒有取消')
  })

  it('沒有資格的人看不到取消', async () => {
    await open(runningJob({ can_cancel: false }))
    expect(has('job-cancel')).toBe(false)
  })
})

it('舊工作沒有首次記錄區塊，也不多查清單', async () => {
  const w = await open(makeJob({ first_trust: null }))
  expect(w.find('#first-trust').exists()).toBe(false)
  expect(listHostJobItems).toHaveBeenCalledTimes(1)
})

it.each([1301, null])('由人重試，即使原工作編號不可見仍顯示 token 快照 %s', async (retry_of_job_id) => {
  const w = await open(makeJob({ retry_of_job_id, retry_of_api_token: { id: 61, name: 'ci-deploy' } }))
  expect(w.get('[data-test="job-meta"]').text()).toContain('原工作經由 API token「ci-deploy」')
  expect(w.find('[data-test="job-retry-of"]').exists()).toBe(Boolean(retry_of_job_id))
  if (retry_of_job_id) expect(w.getComponent('[data-test="job-retry-of"]').props('to')).toBe('/executor-host-jobs/1301')
})

it('從重試或稽核連回原工作，發起者欄可追到原 token', async () => {
  nav.route.params.id = '1301'
  const w = await open(makeJob({ id: 1301, api_token: { id: 61, name: 'ci-deploy' } }))
  expect(w.get('[data-test="job-meta"]').text()).toContain('alice.admin，經由 API token ci-deploy')
})

it.each(['password', 'missing_public_key', 'invalid_account_name'])(
  '4.2、7.4 %s 不給重新部署，無首次信任區塊與零台',
  async (reason) => {
    const w = await open(
      makeJob({
        action: 'attach',
        item_count: 2,
        run_login_check: false,
        run_inventory: false,
        first_trust: null,
        counts: makeCounts({ succeeded: 2 }),
        attach_counts: { untested: 2, login_failed: 0 },
        attach_assets: { untested: [101, 102] },
        attach_credential: { deployable: false, deploy_block_reason: reason },
      }),
      []
    )
    expect(text('attach-results')).toContain('已掛上，還沒測試')
    expect(text('attach-results')).not.toContain('重新部署')
    expect(has('attach-verify-untested')).toBe(true)
    expect(w.find('#first-trust').exists()).toBe(false)
    expect(w.text()).not.toContain('送出時沒有主機金鑰紀錄')
  }
)

it('7.5 兩百台在測試中撤銷，已掛上與未開始分開，分類總和不受分頁影響', async () => {
  const counts = makeCounts({ succeeded: 80, cancelled: 120 })
  const token_stop = {
    reason_code: 'EXECUTOR_HOST_TOKEN_REVOKED',
    at: '2026-12-25T01:00:00Z',
    in_flight_count: 2,
    in_flight_failed: 0,
    cancelled_count: 120,
  }
  const w = await open(
    makeJob({
      action: 'attach',
      item_count: 200,
      counts,
      run_login_check: true,
      token_stop,
      stop_reason: token_stop.reason_code,
      api_token: { id: 1, name: 'demo' },
      attach_counts: { inventory_started: 78, inventory_cancelled: 2, cancelled: 120 },
      attach_assets: {},
      attach_credential: { deployable: true },
    }),
    []
  )
  expect(text('job-token-stop')).toContain('已掛上的 80 台')
  expect(text('result-inventory_cancelled')).toContain('盤點沒有執行')
  expect(text('result-cancelled')).toContain('API token')
  expect(w.findAll('[data-test=attach-results] tbody tr td:nth-child(2)').map((e) => Number(e.text()))).toEqual([
    78, 2, 120,
  ])
})

it('原工作的空名稱使用編號', async () => {
  await open(makeJob({ retry_of_api_token: { id: 61, name: '' } }))
  expect(text('job-meta')).toContain('#61')
  expect(text('job-meta')).not.toContain('「」')
})

it('token 連續失敗停下仍說明重試由誰送出', async () => {
  await open(makeJob({
    api_token: { id: 61, name: 'example' }, stop_reason: STOPPED,
    auto_stop: { threshold: 5, cancelled_count: 1, in_flight_count: 0, in_flight_failed: 0 },
    can_retry: true, retry_groups: [retryGroup('not_started', STOPPED, 1)],
  }))
  expect(byTest('job-retry-note')?.textContent).toContain('新工作的發起者是按下的人')
})

it('人工工作重試文字沒有尾端空白', async () => {
  await open(makeJob({ can_retry: true, retry_groups: [retryGroup('ready', DENIED, 1)] }))
  const note = byTest('job-retry-note').textContent
  expect(note).toBe(note.trim())
})

it('掛載仍在進行時不提供分類與接續操作', async () => {
  await open(runningJob({ action: 'attach', run_login_check: true, attach_counts: { login_failed: 1 }, attach_assets: { login_failed: [1] } }))
  expect(has('attach-results')).toBe(false)
})
it('只掛載不會顯示首次信任，即使有舊資料', async () => {
  await open(makeJob({ action: 'attach', run_login_check: false, first_trust: { first: 1, late: 0 } }))
  expect(document.querySelector('#first-trust')).toBeNull()
})
it('掛載自動停下用警示色，分類操作不和主要動作搶色', async () => {
  await open(makeJob({ action: 'attach', run_login_check: true, auto_stop: { cancelled_count: 1 }, attach_counts: { login_failed: 1 }, attach_assets: { login_failed: [1] } }))
  expect.soft(byTest('job-auto-stop').classList.contains('is-warning')).toBe(true)
  expect(byTest('attach-verify-login_failed').classList.contains('el-button--primary')).toBe(false)
})
