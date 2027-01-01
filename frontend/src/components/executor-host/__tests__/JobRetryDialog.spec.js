import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus, { ElMessage } from 'element-plus'
import i18n from '@/i18n'
import { deferred, dialogName, httpError, makeJob, retryGroup, setLocale, stubObservers } from './fixture'
import { retryHostJob } from '@/api/executorHostJobs'
import JobRetryDialog from '../JobRetryDialog.vue'

vi.mock('@/api/executorHostJobs', () => ({ retryHostJob: vi.fn() }))
enableAutoUnmount(afterEach)

const DENIED = 'EXECUTOR_HOST_ESCALATION_DENIED'
const CHECK = 'EXECUTOR_HOST_LOGIN_CHECK_FAILED'
const PASSWORD = 'EXECUTOR_HOST_ESCALATION_PASSWORD_REJECTED'
const WRITE = 'EXECUTOR_HOST_RULE_WRITE_FAILED'
const STOPPED = 'EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES'
const GROUPS = [
  retryGroup('ready', DENIED, 33),
  retryGroup('ready', CHECK, 1, { host_write_count: 0, check_only_count: 1 }),
  retryGroup('credential_check', PASSWORD, 3),
  retryGroup('host_check', WRITE, 2),
]
const accepted = { data: { id: 1295, status: 'running', item_count: 34, retry_of_job_id: 1293, counts: { queued: 34 }, skip_reasons: [] } }

const byTest = (id) => document.body.querySelector(`[data-test="${id}"]`)
const box = (g, code) => byTest(`retry-group-${g}-${code}`).querySelector('input')
const text = (id) => byTest(id).textContent.replace(/\s+/g, ' ').trim()
const tick = async (el) => {
  el.click()
  await flushPromises()
}
async function open(job = {}) {
  const w = mount(JobRetryDialog, {
    props: { modelValue: true, job: makeJob({ retry_groups: GROUPS, ...job }), 'onUpdate:modelValue': (v) => w.setProps({ modelValue: v }) },
    global: { plugins: [ElementPlus, i18n] },
    attachTo: document.body,
  })
  await flushPromises()
  return w
}

beforeEach(() => {
  stubObservers()
  setLocale('zh-TW')
  vi.mocked(retryHostJob).mockReset().mockResolvedValue(accepted)
})

describe('選要重試哪些', () => {
  it('對話框報讀的名稱是標題', async () => {
    await open()
    expect(dialogName()).toBe(i18n.global.t('executorHost.retry.title', { id: makeJob().id }))
  })

  it('只預設勾伺服器標為預設的；要先確認的分段寫明原因，不勾但可以勾', async () => {
    await open()
    expect(box('ready', DENIED).checked).toBe(true)
    expect(box('ready', CHECK).checked).toBe(true)
    expect(box('credential_check', PASSWORD).checked).toBe(false)
    expect(box('host_check', WRITE).checked).toBe(false)
    expect(text('retry-cat-credential_check')).toContain('主機可能鎖住帳號')
    expect(text('retry-submit')).toBe('重試 34 台')
    expect(text('retry-summary')).toBe('會開一個新的工作，選項沿用這一次。 33 台會接續執行在主機上建立帳號的步驟，可能寫入主機。 1 台只重做測試登入與盤點。')
    await tick(box('credential_check', PASSWORD))
    expect(text('retry-submit')).toBe('重試 37 台')
    expect(text('retry-summary')).toContain('36 台會接續執行')
  })

  it('套用現在的清單：因測試登入被拒而重寫主機的另外寫，不重複算', async () => {
    await open({
      source_mode: 'apply',
      retry_groups: [GROUPS[0], retryGroup('ready', CHECK, 1, { login_rejected_rewrite_count: 1 })],
    })
    expect(text('retry-summary')).toBe('會開一個新的工作，選項沿用這一次，來源限定是「套用現在的清單」。 33 台會接續執行在主機上建立帳號的步驟，可能寫入主機。 1 台因測試登入被拒，也會重新寫入主機，再測試登入。 寫入時都用安全政策現在的清單。')
  })

  it('自動停下：預設都不勾、不能送；只選沒開始的，寫從頭執行', async () => {
    await open({ retry_groups: [retryGroup('credential_check', 'EXECUTOR_HOST_LOGIN_FAILED', 7), retryGroup('not_started', STOPPED, 493)] })
    expect(text('retry-submit')).toBe('重試')
    expect(byTest('retry-submit').disabled).toBe(true)
    expect(text('retry-summary')).toBe('選了才能送出。先確認帳號憑證庫裡的密碼，再選要重試的台數。')
    await tick(box('not_started', STOPPED))
    expect(text('retry-submit')).toBe('重試 493 台')
    expect(text('retry-summary')).toContain('493 台都還沒有連線過，會從頭執行')
  })

  it('不認得的類別與原因仍列得出來，兩種不認得的原因分得開', async () => {
    const w = await open({ retry_groups: [retryGroup('brand_new', 'NEW_A', 2), retryGroup('brand_new', 'NEW_B', 1)] })
    expect(text('retry-cat-brand_new')).toBe('其他')
    const labels = ['NEW_A', 'NEW_B'].map((c) => text(`retry-group-brand_new-${c}`))
    expect(labels[0]).toContain('沒有完成，原因還沒有對應的說明')
    expect(labels[0]).not.toBe(labels[1])
    await tick(box('brand_new', 'NEW_A'))
    await tick(byTest('retry-submit'))
    expect(vi.mocked(retryHostJob).mock.calls[0][1]).toEqual({ groups: [{ category: 'brand_new', reason_code: 'NEW_A' }] })
    expect(w.emitted('submitted')).toHaveLength(1)
  })
})

describe('重試移除', () => {
  const CANCELLED = 'EXECUTOR_HOST_CANCELLED_BY_USER'
  const CLEAR = 'EXECUTOR_HOST_CLEAR_FAILED'
  const REMOVE_GROUPS = [
    retryGroup('ready', CLEAR, 2, { host_write_count: 0, clear_only_count: 2, remove: { created: 0, adopted: 0, confirmation: 'v1:clear' } }),
    retryGroup('not_started', CANCELLED, 9, { remove: { created: 6, adopted: 2, confirmation: 'v1:first' } }),
  ]
  const removeJob = (over = {}) => ({ action: 'remove', key_source: '', source_mode: '', retry_groups: REMOVE_GROUPS, ...over })
  const type = async (value) => {
    const el = byTest('remove-type')
    const input = el.matches('input') ? el : el.querySelector('input')
    input.value = value
    input.dispatchEvent(new Event('input'))
    await flushPromises()
  }
  const sent = (n = 0) => vi.mocked(retryHostJob).mock.calls[n][1]

  it('會在主機上移除時：寫明兩種來源的後果與台數，輸入正確台數才能送', async () => {
    await open(removeJob())
    await tick(box('not_started', CANCELLED))
    expect(text('retry-dialog')).toContain('刪除帳號、它的家目錄與家目錄裡的全部內容（無法復原）')
    expect(text('count-row-adopted')).toContain('接管後曾由平台重新建立的帳號例外，會連同家目錄一起刪除')
    expect(text('count-row-created')).toMatch(/6$/)
    expect(text('count-row-adopted')).toMatch(/2$/)
    expect(text('retry-summary')).toContain('8 台都還沒有連線過')
    expect(text('retry-summary')).toContain('2 台主機上已移除，只清除平台上的設定')
    // 11 台裡有 1 台的部署紀錄已不在，不會執行
    expect(text('remove-skipped')).toBe('執行 8 台；另外 1 台略過，會列在工作裡並寫明原因')
    for (const wrong of ['', '11', '9', '08']) {
      await type(wrong)
      expect(byTest('retry-submit').disabled).toBe(true)
    }
    await tick(byTest('retry-submit'))
    expect(retryHostJob).not.toHaveBeenCalled()
    await type('8')
    await tick(byTest('retry-submit'))
    expect(sent().confirmed_remove).toEqual({ created: 6, adopted: 2, confirmations: ['v1:clear', 'v1:first'] })
  })

  it('都只剩清除平台設定：不要求輸入，照樣帶 0 台', async () => {
    await open(removeJob())
    expect(byTest('remove-type')).toBeNull()
    expect(text('retry-summary')).toBe('會開一個新的工作，選項沿用這一次。 2 台主機上已移除，只清除平台上的設定。')
    await tick(byTest('retry-submit'))
    expect(sent()).toEqual({ groups: [{ category: 'ready', reason_code: CLEAR }], confirmed_remove: { created: 0, adopted: 0, confirmations: ['v1:clear'] } })
  })

  it('改選原因後要重新輸入', async () => {
    await open(removeJob())
    await tick(box('not_started', CANCELLED))
    await type('8')
    await tick(box('ready', CLEAR))
    expect(byTest('retry-submit').disabled).toBe(true)
  })

  it('送出時台數已不同：換成現在的台數、請頁面更新，要重新輸入', async () => {
    vi.mocked(retryHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 7, adopted: 1 }))
    const w = await open(removeJob())
    await tick(box('not_started', CANCELLED))
    await type('8')
    await tick(byTest('retry-submit'))
    expect(text('retry-error')).toContain('現在是由平台建立 7 台、接管而來 1 台，請重新確認')
    expect(text('count-row-created')).toMatch(/7$/)
    expect(byTest('retry-submit').disabled).toBe(true)
    expect(w.emitted('refresh')).toHaveLength(1)
    await w.setProps({ job: makeJob(removeJob({ retry_groups: [REMOVE_GROUPS[0], { ...REMOVE_GROUPS[1], remove: { created: 7, adopted: 1, confirmation: 'v1:second' } }] })) })
    await type('8')
    await tick(byTest('retry-submit'))
    expect(sent(1).confirmed_remove).toEqual({ created: 7, adopted: 1, confirmations: ['v1:clear', 'v1:second'] })
  })

  it.each([
    ['來源的台數又變了', { created: 5, adopted: 3, confirmation: 'v1:second' }],
    ['台數剛好相同，對象換了', { created: 6, adopted: 2, confirmation: 'v1:second' }],
  ])('台數已不同：頁面讀到新的分組之前不能輸入，讀到後要重新輸入（%s）', async (_, remove) => {
    vi.mocked(retryHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 6, adopted: 2 }))
    const w = await open(removeJob())
    await tick(box('not_started', CANCELLED))
    await type('8')
    await tick(byTest('retry-submit'))
    const input = () => (byTest('remove-type').matches('input') ? byTest('remove-type') : byTest('remove-type').querySelector('input'))
    expect(input().disabled).toBe(true)
    await type('8')
    expect(byTest('retry-submit').disabled).toBe(true)
    // 改選原因、關掉再開都不能繞過：手上的確認值已經作廢
    await tick(box('ready', CLEAR))
    expect(input().disabled).toBe(true)
    await w.setProps({ modelValue: false })
    await w.setProps({ modelValue: true })
    expect(byTest('retry-submit').disabled).toBe(true)
    await tick(box('not_started', CANCELLED))
    await type('8')
    await w.setProps({ job: makeJob(removeJob({ retry_groups: [REMOVE_GROUPS[0], { ...REMOVE_GROUPS[1], remove }] })) })
    expect(input().disabled).toBe(false)
    expect(input().value).toBe('')
    expect(byTest('retry-submit').disabled).toBe(true)
    expect(retryHostJob).toHaveBeenCalledTimes(1)
    await type('8')
    await tick(byTest('retry-submit'))
    expect(sent(1).confirmed_remove).toEqual({ created: remove.created, adopted: remove.adopted, confirmations: ['v1:clear', 'v1:second'] })
  })

  it('不必輸入台數時被拒：讀到新的分組之前不能再送，讀到後帶新的確認值', async () => {
    vi.mocked(retryHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 0, adopted: 0 }))
    const w = await open(removeJob())
    expect(byTest('remove-type')).toBeNull()
    await tick(byTest('retry-submit'))
    expect(text('retry-error')).toContain('要移除的內容變了')
    expect(byTest('retry-submit').disabled).toBe(true)
    await tick(byTest('retry-submit'))
    expect(retryHostJob).toHaveBeenCalledTimes(1)
    const next = { ...REMOVE_GROUPS[0], remove: { created: 0, adopted: 0, confirmation: 'v1:clear-2' } }
    await w.setProps({ job: makeJob(removeJob({ retry_groups: [next, REMOVE_GROUPS[1]] })) })
    await tick(byTest('retry-submit'))
    expect(sent(1).confirmed_remove).toEqual({ created: 0, adopted: 0, confirmations: ['v1:clear-2'] })
  })

  it('不是移除的工作不帶移除台數', async () => {
    await open()
    expect(byTest('remove-type')).toBeNull()
    await tick(byTest('retry-submit'))
    expect(sent()).not.toHaveProperty('confirmed_remove')
  })
})

describe('送出', () => {
  // 選項由伺服器從原工作沿用：不論原工作怎麼選，這裡都只送所選的組，不另外帶來源
  it.each([
    ['provision', 'apply', ''], ['provision', 'none', ''], ['redeploy', 'apply', ''], ['redeploy', 'none', ''],
    ['redeploy', 'keep', 'skip'], ['redeploy', 'keep', 'apply'], ['redeploy', 'keep', 'none'], ['verify', '', ''],
  ])('原工作是 %s、來源 %s、不知道的 %s：只送所選的組', async (action, source_mode, source_unknown_mode) => {
    await open({ action, source_mode, source_unknown_mode })
    await tick(byTest('retry-submit'))
    expect(vi.mocked(retryHostJob).mock.calls).toEqual([[1293, { groups: [
      { category: 'ready', reason_code: DENIED }, { category: 'ready', reason_code: CHECK },
    ] }]])
  })

  it('只送所選的組，不帶總台數；回應前再按不會重送', async () => {
    const d = deferred()
    vi.mocked(retryHostJob).mockReturnValue(d.promise)
    const w = await open()
    await tick(byTest('retry-submit'))
    await tick(byTest('retry-submit'))
    expect(retryHostJob).toHaveBeenCalledTimes(1)
    expect(vi.mocked(retryHostJob).mock.calls[0]).toEqual([1293, { groups: [
      { category: 'ready', reason_code: DENIED }, { category: 'ready', reason_code: CHECK },
    ] }])
    d.resolve(accepted)
    await flushPromises()
    expect(w.emitted('submitted')[0][0].id).toBe(1295)
    expect(w.props('modelValue')).toBe(false)
  })

  const total = (count) => httpError(409, 'RULE_EXECUTOR_SHARED_HOST_COUNT', { count })
  const sharedJob = { key_source: 'shared', shared_credential: { id: 70, name: '共用鑰 2026' }, confirmed_total: 86 }

  it('總台數超過原本確認的：保留選擇、要求重新確認；再變一次要再確認一次', async () => {
    vi.mocked(retryHostJob).mockRejectedValueOnce(total(99)).mockRejectedValueOnce(total(97))
    const w = await open(sharedJob)
    expect(text('retry-summary')).toContain('金鑰是「共用鑰 2026」')
    await tick(byTest('retry-submit'))
    expect(w.props('modelValue')).toBe(true)
    expect(box('ready', DENIED).checked).toBe(true)
    expect(text('total-changed')).toContain('原工作確認 86 台，目前預計共 99 台')
    expect(byTest('retry-submit').disabled).toBe(true)
    await tick(byTest('total-check').querySelector('input'))
    await tick(byTest('retry-submit'))
    expect(vi.mocked(retryHostJob).mock.calls[1][1].confirmed_total).toBe(99)
    expect(text('total-changed')).toContain('原工作確認 86 台，目前預計共 97 台')
    expect(text('total-confirm')).toContain('預計有 97 台')
    expect(byTest('total-check').querySelector('input').checked).toBe(false)
    expect(byTest('retry-submit').disabled).toBe(true)
    await tick(byTest('total-check').querySelector('input'))
    await tick(byTest('retry-submit'))
    expect(vi.mocked(retryHostJob).mock.calls[2][1].confirmed_total).toBe(97)
    expect(w.emitted('submitted')).toHaveLength(1)
  })

  it('改選原因時先前的確認作廢，不帶舊的數字送出', async () => {
    vi.mocked(retryHostJob).mockRejectedValueOnce(total(99))
    await open(sharedJob)
    await tick(byTest('retry-submit'))
    await tick(byTest('total-check').querySelector('input'))
    await tick(box('ready', CHECK))
    expect(byTest('total-confirm')).toBeNull()
    await tick(byTest('retry-submit'))
    expect(vi.mocked(retryHostJob).mock.calls[1][1]).not.toHaveProperty('confirmed_total')
  })

  it('看不到共用憑證：寫沿用同一把共用金鑰，不寫各自產生也不寫名稱', async () => {
    await open({ key_source: 'shared', shared_credential: null, shared_credential_hidden: true })
    expect(text('retry-summary')).toContain('同一把共用金鑰')
  })

  it.each([
    ['組已不存在', httpError(400, 'VALIDATION_EXECUTOR_HOST_JOB_FIELD', { field: 'groups' }), '選擇至少一組有效的重試原因', true],
    ['有資產已不在範圍內', httpError(404, 'NOTFOUND_BATCH_ITEMS_UNAVAILABLE', { count: 2 }), '有 2 台已不存在', false],
    ['清單是空的', httpError(409, 'RULE_EXECUTOR_HOST_SOURCE_LIST_EMPTY'), '來源位址清單是空的', false],
    ['沒有權限', httpError(403, 'FORBIDDEN'), '沒有這個動作需要的權限', false],
    ['沒有收到回應', new Error('Network Error'), '不確定有沒有送出', false],
  ])('%s：寫在對話框裡，不關閉', async (_, err, message, refresh) => {
    vi.mocked(retryHostJob).mockRejectedValueOnce(err)
    const w = await open()
    await tick(byTest('retry-submit'))
    expect(text('retry-error')).toContain(message)
    expect(w.props('modelValue')).toBe(true)
    expect(!!w.emitted('refresh')).toBe(refresh)
  })

  it('沒有可以重試的：提示後關閉並請頁面重新讀取', async () => {
    const toast = vi.spyOn(ElMessage, 'error').mockImplementation(() => {})
    vi.mocked(retryHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_RETRY_EMPTY'))
    const w = await open()
    await tick(byTest('retry-submit'))
    expect(toast).toHaveBeenCalledWith('這個工作現在沒有可以重試的台數。重新整理後再看一次。')
    expect(w.emitted('refresh')).toHaveLength(1)
    expect(w.props('modelValue')).toBe(false)
  })
})
