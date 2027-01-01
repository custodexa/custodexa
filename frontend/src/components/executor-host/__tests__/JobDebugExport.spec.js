import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { deferred, dialogName, httpError, LOCALES, makeDebugExport, makeJob, setLocale, stubObservers } from './fixture'
import { exportHostJobDebug } from '@/api/executorHostJobs'
import { downloadBlob } from '@/utils/download'
import { canExportDebug, unavailableText } from '@/utils/executorHostDebugExport'
import JobDebugExport from '../JobDebugExport.vue'

vi.mock('@/api/executorHostJobs', () => ({ exportHostJobDebug: vi.fn(), DEBUG_EXPORT_TIMEOUT: 60000 }))
vi.mock('@/utils/download', () => ({ downloadBlob: vi.fn() }))
enableAutoUnmount(afterEach)

const LANGS = Object.keys(LOCALES)
const words = (lang = 'zh-TW') => LOCALES[lang].executorHost.debugExport
const byTest = (id) => document.body.querySelector(`[data-test="${id}"]`)
const text = (id) => byTest(id).textContent.replace(/\s+/g, ' ').trim()
const press = async (id) => {
  byTest(id).click()
  await flushPromises()
}
const file = (count = 20) => ({
  blob: new Blob(['{}']), filename: 'custodexa-job-1321-debug.json', content: { exported_count: count },
})
const mountEntry = (over = {}, stubs = {}) => mount(JobDebugExport, {
  props: { job: makeJob({ id: 1321, debug_export: makeDebugExport(over) }) },
  global: { plugins: [ElementPlus, i18n], stubs }, attachTo: document.body,
})
async function open(over) {
  const w = mountEntry(over)
  await press('debug-export-open')
  return w
}
async function start() {
  const gate = deferred()
  vi.mocked(exportHostJobDebug).mockReturnValueOnce(gate.promise)
  await press('debug-export-submit')
  return gate
}
const signal = (n = 0) => vi.mocked(exportHostJobDebug).mock.calls[n][1].signal

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  stubObservers()
  setLocale('zh-TW')
  vi.mocked(exportHostJobDebug).mockReset()
  vi.mocked(downloadBlob).mockReset()
})
afterEach(() => {
  vi.useRealTimers()
  setLocale('zh-TW')
})

describe('不能按的原因', () => {
  const REASONS = ['not_ended', 'none_in_scope', 'expired', 'before_upgrade', 'all_succeeded', 'no_debug_info']

  it.each(REASONS)('%s：按鈕與三語的原因都在；點擊、Enter、空白鍵都不會開啟確認框；鍵盤停得到並讀得到原因', async (reason) => {
    const over = { exportable_count: 0, by_reason: [], unavailable_reason: reason }
    for (const lang of LANGS) {
      setLocale(lang)
      const expected = reason === 'not_ended' ? words(lang).notEnded : words(lang).unavailable[reason]
      expect(unavailableText({ debug_export: makeDebugExport(over) })).toBe(expected)
    }
    setLocale('zh-TW')
    mountEntry(over)
    const button = byTest('debug-export-open')
    expect(text('debug-export-open')).toBe('匯出偵錯資訊…')
    // 原生 disabled 會讓 Tab 跳過；原生按鈕的 Enter 與空白鍵都轉成 click
    expect([button.tagName, button.disabled, button.getAttribute('aria-disabled')]).toEqual(['BUTTON', false, 'true'])
    expect(button.tabIndex).toBe(0)
    button.focus()
    expect(document.activeElement).toBe(button)
    expect(document.getElementById(button.getAttribute('aria-describedby')).textContent).toBe(text('debug-export-reason'))
    for (const key of ['Enter', ' ']) {
      button.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }))
      button.dispatchEvent(new KeyboardEvent('keyup', { key, bubbles: true }))
    }
    await press('debug-export-open')
    expect(byTest('debug-export-submit')).toBeNull()
    expect(exportHostJobDebug).not.toHaveBeenCalled()
  })

  it('不認得的原因：仍不能按，但不寫原因也不露出代碼', () => {
    for (const reason of ['later', '', undefined, 'a.b']) {
      const w = mountEntry({ exportable_count: 0, unavailable_reason: reason })
      expect(byTest('debug-export-open').getAttribute('aria-disabled')).toBe('true')
      expect(byTest('debug-export-open').hasAttribute('aria-describedby')).toBe(false)
      expect(w.text()).toBe('匯出偵錯資訊…')
      w.unmount()
    }
  })
})

describe('入口', () => {
  it.each([['provision', true], ['redeploy', true], ['remove', true], ['verify', false], ['attach', false]])('%s 的工作顯示與否：%s', (action, shown) => {
    expect(canExportDebug(makeJob({ action, debug_export: makeDebugExport() }))).toBe(shown)
    expect(canExportDebug(makeJob({ action, debug_export: null }))).toBe(false)
    expect(canExportDebug(makeJob({ action }))).toBe(false)
  })
})

describe('確認框', () => {
  it('台數依原因列出；沒有偵錯資訊的與含主機原文的另外寫；按下才送出', async () => {
    await open()
    expect(dialogName()).toBe('匯出 20 台的偵錯資訊')
    expect([...byTest('debug-export-reasons').children].map((el) => el.textContent)).toEqual([
      '登得進去，但不能取得 root14', '無法用免密碼的 sudo 取得 root，原因無法判斷4', '登得進去，但一直等不到 root 權限2',
    ])
    expect(text('debug-export-without')).toContain('另有 3 台沒有完成')
    expect(text('debug-export-reminder')).toContain('其中 2 台含主機回報的原文')
    expect(text('debug-export-submit')).toBe('匯出 20 台')
    expect(exportHostJobDebug).not.toHaveBeenCalled()
  })

  it('沒有主機原文、沒有缺偵錯資訊的主機：兩句都不出現', async () => {
    await open({ excerpt_count: 0, without_count: 0 })
    expect(byTest('debug-export-reminder')).toBeNull()
    expect(byTest('debug-export-without')).toBeNull()
  })

  it('沒有主機原文、但有主機缺偵錯資訊：只寫缺的那一句，不警告', async () => {
    await open({ excerpt_count: 0, without_count: 3 })
    expect(byTest('debug-export-reminder')).toBeNull()
    expect(text('debug-export-without')).toContain('另有 3 台沒有完成')
  })

  it('英文依台數用單複數', async () => {
    setLocale('en-US')
    await open({ exportable_count: 1, by_reason: [], without_count: 1, excerpt_count: 1 })
    expect(dialogName()).toBe('Export debug info for 1 host')
    expect(text('debug-export-submit')).toBe('Export 1 host')
    expect(text('debug-export-without')).toMatch(/^1 more host did not finish/)
    expect(text('debug-export-reminder')).toMatch(/^1 host includes/)
    vi.mocked(exportHostJobDebug).mockResolvedValue(file(1))
    await press('debug-export-submit')
    expect(text('debug-export-done')).toBe('Exported 1 host: custodexa-job-1321-debug.json')
  })
})

describe('匯出', () => {
  it('匯出中按鈕留著焦點而不能再按；完成後存的是伺服器給的內容與檔名，台數以檔案為準', async () => {
    await open()
    byTest('debug-export-submit').focus()
    const gate = await start()
    const button = byTest('debug-export-submit')
    expect(text('debug-export-submit')).toBe('正在匯出…')
    expect([button.disabled, button.getAttribute('aria-disabled')]).toEqual([false, 'true'])
    expect(document.activeElement).toBe(button)
    await press('debug-export-submit')
    await press('debug-export-submit')
    expect(vi.mocked(exportHostJobDebug).mock.calls.map((c) => c[0])).toEqual([1321])
    const given = file(19)
    gate.resolve(given)
    await flushPromises()
    expect(vi.mocked(downloadBlob).mock.calls).toEqual([[given.blob, given.filename]])
    expect(text('debug-export-done')).toBe('已匯出 19 台：custodexa-job-1321-debug.json')
    expect(byTest('debug-export-done').getAttribute('role')).toBe('status')
    expect(byTest('debug-export-submit')).toBeNull()
    expect(document.activeElement).toBe(byTest('debug-export-close'))
    await vi.advanceTimersByTimeAsync(60000)
    expect(byTest('debug-export-failed')).toBeNull()
  })

  it('匯出中取消：中止請求並關閉；之後才到的回應不下載。再打開從頭開始', async () => {
    await open()
    const gate = await start()
    await press('debug-export-cancel')
    expect(signal().aborted).toBe(true)
    expect(byTest('debug-export-submit').closest('.el-overlay').style.display).toBe('none')
    await press('debug-export-open')
    expect(text('debug-export-submit')).toBe('匯出 20 台')
    const second = await start()
    gate.resolve(file())
    await flushPromises()
    expect(downloadBlob).not.toHaveBeenCalled()
    expect(text('debug-export-submit')).toBe('正在匯出…')
    second.resolve(file())
    await flushPromises()
    expect(downloadBlob).toHaveBeenCalledTimes(1)
  })

  // 測試裡的 transition 替身不會結束動畫，停在「正在關閉」的那一段
  it.each([
    ['右上角的關閉', () => document.body.querySelector('.el-dialog__headerbtn').click()],
    ['Esc', () => document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true }))],
  ])('匯出中按%s：不等關閉動畫就中止請求；動畫期間到的回應不下載', async (_, leave) => {
    await open()
    byTest('debug-export-submit').focus()
    const gate = await start()
    expect(signal().aborted).toBe(false)
    leave()
    expect(signal().aborted).toBe(true)
    gate.resolve(file())
    await flushPromises()
    expect(downloadBlob).not.toHaveBeenCalled()
  })

  it('滿 60 秒停止等待，寫明沒有收到檔案，可以再試；晚到的回應不採用', async () => {
    await open()
    const gate = await start()
    await vi.advanceTimersByTimeAsync(59999)
    expect(byTest('debug-export-failed')).toBeNull()
    await vi.advanceTimersByTimeAsync(1)
    expect(signal().aborted).toBe(true)
    expect(text('debug-export-failed')).toBe(words().failed)
    expect(byTest('debug-export-failed').getAttribute('role')).toBe('alert')
    gate.resolve(file())
    await flushPromises()
    expect(downloadBlob).not.toHaveBeenCalled()
    vi.mocked(exportHostJobDebug).mockResolvedValue(file())
    await press('debug-export-submit')
    expect(byTest('debug-export-failed')).toBeNull()
    expect(byTest('debug-export-done')).not.toBeNull()
  })

  it('離開頁面：中止請求，晚到的回應不下載', async () => {
    const w = await open()
    const gate = await start()
    w.unmount()
    expect(signal().aborted).toBe(true)
    gate.resolve(file())
    await flushPromises()
    expect(downloadBlob).not.toHaveBeenCalled()
  })

  const NONE = 'RULE_EXECUTOR_HOST_DEBUG_EXPORT_EMPTY'
  it.each([
    ['網路錯誤', new Error('Network Error'), 'failed', true],
    ['伺服器錯誤', httpError(500, 'INTERNAL_EXECUTOR_HOST_JOB'), 'error', true],
    ['名額已滿（503）', httpError(503, 'RULE_SESSION_DOWNLOAD_LIMIT'), 'error', true],
    ['次數過多（429）', httpError(429, 'RULE_SESSION_DOWNLOAD_LIMIT'), 'error', true],
    ['閘道的錯誤頁', { response: { status: 502, data: '<html>' } }, 'error', true],
    ['工作還沒結束', httpError(409, 'RULE_EXECUTOR_HOST_JOB_NOT_ENDED'), 'error', true],
    ...['all_succeeded', 'no_debug_info', 'before_upgrade', 'not_known_yet', undefined].map((reason) =>
      [`沒有可匯出的（${reason}）`, httpError(409, NONE, { unavailable_reason: reason }), 'error', true]),
    ['主機都移出了管理範圍', httpError(409, NONE, { unavailable_reason: 'none_in_scope' }), 'forbidden', false],
    ['剛好滿 30 天', httpError(409, NONE, { unavailable_reason: 'expired' }), 'gone', false],
    ['權限被收回', httpError(403, 'AUTH_INSUFFICIENT_PERMISSION'), 'forbidden', false],
    ['看不到這個工作', httpError(404, 'NOTFOUND_EXECUTOR_HOST_JOB'), 'forbidden', false],
  ])('%s：各用核可的句子', async (_, err, state, again) => {
    vi.mocked(exportHostJobDebug).mockRejectedValue(err)
    await open()
    await press('debug-export-submit')
    expect(text(`debug-export-${state}`)).toBe(words()[state])
    expect(document.body.querySelectorAll('[role="alert"]')).toHaveLength(1)
    // 再按也不會成功的，收起台數，只留原因與關閉
    expect(!!byTest('debug-export-submit')).toBe(again)
    expect(!!byTest('debug-export-reasons')).toBe(again)
    expect(!!byTest('debug-export-close')).toBe(!again)
    expect(!!byTest('debug-export-reminder')).toBe(again)
    if (!again) expect(document.activeElement).toBe(byTest('debug-export-close'))
  })

  it.each([['錯誤頁', null], ['沒有台數', {}]])('回應成功但不是匯出檔（%s）：不存檔，也不說已匯出', async (_, content) => {
    vi.mocked(exportHostJobDebug).mockResolvedValue({ blob: new Blob(['x']), filename: '', content })
    await open()
    await press('debug-export-submit')
    expect(downloadBlob).not.toHaveBeenCalled()
    expect(text('debug-export-error')).toBe(words().error)
  })

  it('關閉或 Esc：焦點回到匯出按鈕', async () => {
    vi.useRealTimers()
    mountEntry({}, { transition: false })
    const opener = byTest('debug-export-open')
    for (const leave of [
      () => byTest('debug-export-cancel').click(),
      () => document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true })),
    ]) {
      await press('debug-export-open')
      await vi.waitFor(() => expect(byTest('debug-export-submit')).not.toBeNull())
      byTest('debug-export-submit').focus()
      leave()
      await vi.waitFor(() => expect(document.activeElement).toBe(opener))
      await vi.waitFor(() => expect(byTest('debug-export-submit')).toBeNull())
    }
  })
})
