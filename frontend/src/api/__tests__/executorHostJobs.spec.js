import { describe, expect, it, vi } from 'vitest'
import { AxiosError } from 'axios'
import { DEBUG_EXPORT_TIMEOUT, exportHostJobDebug } from '../executorHostJobs'

const bytes = (text) => new TextEncoder().encode(text).buffer
const BODY = '{\n  "format": 1,\n  "exported_count": 2,\n  "excerpt_count": 1,\n  "not_known_yet": {"a": [1]},\n  "note": "日本語"\n}\n'
const NAME = 'custodexa-job-1321-debug.json'
/** 由替身傳輸層回應，其餘（攔截器、本文轉換）都走真的 */
const reply = (status, body, headers = {}) => vi.fn(async (config) => {
  const response = { status, data: bytes(body), headers, config, request: {} }
  if (status >= 400) throw new AxiosError(String(status), 'ERR', config, {}, response)
  return response
})

describe('匯出偵錯資訊', () => {
  it('內容逐位元組照伺服器給的，不認得的欄位也留著；檔名取自標頭', async () => {
    const adapter = reply(200, BODY, { 'content-disposition': `attachment; filename="${NAME}"` })
    const signal = new AbortController().signal
    const file = await exportHostJobDebug(1321, { adapter, signal })
    expect(file.filename).toBe(NAME)
    expect(file.content.exported_count).toBe(2)
    expect(new Uint8Array(await file.blob.arrayBuffer())).toEqual(new Uint8Array(bytes(BODY)))
    const [config] = adapter.mock.calls[0]
    expect([config.url, config.method, config.timeout, config.skipErrorToast]).toEqual(['/executor-host-jobs/1321/debug-export', 'get', 60000, true])
    expect(config.signal).toBe(signal)
    expect(DEBUG_EXPORT_TIMEOUT).toBe(60000)
  })

  it('錯誤的本文還原成物件，讀得到錯誤碼與原因；名額已滿時不自動重送；錯誤頁不出錯', async () => {
    const data = { code: 'RULE_EXECUTOR_HOST_DEBUG_EXPORT_EMPTY', params: { unavailable_reason: 'expired' } }
    await expect(exportHostJobDebug(1, { adapter: reply(409, JSON.stringify(data)) })).rejects.toMatchObject({ response: { status: 409, data } })
    const full = { code: 'RULE_SESSION_DOWNLOAD_LIMIT' }
    for (const status of [429, 503]) {
      const adapter = reply(status, JSON.stringify(full))
      await expect(exportHostJobDebug(1, { adapter })).rejects.toMatchObject({ response: { status, data: full } })
      expect(adapter).toHaveBeenCalledTimes(1)
    }
    await expect(exportHostJobDebug(1, { adapter: reply(502, '<html>') })).rejects.toMatchObject({ response: { status: 502, data: '<html>' } })
  })

  it('回應成功但不是 JSON：沒有內容', async () => {
    expect((await exportHostJobDebug(1, { adapter: reply(200, '<html>') })).content).toBeNull()
  })
})
