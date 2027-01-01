import request from './request'

/**
 * 專用帳號主機部署的 API。
 *
 * 錯誤一律由呼叫端就地顯示（對話框內、按鈕旁或頁面狀態框），所以固定帶 skipErrorToast，
 * 呼叫端不得覆寫成 false。
 */
const BASE = '/executor-host-jobs'

/** 匯出偵錯資訊最多等多久（毫秒） */
export const DEBUG_EXPORT_TIMEOUT = 60000

function merge(config) {
  return { ...(config || {}), skipErrorToast: true }
}

/** 送出前檢查：不寫入任何資料。回 { data: Precheck } */
export function precheckHostJob(data, config) {
  return request({ url: `${BASE}/precheck`, method: 'post', data, ...merge(config) })
}

/** 送出工作。回 202 { data: { id, status, item_count, counts, skip_reasons } } */
export function createHostJob(data, config) {
  return request({ url: BASE, method: 'post', data, ...merge(config) })
}

/** 工作清單，依編號新到舊。回 { data, total, page, page_size } */
export function listHostJobs(params, config) {
  return request({ url: BASE, method: 'get', params, ...merge(config) })
}

/** 工作摘要。回 { data: Job } */
export function getHostJob(id, config) {
  return request({ url: `${BASE}/${id}`, method: 'get', ...merge(config) })
}

/**
 * 逐台項目。status 可給陣列，送出時重複帶（status=failed&status=interrupted）。
 * 「只看這幾台」要同時帶 reason_code 與 category；asset_id 只取一台，查不到回空清單。
 */
export function listHostJobItems(id, { status, ...rest } = {}, config) {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(rest)) {
    if (value !== undefined && value !== null && value !== '') params.append(key, String(value))
  }
  for (const s of [].concat(status || [])) params.append('status', s)
  return request({ url: `${BASE}/${id}/items`, method: 'get', params, ...merge(config) })
}

/** 取消排隊中的項目。回 { data: { id, status, cancelled_count, running_count } } */
export function cancelHostJob(id, config) {
  return request({ url: `${BASE}/${id}/cancel`, method: 'post', ...merge(config) })
}

// 攔截器只回本文，檔名要在這裡由標頭取出。錯誤的本文仍是 JSON，解析後其他攔截器才讀得到錯誤碼
function readDebugExport(body, headers, status) {
  const text = body instanceof ArrayBuffer ? new TextDecoder().decode(body) : body
  let json = null
  try {
    json = JSON.parse(text)
  } catch {
    // 不是 JSON：代理或閘道回的錯誤頁
  }
  if (status < 200 || status >= 300) return json ?? text
  return {
    blob: new Blob([body], { type: 'application/json' }),
    filename: /filename="?([^";]+)"?/i.exec(headers?.['content-disposition'] || '')?.[1] || '',
    content: json,
  }
}

/** 匯出整個工作的偵錯資訊。回 { blob, filename, content }：blob 是伺服器給的原樣內容 */
export function exportHostJobDebug(id, config) {
  return request({
    url: `${BASE}/${id}/debug-export`, method: 'get', responseType: 'arraybuffer', transformResponse: [readDebugExport],
    timeout: DEBUG_EXPORT_TIMEOUT, ...merge(config),
  })
}

/** 重試：開一個新工作。data＝{ groups?, confirmed_total?, confirmed_remove? } */
export function retryHostJob(id, data, config) {
  return request({ url: `${BASE}/${id}/retry`, method: 'post', data, ...merge(config) })
}
