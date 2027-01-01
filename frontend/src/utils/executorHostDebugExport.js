// 整個工作的偵錯資訊匯出：入口顯示與否、不能按的原因，以及失敗時的說法。
import { t, te } from '@/i18n'

const X = 'executorHost.debugExport'
// 平台不為測試登入與盤點、掛上共用憑證的工作收集偵錯資訊
const ACTIONS = ['provision', 'redeploy', 'remove']

/** 入口一直顯示，不能按時寫原因；舊版後端的回應沒有這一欄，說不出原因，不顯示 */
export const canExportDebug = (job) => ACTIONS.includes(job.action) && !!job.debug_export

export const isExportable = (job) => job.debug_export.exportable_count > 0

/** 不能按的原因由伺服器判定：逐台清單有分頁，這裡看不到全部。不認得的原因不猜 */
export function unavailableText(job) {
  if (isExportable(job)) return ''
  const reason = job.debug_export.unavailable_reason
  if (reason === 'not_ended') return t(`${X}.notEnded`)
  const key = `${X}.unavailable.${reason}`
  return /^[a-z_]+$/.test(reason || '') && te(key) ? t(key) : ''
}

/**
 * 失敗的說法。failed＝沒有收到回應；error＝伺服器回報錯誤，可以再試；
 * forbidden、gone 再按也不會成功。
 */
export function exportFailure(err) {
  const response = err?.response
  if (!response) return 'failed'
  if (response.status === 403 || response.status === 404) return 'forbidden'
  // 同一個錯誤碼有多種原因，只有這兩種說得準
  const { code, params } = response.data || {}
  if (code !== 'RULE_EXECUTOR_HOST_DEBUG_EXPORT_EMPTY') return 'error'
  return { expired: 'gone', none_in_scope: 'forbidden' }[params?.unavailable_reason] || 'error'
}
