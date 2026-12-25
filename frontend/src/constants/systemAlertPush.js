/**
 * 系統告警「推送到哪些通道」的前端規則。
 *
 * 判定與後端 audit 模組的 channelAdmitsSeverity 相同：告警等級不低於通道設定才推送；
 * 等級無法判定時照送，通道設定缺漏時視為「全部告警」。這裡只用來在儲存前列出影響，
 * 實際推送由後端在產生告警時決定。
 */
import { CHANNEL_MIN_SEVERITY_VALUES } from '@/constants/notification-channels'
import { t } from '@/i18n'

/** 通知通道變更：被變更通道的前後目的地不受推送設定限制，其他通道照各自的設定 */
export const CHANNEL_CHANGED_TYPE = 'notification_channel_changed'

/** 告警分級調整：排入每一個啟用中的通道，不受推送設定限制。鍵名須與後端類型目錄一致 */
export const SEVERITY_CHANGED_TYPE = 'system_alert_severity_changed'

const LEVELS = ['high', 'medium', 'low']
// 1 起算；不在三值內為 0
const rank = (value) => CHANNEL_MIN_SEVERITY_VALUES.indexOf(value) + 1

export const channelAdmitsSeverity = (minSeverity, severity) => {
  const level = rank(severity)
  return level === 0 || level >= rank(minSeverity)
}

/** 句子中的等級名稱：英文在句中用小寫（標籤用的是首字大寫），中文與日文不受影響 */
export const levelInSentence = (level) =>
  LEVELS.includes(level) ? t(`enum.alertLevel.${level}`).toLowerCase() : level

/** 通道推送設定的名稱；未知值原樣顯示 */
export const thresholdLabel = (value) =>
  CHANNEL_MIN_SEVERITY_VALUES.includes(value) ? t(`alerts.channelMinSeverity.${value}`) : value

/**
 * 依推送設定分組，由寬到嚴；組內維持傳入的順序，未知的設定排在最後。
 * @param {Array<{name: string, min_severity: string}>} channels
 * @returns {Array<{threshold: string, names: string[]}>}
 */
export const groupByThreshold = (channels) => {
  const byKey = new Map()
  for (const ch of channels) {
    if (!byKey.has(ch.min_severity)) byKey.set(ch.min_severity, [])
    byKey.get(ch.min_severity).push(ch.name)
  }
  const order = (value) => rank(value) || CHANNEL_MIN_SEVERITY_VALUES.length + 1
  return [...byKey.entries()]
    .map(([threshold, names]) => ({ threshold, names }))
    .sort((a, b) => order(a.threshold) - order(b.threshold))
}

/**
 * 把一類告警的分級由 from 改為 to 之後，啟用中的各通道會怎麼變。停用的通道不計。
 * @returns {{enabled: number, lose: Array, gain: Array, never: Array, keep: Array}}
 */
export const severityImpact = (channels, from, to) => {
  const out = { enabled: 0, lose: [], gain: [], never: [], keep: [] }
  for (const ch of channels) {
    if (!ch.enabled) continue
    out.enabled += 1
    const before = channelAdmitsSeverity(ch.min_severity, from)
    const after = channelAdmitsSeverity(ch.min_severity, to)
    if (before) out[after ? 'keep' : 'lose'].push(ch)
    else out[after ? 'gain' : 'never'].push(ch)
  }
  return out
}
