// 傳輸列的說明文字。面板與讀屏播報共用，兩邊不會說得不一樣。
import { t } from '@/i18n'
import { ROW, failureOf, percentOf } from './downloadStates'
import { formatBytes } from './format'

const G = 'graphicsFiles.'

export function downloadText(row) {
  const failure = failureOf(row)
  if (failure) return (failure.prefixed ? t(`${G}notStartedPrefix`) : '') + t(failure.key)
  switch (row.status) {
    case ROW.QUEUED: return t(`${G}queued`)
    case ROW.SENDING:
      // 空檔沒有百分比可言，在得到結果之前沿用等待的說法
      return row.size > 0
        ? t(`${G}sending`, { pct: percentOf(row), size: formatBytes(row.sent), total: formatBytes(row.size) })
        : t(`${G}waiting`)
    case ROW.SENT: return t(row.grew ? `${G}sentGrew` : `${G}sent`, { size: formatBytes(row.sent) })
    case ROW.CANCELED: return t(`${G}canceled`)
    default: return t(`${G}waiting`)
  }
}
