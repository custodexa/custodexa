// 兩顆剪貼簿按鈕的結果訊息。只說平台知道的事：內容有沒有交給連線，不說遠端收到了。
import { ElMessage } from 'element-plus'
import { t } from '@/i18n'

// 停留時間依最長的語言估計，要讀得完
const SENT_MS = 8000
const WARNING_MS = 10000
const warning = { type: 'warning', duration: WARNING_MS, showClose: true, customClass: 'clipboard-message' }

const MESSAGES = {
  pastedToRemote: { type: 'info', duration: SENT_MS, customClass: 'clipboard-message' },
  localClipboardNoText: warning,
  readClipboardFailed: warning,
  clipboardUnavailable: warning,
  remoteCopyNeedsHttps: warning,
  remoteClipboardEmpty: { type: 'info' },
  copiedRemoteToLocal: { type: 'success' },
  writeLocalFailed: { type: 'warning' },
}

let latest = null

/** 連續按時只留最新一則。 */
export function showClipboardMessage(key) {
  latest?.close()
  latest = ElMessage({ ...MESSAGES[key], message: t(`guacClient.${key}`) })
}
