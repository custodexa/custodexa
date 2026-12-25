/**
 * 操作日誌上與檔案傳輸相關的列：列表的操作名稱、狀態與「摘要」欄，以及詳情的
 * 資產、連線、大小、傳輸識別、下載階段、原因與 Shared 磁碟。
 *
 * 依據只有審計列本身：圖形連線的檔案紀錄把檔名寫在 `path`、其餘寫在 `details`；
 * 其他通道的 `path` 是端點路徑，檔名與大小寫在 `request_body`。
 * 較早的紀錄沒有後加的欄位，這時不推測，只寫拿得到的部分。
 */
import { t } from '@/i18n'
import { displayFileName } from '@/utils/displayFileName'
import { formatBytes } from '@/utils/format'

const FILE_ACTIONS = ['file_upload', 'file_download', 'file_list']
const UPLOAD_PHASES = ['started', 'completed', 'incomplete']
const DOWNLOAD_PHASES = ['started', 'completed', 'incomplete', 'denied', 'unknown']
// 有登記的下載通道；其他通道的下載沒有「準備下載」，不適用登記的說明
const REGISTERED_VIA = ['rdp-shared', 'vnc-sftp']

const DENIED_SUMMARY = {
  global_policy: 'globalPolicy',
  user_inactive: 'userInactive',
  account_locked: 'accountLocked',
  source_not_allowed: 'sourceNotAllowed',
  shared_low_space: 'lowSpace',
  shared_unavailable: 'driveUnavailable',
}
const REASONS = [
  'cancelled',
  'source_changed',
  'read_error',
  'stalled',
  'client_aborted',
  'connection_closed',
  'interrupted',
  'server_error',
  'channel_unsupported',
  'ticket_missing',
  'ticket_invalid',
  'ticket_expired',
  'ticket_purpose_mismatch',
  'ticket_browser_mismatch',
  ...Object.keys(DENIED_SUMMARY),
]
const SHARED_SUMMARY = { low_space: 'sharedLowSpace', unavailable: 'sharedUnavailable' }
const SHARED_STATES = ['available', 'low_space', 'unavailable']

const parseObject = (raw) => {
  if (!raw) return {}
  if (typeof raw === 'object') return Array.isArray(raw) ? {} : raw
  try {
    const v = JSON.parse(raw)
    return v && typeof v === 'object' && !Array.isArray(v) ? v : {}
  } catch {
    return {}
  }
}

const text = (v) => (typeof v === 'string' ? v : '')
const positiveInt = (v) => (/^[1-9]\d*$/.test(String(v ?? '')) ? Number(v) : 0)
const sizeText = (v) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? formatBytes(v) : '')
const baseName = (path) => path.replace(/\/+$/, '').split('/').pop() || path

/** 句子相接：以半形句點結尾的語系補一個空格 */
const joinSentences = (list) =>
  list.filter(Boolean).reduce((all, line) => all + (all.endsWith('.') ? ' ' : '') + line, '')

const facts = (log) => ({ ...parseObject(log?.request_body), ...parseObject(log?.details) })

const phaseOf = (log, action, phases) => {
  if (log?.action !== action) return ''
  const { phase } = parseObject(log.details)
  return phases.includes(phase) ? phase : ''
}

/** 圖形連線上傳的階段；其他列回空字串 */
export const uploadPhase = (log) => phaseOf(log, 'file_upload', UPLOAD_PHASES)
/** 圖形連線下載的階段；登記前被拒的與其他通道的回空字串 */
export const downloadPhase = (log) => phaseOf(log, 'file_download', DOWNLOAD_PHASES)

/** 操作名稱括號裡的階段；最後核對被拒的不加，狀態欄已是「拒絕」 */
export const phaseTag = (log) => {
  const up = uploadPhase(log)
  if (up) return t(`auditLogs.uploadPhase.tag.${up}`)
  const down = downloadPhase(log)
  return down && down !== 'denied' ? t(`auditLogs.downloadPhase.tag.${down}`) : ''
}

/**
 * 只表示「已經開始」的列：資料上的狀態是 success，畫面改用中性的說法，
 * 免得被讀成已經做完。其他列回空字串，照狀態欄的值顯示。
 */
export const startedStatusText = (log) => {
  if (uploadPhase(log) === 'started') return t('auditLogs.uploadPhase.startedStatus')
  if (downloadPhase(log) === 'started') return t('auditLogs.downloadPhase.registeredStatus')
  return ''
}

/**
 * 檔案或資料夾在遠端的路徑；拿不到時回空字串。
 * 路徑太長時 `path` 是縮短過的，完整的在 `full_path`；檔名與資料夾都要從完整的取。
 */
const remotePath = (log, d) => {
  if (text(d.via)) return text(d.full_path) || text(log.path)
  return text(d.remote_path) || text(d.filename) || text(d.path)
}

/**
 * 較早的上傳紀錄只留前 512 位元組（不切斷字元，所以是 509 到 512），或在結尾註明截斷，
 * 而且沒有完整路徑可取。最後一段可能是殘缺的資料夾名，這時照原樣顯示整段，不當成檔名。
 */
const isCutUpload = (log, d) => {
  if (log.action !== 'file_upload' || !text(d.via) || text(d.full_path)) return false
  const bytes = new TextEncoder().encode(text(log.path)).length
  return /…\[trunc len=\d+ sha256=[^\]]*\]$/.test(text(log.path)) || (bytes >= 509 && bytes <= 512)
}

const reasonOf = (d) => (REASONS.includes(d.reason) ? t(`auditLogs.fileReason.${d.reason}`) : text(d.reason))

const deniedLine = (name, d) => {
  const key = DENIED_SUMMARY[d.reason]
  if (key) return t(`auditLogs.fileSummary.${key}`, { name })
  const reason = reasonOf(d)
  return reason ? t('auditLogs.fileSummary.denied', { name, reason }) : name
}

const firstLine = (log, d) => {
  const path = remotePath(log, d)
  if (!path) return ''
  if (log.action === 'file_list') {
    const name = displayFileName(path)
    return log.status === 'denied' ? deniedLine(name, d) : name
  }
  const name = displayFileName(isCutUpload(log, d) ? path : baseName(path))
  if (log.status === 'denied') return deniedLine(name, d)
  const size = sizeText(d.size)
  const phase = uploadPhase(log) || downloadPhase(log)
  if (phase === 'started') return name
  if (phase === 'unknown') return t('auditLogs.fileSummary.unknown', { name })
  if (phase === 'incomplete' && log.action === 'file_download') {
    const reason = reasonOf(d)
    return size && reason ? t('auditLogs.fileSummary.incomplete', { name, size, reason }) : name
  }
  return size ? t('auditLogs.fileSummary.withSize', { name, size }) : name
}

/** 第幾次傳輸：`stream` 的最後一段；下載為 download:7，上傳為 串流編號:序號 */
const transferNumber = (d) => {
  const parts = text(d.stream).split(':')
  return parts.length > 1 ? positiveInt(parts[parts.length - 1]) : 0
}

const secondLine = (d) => {
  const asset = text(d.asset_name)
  const sid = positiveInt(d.session_id)
  if (!asset || !sid) return ''
  const n = transferNumber(d)
  return n
    ? t('auditLogs.fileSummary.transferLine', { asset, sid, n })
    : t('auditLogs.fileSummary.connectionLine', { asset, sid })
}

const isSessionCreate = (log) => log?.resource === 'session' && log?.action === 'create'

/**
 * 列表「摘要」欄。不是檔案傳輸相關的列、或拿不到檔名時回 null。
 * @returns {null | {main: string, sub: string}}
 */
export function fileAuditSummary(log) {
  if (isSessionCreate(log)) {
    const key = SHARED_SUMMARY[parseObject(log.details).shared_drive]
    return key ? { main: t(`auditLogs.fileSummary.${key}`), sub: '' } : null
  }
  if (!FILE_ACTIONS.includes(log?.action)) return null
  const d = facts(log)
  const main = firstLine(log, d)
  return main ? { main, sub: secondLine(d) } : null
}

const downloadHint = (log, d, phase) => {
  if (!phase) return ''
  const h = (key) => t(`auditLogs.downloadPhase.hint.${key}`)
  return joinSentences([
    h(phase),
    phase === 'started' && h('gap'),
    phase === 'completed' && d.grew === true && h('grew'),
  ])
}

const noteOf = (log, d, phase) => {
  if (log.action === 'file_upload' && d.reason === 'shared_low_space') return t('auditLogs.fileDetail.lowSpaceHint')
  const deniedBeforeRegistration =
    log.action === 'file_download' && log.status === 'denied' && !phase && REGISTERED_VIA.includes(d.via)
  return deniedBeforeRegistration ? t('auditLogs.downloadPhase.hint.gap') : ''
}

const sizeFields = (log, d, phase) => {
  if (log.action === 'file_list' || log.status === 'denied') return { sent: '', size: '' }
  if (phase === 'unknown') return { sent: t('auditLogs.fileDetail.sentUnknown'), size: '' }
  if (phase === 'incomplete') return { sent: sizeText(d.size), size: sizeText(d.file_size) }
  // 上傳開始時還不知道大小，紀錄裡的 0 不是檔案的大小
  if (uploadPhase(log) === 'started') return { sent: '', size: '' }
  return { sent: '', size: sizeText(d.size) }
}

/**
 * 詳情的各列；空字串與 0 代表不顯示。不是檔案傳輸相關的列回 null。
 * @returns {null | {asset: string, sessionId: number, sent: string, size: string, transfer: string,
 *   uploadHint: string, downloadHint: string, reason: string, note: string, fullPath: string, realPath: string,
 *   sharedDrive: string}}
 */
export function fileAuditDetail(log) {
  const empty = {
    asset: '',
    sessionId: 0,
    sent: '',
    size: '',
    transfer: '',
    uploadHint: '',
    downloadHint: '',
    reason: '',
    note: '',
    fullPath: '',
    realPath: '',
    sharedDrive: '',
  }
  if (isSessionCreate(log)) {
    const state = parseObject(log.details).shared_drive
    return SHARED_STATES.includes(state)
      ? { ...empty, sharedDrive: t(`auditLogs.fileDetail.shared.${state}`) }
      : null
  }
  if (!FILE_ACTIONS.includes(log?.action)) return null
  const d = facts(log)
  const up = uploadPhase(log)
  const down = downloadPhase(log)
  const sessionId = positiveInt(d.session_id)
  const n = transferNumber(d)
  return {
    ...empty,
    asset: text(d.asset_name),
    sessionId,
    ...sizeFields(log, d, down),
    transfer:
      sessionId && n
        ? joinSentences([
            t('auditLogs.fileDetail.transferId', { sid: sessionId, n }),
            down && t('auditLogs.fileDetail.transferIdPair'),
          ])
        : '',
    uploadHint: up ? t(`auditLogs.uploadPhase.hint.${up}`) : '',
    downloadHint: downloadHint(log, d, down),
    reason: reasonOf(d),
    note: noteOf(log, d, down),
    fullPath: displayFileName(text(d.full_path)),
    realPath: displayFileName(text(d.real_path)),
  }
}
