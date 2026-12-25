// 圖形連線下載的狀態與原因對照（純函式，不依賴元件）。
//
// 一列有六種結果或進行中的狀態：
//   queued 排隊中、waiting 等待瀏覽器、sending 下載中、
//   sent 已送出、notStarted 沒有開始、notCompleted 沒有完成、canceled 已取消。
//
// 「沒有開始」與「沒有完成」只看伺服器回報的 released，不看送出的位元組數：
// 放行之後在第一塊就失敗時，送出的量也是 0，但內容可能已經離開遠端。

export const ROW = {
  QUEUED: 'queued',
  WAITING: 'waiting',
  SENDING: 'sending',
  SENT: 'sent',
  NOT_STARTED: 'notStarted',
  NOT_COMPLETED: 'notCompleted',
  CANCELED: 'canceled',
}

const UNFINISHED = new Set([ROW.QUEUED, ROW.WAITING, ROW.SENDING])

/** 還沒有結果：按鈕上的數字、斷線與關閉頁籤的詢問都用這一個口徑。 */
export const isUnfinished = (row) => UNFINISHED.has(row.status)

// 每個原因：文字的鍵、要不要接在「沒有開始：」之後、可以做什麼。
// action：retry 重試、refresh 回到該檔案的資料夾並重新整理、null 沒有動作
const own = (key, action) => ({ key: `graphicsFiles.${key}`, prefixed: false, action })
const after = (key, action) => ({ key, prefixed: true, action })

export const NOT_STARTED_REASONS = {
  file_busy: own('fileBusy', 'retry'),
  file_changed: own('fileChanged', 'refresh'),
  client_aborted: own('browserDeclined', 'retry'),
  ticket_expired: own('browserDeclined', 'retry'),
  target_unreachable: after('graphicsFiles.targetUnreachable', 'retry'),
  host_key_mismatch: after('graphicsFiles.hostKeyMismatch', null),
  asset_changed: after('graphicsFiles.assetChanged', null),
  global_policy: own('policyDenied', null),
  user_inactive: after('graphicsFiles.userInactive', null),
  account_locked: after('apiError.AUTH_ACCOUNT_LOCKED', null),
  source_not_allowed: after('fileManager.sourceDeniedDesc', null),
  server_error: own('serverError', 'retry'),
}

export const NOT_COMPLETED_REASONS = {
  source_changed: own('sourceChanged', 'retry'),
  read_error: own('readError', 'retry'),
  stalled: own('readError', 'retry'),
  client_aborted: own('clientAborted', 'retry'),
  connection_closed: own('readError', 'retry'),
}

const CODE_REASONS = {
  RULE_SESSION_FILE_BUSY: 'file_busy',
  RULE_SESSION_FILE_CHANGED: 'file_changed',
  NOTFOUND_SESSION_FILE: 'file_changed',
  VALIDATION_SESSION_FILE_PATH: 'file_changed',
  RULE_SESSION_FILE_TARGET_UNREACHABLE: 'target_unreachable',
  RULE_SSH_HOST_KEY_MISMATCH_REFUSED: 'host_key_mismatch',
  RULE_SESSION_FILE_ASSET_CHANGED: 'asset_changed',
  RULE_TRANSFER_DENIED: 'global_policy',
  AUTH_USER_INACTIVE: 'user_inactive',
  AUTH_ACCOUNT_LOCKED: 'account_locked',
  AUTH_SOURCE_NOT_ALLOWED: 'source_not_allowed',
}

export const errorCode = (err) => err?.response?.data?.code || ''

/** 要求下載被拒時的錯誤碼轉成原因；認不得的當伺服器暫時無法處理。 */
export const reasonFromCode = (code) => CODE_REASONS[code] || 'server_error'

/**
 * 把進度端點回報的一次傳輸轉成畫面的狀態。
 * 只有伺服器明說 completed 才是「已送出」；其餘的結束一律不算完成。
 */
export function rowStateOf(entry) {
  const progress = { size: entry.size, sent: entry.sent, grew: entry.grew === true }
  if (entry.state === 'waiting' || entry.state === 'preparing') return { ...progress, status: ROW.WAITING }
  if (entry.state === 'sending') return { ...progress, status: ROW.SENDING }
  if (entry.completed === true) return { ...progress, status: ROW.SENT }
  if (entry.reason === 'cancelled') return { ...progress, status: ROW.CANCELED }
  return entry.released === true
    ? { ...progress, status: ROW.NOT_COMPLETED, reason: entry.reason }
    : { ...progress, status: ROW.NOT_STARTED, reason: entry.reason }
}

/** 失敗列的說明與動作；認不得的原因不當成完成，用該類最一般的說法。 */
export function failureOf(row) {
  if (row.status === ROW.NOT_STARTED) return NOT_STARTED_REASONS[row.reason] || NOT_STARTED_REASONS.server_error
  if (row.status === ROW.NOT_COMPLETED) return NOT_COMPLETED_REASONS[row.reason] || NOT_COMPLETED_REASONS.read_error
  return null
}

/** 這一列可以做的動作：cancel、retry、refresh 或 null。 */
export function rowAction(row) {
  if (isUnfinished(row)) return 'cancel'
  if (row.status === ROW.CANCELED) return 'retry'
  return failureOf(row)?.action || null
}

/** 百分比無條件捨去：還沒送完時不顯示 100%。 */
export function percentOf(row) {
  if (!(row.size > 0)) return 0
  return Math.min(99, Math.max(0, Math.floor((row.sent / row.size) * 100)))
}
