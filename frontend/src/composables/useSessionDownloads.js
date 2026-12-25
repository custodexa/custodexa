// 圖形連線的檔案下載：檔案傳輸狀態、下載佇列與進度查詢。
//
// 一次連線同時只進行一個下載，其餘在這裡排隊。**前一個有結果才送下一個表單**：
// 表單都送往同一個 iframe，前一個還沒開始就送下一個，會把前一個取消掉。
//
// 進度只在有下載進行時每秒查一次。查不到時保留最後的狀態並標明不是最新，佇列停住，
// 因為無法確認前一個是否已經結束。
import { computed, ref } from 'vue'
import {
  cancelSessionDownload,
  getSessionDownloads,
  requestSessionDownload,
  submitDownloadForm,
} from '@/api/sessionDownloads'
import { ROW, errorCode, isUnfinished, reasonFromCode, rowStateOf } from '@/utils/downloadStates'

const POLL_MS = 1000
const STATUS_RETRY_MS = 5000

const isLive = (entry) => entry.state !== 'ended'

export function useSessionDownloads({ onPolicyDenied } = {}) {
  // 檔案傳輸狀態：idle 未連線、loading 查詢中、ready 已取得、error 取不到
  const status = ref('idle')
  const via = ref('')
  const sharedDrive = ref('')
  const fileAccount = ref('')

  const rows = ref([])
  // 進度取不到：畫面顯示的是 updatedAt 當時的狀態
  const stale = ref(false)
  const updatedAt = ref(null)
  const unfinishedCount = computed(() => rows.value.filter(isUnfinished).length)

  let sessionId = ''
  let frameName = ''
  // 連線世代：斷線或重新連線後，先前送出的查詢回來時不得改動新連線的狀態
  let epoch = 0
  let rowSeq = 0
  let orderSeq = 0
  // 佔住佇列的那一次。在畫面上移除之後仍佔住，直到伺服器確認它已結束
  let active = null
  let pollTimer = null
  let statusTimer = null

  const rowById = (id) => rows.value.find((r) => r.id === id)

  function patchRow(id, patch) {
    rows.value = rows.value.map((r) => (r.id === id ? { ...r, ...patch } : r))
  }

  function removeRow(id) {
    rows.value = rows.value.filter((r) => r.id !== id)
  }

  function confirmed() {
    stale.value = false
    updatedAt.value = Date.now()
  }

  // ---- 檔案傳輸狀態 ----

  async function loadStatus() {
    const current = epoch
    clearTimeout(statusTimer)
    statusTimer = null
    if (status.value === 'idle') return
    try {
      if (!/^\d+$/.test(sessionId)) throw new Error('session id not received')
      const res = await getSessionDownloads(sessionId)
      if (current !== epoch) return
      if (!Array.isArray(res?.downloads)) throw new Error('unexpected status response')
      via.value = res.via || ''
      sharedDrive.value = res.shared_drive || ''
      fileAccount.value = res.file_account || ''
      status.value = 'ready'
      if (!active) confirmed()
    } catch {
      if (current !== epoch || status.value === 'ready') return
      status.value = 'error'
      statusTimer = setTimeout(loadStatus, STATUS_RETRY_MS)
    }
  }

  /** 連線完成時呼叫一次。id 取自連線通道，還沒拿到時為空字串。 */
  function start({ id, frame }) {
    stop()
    sessionId = String(id ?? '')
    frameName = frame
    status.value = 'loading'
    return loadStatus()
  }

  /** 連線結束：伺服器會中止進行中的下載，這裡清掉所有狀態。 */
  function stop() {
    epoch += 1
    clearTimeout(pollTimer)
    clearTimeout(statusTimer)
    pollTimer = null
    statusTimer = null
    active = null
    sessionId = ''
    rows.value = []
    stale.value = false
    updatedAt.value = null
    status.value = 'idle'
    via.value = ''
    sharedDrive.value = ''
    fileAccount.value = ''
  }

  // ---- 佇列 ----

  /** 排入一個檔案。path 為相對路徑，照清單上的原樣送回伺服器。 */
  function enqueue({ path, name, folder, size }) {
    rowSeq += 1
    orderSeq += 1
    rows.value = [...rows.value, {
      id: rowSeq, order: orderSeq, path, name, folder, size: size || 0,
      sent: 0, grew: false, reason: '', status: ROW.QUEUED,
    }]
    void pump()
  }

  /** 重試：用原本的完整路徑重新排隊，伺服器會配發新的序號。 */
  function retry(id) {
    const row = rowById(id)
    if (!row || isUnfinished(row)) return
    orderSeq += 1
    patchRow(id, { order: orderSeq, status: ROW.QUEUED, sent: 0, grew: false, reason: '', canceling: false, checkedBusy: false })
    void pump()
  }

  function clearFinished() {
    rows.value = rows.value.filter(isUnfinished)
  }

  /** 政策已關閉：還沒向伺服器要求的不再送出，立即寫明原因。進行中的由伺服器決定。 */
  function denyQueued() {
    rows.value = rows.value.map((r) => (r.status === ROW.QUEUED && active?.rowId !== r.id
      ? { ...r, status: ROW.NOT_STARTED, reason: 'global_policy' }
      : r))
  }

  function finishActive(job) {
    if (active !== job) return
    active = null
    clearTimeout(pollTimer)
    pollTimer = null
    void pump()
  }

  async function pump() {
    if (active || !sessionId) return
    const next = rows.value
      .filter((r) => r.status === ROW.QUEUED)
      .sort((a, b) => a.order - b.order)[0]
    if (!next) return
    const job = {
      rowId: next.id,
      transfer: 0,
      serverState: '',
      canceled: false, // 使用者按了取消
      deleting: false, // 取消的請求還沒回來
      reconcile: '', // 先查清楚伺服器上的傳輸才能繼續，見 reconcile()
      checkedBusy: next.checkedBusy === true, // 已經因為「有一個進行中」重新要求過
    }
    active = job
    const current = epoch
    try {
      const res = await requestSessionDownload(sessionId, next.path)
      if (current !== epoch) return
      if (!(Number(res?.transfer) > 0) || !res.ticket) {
        reconcile(job, 'failed')
        return
      }
      job.transfer = Number(res.transfer)
      job.serverState = 'waiting'
      confirmed()
      if (job.canceled) {
        // 檢查期間已按取消：票證晚到也不送表單，立刻取消這一次
        void sendCancel(job)
        schedulePoll()
        return
      }
      patchRow(job.rowId, { status: ROW.WAITING, size: Number.isFinite(res.size) ? res.size : next.size, checkedBusy: false })
      submitDownloadForm({ sessionId, transfer: job.transfer, ticket: res.ticket, frameName })
      schedulePoll()
    } catch (err) {
      if (current !== epoch) return
      const code = errorCode(err)
      if (code === 'RULE_SESSION_DOWNLOAD_ACTIVE') {
        reconcile(job, 'busy')
        return
      }
      // 沒有機器碼：逾時、網路中斷或代理的錯誤頁，伺服器可能已經配發了一次傳輸
      if (!code) {
        reconcile(job, 'failed')
        return
      }
      const reason = reasonFromCode(code)
      if (reason === 'global_policy') onPolicyDenied?.()
      // 這次連線已拿不到檔案：重新查狀態，由按鈕與面板說明原因
      if (code === 'RULE_SESSION_FILE_UNAVAILABLE') void loadStatus()
      if (!job.canceled) patchRow(job.rowId, { status: ROW.NOT_STARTED, reason })
      finishActive(job)
    }
  }

  // 無法確定伺服器上有沒有進行中的傳輸：先查清楚並取消不認得的，才繼續。
  // why：'busy' 伺服器說已有一個進行中；'failed' 要求沒有得到結論
  function reconcile(job, why) {
    job.reconcile = why
    void poll()
  }

  function finishReconcile(job) {
    const { reconcile: why } = job
    if (!job.canceled) {
      // 對方結束後重新要求一次；第二次仍被擋就不再自動重試
      if (why === 'busy' && !job.checkedBusy) patchRow(job.rowId, { checkedBusy: true })
      else patchRow(job.rowId, { status: ROW.NOT_STARTED, reason: 'server_error', checkedBusy: false })
    }
    finishActive(job)
  }

  // ---- 進度 ----

  function schedulePoll() {
    clearTimeout(pollTimer)
    pollTimer = active ? setTimeout(poll, POLL_MS) : null
  }

  async function poll() {
    const job = active
    if (!job) return
    const current = epoch
    clearTimeout(pollTimer)
    pollTimer = null
    try {
      const res = await getSessionDownloads(sessionId)
      if (current !== epoch || active !== job) return
      if (!Array.isArray(res?.downloads)) throw new Error('unexpected status response')
      confirmed()
      if (job.reconcile) {
        const others = res.downloads.filter(isLive)
        if (!others.length) {
          finishReconcile(job)
          return
        }
        for (const entry of others) {
          cancelSessionDownload(sessionId, entry.transfer).catch(() => { /* 下一次查詢再試 */ })
        }
      } else {
        const entry = res.downloads.find((d) => d.transfer === job.transfer)
        // 進行中的一定會回報；找不到代表伺服器已沒有這一次，不能當成完成
        applyEntry(job, entry || { state: 'ended', completed: false, released: job.serverState === 'sending', reason: '' })
        if (active === job && job.canceled && !job.deleting) void sendCancel(job)
      }
    } catch {
      if (current !== epoch || active !== job) return
      stale.value = true
    }
    if (active === job) schedulePoll()
  }

  function applyEntry(job, entry) {
    const row = rowById(job.rowId)
    const wasWaiting = job.serverState === 'waiting'
    if (isLive(entry)) {
      job.serverState = entry.state
      if (row) patchRow(row.id, rowStateOf(entry))
      return
    }
    if (row) {
      const next = rowStateOf(entry)
      // 還在等待瀏覽器時按取消的直接移除：沒有內容送出，也沒有要處理的事
      const dropped = job.canceled && next.status === ROW.CANCELED && entry.released !== true && wasWaiting
      if (dropped) removeRow(row.id)
      else patchRow(row.id, { ...next, size: next.size ?? row.size, sent: next.sent ?? row.sent, canceling: false })
      if (next.reason === 'global_policy') onPolicyDenied?.()
    }
    finishActive(job)
  }

  // ---- 取消 ----

  async function sendCancel(job) {
    const current = epoch
    job.deleting = true
    try {
      const entry = await cancelSessionDownload(sessionId, job.transfer)
      if (current !== epoch || active !== job) return
      if (entry && !isLive(entry)) {
        confirmed()
        applyEntry(job, entry)
      }
    } catch {
      // 沒取消成功：保留這一列，下一次查到進度仍在進行時再送一次
    } finally {
      job.deleting = false
    }
  }

  function cancel(id) {
    const row = rowById(id)
    if (!row || !isUnfinished(row)) return
    const job = active?.rowId === id ? active : null
    if (!job) {
      removeRow(id)
      return
    }
    if (job.canceled) return
    job.canceled = true
    if (!job.transfer) {
      // 還在檢查：先從列表移除，佇列等伺服器回覆後才往下走
      removeRow(id)
      return
    }
    patchRow(id, { canceling: true })
    void sendCancel(job)
  }

  return {
    status, via, sharedDrive, fileAccount,
    rows, stale, updatedAt, unfinishedCount,
    start, stop, loadStatus,
    enqueue, retry, cancel, clearFinished, denyQueued,
  }
}
