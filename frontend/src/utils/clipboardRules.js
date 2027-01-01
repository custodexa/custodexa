// 圖形連線與本機剪貼簿之間的同步規則。只有資料與判斷，不碰瀏覽器：
// 呼叫端把發生的事告訴這裡，再照回傳的清單讀、寫或送出。
//
// 遠端文字沒有附上複製的時間，只知道何時到，所以不比先後，改看使用者最近一次
// 動作在哪裡：就在那條連線才自動放進本機，否則本機不動，改成提示。
//
// 狀態物件由這裡的函式就地更新，內容都是一般資料，測試可以直接複製與比對。

/** 換行字元在不同系統之間會被改寫，比對前先統一。 */
const normalize = (text) => text.replace(/\r\n?/g, '\n')
const isSame = (a, b) => a !== null && b !== null && normalize(a) === normalize(b)

export function createClipboardState() {
  return {
    focused: false,
    // 瀏覽器有沒有提供讀取與寫入；沒有寫入功能時不提示，因為提示了也拿不到
    readable: true,
    writable: true,
    // 回到視窗後按過第一下了沒：那一下通常只是點回視窗
    returnPressUsed: false,
    // 上次確定的本機內容；null 代表沒有文字、讀不到或還不知道
    local: null,
    // 最近一次動作所在的連線；null 代表在本機或不確定
    last: null,
    // 進行中的讀取或寫入，一次只有一件
    job: null,
    needRead: false,
    needSend: false,
    connections: {},
    // 按下按鈕後還沒處理完的要求
    pastes: [],
    retrieves: [],
  }
}

/**
 * id 一律是字串。每條連線的狀態：
 * waiting 等著處理的遠端文字、available 「取遠端剪貼簿」會拿到的、notice 提示中的、
 * synced 上次同步的內容、syncedBySend 上次同步是不是由平台送出
 */
export function connectionOpened(state, id, { canSend, canReceive }) {
  state.connections[id] = {
    canSend, canReceive, waiting: null, available: null, notice: null, synced: null, syncedBySend: false,
  }
  state.needRead = true
  return advance(state)
}

export function connectionClosed(state, id) {
  delete state.connections[id]
  if (state.last === id) state.last = null
  const actions = [
    ...state.pastes.filter((paste) => paste.id === id).map(({ key }) => ({ do: 'pasteDone', key, result: 'closed' })),
    ...state.retrieves.filter((item) => item.id === id).map(({ key }) => ({ do: 'retrieveDone', key, result: 'closed' })),
  ]
  state.pastes = state.pastes.filter((paste) => paste.id !== id)
  state.retrieves = state.retrieves.filter((item) => item.id !== id)
  if (Object.keys(state.connections).length === 0) {
    state.local = null
    state.needRead = state.needSend = false
    if (state.job?.kind === 'read') state.job = null
  }
  return [...actions, ...advance(state)]
}

export function windowFocused(state) {
  state.focused = true
  state.returnPressUsed = false
  state.needRead = true
  return advance(state)
}

/** 離開視窗：還沒讀完的結果可能已經過時，全部作廢。自動讀取下次回來重讀。 */
export function windowBlurred(state) {
  state.focused = false
  if (state.job?.kind === 'read') state.job = null
  for (const paste of state.pastes) paste.left = true
  return advance(state)
}

/**
 * 使用者按下滑鼠或按鍵。
 * @param {{ part: 'display'|'toolbar'|'neutral'|'page', id?: string }} where
 *   neutral 是頁籤列與提示卡片，page 是其他所有地方
 * @param {'press'|'copy'|'key'} kind 滑鼠按下、複製或剪下的快速鍵、其他按鍵
 */
export function userActed(state, where, kind) {
  const returning = kind === 'press' && !state.returnPressUsed
  if (kind === 'press') state.returnPressUsed = true
  if (where.part === 'neutral') return
  if (where.part === 'display' && (kind === 'copy' || (kind === 'press' && !returning))) state.last = where.id
  else if (where.part === 'page' || state.last !== where.id) state.last = null
}

export function remoteTextArrived(state, id, text) {
  const connection = state.connections[id]
  // 空的內容不處理：放進本機等於清空本機
  if (!connection?.canReceive || text === '') return []
  // 遠端把平台送過去的內容送回來。從遠端放進本機的不算，否則再複製同一份會沒有反應
  if (connection.syncedBySend && isSame(connection.synced, text)) return []
  connection.available = text
  connection.waiting = text
  return advance(state)
}

/** @param {string|null} text 讀到的本機內容；null 代表讀不到 */
export function localRead(state, text) {
  if (state.job?.kind !== 'read') return []
  state.job = null
  adoptLocal(state, text)
  return advance(state)
}

/** 寫入本機的結果。 */
export function localWritten(state, ok) {
  const job = state.job
  state.job = null
  const connection = state.connections[job.id]
  const actions = []
  if (ok) {
    state.local = job.text
    for (const paste of state.pastes) paste.replaced = true
    if (connection) recordPlaced(connection, job)
  } else if (connection && job.kind === 'place' && connection.waiting === null) {
    // 寫入期間離開過，瀏覽器會拒絕：等下次回來再判斷
    if (!state.focused || state.needRead) connection.waiting = job.text
    else actions.push(...keepAsNotice(state, job.id, job.text))
  }
  if (Object.keys(state.connections).length === 0) state.local = null
  if (job.kind === 'retrieve' && connection) actions.push({ do: 'retrieveDone', key: job.key, result: ok ? 'placed' : 'failed' })
  return [...actions, ...advance(state)]
}

function recordPlaced(connection, { kind, text }) {
  connection.synced = text
  connection.syncedBySend = false
  // 取回排隊的期間可能又提示了更新的內容，那一則要留著
  if (kind === 'place' || connection.notice === text) connection.notice = null
  if (connection.waiting === text) connection.waiting = null
}

/** 按下「貼上到遠端」。讀取由呼叫端在點擊當下開始，結果交給 pasteRead。 */
export function pasteRequested(state, id, key) {
  state.pastes.push({ key, id, text: null, done: false, left: false, replaced: false })
}

/** @param {string|null} text 讀到的本機內容；null 代表瀏覽器拒絕 */
export function pasteRead(state, key, text) {
  const paste = state.pastes.find((item) => item.key === key)
  if (!paste) return []
  paste.text = text
  paste.done = true
  return advance(state)
}

/** 按下「取遠端剪貼簿」。要取哪一份在點擊當下決定：有提示時就是提示說的那份。 */
export function retrieveRequested(state, id, key) {
  const { notice, available } = state.connections[id]
  const text = notice ?? available
  if (text === null) return [{ do: 'retrieveDone', key, result: 'empty' }]
  state.retrieves.push({ key, id, text })
  return advance(state)
}

export function noticeDismissed(state, id) {
  if (state.connections[id]) state.connections[id].notice = null
}

const canReadLocal = (state) => state.readable && Object.values(state.connections).some((item) => item.canSend)

function adoptLocal(state, text) {
  const next = text || null
  if (!isSame(next, state.local)) state.last = null
  state.local = next
  state.needSend = next !== null
}

function keepAsNotice(state, id, text) {
  if (!state.writable) return []
  state.connections[id].notice = text
  return [{ do: 'notice', id }]
}

function send(state, id, text) {
  Object.assign(state.connections[id], { synced: text, syncedBySend: true })
  return { do: 'send', id, text }
}

// 把能做的都做完，直到要等讀取或寫入為止
function advance(state) {
  const actions = []
  while (state.job === null) {
    const step = nextStep(state)
    if (step === null) break
    actions.push(...step)
  }
  return actions
}

function nextStep(state) {
  if (state.focused) {
    if (state.needRead) return startRead(state)
    const id = Object.keys(state.connections).find((key) => state.connections[key].waiting !== null)
    if (id !== undefined) return settleWaiting(state, id)
    if (state.needSend) return sendLocal(state)
  }
  if (state.retrieves.length) return startRetrieve(state, state.retrieves.shift())
  const ready = state.pastes.findIndex((paste) => paste.done)
  return ready < 0 ? null : finishPaste(state, state.pastes.splice(ready, 1)[0])
}

function startRead(state) {
  state.needRead = false
  if (!canReadLocal(state)) {
    adoptLocal(state, null)
    return []
  }
  state.job = { kind: 'read' }
  return [{ do: 'read' }]
}

function settleWaiting(state, id) {
  const connection = state.connections[id]
  const text = connection.waiting
  connection.waiting = null
  if (!state.writable || state.last !== id) return keepAsNotice(state, id, text)
  state.job = { kind: 'place', id, text }
  return [{ do: 'write', text }]
}

// 只送還沒同步過這份內容的連線：遠端後來有了新內容時，不把送過的舊內容再送回去
function sendLocal(state) {
  state.needSend = false
  return Object.keys(state.connections)
    .filter((id) => state.connections[id].canSend && !isSame(state.connections[id].synced, state.local))
    .map((id) => send(state, id, state.local))
}

function startRetrieve(state, { id, key, text }) {
  state.job = { kind: 'retrieve', id, text, key }
  return [{ do: 'write', text }]
}

function finishPaste(state, { id, key, text, left, replaced }) {
  const done = (result) => ({ do: 'pasteDone', key, result })
  if (left || text === null) return [done('unread')]
  // 讀取之後平台寫過本機：讀到的已經不是目前的內容
  const current = replaced ? state.local : text
  if (!isSame(current || null, state.local)) state.last = null
  state.local = current || null
  if (!current) return [done('noText')]
  if (!state.connections[id].canSend) return [done('closed')]
  return [send(state, id, current), done('sent')]
}
