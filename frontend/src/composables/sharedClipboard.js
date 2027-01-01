// 本機剪貼簿與各條圖形連線的同步：整頁共用一份。規則在 utils/clipboardRules.js，
// 這裡只負責瀏覽器的部分：讀寫剪貼簿、焦點、滑鼠與按鍵。
//
// 剪貼簿內容只留在這個分頁的記憶體，不寫入瀏覽器儲存，也不輸出到 console。
import { computed, reactive, shallowRef } from 'vue'
import {
  connectionClosed, connectionOpened, createClipboardState, localRead, localWritten, noticeDismissed,
  pasteRead, pasteRequested, remoteTextArrived, retrieveRequested, userActed, windowBlurred, windowFocused,
} from '@/utils/clipboardRules'

// 自動讀取超過這麼久（例如瀏覽器正在詢問權限）就當成讀不到，晚到的結果不用
const AUTO_READ_TIMEOUT_MS = 1000
// 頁籤列與提示卡片：在上面的動作不改變「最近一次動作在哪裡」
const NEUTRAL = '[data-clipboard-neutral]'

const state = createClipboardState()
// 開著的圖形連線：編號 → 送出的方法、畫面與工具列元素、判斷按鍵屬不屬於遠端的方法
const connections = new Map()
const requests = new Map()
const names = reactive({})
const shown = shallowRef([])
let sequence = 0
let currentRead = 0
// 進行中的讀取或寫入
let work = null

/** 要提示的遠端文字，每條連線最多一則。內容有更新時 revision 會變。 */
export const remoteTextNotices = computed(() => shown.value.map((item) => ({ ...item, name: names[item.id] ?? '' })))

/**
 * 登記一條已連上的圖形連線。
 * @param {object} options
 * @param {(text: string) => void} options.send 把文字送往遠端
 * @param {boolean} options.canSend 這條連線允不允許送出
 * @param {boolean} options.canReceive 這條連線允不允許取回
 * @param {string} options.name 提示上的名稱
 * @param {() => Element|null} options.display 遠端畫面
 * @param {() => Element|null} options.toolbar 連線工具列
 * @param {(event: KeyboardEvent) => boolean} options.ownsKey 這次按鍵是不是送往這條連線
 */
export function openClipboard({ send, canSend, canReceive, name, display, toolbar, ownsKey }) {
  state.readable = Boolean(navigator.clipboard?.readText)
  state.writable = Boolean(navigator.clipboard?.writeText)
  const id = `connection-${++sequence}`
  connections.set(id, { send, display, toolbar, ownsKey })
  names[id] = name
  perform(connectionOpened(state, id, { canSend, canReceive }))

  return {
    receive: (text) => { perform(remoteTextArrived(state, id, text)) },
    rename: (next) => { if (connections.has(id)) names[id] = next },
    /** @returns {Promise<'sent'|'noText'|'unread'|'insecure'|'closed'>} */
    paste: () => paste(id),
    /** @returns {Promise<'placed'|'empty'|'failed'|'insecure'|'closed'>} */
    retrieve: () => retrieve(id),
    close() {
      if (!connections.delete(id)) return
      perform(connectionClosed(state, id))
      delete names[id]
    },
  }
}

export function dismissRemoteText(id) {
  noticeDismissed(state, id)
  publishNotices()
}

/** 回到視窗時的同步；完成後才結束。 */
export async function syncOnReturn() {
  perform(windowFocused(state))
  while (work) await work
}

// ---- 兩顆按鈕 ----

function paste(id) {
  const blocked = unavailable('readText')
  if (blocked) return Promise.resolve(blocked === 'insecure' ? 'insecure' : 'unread')
  // 在點擊當下就讀取，不等進行中的同步：瀏覽器只在使用者操作的當下允許讀取
  const reading = attempt(() => navigator.clipboard.readText())
  return request((key) => {
    pasteRequested(state, id, key)
    reading.then(
      (text) => perform(pasteRead(state, key, text)),
      () => perform(pasteRead(state, key, null))
    )
  })
}

function retrieve(id) {
  const blocked = unavailable('writeText')
  if (blocked) return Promise.resolve(blocked)
  return request((key) => perform(retrieveRequested(state, id, key)))
}

// 網址不是 HTTPS 時瀏覽器不提供剪貼簿；有些瀏覽器則只缺其中一個方法
function unavailable(method) {
  if (navigator.clipboard?.[method]) return ''
  return window.isSecureContext ? 'failed' : 'insecure'
}

function request(start) {
  const key = ++sequence
  return new Promise((resolve) => {
    requests.set(key, resolve)
    start(key)
  })
}

function finishRequest({ key, result }) {
  requests.get(key)?.(result)
  requests.delete(key)
}

// ---- 照規則的結果做事 ----

const ACTIONS = {
  read: readLocal,
  write: writeLocal,
  notice: ({ id }) => { shown.value = [...shown.value.filter((item) => item.id !== id), { id, revision: ++sequence }] },
  pasteDone: finishRequest,
  retrieveDone: finishRequest,
}

function perform(actions) {
  let sent = true
  for (const action of actions) {
    if (action.do === 'send') sent = sendToRemote(action)
    // 送出階段出錯時不說已送出，也不說成瀏覽器沒有允許：連線狀態會自己顯示
    else if (action.do === 'pasteDone' && action.result === 'sent' && !sent) finishRequest({ ...action, result: 'closed' })
    else ACTIONS[action.do](action)
  }
  publishNotices()
}

function sendToRemote({ id, text }) {
  try {
    connections.get(id).send(text)
    return true
  } catch (error) {
    console.error('[clipboard] 送往遠端失敗:', error?.name)
    return false
  }
}

function publishNotices() {
  const order = [...connections.keys()]
  const kept = shown.value
    .filter(({ id }) => (state.connections[id]?.notice ?? null) !== null)
    .sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id))
  if (kept.length !== shown.value.length || kept.some((item, i) => item !== shown.value[i])) shown.value = kept
}

// 同步丟出的例外也當成被拒絕
const attempt = (run) => new Promise((resolve) => { resolve(run()) })

function track(promise) {
  const mine = promise.finally(() => { if (work === mine) work = null })
  work = mine
}

function readLocal() {
  const read = ++currentRead
  let timer
  const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve(null), AUTO_READ_TIMEOUT_MS) })
  track(Promise.race([attempt(() => navigator.clipboard.readText()).catch(() => null), timeout]).then((text) => {
    clearTimeout(timer)
    if (read === currentRead) perform(localRead(state, text))
  }))
}

function writeLocal({ text }) {
  track(attempt(() => navigator.clipboard.writeText(text)).then(() => true, () => false)
    .then((ok) => perform(localWritten(state, ok))))
}

// ---- 使用者最近一次動作在哪裡 ----

function placeOf(target) {
  for (const [id, connection] of connections) {
    if (connection.display()?.contains(target)) return { part: 'display', id }
    if (connection.toolbar()?.contains(target)) return { part: 'toolbar', id }
  }
  return { part: target?.closest?.(NEUTRAL) ? 'neutral' : 'page' }
}

function onPress(event) {
  userActed(state, placeOf(event.target), 'press')
}

// 鍵盤焦點常在頁面本體而按鍵仍送往遠端，所以先問各條連線，不只看焦點在哪裡
function onKey(event) {
  if (event.repeat) return
  const owner = [...connections].find(([, connection]) => connection.ownsKey(event))
  if (owner) userActed(state, { part: 'display', id: owner[0] }, isCopyShortcut(event) ? 'copy' : 'key')
  else userActed(state, placeOf(event.target), 'key')
}

/** 複製或剪下：Ctrl 或 Cmd 加 C、X，以及 Ctrl+Insert。 */
function isCopyShortcut({ ctrlKey, metaKey, altKey, key, code }) {
  if (altKey || !(ctrlKey || metaKey)) return false
  if (key === 'Insert') return ctrlKey
  // 非拉丁字母的鍵盤配置與輸入法，key 不是字母，改看按鍵位置
  const letter = /^[a-z]$/i.test(key) ? key.toLowerCase() : { KeyC: 'c', KeyX: 'x' }[code]
  return letter === 'c' || letter === 'x'
}

const onFocus = () => { void syncOnReturn() }
const onBlur = () => perform(windowBlurred(state))

// 從載入就開始聽，不等連線建立：要知道目前有沒有焦點，以及回到視窗後按過第一下了沒
state.focused = document.hasFocus()
window.addEventListener('focus', onFocus)
window.addEventListener('blur', onBlur)
document.addEventListener('pointerdown', onPress, true)
document.addEventListener('keydown', onKey, true)
