// 圖形連線的鍵盤轉送：決定一次按鍵屬於遠端主機還是這個頁面。
//
// 遠端桌面的鍵盤是攔整份文件的按鍵，焦點在面板、對話框或工具列上時也攔得到。
// 屬於頁面的按鍵必須完全不進遠端的鍵盤處理：它會取消瀏覽器的預設動作，
// 空白鍵就按不下按鈕，Tab 也走不動；送出去則會打進遠端主機。
//
// 兩個不變式：
// 1. 送出過「按下」的按鍵一定送出「放開」，焦點途中移到面板也一樣，否則遠端會卡鍵。
// 2. 在頁面上按下的按鍵，放開與按住重複時都不送往遠端，即使焦點途中已經移走。

// 焦點在這些元素內時，按鍵留在頁面
const LOCAL_SCOPE = '.policy-notice, [data-local-keys], .el-overlay'
// 工具列：以鍵盤或輔助科技移到按鈕上的留在頁面；用滑鼠按過按鈕之後打字，照舊送往遠端
const TOOLBAR = '.client-toolbar'

/**
 * @param {Function} Keyboard 用戶端程式庫的鍵盤類別
 * @param {object} options
 * @param {() => boolean} options.isActive 這條連線的頁籤是不是目前顯示的
 * @param {(pressed: 0|1, keysym: number) => void} options.sendKey 送往遠端
 */
export function createRemoteKeyboard(Keyboard, { isActive, sendKey }) {
  // 以實體鍵記錄各自屬於哪一邊；remoteKeysyms 是遠端目前認為按著的鍵
  const localCodes = new Set()
  const remoteCodes = new Set()
  const remoteKeysyms = new Set()
  const undo = []
  let pointerIsDown = false
  let pointerFocused = null
  // 焦點最後所在的頁面區塊。有焦點的按鈕被移除時焦點會掉回 body，
  // 區塊還在就仍算在頁面上，否則下一個按鍵會打進遠端
  let localRoot = null

  function isLocal() {
    if (!isActive()) return true
    const el = document.activeElement
    if (!el || el === document.body) return localRoot?.isConnected === true
    if (el.closest(LOCAL_SCOPE)) return true
    return Boolean(el.closest(TOOLBAR)) && el !== pointerFocused
  }

  const codeOf = (event) => event.code || event.key || ''

  /** 這次按下會不會送往遠端。只查詢，不改變紀錄，與下面的處理誰先執行都一樣。 */
  const ownsKeydown = (event) => !isLocal() && !(event.repeat && localCodes.has(codeOf(event)))

  function reachesRemote(type, event) {
    const code = codeOf(event)
    if (type === 'keyup') {
      if (localCodes.delete(code)) return false
      if (remoteCodes.delete(code)) return true
      return !isLocal()
    }
    if (type === 'keydown') {
      if (event.repeat && localCodes.has(code)) return false
      if (isLocal()) {
        if (!(event.repeat && remoteCodes.has(code))) localCodes.add(code)
        return false
      }
      localCodes.delete(code)
      remoteCodes.add(code)
      return true
    }
    return !isLocal() && !localCodes.has(code)
  }

  function listen(target, type, handler, options) {
    target.addEventListener(type, handler, options)
    undo.push(() => target.removeEventListener(type, handler, options))
  }

  // 程式庫只對這個物件加減監聽；屬於頁面的事件在這裡就擋下，不進程式庫
  const wrappers = new Map()
  const source = {
    addEventListener(type, handler, capture) {
      const wrapped = (event) => { if (reachesRemote(type, event)) handler(event) }
      wrappers.set(handler, wrapped)
      listen(document, type, wrapped, capture)
    },
    removeEventListener(type, handler, capture) {
      const wrapped = wrappers.get(handler)
      if (wrapped) document.removeEventListener(type, wrapped, capture)
    },
  }

  const keyboard = new Keyboard(source)

  // 程式庫按住重複時會自己再呼叫一次，所以這裡仍要判斷
  keyboard.onkeydown = (keysym) => {
    if (isLocal()) return true
    remoteKeysyms.add(keysym)
    sendKey(1, keysym)
    return false
  }
  keyboard.onkeyup = (keysym) => {
    if (remoteKeysyms.delete(keysym)) sendKey(0, keysym)
  }

  /** 放開遠端所有還按著的鍵。 */
  function release() {
    keyboard.reset?.()
    for (const keysym of [...remoteKeysyms]) keyboard.onkeyup(keysym)
    remoteCodes.clear()
  }

  listen(document, 'pointerdown', (event) => {
    pointerIsDown = true
    const root = event.target.closest?.(LOCAL_SCOPE) || null
    if (!root) localRoot = null
  }, true)
  for (const type of ['pointerup', 'pointercancel']) {
    listen(document, type, () => { pointerIsDown = false }, true)
  }
  listen(document, 'focusin', (event) => {
    pointerFocused = pointerIsDown ? event.target : null
    localRoot = event.target.closest?.(LOCAL_SCOPE) || null
    if (isLocal()) release()
  }, true)
  // 視窗失焦後收不到放開的事件
  listen(window, 'blur', release)

  function dispose() {
    release()
    for (const remove of undo.splice(0)) remove()
    keyboard.onkeydown = null
    keyboard.onkeyup = null
  }

  return { release, dispose, ownsKeydown }
}
