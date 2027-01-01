// 把剪貼簿規則會遇到的事件排出所有順序，走到沒有新的狀態為止，每一步都檢查結果。
// 驗的是產品的規則本身，所以規則由呼叫端傳入。
//
// 使用者真正做過什麼由這裡自己記，不看規則的紀錄：沿用規則的紀錄，規則認錯時就查不出來。
//
// 較大的範圍不放進自動測試，要跑時在 frontend 目錄執行：
//   node src/composables/__tests__/clipboardExplorer.js <連線數> <新文字份數> [slow] [規則檔]
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'

const hash = (key) => createHash('md5').update(key).digest('latin1') // 只存雜湊，省記憶體
const clone = (value) => JSON.parse(JSON.stringify(value))

/**
 * 文字的名稱：L 是本機複製的，R 是遠端複製的，字尾 a 表示不是使用者用快速鍵複製的。
 * slow 為真時，寫入本機要另一個事件才完成，期間可以插入其他事件，也可能失敗。
 */
export function explore(rules, { connections = 2, texts = 1, slow = false, stopAtFirst = false } = {}) {
  const ids = ['0', '1'].slice(0, connections)
  const failures = {}
  const limits = { early: { count: 0 }, unattended: { count: 0 }, same: { count: 0 } }
  const seen = new Set()
  // 第幾個狀態是從哪一個、經過什麼事件來的
  const cameFrom = []
  const cameBy = []
  let current = 0
  let currentEvent = null

  function path() {
    const steps = [currentEvent]
    for (let i = current; i > 0; i = cameFrom[i]) steps.unshift(cameBy[i])
    return steps.filter(Boolean).join(' → ')
  }
  const fail = (reason) => { (failures[reason] ??= { count: 0, path: path() }).count++ }
  const note = (kind) => { limits[kind].count++; limits[kind].path ??= path() }

  // ---- 檢查 ----

  function checkPlaced(w, id, text, operated) {
    if (w.local !== 'Local' && w.local !== text) {
      if (!operated) fail(w.local[0] === 'L' ? '換掉本機新內容' : '換掉剛從別處取得的內容')
      else if (w.local[0] === 'L' && w.at[w.local] > w.at[text]) note('early')
      else if (w.local[0] === 'L' && text.endsWith('a') && w.again !== text) note('unattended')
    }
    w.handled[text] = 1
    given(w, id, text)
  }
  function checkRetrieved(w, id, text) {
    if (w.announced !== null && w.announced !== text) fail('取回的不是提示說的那份')
    w.handled[text] = 1
    given(w, id, text)
  }
  // offered：這份內容對該連線 1＝已給過、2＝給過之後遠端又有新內容（再給就是蓋掉它）、3＝剛放進本機還沒給
  function given(w, id, text) {
    for (const other of ids) w.offered[other][text] = other === id ? 1 : 3
    w.placed[id] = true
  }
  function checkSent(w, id, text, byButton) {
    if (text !== w.local) fail(byButton ? '按鈕送出的不是目前的本機內容' : '自動送出的不是目前的本機內容')
    if (!byButton && w.offered[id][text] === 2) fail('舊內容再次送往遠端，蓋掉遠端後來複製的')
    w.offered[id][text] = 1
    w.placed[id] = false
  }
  function checkNotice(w, id) {
    const text = w.state.connections[id].notice
    if (!w.state.focused) fail('沒有焦點時提示')
    if (text[0] === 'L') fail('把自己送出的內容當成遠端新內容')
    w.handled[text] = 1
  }

  // ---- 照規則回傳的清單做事 ----

  function perform(w, actions) {
    actions.forEach((action, i) => {
      if (action.do === 'read') w.reading = w.local
      else if (action.do === 'notice') checkNotice(w, action.id)
      else if (action.do === 'send') checkSent(w, action.id, action.text, actions[i + 1]?.do === 'pasteDone')
      else if (action.do === 'pasteDone') w.pasting = null
      else if (action.do === 'write') {
        const { kind, id } = w.state.job
        w.writing = { kind, id, text: action.text, operated: w.operated[id] === true }
      }
    })
    if (w.writing && !slow) finishWrite(w, w.state.focused)
  }
  function finishWrite(w, ok) {
    const { kind, id, text, operated } = w.writing
    w.writing = null
    if (ok) {
      if (w.state.connections[id]) (kind === 'place' ? checkPlaced : checkRetrieved)(w, id, text, operated)
      w.local = text
    }
    perform(w, rules.localWritten(w.state, ok))
  }

  // ---- 事件；回傳 false 代表這時不會發生，也沒有改動 ----

  const remoteCopy = (w, id, auto) => {
    if (w.count >= texts) return false
    const text = `R${++w.count}${auto ? 'a' : ''}`
    w.at[text] = w.time
    w.flying[id].push(text)
    return true
  }
  const localCopy = (w) => {
    w.local = `L${++w.count}`
    w.at[w.local] = w.time
    w.operated = {}
  }
  const act = (w, id, kind) => {
    if (!w.state.focused) return false
    const real = kind === 'copy' || (kind === 'press' && w.pressed)
    if (kind === 'press') w.pressed = true
    rules.userActed(w.state, { part: 'display', id }, kind)
    w.operated = real || w.operated[id] ? { [id]: true } : {}
    return true
  }
  const toolbar = (w, id) => {
    w.pressed = true
    rules.userActed(w.state, { part: 'toolbar', id }, 'press')
    w.operated = w.operated[id] ? { [id]: true } : {}
  }
  const arrive = (w, id) => {
    const text = w.flying[id].shift()
    if (!text) return false
    for (const key in w.offered[id]) if (w.offered[id][key] === 1) w.offered[id][key] = 2
    w.newest[id] = text
    receive(w, id, text, false)
    return true
  }
  const receive = (w, id, text, echo) => {
    const actions = rules.remoteTextArrived(w.state, id, text)
    if (!actions.length && w.state.connections[id].waiting !== text) {
      if (!echo && text !== w.local) {
        if (w.placed[id]) fail('再次複製的同一份被忽略')
        else note('same')
      }
      w.handled[text] = 1
    }
    perform(w, actions)
  }
  const focus = (w) => {
    w.pressed = false
    perform(w, rules.windowFocused(w.state))
  }

  const events = {
    離開: (w) => {
      if (!w.state.focused) return false
      const actions = rules.windowBlurred(w.state)
      if (w.state.job?.kind !== 'read') w.reading = null
      perform(w, actions)
      return true
    },
    回來: (w) => !w.state.focused && (focus(w), true),
    本機複製: (w) => !w.state.focused && w.count < texts && (localCopy(w), true),
    在文字終端機複製: (w) => {
      if (!w.state.focused || w.state.job || w.pasting || w.count >= texts) return false
      rules.userActed(w.state, { part: 'page' }, 'key')
      localCopy(w)
      return true
    },
    點頁籤列或說明卡: (w) => {
      if (!w.state.focused || w.pressed) return false
      w.pressed = true
      rules.userActed(w.state, { part: 'neutral' }, 'press')
      return true
    },
    在連線1按鍵複製: (w) => w.count < texts && act(w, '0', 'copy') && remoteCopy(w, '0'),
    在連線1按鍵再次複製同一份: (w) => {
      const text = w.state.connections['0'].available
      if (!text || w.again || !act(w, '0', 'copy')) return false
      w.again = text
      w.at[text] = w.time
      w.flying['0'].push(text)
      return true
    },
    連線1回送: (w) => {
      const { synced, syncedBySend } = w.state.connections['0']
      if (!synced || synced[0] !== 'L' || !syncedBySend || w.echoed === synced) return false
      w.echoed = synced
      receive(w, '0', synced, true)
      return true
    },
    讀取完成: (w) => {
      if (w.reading === null) return false
      const text = w.reading
      w.reading = null
      perform(w, rules.localRead(w.state, text))
      return true
    },
    讀取被拒: (w) => {
      if (w.reading === null || !w.state.focused) return false
      w.reading = null
      perform(w, rules.localRead(w.state, null))
      return true
    },
    按貼上: (w) => {
      if (!w.state.focused || w.pasting) return false
      toolbar(w, '0')
      w.pasting = { text: w.local, done: false }
      rules.pasteRequested(w.state, '0', 1)
      return true
    },
    貼上讀取完成: (w) => {
      if (!w.pasting || w.pasting.done) return false
      w.pasting.done = true
      perform(w, rules.pasteRead(w.state, 1, w.pasting.text))
      return true
    },
    按取回: (w) => {
      if (!w.state.focused || w.state.retrieves.length || w.writing || w.state.connections['0'].available === null) return false
      toolbar(w, '0')
      w.announced = w.state.connections['0'].notice
      perform(w, rules.retrieveRequested(w.state, '0', 1))
      return true
    },
    連線1重新連線: (w) => {
      if (!w.state.focused || w.writing) return false
      w.flying['0'] = []
      w.newest['0'] = null
      delete w.operated['0']
      w.offered['0'] = {}
      w.echoed = null
      w.placed['0'] = false
      perform(w, rules.connectionClosed(w.state, '0'))
      perform(w, rules.connectionOpened(w.state, '0', { canSend: true, canReceive: true }))
      return true
    },
    ...Object.fromEntries(ids.flatMap((id) => {
      const label = `連線${Number(id) + 1}`
      return [
        [`點${label}的畫面`, (w) => act(w, id, 'press')],
        [`在${label}按其他鍵`, (w) => act(w, id, 'key')],
        [`${label}的遠端自行複製`, (w) => remoteCopy(w, id, true)],
        [`${label}的內容到達`, (w) => arrive(w, id)],
      ]
    })),
    ...(slow ? {
      // 沒有焦點時瀏覽器不准寫入，只會失敗
      寫入完成: (w) => w.writing !== null && w.state.focused && (finishWrite(w, true), true),
      寫入失敗: (w) => w.writing !== null && (finishWrite(w, false), true),
    } : {}),
  }

  // ---- 狀態 ----

  function start() {
    const state = rules.createClipboardState()
    const each = (make) => Object.fromEntries(ids.map((id) => [id, make()]))
    const w = {
      state, time: 1, count: 0, local: 'Local', at: { Local: 0 }, pressed: false, reading: null, writing: null, pasting: null,
      flying: each(() => []), newest: each(() => null), offered: each(() => ({})), placed: each(() => false),
      operated: {}, handled: {}, again: null, echoed: null, announced: null,
    }
    for (const id of ids) perform(w, rules.connectionOpened(state, id, { canSend: true, canReceive: true }))
    focus(w)
    while (w.reading !== null) events.讀取完成(w)
    return w
  }

  // 只差名稱或絕對時間的狀態算同一個，以後用不到的紀錄清掉，狀態數才會有限
  function canonical(w) {
    const own = Object.values(w.state.connections)
    const used = new Set([
      w.local, w.state.local, w.reading, w.writing?.text, w.pasting?.text, w.again, w.state.job?.text, w.state.connections['0'].synced,
      ...w.state.pastes.map((paste) => paste.text), ...w.state.retrieves.map((item) => item.text), ...own.flatMap((item) => [item.waiting, item.available, item.notice]), ...ids.flatMap((id) => w.flying[id]),
    ])
    for (const item of own) if (!used.has(item.synced)) item.synced = null
    const order = Object.keys(w.at).filter((key) => used.has(key)).sort((a, b) => w.at[a] - w.at[b])
    w.at = Object.fromEntries(order.map((key, i) => [key, i]))
    w.time = order.length
    for (const id of ids) {
      w.offered[id] = Object.fromEntries(Object.keys(w.offered[id]).filter((key) => used.has(key)).sort().map((key) => [key, w.offered[id][key]]))
      if (w.newest[id] && w.handled[w.newest[id]]) w.newest[id] = null
    }
    w.handled = {}
    if (!w.state.retrieves.length && w.writing?.kind !== 'retrieve') w.announced = null
    w.operated = Object.fromEntries(Object.keys(w.operated).filter((id) => w.operated[id]).sort().map((id) => [id, true]))
    if (!w.state.focused) w.pressed = w.state.returnPressUsed = false // 回來時一定重新計算
    const names = Object.fromEntries(order.filter((key) => key !== 'Local').map((key, i) => [key, `${key[0]}${i + 1}${key.endsWith('a') ? 'a' : ''}`]))
    // 連線的先後會影響處理順序，重新連線後固定回原來的順序，避免同一種狀態算成兩個
    w.state.connections = Object.fromEntries(ids.map((id) => [id, w.state.connections[id]]))
    return JSON.stringify(w).replace(/"([LR]\d+a?)"/g, (match, key) => (names[key] ? `"${names[key]}"` : match))
  }

  // 在任何時刻把連線全部結束，不論有沒有焦點、有沒有寫到一半：狀態裡不可留下任何內容
  function checkAllClosed(w) {
    currentEvent = '（連線全部結束）'
    const state = clone(w.state)
    for (const id of ids) rules.connectionClosed(state, id)
    if (w.writing) rules.localWritten(state, state.focused)
    if (/"[LR]\d/.test(JSON.stringify(state))) fail('連線全部結束後仍留著內容')
  }

  // 在任何時刻停下來：回到視窗、讀取完成後，不可漏掉任何一筆
  function checkSettled(w) {
    currentEvent = '（回來並完成讀取）'
    w.time++
    if (w.writing) finishWrite(w, w.state.focused)
    // 按鈕的寫入可能排在這次讀取之後，再回來一次才會送往其他連線
    for (let i = 0; i < 2; i++) {
      focus(w)
      while (w.reading !== null || w.writing) {
        if (w.writing) finishWrite(w, true)
        else events.讀取完成(w)
      }
    }
    for (const id of ids) {
      if (w.newest[id] && !w.handled[w.newest[id]]) fail('漏掉提示')
      if (w.state.connections[id].synced !== w.local || !w.offered[id][w.local]) fail('連線沒有收到目前的本機內容')
    }
  }

  let level = []
  const visit = (key, event, list) => {
    const id = hash(key)
    if (seen.has(id)) return
    seen.add(id)
    list.push({ key, index: cameFrom.length })
    cameFrom.push(current)
    cameBy.push(event)
  }
  visit(canonical(start()), null, level)
  let depth = 0
  let stopped = Object.keys(failures).length > 0
  while (level.length && !stopped) {
    const next = []
    for (const { key, index } of level) {
      current = index
      checkAllClosed(JSON.parse(key))
      checkSettled(JSON.parse(key))
      if (stopAtFirst && Object.keys(failures).length) { stopped = true; break }
      let w = JSON.parse(key)
      w.time++
      for (const name in events) {
        currentEvent = name
        if (events[name](w) === false) continue
        visit(canonical(w), name, next)
        w = JSON.parse(key)
        w.time++
      }
    }
    level = next
    if (level.length) depth++
  }
  return { states: seen.size, depth, complete: !stopped, failures: clone(failures), limits: clone(limits) }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [connections, texts, ...rest] = process.argv.slice(2)
  const slow = rest.includes('slow')
  const file = rest.find((arg) => arg !== 'slow')
  const rules = await import(file ? pathToFileURL(file).href : '../../utils/clipboardRules.js')
  const began = Date.now()
  const result = explore(rules, { connections: Number(connections || 2), texts: Number(texts || 1), slow, stopAtFirst: Boolean(file) })
  const scope = `${connections} 條連線、${texts} 份新文字${slow ? '、寫入分開完成' : ''}`
  const lines = [
    `${scope}：${result.states} 個狀態，${result.complete ? `全部走完（最長 ${result.depth} 步）` : '找到不合就停'}，${Math.round((Date.now() - began) / 1000)} 秒`,
    ...(Object.keys(result.failures).length
      ? Object.entries(result.failures).map(([reason, item]) => `  不合：${reason}，${item.count} 次。最短：${item.path}`)
      : ['  不合：0']),
    ...(file ? [] : Object.entries(result.limits).map(([kind, item]) => `  已知限制 ${kind}：${item.count} 次${item.path ? `。最短：${item.path}` : ''}`)),
  ]
  process.stdout.write(`${lines.join('\n')}\n`)
  process.exitCode = Object.keys(result.failures).length ? 1 : 0
}
