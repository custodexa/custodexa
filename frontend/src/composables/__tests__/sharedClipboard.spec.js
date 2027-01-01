// 圖形連線與本機剪貼簿的同步。前半以替身瀏覽器逐列走過各種順序，
// 後半把產品的規則拿來排出所有事件順序（做法見 clipboardExplorer.js）。
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { dismissRemoteText, openClipboard, remoteTextNotices } from '../sharedClipboard'
import * as rules from '@/utils/clipboardRules'
import { explore } from './clipboardExplorer'

// 替身瀏覽器：沒有焦點時讀寫都會被拒絕，與實際瀏覽器相同
let local
let focused
let reads // 設成陣列後，讀取不會自己完成，由測試逐一放行
let readText
let writeText
let opened

const $ = (selector) => document.querySelector(selector)
const settle = () => vi.advanceTimersByTimeAsync(0)
const refuse = () => Promise.reject(new DOMException('', 'NotAllowedError'))

function connect(n = 1, options = {}) {
  const connection = { sent: [] }
  Object.assign(connection, openClipboard({
    canSend: true, canReceive: true, name: `rdp-${n}`,
    display: () => $(`#display${n}`),
    toolbar: () => $(`#toolbar${n}`),
    ownsKey: (event) => $(`#display${n}`).contains(event.target),
    send: (text) => connection.sent.push(text),
    ...options,
  }))
  opened.push(connection)
  return connection
}
async function away(copied) {
  focused = false
  window.dispatchEvent(new Event('blur'))
  if (copied !== undefined) local = copied
  await settle()
}
async function back() {
  focused = true
  window.dispatchEvent(new Event('focus'))
  await settle()
}
const press = (selector) => $(selector).dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
const key = (selector, init) => $(selector).dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, ...init }))
const copyKey = (n = 1, init = {}) => key(`#display${n}`, { key: 'c', code: 'KeyC', ctrlKey: true, ...init })
const arrive = async (connection, text) => {
  connection.receive(text)
  await settle()
}
const noticed = () => remoteTextNotices.value.map((notice) => notice.name)

beforeEach(async () => {
  vi.useFakeTimers()
  document.body.innerHTML = `
    <nav data-clipboard-neutral><button id="tab">頁籤</button></nav><button id="sidebar">側欄</button><textarea id="terminal"></textarea>
    <div id="toolbar1"><button id="tool1">工具</button></div><div id="display1" tabindex="0"></div>
    <div id="toolbar2"><button id="tool2">工具</button></div><div id="display2" tabindex="0"></div>
    <div data-clipboard-neutral><button id="card">關閉</button></div>`
  local = 'Local'
  reads = null
  opened = []
  readText = vi.fn(() => {
    if (!focused) return refuse()
    if (!reads) return Promise.resolve(local)
    return new Promise((done, fail) => { reads.push({ done: () => done(local), fail }) })
  })
  writeText = vi.fn((text) => {
    if (!focused) return refuse()
    local = text
    return Promise.resolve()
  })
  Object.defineProperty(navigator, 'clipboard', { value: { readText, writeText }, configurable: true })
  await away()
  await back()
  press('#sidebar')
})

afterEach(() => {
  for (const connection of opened) connection.close()
  vi.useRealTimers()
})

describe('各種順序的結果', () => {
  it('在視窗內操作遠端，複製 R，R 到：放進本機', async () => {
    const c = connect()
    await settle()
    copyKey()
    await arrive(c, 'R')
    expect([local, noticed()]).toEqual(['R', []])
  })

  it('操作遠端，複製 R，離開，R 到，回來，本機沒變：放進本機', async () => {
    const c = connect()
    await settle()
    copyKey()
    await away()
    await arrive(c, 'R')
    expect([local, noticed()]).toEqual(['Local', []])
    await back()
    expect([local, noticed()]).toEqual(['R', []])
    expect(c.sent).toEqual(['Local'])
  })

  it('離開，R 到，複製 B，回來：保留 B，提示', async () => {
    const c = connect()
    await settle()
    copyKey()
    await away()
    await arrive(c, 'R')
    local = 'B'
    await back()
    expect([local, noticed(), c.sent]).toEqual(['B', ['rdp-1'], ['Local', 'B']])
  })

  it('離開，複製 B，回來，R 才到：保留 B，提示', async () => {
    const c = connect()
    await settle()
    copyKey()
    await away('B')
    await back()
    await arrive(c, 'R')
    expect([local, noticed()]).toEqual(['B', ['rdp-1']])
  })

  it('離開，複製 B，回來看一眼，按 Alt+Tab 再離開，R 到，再回來：保留 B，提示', async () => {
    const c = connect()
    await settle()
    copyKey()
    await away('B')
    await back()
    key('#display1', { key: 'Alt', code: 'AltLeft', altKey: true })
    await away()
    await arrive(c, 'R')
    await back()
    expect([local, noticed()]).toEqual(['B', ['rdp-1']])
  })

  it('離開，複製 B，回來，點一下，按 Ctrl+V 貼上，R 才到：保留 B，提示', async () => {
    const c = connect()
    await settle()
    copyKey()
    await away('B')
    await back()
    press('#display1')
    key('#display1', { key: 'v', code: 'KeyV', ctrlKey: true })
    await arrive(c, 'R')
    expect([local, noticed()]).toEqual(['B', ['rdp-1']])
  })

  it.each([['按鍵', () => key('#terminal', { key: 'c', code: 'KeyC', ctrlKey: true })], ['滑鼠', () => press('#terminal')]])(
    '操作遠端後，切到文字終端機以%s複製 B，R 才到：保留 B，提示', async (_name, copy) => {
      const c = connect()
      await settle()
      copyKey()
      copy()
      local = 'B'
      await arrive(c, 'R')
      expect([local, noticed()]).toEqual(['B', ['rdp-1']])
    })

  it('複製 R 並放進本機，離開複製 B，回來再複製同一份 R：R 放進本機', async () => {
    const c = connect(1, { canSend: false })
    copyKey()
    await arrive(c, 'R')
    await away('B')
    await back()
    copyKey()
    await arrive(c, 'R')
    expect([local, noticed()]).toEqual(['R', []])
    expect(readText).not.toHaveBeenCalled()
  })

  it.each([['本機沒變', undefined, 'R', []], ['本機有新內容', 'B', 'B', ['rdp-1']]])(
    '回來後讀取還沒完成，R 到：先等讀取完成，%s時照規則決定', async (_name, copied, expected, notices) => {
      const c = connect()
      await settle()
      copyKey()
      await away(copied)
      reads = []
      await back()
      await arrive(c, 'R')
      expect([writeText.mock.calls.length, noticed(), c.sent]).toEqual([0, [], ['Local']])
      reads[0].done()
      await settle()
      expect([local, noticed()]).toEqual([expected, notices])
      expect(c.sent).toEqual(copied ? ['Local', 'B'] : ['Local'])
    })

  it('回來後讀取還沒完成又離開：這次讀取作廢，不提示，下次回來重讀', async () => {
    const c = connect()
    await settle()
    copyKey()
    await away()
    await arrive(c, 'R')
    reads = []
    await back()
    const stale = reads[0]
    await away('B')
    stale.fail(new DOMException('', 'NotAllowedError'))
    await settle()
    expect([noticed(), c.sent]).toEqual([[], ['Local']])
    reads = null
    await back()
    expect([local, noticed(), c.sent]).toEqual(['B', ['rdp-1'], ['Local', 'B']])
  })

  it('保留 B 並提示後，再離開又回來：B 不動，不重複提示', async () => {
    const c = connect()
    await settle()
    await away('B')
    await arrive(c, 'R')
    await back()
    const [first] = remoteTextNotices.value
    await away()
    await back()
    expect(local).toBe('B')
    expect(remoteTextNotices.value).toEqual([first])
    dismissRemoteText(first.id)
    await away()
    await back()
    expect([local, noticed(), c.sent]).toEqual(['B', [], ['Local', 'B']])
  })

  it('保留 B 後到那條連線按「取遠端剪貼簿」：R 放進本機，提示收掉', async () => {
    const c = connect()
    await settle()
    await away('B')
    await arrive(c, 'R')
    await back()
    press('#tool1')
    expect(await c.retrieve()).toBe('placed')
    expect([local, noticed()]).toEqual(['R', []])
  })

  it('兩條連線都有新文字：各自判斷，各一則提示', async () => {
    const [a, b] = [connect(1), connect(2)]
    await settle()
    await away('B')
    await arrive(b, 'R2')
    await arrive(a, 'R1')
    await back()
    expect([local, noticed()]).toEqual(['B', ['rdp-1', 'rdp-2']])
    press('#tool2')
    await b.retrieve()
    expect([local, noticed()]).toEqual(['R2', ['rdp-1']])
  })

  it('R 來自隱藏的頁籤，或別人也在用的遠端桌面：保留本機，提示', async () => {
    const [a, b] = [connect(1), connect(2)]
    await settle()
    copyKey(2)
    await arrive(a, 'R')
    expect([local, noticed()]).toEqual(['Local', ['rdp-1']])
    await arrive(b, 'R2')
    expect([local, noticed()]).toEqual(['R2', ['rdp-1']])
  })

  it('遠端把剛送出的內容送回來：忽略', async () => {
    const c = connect()
    await settle()
    copyKey()
    await arrive(c, 'Local')
    expect([writeText.mock.calls.length, noticed()]).toEqual([0, []])
  })

  it.each([['連線不允許送出', { canSend: false }], ['瀏覽器不讓讀', {}]])(
    '%s：在視窗內操作遠端後複製，照常放進本機；離開過就改成提示', async (_name, options) => {
      readText.mockImplementation(refuse)
      const c = connect(1, options)
      await settle()
      copyKey()
      await arrive(c, 'R1')
      expect([local, noticed()]).toEqual(['R1', []])
      copyKey()
      await away()
      await arrive(c, 'R2')
      await back()
      expect([local, noticed(), c.sent]).toEqual(['R1', ['rdp-1'], []])
      expect(readText.mock.calls.length > 0).toBe(options.canSend !== false)
    })

  it('放進本機時失敗：仍在視窗就提示；已離開就等下次回來', async () => {
    const c = connect()
    await settle()
    copyKey()
    writeText.mockImplementationOnce(refuse)
    await arrive(c, 'R1')
    expect([local, noticed()]).toEqual(['Local', ['rdp-1']])

    let fail
    writeText.mockImplementationOnce(() => new Promise((_done, reject) => { fail = reject }))
    copyKey()
    await arrive(c, 'R2')
    await away()
    fail(new DOMException('', 'NotAllowedError'))
    await settle()
    expect(local).toBe('Local')
    await back()
    expect([local, noticed()]).toEqual(['R2', []])
  })

  it('按「貼上到遠端」後讀取還沒完成就離開：不送出，回報沒有讀到', async () => {
    const c = connect()
    await settle()
    reads = []
    press('#tool1')
    const result = c.paste()
    await away('B')
    reads[0].done()
    expect(await result).toBe('unread')
    expect(c.sent).toEqual(['Local'])
  })

  it('重新連線其中一條：那條從頭開始，另一條不受影響', async () => {
    const [a, b] = [connect(1), connect(2)]
    await settle()
    await away('B')
    await arrive(a, 'R1')
    await arrive(b, 'R2')
    await back()
    a.close()
    const again = connect(1)
    await settle()
    expect([noticed(), again.sent, b.sent]).toEqual([['rdp-2'], ['B'], ['Local', 'B']])
    expect(await again.retrieve()).toBe('empty')
    press('#tool2')
    expect(await b.retrieve()).toBe('placed')
    expect(local).toBe('R2')
  })
})

describe('哪些動作算操作那條連線', () => {
  it('回來只點一下，R 才到：保留本機；點第二下之後才放進本機', async () => {
    const c = connect()
    await settle()
    await away('B')
    await back()
    press('#display1')
    await arrive(c, 'R1')
    expect([local, noticed()]).toEqual(['B', ['rdp-1']])
    press('#display1')
    await arrive(c, 'R2')
    expect([local, noticed()]).toEqual(['R2', []])
  })

  it('回來後的第一下按在工具列或頁籤列，也算用掉', async () => {
    const c = connect()
    await settle()
    for (const [i, selector] of ['#tool1', '#tab'].entries()) {
      await away(`B${i}`)
      await back()
      press(selector)
      press('#display1')
      await arrive(c, `R${i}`)
      expect(local).toBe(`R${i}`)
    }
  })

  it.each(['#tool1', '#card', '#tab'])('按 %s 不改變最近一次動作', async (selector) => {
    const c = connect()
    await settle()
    copyKey()
    press(selector)
    key(selector, { key: 'Enter', code: 'Enter' })
    await arrive(c, 'R')
    expect([local, noticed()]).toEqual(['R', []])
  })

  it.each([
    ['在側欄按滑鼠', () => press('#sidebar')],
    ['在側欄按鍵', () => key('#sidebar', { key: 'Tab', code: 'Tab' })],
    ['在另一條連線按滑鼠', () => press('#display2')],
    ['在另一條連線打字', () => key('#display2', { key: 'a', code: 'KeyA' })],
    ['按另一條連線的工具列', () => press('#tool2')],
  ])('%s：不再算操作原來那條', async (_name, act) => {
    const c = connect(1)
    connect(2)
    await settle()
    copyKey()
    act()
    await arrive(c, 'R')
    expect([local, noticed()]).toEqual(['Local', ['rdp-1']])
  })

  it('滾輪與滑鼠移過不算', async () => {
    const c = connect()
    await settle()
    for (const type of ['wheel', 'pointermove', 'mousemove', 'pointerup']) $('#display1').dispatchEvent(new Event(type, { bubbles: true }))
    await arrive(c, 'R1')
    expect(local).toBe('Local')
    copyKey()
    $('#display2').dispatchEvent(new Event('wheel', { bubbles: true }))
    await arrive(c, 'R2')
    expect(local).toBe('R2')
  })

  it.each([
    ['Cmd+C', { ctrlKey: false, metaKey: true }, true],
    ['Ctrl+X', { key: 'x', code: 'KeyX' }, true],
    ['Ctrl+Insert', { key: 'Insert', code: 'Insert' }, true],
    ['大寫鎖定時的 Ctrl+C', { key: 'C' }, true],
    ['注音鍵盤的 Ctrl+C', { key: 'ㄏ' }, true],
    ['沒有 Ctrl 的 C', { ctrlKey: false }, false],
    ['Ctrl+Alt+C', { altKey: true }, false],
    ['Ctrl+V', { key: 'v', code: 'KeyV' }, false],
    ['單獨的 Ctrl', { key: 'Control', code: 'ControlLeft' }, false],
  ])('%s', async (_name, init, counts) => {
    const c = connect()
    await settle()
    copyKey(1, init)
    await arrive(c, 'R')
    expect(local).toBe(counts ? 'R' : 'Local')
  })
})

describe('其他規則', () => {
  it('讀取中離開，複製後又回來：補讀，用的是剛複製的內容', async () => {
    const c = connect()
    await settle()
    await away('B1')
    reads = []
    await back()
    await away('B2')
    await back()
    expect(reads).toHaveLength(2)
    reads[1].done()
    await settle()
    local = '不該用到'
    reads[0].done()
    await settle()
    expect(c.sent).toEqual(['Local', 'B2'])
  })

  it('自動讀取超過 1 秒就當成讀不到，晚到的結果不用', async () => {
    const c = connect()
    await settle()
    copyKey()
    await away('B')
    await arrive(c, 'R')
    reads = []
    await back()
    await vi.advanceTimersByTimeAsync(999)
    expect(noticed()).toEqual([])
    await vi.advanceTimersByTimeAsync(1)
    expect([local, noticed()]).toEqual(['B', ['rdp-1']])
    reads[0].done()
    await settle()
    expect(c.sent).toEqual(['Local'])
  })

  it('每條允許送出的連線都收到本機新內容，不允許的不送', async () => {
    const [a, b] = [connect(1), connect(2)]
    const blocked = connect(2, { canSend: false })
    await settle()
    await away('B')
    await back()
    expect([a.sent, b.sent, blocked.sent]).toEqual([['Local', 'B'], ['Local', 'B'], []])
  })

  it('保留並提示後遠端送回剛收到的內容：取回的仍是提示說的那份', async () => {
    const c = connect()
    await settle()
    await away('B')
    await arrive(c, 'R')
    await back()
    await arrive(c, 'B')
    expect(noticed()).toEqual(['rdp-1'])
    await c.retrieve()
    expect(local).toBe('R')
  })

  it('換行字元不同仍視為回送，也不算本機有變', async () => {
    local = 'a\r\nb'
    const c = connect()
    await settle()
    await arrive(c, 'a\nb')
    expect([writeText.mock.calls.length, noticed()]).toEqual([0, []])
    copyKey()
    await arrive(c, 'x\ny')
    copyKey()
    await away('x\r\ny')
    await arrive(c, 'R')
    await back()
    expect([local, noticed()]).toEqual(['R', []])
  })

  it('空字串不清空本機，只有空白的內容仍算文字', async () => {
    const c = connect()
    await settle()
    copyKey()
    await arrive(c, '')
    expect([local, writeText.mock.calls.length]).toEqual(['Local', 0])
    await arrive(c, ' \n')
    expect(local).toBe(' \n')
  })

  it('不允許取回的連線：本機不變，也不提示', async () => {
    const c = connect(1, { canReceive: false })
    await settle()
    copyKey()
    await arrive(c, 'R')
    expect([local, noticed()]).toEqual(['Local', []])
  })

  it('貼上在點擊當下就讀取，不等進行中的同步；讀取期間平台寫過本機就送寫入的那份', async () => {
    const c = connect()
    await settle()
    reads = []
    await away('B')
    await arrive(c, 'R')
    await back()
    expect(readText).toHaveBeenCalledTimes(2)
    const result = c.paste()
    expect(readText).toHaveBeenCalledTimes(3)
    reads[0].done()
    await settle()
    await c.retrieve()
    expect(local).toBe('R')
    reads[1].done()
    expect(await result).toBe('sent')
    expect(c.sent).toEqual(['Local', 'B', 'R'])
  })

  it.each([['沒有文字', '', 'noText', ['Local']], ['只有空白', ' \n', 'sent', ['Local', ' \n']]])(
    '貼上時本機%s', async (_name, text, expected, sent) => {
      const c = connect()
      await settle()
      local = text
      expect(await c.paste()).toBe(expected)
      expect(c.sent).toEqual(sent)
    })

  it('送出時出錯：不說已送出，也不說成讀不到', async () => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => {})
    const c = connect(1, { send: () => { throw new Error('機密內容') } })
    await settle()
    expect(await c.paste()).toBe('closed')
    expect(log.mock.calls.flat().join(' ')).not.toContain('機密內容')
    log.mockRestore()
  })

  it('瀏覽器沒有剪貼簿功能：兩顆按鈕都說明原因，不提示拿不到的內容', async () => {
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
    vi.stubGlobal('isSecureContext', false)
    const c = connect()
    await settle()
    await arrive(c, 'R')
    expect(noticed()).toEqual([])
    expect([await c.paste(), await c.retrieve()]).toEqual(['insecure', 'insecure'])
    vi.stubGlobal('isSecureContext', true)
    expect([await c.paste(), await c.retrieve()]).toEqual(['unread', 'failed'])
    vi.unstubAllGlobals()
  })

  it('不使用瀏覽器儲存，也不把內容寫到 console', () => {
    for (const file of ['src/composables/sharedClipboard.js', 'src/utils/clipboardRules.js', 'src/utils/clipboardMessage.js', 'src/components/RemoteTextNotices.vue']) {
      const source = readFileSync(resolve(process.cwd(), file), 'utf8')
      expect(source, file).not.toMatch(/localStorage|sessionStorage|indexedDB|BroadcastChannel|postMessage/)
      for (const line of source.split('\n').filter((text) => text.includes('console.'))) expect(line).toContain('error?.name')
    }
  })
})

describe('最後一條圖形連線結束後清掉本機內容', () => {
  const open = (state, id) => rules.connectionOpened(state, id, { canSend: true, canReceive: true })

  it('還有其他連線時留著，最後一條結束就清掉；狀態裡找不到任何內容', () => {
    const state = rules.createClipboardState()
    rules.windowFocused(state)
    open(state, 'a')
    rules.localRead(state, '本機內容')
    open(state, 'b')
    rules.localRead(state, '本機內容')
    rules.remoteTextArrived(state, 'b', '遠端內容')
    rules.connectionClosed(state, 'a')
    expect(state.local).toBe('本機內容')
    rules.connectionClosed(state, 'b')
    expect(state.local).toBeNull()
    expect(JSON.stringify(state)).not.toMatch(/本機內容|遠端內容/)
  })

  it('結束時正在寫入本機：寫完後也清掉', () => {
    const state = rules.createClipboardState()
    rules.windowFocused(state)
    open(state, 'a')
    rules.localRead(state, '本機內容')
    rules.userActed(state, { part: 'display', id: 'a' }, 'copy')
    expect(rules.remoteTextArrived(state, 'a', '遠端內容')).toEqual([{ do: 'write', text: '遠端內容' }])
    rules.connectionClosed(state, 'a')
    rules.localWritten(state, true)
    expect(state.local).toBeNull()
    expect(JSON.stringify(state)).not.toMatch(/本機內容|遠端內容/)
  })

  it('全部結束後再開新連線，還沒比對本機就操作遠端：不拿先前的內容當作沒變，保留本機並提示', async () => {
    const first = connect()
    await settle()
    first.close()
    reads = []
    const next = connect()
    copyKey()
    await arrive(next, 'R')
    expect(reads).toHaveLength(1)
    reads[0].done()
    await settle()
    expect([local, noticed()]).toEqual(['Local', ['rdp-1']])
    expect(writeText).not.toHaveBeenCalled()
  })
})

describe('所有事件順序', () => {
  it('2 條連線、1 份新文字：每個狀態都符合', () => {
    const result = explore(rules, { connections: 2, texts: 1 })
    expect(result.failures).toEqual({})
    expect(result.complete).toBe(true)
    // 事件被改成不會發生時，走過的狀態會變得很少，那樣的通過沒有意義
    expect(result.states).toBeGreaterThan(50000)
  }, 180000)

  it('寫入本機要一段時間才完成，期間插入其他事件：每個狀態都符合', () => {
    const result = explore(rules, { connections: 1, texts: 1, slow: true })
    expect(result.failures).toEqual({})
    expect(result.complete).toBe(true)
    expect(result.states).toBeGreaterThan(30000)
  }, 180000)
})
