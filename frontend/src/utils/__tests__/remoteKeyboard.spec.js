// 按鍵屬於遠端還是頁面：用隨附的真實程式庫驗證，替身測不出它攔截預設動作與按住重複的行為。
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { createRemoteKeyboard } from '../remoteKeyboard'

const source = readFileSync(resolve(process.cwd(), 'public/guacamole-1.5.5.min.js'), 'utf8')
const { Keyboard } = new Function(`${source}; return Guacamole;`)()

const A = 0x61
const SPACE = 0x20
const SHIFT = 0xffe1

let sent
let active
let remote

function key(type, k, code, extra = {}) {
  const event = new KeyboardEvent(type, {
    key: k, code, keyCode: k.length === 1 ? k.toUpperCase().charCodeAt(0) : { Shift: 16, Tab: 9, Enter: 13 }[k],
    bubbles: true, cancelable: true, location: 0, ...extra,
  })
  ;(document.activeElement || document.body).dispatchEvent(event)
  return event
}
// 可列印的字元在按下之後另有一個 keypress，程式庫以它決定送出哪個字；按下被取消時瀏覽器不會送
const down = (k, code, extra) => {
  const event = key('keydown', k, code, extra)
  if (k.length !== 1 || event.defaultPrevented) return event
  const press = new KeyboardEvent('keypress', { key: k, code, bubbles: true, cancelable: true, ...extra })
  Object.defineProperty(press, 'which', { value: k.charCodeAt(0) })
  ;(document.activeElement || document.body).dispatchEvent(press)
  return press
}
const up = (k, code) => key('keyup', k, code)
const byMouse = (el) => {
  el.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
  el.focus()
  el.dispatchEvent(new PointerEvent('pointerup', { bubbles: true }))
}
const $ = (sel) => document.querySelector(sel)
const forKey = (keysym) => sent.filter(([, k]) => k === keysym).map(([pressed]) => pressed)

beforeEach(() => {
  vi.useFakeTimers()
  sent = []
  active = true
  document.body.innerHTML = `
    <div class="client-toolbar"><button id="tool">工具</button></div>
    <div id="screen" tabindex="0"></div>
    <aside data-local-keys><input id="field"><button id="row">列</button></aside>
    <div class="el-overlay"><button id="confirm">確認</button></div>`
  remote = createRemoteKeyboard(Keyboard, {
    isActive: () => active,
    sendKey: (pressed, keysym) => sent.push([pressed, keysym]),
  })
})

afterEach(() => {
  remote.dispose()
  vi.useRealTimers()
})

describe('焦點在遠端畫面', () => {
  it('按下與放開都送往遠端，並取消瀏覽器的預設動作', () => {
    $('#screen').focus()
    const event = down('a', 'KeyA')
    up('a', 'KeyA')
    expect(sent).toEqual([[1, A], [0, A]])
    expect(event.defaultPrevented).toBe(true)
  })

  it('沒有任何元素取得焦點時照舊送往遠端', () => {
    down('a', 'KeyA')
    expect(forKey(A)).toEqual([1])
  })
})

describe('焦點在頁面的區塊', () => {
  it.each(['#field', '#row', '#confirm'])('%s 的按下與放開都不送，也不取消預設動作', (sel) => {
    $(sel).focus()
    const events = [down('a', 'KeyA'), up('a', 'KeyA'), down(' ', 'Space'), up(' ', 'Space'), down('Tab', 'Tab'), up('Tab', 'Tab')]
    expect(sent).toEqual([])
    expect(events.map((e) => e.defaultPrevented)).toEqual(events.map(() => false))
  })

  it('有焦點的元素被移除、焦點掉回頁面本體時，仍算在面板內', () => {
    $('#row').focus()
    $('#row').remove()
    expect(document.activeElement).toBe(document.body)
    down('a', 'KeyA')
    up('a', 'KeyA')
    expect(sent).toEqual([])
  })

  it('整個面板移除後恢復送往遠端', () => {
    $('#row').focus()
    $('aside').remove()
    down('a', 'KeyA')
    expect(forKey(A)).toEqual([1])
  })

  it('從面板點回遠端畫面後恢復送往遠端', () => {
    $('#row').focus()
    byMouse($('#screen'))
    down('a', 'KeyA')
    expect(forKey(A)).toEqual([1])
  })
})

describe('焦點在按住按鍵的途中移動', () => {
  it('遠端按下的鍵在焦點移入面板時立刻放開，之後不再送', () => {
    $('#screen').focus()
    down('Shift', 'ShiftLeft')
    down('a', 'KeyA')
    $('#field').focus()
    expect(forKey(A)).toEqual([1, 0])
    expect(forKey(SHIFT)).toEqual([1, 0])
    down('a', 'KeyA', { repeat: true })
    up('a', 'KeyA')
    up('Shift', 'ShiftLeft')
    vi.advanceTimersByTime(3000)
    expect(forKey(A)).toEqual([1, 0])
    expect(forKey(SHIFT)).toEqual([1, 0])
  })

  it('在面板按下的鍵，焦點移到遠端後放開與重複都不送', () => {
    $('#row').focus()
    down(' ', 'Space')
    $('#screen').focus()
    down(' ', 'Space', { repeat: true })
    up(' ', 'Space')
    expect(forKey(SPACE)).toEqual([])
    down(' ', 'Space')
    up(' ', 'Space')
    expect(forKey(SPACE)).toEqual([1, 0])
  })

  // 送往遠端的鍵碼看不出差別（沒有按下的鍵，放開時本來就不送），所以直接看程式庫收到哪些事件
  it('在面板按下的鍵，焦點移到遠端後才放開，放開的事件不進程式庫', () => {
    remote.dispose()
    const received = []
    class Recorder {
      constructor(target) {
        for (const type of ['keydown', 'keyup']) target.addEventListener(type, (event) => received.push(event.type))
      }
    }
    remote = createRemoteKeyboard(Recorder, { isActive: () => true, sendKey: vi.fn() })
    $('#field').focus()
    down('Enter', 'Enter')
    $('#screen').focus()
    up('Enter', 'Enter')
    expect(received).toEqual([])
    down('Enter', 'Enter')
    up('Enter', 'Enter')
    expect(received).toEqual(['keydown', 'keyup'])
  })

  it('視窗失去焦點時放開所有按鍵', () => {
    $('#screen').focus()
    down('a', 'KeyA')
    window.dispatchEvent(new Event('blur'))
    expect(forKey(A)).toEqual([1, 0])
  })

  it('release 放開所有按鍵，供切換頁籤時呼叫', () => {
    $('#screen').focus()
    down('a', 'KeyA')
    active = false
    remote.release()
    expect(forKey(A)).toEqual([1, 0])
  })
})

describe('工具列', () => {
  it('用鍵盤移到按鈕上時留在頁面', () => {
    $('#tool').focus()
    const event = down(' ', 'Space')
    up(' ', 'Space')
    expect(sent).toEqual([])
    expect(event.defaultPrevented).toBe(false)
  })

  it('用滑鼠按過按鈕之後打字，照舊送往遠端', () => {
    byMouse($('#tool'))
    down('a', 'KeyA')
    expect(forKey(A)).toEqual([1])
  })
})

it('不是目前顯示的頁籤時一個鍵都不送', () => {
  active = false
  const event = down('a', 'KeyA')
  up('a', 'KeyA')
  expect(sent).toEqual([])
  expect(event.defaultPrevented).toBe(false)
})

it('停用後放開按鍵並移除監聽', () => {
  $('#screen').focus()
  down('a', 'KeyA')
  remote.dispose()
  expect(forKey(A)).toEqual([1, 0])
  down('a', 'KeyA')
  expect(forKey(A)).toEqual([1, 0])
})
