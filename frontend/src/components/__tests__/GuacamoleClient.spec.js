import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { inspect } from 'node:util'
import ElementPlus, { ElMessage } from 'element-plus'

// 逐測卸載：本檔掛載元件後不卸載，殘留元件在 document 上累積會使單測耗時隨測試序
// 上升，全量並行時末幾格逼近逾時上限而間歇轉紅，故以 enableAutoUnmount(afterEach) 確保
// 每測結束卸載元件。
enableAutoUnmount(afterEach)

// 元件在 module 層讀取 window.Guacamole，必須在元件 import 前注入 mock。
// StringReader 立即回放注入的 chunk，StringWriter 記錄送出的文字供斷言
const { sentClipboard, clients } = vi.hoisted(() => {
  const sentClipboard = []
  // 完整連線流程用的 client：記錄 sendSize／sendKeyEvent 與 display.scale 收到的值
  const clients = []

  class StringReaderMock {
    constructor(stream) {
      stream.__reader = this
    }
    emit(text) {
      this.ontext?.(text)
      this.onend?.()
    }
  }

  class StringWriterMock {
    constructor() {
      sentClipboard.push(this)
      this.texts = []
    }
    sendText(t) {
      this.texts.push(t)
    }
    sendEnd() {
      this.ended = true
    }
  }

  class ClientMock {
    static State = { CONNECTING: 1, CONNECTED: 3, DISCONNECTED: 5 }
    constructor() {
      clients.push(this)
      const element = document.createElement('div')
      this.element = element
      this.remote = { width: 800, height: 600 }
      this.scales = []
      const display = {
        getElement: () => element,
        getWidth: () => this.remote.width,
        getHeight: () => this.remote.height,
        getScale: () => this.scales.at(-1) ?? 1,
        scale: (v) => { this.scales.push(v) },
      }
      this.getDisplay = () => display
      this.createClipboardStream = vi.fn(() => ({}))
      this.sendKeyEvent = vi.fn()
      this.sendMouseState = vi.fn()
      this.sendSize = vi.fn()
      this.connect = vi.fn()
      this.disconnect = vi.fn()
    }
  }

  globalThis.window.Guacamole = {
    StringReader: StringReaderMock,
    StringWriter: StringWriterMock,
    WebSocketTunnel: function () {},
    Client: ClientMock,
    Mouse: class {},
    Keyboard: class {},
  }

  return { sentClipboard, clients }
})

vi.mock('@/api/connect', () => ({
  createConnectTokenWithConsent: vi.fn().mockResolvedValue({ connect_token: 'test' }),
}))
vi.mock('@/api/files', () => ({
  getTransferCapabilities: vi.fn().mockResolvedValue({ capabilities: {} }),
}))

// 訊息的停留時間與關閉鈕從畫面上量不到，直接看交給元件的參數
const { messages } = vi.hoisted(() => ({ messages: [] }))
vi.mock('element-plus', async (original) => {
  const actual = await original()
  const show = (options) => {
    const message = { ...options, close: () => { message.closed = true } }
    messages.push(message)
    return message
  }
  return { ...actual, ElMessage: Object.assign(vi.fn(show), { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() }) }
})

import GuacamoleClient from '../GuacamoleClient.vue'

const clientMock = {
  createClipboardStream: vi.fn(() => ({})),
  getDisplay: () => ({ getScale: () => 1 }),
  disconnect: vi.fn(),
}

const mountClient = () =>
  mount(GuacamoleClient, {
    attachTo: document.body,
    props: { assetId: 77, protocol: 'vnc', assetName: '測試 VNC' },
    global: { plugins: [ElementPlus] },
  })

// 在遠端畫面按兩下滑鼠：回到視窗後的第一下只算點回視窗
const operate = (wrapper) => {
  for (let i = 0; i < 2; i++) wrapper.find('.display-container').element.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
}

describe('GuacamoleClient 剪貼簿同步', () => {
  let clipboardMock

  beforeEach(() => {
    sentClipboard.length = 0
    clipboardMock = {
      writeText: vi.fn().mockResolvedValue(undefined),
      readText: vi.fn().mockResolvedValue(''),
    }
    Object.defineProperty(navigator, 'clipboard', {
      value: clipboardMock,
      configurable: true,
    })
    vi.stubGlobal('ResizeObserver', class {
      observe() {}
      disconnect() {}
    })
    vi.clearAllMocks()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('正在操作這條連線時，遠端剪貼簿（text/plain）寫入本機剪貼簿', async () => {
    const wrapper = mountClient()
    wrapper.vm.__test__setConnectedClient(clientMock)
    await flushPromises()
    operate(wrapper)

    const stream = {}
    wrapper.vm.handleRemoteClipboard(stream, 'text/plain')
    stream.__reader.emit('remote-copy-text')
    await flushPromises()

    expect(clipboardMock.writeText).toHaveBeenCalledWith('remote-copy-text')
    wrapper.unmount()
  })

  it('連上之前就到的遠端文字，連上後照一般規則處理', async () => {
    const wrapper = mountClient()
    const stream = {}
    wrapper.vm.handleRemoteClipboard(stream, 'text/plain')
    stream.__reader.emit('early-text')
    wrapper.vm.__test__setConnectedClient(clientMock)
    await flushPromises()

    expect(clipboardMock.writeText).not.toHaveBeenCalled()
    expect(wrapper.find('[data-test="remote-text-notice"]').text()).toContain('「測試 VNC」有新複製的文字')
  })

  it('非文字 mimetype 忽略', async () => {
    const wrapper = mountClient()

    wrapper.vm.handleRemoteClipboard({}, 'image/png')

    expect(clipboardMock.writeText).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('離開視窗時到的遠端文字先留著，回來而本機沒變時才寫入', async () => {
    const wrapper = mountClient()
    clipboardMock.readText.mockResolvedValue('unchanged')
    wrapper.vm.__test__setConnectedClient(clientMock)
    await flushPromises()
    operate(wrapper)
    window.dispatchEvent(new Event('blur'))

    const stream = {}
    wrapper.vm.handleRemoteClipboard(stream, 'text/plain')
    stream.__reader.emit('deferred-text')
    await flushPromises()
    expect(clipboardMock.writeText).not.toHaveBeenCalled()

    await wrapper.vm.syncClipboardOnFocus()

    expect(clipboardMock.writeText).toHaveBeenLastCalledWith('deferred-text')
    wrapper.unmount()
  })

  it('focus 時本機新內容送往遠端，重複內容去重', async () => {
    const wrapper = mountClient()
    wrapper.vm.__test__setConnectedClient(clientMock)
    clipboardMock.readText.mockResolvedValue('local-text')

    await wrapper.vm.syncClipboardOnFocus()
    expect(clientMock.createClipboardStream).toHaveBeenCalledWith('text/plain')
    expect(sentClipboard).toHaveLength(1)
    expect(sentClipboard[0].texts).toEqual(['local-text'])
    expect(sentClipboard[0].ended).toBe(true)

    // 同內容再次 focus：不重送
    await wrapper.vm.syncClipboardOnFocus()
    expect(sentClipboard).toHaveLength(1)
    wrapper.unmount()
  })

  it('readText 權限被拒時靜默降級', async () => {
    const wrapper = mountClient()
    wrapper.vm.__test__setConnectedClient(clientMock)
    clipboardMock.readText.mockRejectedValue(new Error('denied'))

    await expect(wrapper.vm.syncClipboardOnFocus()).resolves.toBeUndefined()
    expect(clientMock.createClipboardStream).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('未連線時不讀取本機剪貼簿', async () => {
    const wrapper = mountClient()

    await wrapper.vm.syncClipboardOnFocus()

    expect(clipboardMock.readText).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})

describe('剪貼簿按鈕', () => {
  const SENT = '已送出。遠端沒有出現文字時，請點一下要貼上的位置，再用該程式的貼上方式（多數是 Ctrl+V）。'
  const NO_TEXT = '本機剪貼簿裡沒有文字，沒有送出任何內容。這裡只能貼文字，不能貼圖片或檔案。'
  const DENIED = '瀏覽器沒有允許讀取本機剪貼簿，沒有送出任何內容。請再按一次，出現詢問時選擇允許；沒有出現時，到網站設定開啟。'
  const NO_HTTPS = '這個網址不是 HTTPS，瀏覽器不提供剪貼簿功能，沒有送出任何內容。請改用 HTTPS 網址，或請管理員協助。'
  const COPY_NO_HTTPS = '這個網址不是 HTTPS，瀏覽器不提供剪貼簿功能，遠端的文字沒有放進本機。請改用 HTTPS 網址，或請管理員協助。'
  const WARNING = { type: 'warning', duration: 10000, showClose: true }

  let resizeCallback
  let clipboard
  let client
  let wrapper
  const button = (name) => wrapper.find(`[data-test="${name}-button"]`)
  const press = async (name) => {
    await button(name).trigger('click')
    await flushPromises()
  }
  const setClipboard = (value) => Object.defineProperty(navigator, 'clipboard', { value, configurable: true })
  const receive = async (text) => {
    const stream = {}
    client.onclipboard(stream, 'text/plain')
    stream.__reader.emit(text)
    await flushPromises()
  }

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    vi.stubGlobal('ResizeObserver', class {
      constructor(callback) { this.callback = callback }
      observe(element) { if (element.classList.contains('display-container')) resizeCallback = this.callback }
      unobserve() {}
      disconnect() {}
    })
    clipboard = { readText: vi.fn().mockResolvedValue('Local'), writeText: vi.fn().mockResolvedValue(undefined) }
    setClipboard(clipboard)
    window.dispatchEvent(new Event('focus'))
    wrapper = mountClient()
    resizeCallback([{ contentRect: { width: 800, height: 600 } }])
    await flushPromises()
    client = clients.at(-1)
    client.onstatechange(3)
    await flushPromises()
    client.createClipboardStream.mockClear()
    clipboard.readText.mockClear()
    sentClipboard.length = messages.length = 0
  })
  afterEach(() => {
    wrapper.unmount()
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('有文字：送出一次、補送一次 Ctrl+V，用一般提示說明已送出與沒出現時怎麼做', async () => {
    clipboard.readText.mockResolvedValue('B')
    await press('paste')
    expect(client.createClipboardStream).toHaveBeenCalledTimes(1)
    expect(sentClipboard.map((writer) => [writer.texts, writer.ended])).toEqual([[['B'], true]])
    expect(client.sendKeyEvent).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(200)
    expect(client.sendKeyEvent.mock.calls).toEqual([[1, 0xffe3], [1, 0x76], [0, 0x76], [0, 0xffe3]])
    expect(messages).toHaveLength(1)
    expect(messages[0]).toMatchObject({ type: 'info', message: SENT, duration: 8000 })
    expect(messages[0].showClose).toBeUndefined()
    expect(ElMessage.success).not.toHaveBeenCalledWith(SENT)
  })

  it.each([
    ['沒有文字', () => clipboard.readText.mockResolvedValue(''), NO_TEXT],
    ['瀏覽器拒絕', () => clipboard.readText.mockRejectedValue(new DOMException('', 'NotAllowedError')), DENIED],
    ['不是 HTTPS', () => { setClipboard(undefined); vi.stubGlobal('isSecureContext', false) }, NO_HTTPS],
    ['是 HTTPS 但瀏覽器不支援讀取', () => { setClipboard({ writeText: vi.fn() }); vi.stubGlobal('isSecureContext', true) }, DENIED],
  ])('%s：說明沒有送出，不送內容也不補送按鍵', async (_name, arrange, message) => {
    arrange()
    await press('paste')
    await vi.advanceTimersByTimeAsync(1000)
    expect(client.createClipboardStream).toHaveBeenCalledTimes(0)
    expect(client.sendKeyEvent).toHaveBeenCalledTimes(0)
    expect(messages).toHaveLength(1)
    expect(messages[0]).toMatchObject({ ...WARNING, message })
  })

  it('讀取中離開視窗：說明沒有送出，不送內容也不補送按鍵', async () => {
    let finish
    clipboard.readText.mockReturnValue(new Promise((resolve) => { finish = resolve }))
    await press('paste')
    window.dispatchEvent(new Event('blur'))
    finish('B')
    await flushPromises()
    await vi.advanceTimersByTimeAsync(1000)
    expect(client.createClipboardStream).toHaveBeenCalledTimes(0)
    expect(client.sendKeyEvent).toHaveBeenCalledTimes(0)
    expect(messages.map(({ message }) => message)).toEqual([DENIED])
  })

  it('點擊當下就讀取，不等進行中的同步', async () => {
    let finishSync
    clipboard.readText.mockReturnValueOnce(new Promise((resolve) => { finishSync = resolve }))
    window.dispatchEvent(new Event('focus'))
    expect(clipboard.readText).toHaveBeenCalledTimes(1)
    clipboard.readText.mockResolvedValue('B')
    button('paste').element.click()
    expect(clipboard.readText).toHaveBeenCalledTimes(2)
    await flushPromises()
    expect(client.createClipboardStream).not.toHaveBeenCalled()
    finishSync('B')
    await flushPromises()
    expect(messages.map(({ message }) => message)).toEqual([SENT])
  })

  it('連續按只留最新一則', async () => {
    await press('paste')
    clipboard.readText.mockResolvedValue('')
    await press('paste')
    await press('copy-remote')
    expect(messages.map(({ closed }) => closed === true)).toEqual([true, true, false])
  })

  it('取回：放進本機、遠端沒有內容、不是 HTTPS 各有訊息', async () => {
    await press('copy-remote')
    await receive('R')
    await press('copy-remote')
    expect(clipboard.writeText).toHaveBeenLastCalledWith('R')
    setClipboard(undefined)
    vi.stubGlobal('isSecureContext', false)
    await press('copy-remote')
    expect(messages.map(({ type, message }) => [type, message])).toEqual([
      ['info', '遠端剪貼簿為空——先在遠端桌面複製內容'],
      ['success', '已把遠端剪貼簿複製到本機'],
      ['warning', COPY_NO_HTTPS],
    ])
    expect(messages[2]).toMatchObject(WARNING)
  })

  it('平台補送的 Ctrl+V 與 Ctrl+Alt+Del 不算使用者在操作這條連線', async () => {
    document.body.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
    await press('paste')
    await vi.advanceTimersByTimeAsync(200)
    await wrapper.findAll('.client-toolbar button').find((item) => item.text() === 'Ctrl+Alt+Del').trigger('click')
    expect(client.sendKeyEvent).toHaveBeenCalledTimes(10)
    await receive('R')
    expect(clipboard.writeText).not.toHaveBeenCalled()
    expect(wrapper.find('[data-test="remote-text-notice"]').exists()).toBe(true)
  })

  // 走一次完整的重新連線，回傳新的 client；early 是連上之前就到的遠端文字
  const reconnect = async (early) => {
    client.onstatechange(5)
    await flushPromises()
    await wrapper.findAll('.client-toolbar button').find((item) => item.text() === '連線到 測試 VNC').trigger('click')
    resizeCallback([{ contentRect: { width: 800, height: 600 } }])
    await flushPromises()
    const previous = client
    client = clients.at(-1)
    expect(client).not.toBe(previous)
    if (early !== undefined) await receive(early)
    client.onstatechange(3)
    await flushPromises()
    return client
  }

  it('貼上後 200 毫秒內重新連線：新舊連線都不補送按鍵', async () => {
    const previous = client
    await press('paste')
    expect(messages.map(({ message }) => message)).toEqual([SENT])
    // 這裡沒有推進時間，補送的計時還在等
    const next = await reconnect()
    expect(button('paste').attributes('aria-disabled')).not.toBe('true')
    await vi.advanceTimersByTimeAsync(1000)
    expect(next.sendKeyEvent).not.toHaveBeenCalled()
    expect(previous.sendKeyEvent).not.toHaveBeenCalled()
    // 對新連線按貼上仍會補送，證明上面不是因為按鍵送不出去
    await press('paste')
    await vi.advanceTimersByTimeAsync(200)
    expect(next.sendKeyEvent).toHaveBeenCalledTimes(4)
  })

  it('收到、放進本機、取回、送出、各種失敗與連線結束，都不把剪貼簿內容印到 console', async () => {
    const MARK = '記號-7f3a'
    const printed = []
    const spies = Object.keys(console).filter((name) => typeof console[name] === 'function')
      .map((name) => vi.spyOn(console, name).mockImplementation((...args) => { printed.push([name, ...args]) }))
    const notice = () => wrapper.find('[data-test="remote-text-notice"]').exists()
    try {
      // 連上之前就到，連上後改成提示，再取回
      await reconnect(`${MARK}-early`)
      expect(notice()).toBe(true)
      await press('copy-remote')
      expect(clipboard.writeText).toHaveBeenLastCalledWith(`${MARK}-early`)
      // 正在操作時收到：自動放進本機
      operate(wrapper)
      await receive(`${MARK}-placed`)
      expect(clipboard.writeText).toHaveBeenLastCalledWith(`${MARK}-placed`)
      // 寫入被拒：改成提示，取回也失敗
      clipboard.writeText.mockRejectedValue(new Error(`${MARK}-refused`))
      await receive(`${MARK}-refused`)
      expect(notice()).toBe(true)
      await press('copy-remote')
      expect(ElMessage).toHaveBeenLastCalledWith(expect.objectContaining({ type: 'warning' }))
      // 回到視窗時自動送出、按貼上送出
      sentClipboard.length = 0
      clipboard.readText.mockResolvedValue(`${MARK}-synced`)
      await wrapper.vm.syncClipboardOnFocus()
      clipboard.readText.mockResolvedValue(`${MARK}-pasted`)
      await press('paste')
      expect(sentClipboard.flatMap(({ texts }) => texts)).toEqual([`${MARK}-synced`, `${MARK}-pasted`])
      // 讀取被拒、送出時出錯，錯誤訊息裡也帶著內容
      clipboard.readText.mockRejectedValueOnce(new Error(`${MARK}-denied`))
      await press('paste')
      client.createClipboardStream.mockImplementationOnce(() => { throw new Error(`${MARK}-broken`) })
      await press('paste')
      // 連線結束的三種方式：連上前後各收到一份，之後才結束
      for (const [name, end] of [
        ['斷線', () => client.onstatechange(5)],
        ['出錯', () => client.onerror({ code: 519, message: 'x' })],
        ['卸載', () => wrapper.unmount()],
      ]) {
        await reconnect(`${MARK}-${name}前`)
        await receive(`${MARK}-${name}時`)
        const before = printed.length
        end()
        await flushPromises()
        // 這三處本來就會印狀態；有新輸出才表示真的走到
        expect(printed.length, name).toBeGreaterThan(before)
      }
    } finally {
      spies.forEach((spy) => spy.mockRestore())
    }
    const output = printed.map((args) => inspect(args, { depth: 6, maxStringLength: null, maxArrayLength: null })).join('\n')
    // 送出失敗本來就會印錯誤名稱；看得到它，表示輸出真的有收集到
    expect(output).toContain('送往遠端失敗')
    expect(output.split('\n').filter((line) => line.includes(MARK))).toEqual([])
  })

  it('斷線後不再同步，也不再提示', async () => {
    await receive('R')
    expect(wrapper.find('[data-test="remote-text-notice"]').exists()).toBe(true)
    client.onstatechange(5)
    await flushPromises()
    expect(wrapper.find('[data-test="remote-text-notice"]').exists()).toBe(false)
    window.dispatchEvent(new Event('focus'))
    await flushPromises()
    expect(clipboard.readText).not.toHaveBeenCalled()
  })
})

// guacd error instruction 帶狀態碼，前端按碼查譯，
// 中文 args[0] 降為 fallback。guacamole-common-js 把 args[1] parseInt 後放進
// Guacamole.Status.code、args[0] 放進 .message
describe('GuacamoleClient guacd 逾時錯誤查譯', () => {
  beforeEach(() => {
    vi.stubGlobal('ResizeObserver', class {
      observe() {}
      disconnect() {}
    })
    vi.clearAllMocks()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('776（CLIENT_TIMEOUT）譯為閒置逾時，不用後端原文', () => {
    const wrapper = mountClient()
    const msg = wrapper.vm.guacErrorMessage({ code: 776, message: '後端 zh fallback' })
    expect(msg).toBe('閒置逾時，連線已中斷')
    wrapper.unmount()
  })

  it('523（SESSION_CLOSED）譯為會話時間上限，與 776 不同文案', () => {
    const wrapper = mountClient()
    const idle = wrapper.vm.guacErrorMessage({ code: 776, message: 'x' })
    const max = wrapper.vm.guacErrorMessage({ code: 523, message: 'x' })
    expect(max).toBe('已達會話時間上限，連線已中斷')
    expect(max).not.toBe(idle)
    wrapper.unmount()
  })

  it('未映射的狀態碼退回 guacd 訊息，無訊息時退回通用語', () => {
    const wrapper = mountClient()
    expect(wrapper.vm.guacErrorMessage({ code: 519, message: 'upstream error' })).toBe('upstream error')
    expect(wrapper.vm.guacErrorMessage({ code: 519 })).toBe('未知錯誤')
    expect(wrapper.vm.guacErrorMessage(undefined)).toBe('未知錯誤')
    wrapper.unmount()
  })
})

// 圖形畫面尺寸同步與縮放：游標停在畫面邊緣時不得出現「出捲軸 → 縮小 → 合成輸入
// 把游標拉回 → 捲軸消失 → 放大」的回饋迴圈，縮放後的畫面不得大於容器
describe('GuacamoleClient 尺寸同步與縮放', () => {
  let resizeCallback

  const mountRdp = () =>
    mount(GuacamoleClient, {
      props: { assetId: 77, protocol: 'rdp', assetName: '測試 RDP' },
      global: { plugins: [ElementPlus] },
    })

  // 走真實連線流程：ResizeObserver 回報首個尺寸 → 簽發 → 建 client → 狀態 CONNECTED
  const connectAt = async (width, height) => {
    const wrapper = mountRdp()
    resizeCallback([{ contentRect: { width, height } }])
    await flushPromises()
    const client = clients.at(-1)
    return { wrapper, client }
  }

  const countMouseMoves = (element) => {
    const moves = []
    element.addEventListener('mousemove', (e) => moves.push(e))
    return moves
  }

  beforeEach(() => {
    clients.length = 0
    vi.stubGlobal('ResizeObserver', class {
      constructor(callback) { this.callback = callback }
      observe(element) { if (element.classList.contains('display-container')) resizeCallback = this.callback }
      disconnect() {}
    })
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('縮放以量測尺寸為準且向下取整：縮放後外框不大於容器', async () => {
    const { wrapper, client } = await connectAt(1111.7, 624.9)
    client.remote = { width: 1126, height: 639 }
    wrapper.vm.fitDisplay()
    const scale = client.scales.at(-1)
    expect(scale).toBeGreaterThan(0)
    expect(scale * 1126).toBeLessThanOrEqual(1111)
    expect(scale * 639).toBeLessThanOrEqual(624)
    // 精度 1e-4，且只比理論值小不到 1e-4
    expect(Math.round(scale * 1e4)).toBe(scale * 1e4)
    expect(Math.min(1111 / 1126, 624 / 639) - scale).toBeLessThan(1e-4)
  })

  it('fitDisplay 不讀 clientWidth／clientHeight（避免與 ResizeObserver 取整不一致）', async () => {
    const { wrapper, client } = await connectAt(1111, 624)
    const container = wrapper.find('.display-container').element
    const reads = vi.fn(() => 9999)
    Object.defineProperty(container, 'clientWidth', { configurable: true, get: reads })
    Object.defineProperty(container, 'clientHeight', { configurable: true, get: reads })
    client.remote = { width: 1126, height: 639 }
    wrapper.vm.fitDisplay()
    expect(reads).not.toHaveBeenCalled()
    expect(client.scales.at(-1) * 1126).toBeLessThanOrEqual(1111)
  })

  it('連續兩次相同尺寸只送一次 sendSize、只重算一次縮放', async () => {
    const { wrapper, client } = await connectAt(800, 600)
    client.onstatechange(3)
    await flushPromises()
    client.sendSize.mockClear()
    const scalesBefore = client.scales.length

    wrapper.vm.handleResize(1000, 700)
    wrapper.vm.handleResize(1000, 700)

    expect(client.sendSize).toHaveBeenCalledTimes(1)
    expect(client.sendSize).toHaveBeenCalledWith(1000, 700)
    expect(client.scales.length - scalesBefore).toBe(1)
  })

  it('量到與連線時相同的尺寸不重送（連線 URL 的尺寸即首次套用）', async () => {
    const { client } = await connectAt(800, 600)
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
    client.onstatechange(3)
    resizeCallback([{ contentRect: { width: 800.6, height: 600.2 } }])
    await vi.advanceTimersByTimeAsync(1000)
    expect(client.sendSize).not.toHaveBeenCalled()
  })

  it('連線後首幀合成重繪恰好一次，且不送任何按鍵', async () => {
    const { client } = await connectAt(800, 600)
    const moves = countMouseMoves(client.element)
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
    client.onstatechange(3)
    await vi.advanceTimersByTimeAsync(1000)
    expect(moves).toHaveLength(1)
    expect(client.sendKeyEvent).not.toHaveBeenCalled()
  })

  it('resize 路徑不合成 mousemove、不送 Shift 等按鍵', async () => {
    const { client } = await connectAt(800, 600)
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
    client.onstatechange(3)
    await vi.advanceTimersByTimeAsync(1000)
    const moves = countMouseMoves(client.element)

    resizeCallback([{ contentRect: { width: 1024, height: 700 } }])
    await vi.advanceTimersByTimeAsync(1000)
    resizeCallback([{ contentRect: { width: 900, height: 650 } }])
    await vi.advanceTimersByTimeAsync(1000)

    expect(client.sendSize).toHaveBeenCalledTimes(2)
    expect(moves).toHaveLength(0)
    expect(client.sendKeyEvent).not.toHaveBeenCalled()
  })

  it('握手期間容器尺寸改變時，連線後補送一次新尺寸', async () => {
    const { client } = await connectAt(800, 600)
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
    // 尚未 CONNECTED：只記錄量測，不排程
    resizeCallback([{ contentRect: { width: 1000, height: 600 } }])
    await vi.advanceTimersByTimeAsync(1000)
    expect(client.sendSize).not.toHaveBeenCalled()
    client.onstatechange(3)
    await vi.advanceTimersByTimeAsync(1000)
    expect(client.sendSize).toHaveBeenCalledTimes(1)
    expect(client.sendSize).toHaveBeenCalledWith(1000, 600)
  })

  it('畫面容器不捲動：游標圖像溢出不得長出捲軸', () => {
    const src = readFileSync(join(process.cwd(), 'src', 'components', 'GuacamoleClient.vue'), 'utf8')
    const block = src.match(/\.display-container\s*\{([^}]*)\}/)
    expect(block).not.toBeNull()
    expect(block[1]).toMatch(/overflow:\s*hidden;/)
    expect(block[1]).not.toMatch(/overflow:\s*(auto|scroll)/)
  })
})
