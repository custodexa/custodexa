// 遠端有新文字但沒有放進本機時的說明卡：每條連線一則，顯示在目前看得到的頁籤。
// 連線元件與鍵盤處理都用產品的，程式庫用隨附的那一份；替身測不出按鍵有沒有被送往遠端。
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus from 'element-plus'

enableAutoUnmount(afterEach)

const stub = vi.hoisted(() => (name, extra = {}) => ({ default: { name, template: '<div />', ...extra } }))
vi.mock('@/components/SshTerminal.vue', () => stub('SshTerminal', {
  // 與真的終端機相同：Tab 是輸入的字元，焦點不會離開
  template: '<div><textarea class="terminal-input" @keydown.tab.prevent /></div>',
  methods: { focus() { this.$el.querySelector('textarea').focus() } },
}))
vi.mock('@/components/DbConsole/DbConsole.vue', () => stub('DbConsole'))
vi.mock('@/components/FileManager.vue', () => stub('FileManager'))
vi.mock('@/components/SnippetDrawer.vue', () => stub('SnippetDrawer'))
vi.mock('@/components/SessionStatsPanel.vue', () => stub('SessionStatsPanel'))
vi.mock('@/components/ShareDialog.vue', () => stub('ShareDialog'))
vi.mock('@/components/TerminalWatermark.vue', () => stub('TerminalWatermark'))
vi.mock('@/components/K8sPodSelector.vue', () => stub('K8sPodSelector'))
vi.mock('@/components/AccountSelector.vue', () => stub('AccountSelector', { emits: ['confirm'] }))
vi.mock('vue-router', () => ({ useRoute: () => ({ query: {} }), useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }))
vi.mock('@/api/assets', () => ({ getAssetList: vi.fn().mockResolvedValue({ data: [], total: 0 }), getAsset: vi.fn() }))
vi.mock('@/api/assetAccounts', () => ({ listAssetAccounts: vi.fn() }))
vi.mock('@/api/connect', () => ({ createConnectTokenWithConsent: vi.fn().mockResolvedValue({ connect_token: 'test' }) }))
vi.mock('@/api/files', () => ({ getTransferCapabilities: vi.fn().mockResolvedValue({ capabilities: {} }) }))
vi.mock('@/api/sessionDownloads', () => ({
  getSessionDownloads: vi.fn().mockResolvedValue({ via: '', shared_drive: '', file_account: '', downloads: [] }),
  listSessionFiles: vi.fn(), requestSessionDownload: vi.fn(), cancelSessionDownload: vi.fn(), submitDownloadForm: vi.fn(),
}))

const source = readFileSync(resolve(process.cwd(), 'public/guacamole-1.5.5.min.js'), 'utf8')
const { Keyboard, StringReader, StringWriter } = new Function(`${source}; return Guacamole;`)()
const clients = []
window.Guacamole = {
  Keyboard, StringReader, StringWriter,
  WebSocketTunnel: class { constructor() { this.uuid = '42' } },
  Mouse: class {},
  Client: class {
    static State = { CONNECTING: 1, CONNECTED: 3, DISCONNECTED: 5 }
    constructor() {
      clients.push(this)
      const element = document.createElement('div')
      this.getDisplay = () => ({ getElement: () => element, getWidth: () => 800, getHeight: () => 600, getScale: () => 1, scale() {} })
      this.createClipboardStream = vi.fn(() => ({ sendBlob: vi.fn(), sendEnd: vi.fn() }))
      this.sendKeyEvent = vi.fn()
      this.sendSize = vi.fn()
      this.connect = vi.fn()
      this.disconnect = vi.fn()
    }
  },
}

const { default: Workspace } = await import('../Workspace.vue')
const { listAssetAccounts } = await import('@/api/assetAccounts')

let wrapper
let local
let resizeCallbacks

const RDP = { id: 1, name: 'rdp-test', protocol: 'rdp' }
const VNC = { id: 2, name: 'vnc-test', protocol: 'vnc' }
const SSH = { id: 3, name: 'ssh-test', protocol: 'ssh' }
const said = (name) => `「${name}」有新複製的文字，還沒放進本機剪貼簿，以免蓋掉現有內容。要用時，請到「${name}」頁籤按「取遠端剪貼簿」。`

const cards = () => wrapper.findAll('[data-test="remote-text-notice"]')
const texts = () => cards().map((card) => card.text())
const closeButton = (i = 0) => cards()[i].find('button').element
const panel = (i) => wrapper.findAll('.tab-panel')[i]
const display = (i) => panel(i).find('.display-container').element
const toolButton = (i, name) => panel(i).find(`[data-test="${name}-button"]`)

async function open(asset) {
  await wrapper.vm.openTab(asset)
  await flushPromises()
  if (asset.protocol === 'ssh') return null
  for (const callback of resizeCallbacks.splice(0)) callback([{ contentRect: { width: 800, height: 600 } }])
  await flushPromises()
  const client = clients.at(-1)
  client.onstatechange(3)
  await flushPromises()
  return client
}
async function show(i) {
  wrapper.vm.activeKey = wrapper.vm.tabs[i].key
  await flushPromises()
}
async function copyOn(client, text) {
  const stream = {}
  client.onclipboard(stream, 'text/plain')
  stream.onblob(btoa(text))
  stream.onend()
  await flushPromises()
}
function key(type, name, code, extra = {}) {
  const event = new KeyboardEvent(type, { key: name, code, keyCode: { Enter: 13, ' ': 32, Tab: 9 }[name] ?? name.toUpperCase().charCodeAt(0), bubbles: true, cancelable: true, ...extra })
  ;(document.activeElement || document.body).dispatchEvent(event)
  return event
}
// 瀏覽器的預設動作：Enter 在按下時、空白鍵在放開時按下按鈕；事件被取消就不會發生
function enterDown(extra) {
  const el = document.activeElement
  const event = key('keydown', 'Enter', 'Enter', extra)
  if (!event.defaultPrevented && el.tagName === 'BUTTON') el.click()
}
async function pressEnter() {
  enterDown()
  await flushPromises()
  key('keyup', 'Enter', 'Enter')
}
async function pressSpace() {
  const el = document.activeElement
  const down = key('keydown', ' ', 'Space')
  const up = key('keyup', ' ', 'Space')
  if (!down.defaultPrevented && !up.defaultPrevented) el.click()
  await flushPromises()
}
// 可以用 Tab 停留的元素，依 DOM 順序。這個環境不會自己移動焦點，由 pressTab 照瀏覽器的規則移動
const tabStops = () => [...wrapper.element.querySelectorAll('button, input, select, textarea, a[href], [tabindex]')].filter((el) => {
  if (el.disabled || el.getAttribute('tabindex') === '-1') return false
  for (let node = el; node && node !== document.body; node = node.parentElement) if (node.style.display === 'none') return false
  return true
})
// 事件被取消時焦點不動：遠端畫面與終端機都會取消，之後的 Tab 就出不去
function pressTab(extra = {}) {
  const from = document.activeElement
  if (!key('keydown', 'Tab', 'Tab', extra).defaultPrevented) {
    const stops = tabStops()
    stops[stops.indexOf(from) + (extra.shiftKey ? -1 : 1)]?.focus()
  }
  key('keyup', 'Tab', 'Tab', extra)
  return document.activeElement
}
const typeLetter = () => {
  key('keydown', 'a', 'KeyA')
  const press = new KeyboardEvent('keypress', { key: 'a', code: 'KeyA', bubbles: true, cancelable: true })
  Object.defineProperty(press, 'which', { value: 97 })
  document.activeElement.dispatchEvent(press)
  key('keyup', 'a', 'KeyA')
}

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] })
  clients.length = 0
  resizeCallbacks = []
  vi.stubGlobal('ResizeObserver', class {
    constructor(callback) { this.callback = callback }
    observe(element) { if (element.classList.contains('display-container')) resizeCallbacks.push(this.callback) }
    unobserve() {}
    disconnect() {}
  })
  local = 'Local'
  Object.defineProperty(navigator, 'clipboard', {
    value: { readText: vi.fn(async () => local), writeText: vi.fn(async (text) => { local = text }) }, configurable: true,
  })
  listAssetAccounts.mockReset().mockResolvedValue({ data: [], total: 0 })
  window.dispatchEvent(new Event('focus'))
  wrapper = mount(Workspace, { attachTo: document.body, global: { plugins: [ElementPlus] } })
  await flushPromises()
})
afterEach(() => {
  wrapper.unmount()
  vi.useRealTimers()
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

describe('遠端有一份：說明卡', () => {
  it('兩條連線各一則，只放在目前的頁籤；新內容取代同一條的舊提示', async () => {
    const rdp = await open(RDP)
    const vnc = await open(VNC)
    await copyOn(rdp, 'R1')
    await copyOn(vnc, 'V')
    await copyOn(rdp, 'R2')
    expect(texts()).toEqual([said('rdp-test'), said('vnc-test')])
    expect(panel(1).findAll('[data-test="remote-text-notice"]')).toHaveLength(2)
    expect(cards().every((card) => card.attributes('role') === 'status')).toBe(true)
    await show(0)
    expect(panel(0).findAll('[data-test="remote-text-notice"]')).toHaveLength(2)
    expect(cards()).toHaveLength(2)
  })

  it('同名的頁籤加上由左數來第幾個，頁籤關掉後跟著更新', async () => {
    await open(VNC)
    const first = await open(RDP)
    const second = await open(RDP)
    await copyOn(first, 'R1')
    await copyOn(second, 'R2')
    expect(texts()).toEqual([said('rdp-test（第 2 個頁籤）'), said('rdp-test（第 3 個頁籤）')])
    wrapper.vm.closeTab(wrapper.vm.tabs[1].key)
    await flushPromises()
    expect(texts()).toEqual([said('rdp-test')])
  })

  it('選過帳號時用頁籤上的「名稱@帳號」', async () => {
    listAssetAccounts.mockResolvedValue({ data: [{ id: 1, username: 'root' }, { id: 2, username: 'testuser' }], total: 2 })
    await wrapper.vm.openTab(RDP)
    wrapper.findComponent({ name: 'AccountSelector' }).vm.$emit('confirm', { id: 2, username: 'testuser' })
    await flushPromises()
    for (const callback of resizeCallbacks.splice(0)) callback([{ contentRect: { width: 800, height: 600 } }])
    await flushPromises()
    clients[0].onstatechange(3)
    await flushPromises()
    await copyOn(clients[0], 'R')
    expect(wrapper.find('[data-test="tab-title"]').text()).toBe('rdp-test@testuser')
    expect(texts()).toEqual([said('rdp-test@testuser')])
  })

  it('關閉鈕收掉提示，本機內容不變；經過 60 秒仍在', async () => {
    await copyOn(await open(RDP), 'R')
    await vi.advanceTimersByTimeAsync(60000)
    expect(cards()).toHaveLength(1)
    expect(closeButton().getAttribute('aria-label')).toBe('關閉提示')
    closeButton().click()
    await flushPromises()
    expect([cards().length, local]).toEqual([0, 'Local'])
  })

  it('到那個頁籤取回後收掉，拿到的是提示說的那份', async () => {
    const rdp = await open(RDP)
    const vnc = await open(VNC)
    await copyOn(rdp, 'R')
    await copyOn(vnc, 'V')
    await show(0)
    await toolButton(0, 'copy-remote').trigger('click')
    await flushPromises()
    expect([texts(), local]).toEqual([[said('vnc-test')], 'R'])
  })

  it('連線結束後收掉：斷線與關閉頁籤', async () => {
    const rdp = await open(RDP)
    const vnc = await open(VNC)
    await copyOn(rdp, 'R')
    await copyOn(vnc, 'V')
    rdp.onstatechange(5)
    await flushPromises()
    expect(texts()).toEqual([said('vnc-test')])
    await open(SSH)
    wrapper.vm.closeTab(wrapper.vm.tabs[1].key)
    await flushPromises()
    expect(cards()).toHaveLength(0)
  })

  it('來源頁籤隱藏時，顯示在目前的頁籤', async () => {
    const rdp = await open(RDP)
    await open(VNC)
    await copyOn(rdp, 'R')
    expect(panel(1).findAll('[data-test="remote-text-notice"]')).toHaveLength(1)
    expect(panel(0).isVisible()).toBe(false)
  })

  it('目前是文字終端機時，由工作區顯示在頁籤列下方', async () => {
    const rdp = await open(RDP)
    await open(SSH)
    await copyOn(rdp, 'R')
    expect(texts()).toEqual([said('rdp-test')])
    expect(wrapper.find('.tab-panels > .tab-notices').exists()).toBe(true)
    expect(wrapper.find('.tab-panel [data-test="remote-text-notice"]').exists()).toBe(false)
  })
})

describe('遠端有一份：鍵盤', () => {
  it.each([['Enter', pressEnter], ['空白鍵', pressSpace]])('焦點在關閉鈕時按%s可以關閉，按下與放開都不送往遠端', async (_name, pressKey) => {
    const rdp = await open(RDP)
    await copyOn(rdp, 'R')
    closeButton().focus()
    await pressKey()
    expect(cards()).toHaveLength(0)
    expect(rdp.sendKeyEvent).not.toHaveBeenCalled()
  })

  it('按住 Enter 不放：不送往遠端，也不會接著關掉下一張', async () => {
    const rdp = await open(RDP)
    const vnc = await open(VNC)
    await copyOn(rdp, 'R')
    await copyOn(vnc, 'V')
    closeButton().focus()
    enterDown()
    await flushPromises()
    for (let i = 0; i < 3; i++) enterDown({ repeat: true })
    await flushPromises()
    expect(texts()).toEqual([said('vnc-test')])
    key('keyup', 'Enter', 'Enter')
    enterDown()
    await flushPromises()
    for (let i = 0; i < 3; i++) enterDown({ repeat: true })
    key('keyup', 'Enter', 'Enter')
    expect([cards().length, document.activeElement === display(1)]).toEqual([0, true])
    expect(vnc.sendKeyEvent).not.toHaveBeenCalled()
  })

  it('Tab 走得動：不取消瀏覽器的預設動作', async () => {
    const rdp = await open(RDP)
    await copyOn(rdp, 'R')
    closeButton().focus()
    expect(key('keydown', 'Tab', 'Tab').defaultPrevented).toBe(false)
    expect(rdp.sendKeyEvent).not.toHaveBeenCalled()
  })

  it('關閉後焦點到下一張的關閉鈕；沒有下一張時到遠端畫面，接著按的鍵送往遠端', async () => {
    const rdp = await open(RDP)
    const vnc = await open(VNC)
    await copyOn(rdp, 'R')
    await copyOn(vnc, 'V')
    closeButton().focus()
    await pressEnter()
    expect(document.activeElement).toBe(closeButton())
    expect(vnc.sendKeyEvent).not.toHaveBeenCalled()
    await pressEnter()
    expect(document.activeElement).toBe(display(1))
    typeLetter()
    expect(vnc.sendKeyEvent.mock.calls).toEqual([[1, 0x61], [0, 0x61]])
    expect(rdp.sendKeyEvent).not.toHaveBeenCalled()
  })

  it('目前是文字終端機時，關閉後焦點回到終端機', async () => {
    const rdp = await open(RDP)
    await open(SSH)
    await copyOn(rdp, 'R')
    closeButton().focus()
    await pressEnter()
    expect(document.activeElement).toBe(wrapper.find('.terminal-input').element)
    expect(rdp.sendKeyEvent).not.toHaveBeenCalled()
  })

  it.each([
    ['取回', async (client) => { await toolButton(0, 'copy-remote').trigger('click'); return client }],
    ['連線結束', async (client) => { client.onstatechange(5) }],
  ])('有焦點的卡片因%s而消失時，焦點同樣移到遠端畫面', async (_name, remove) => {
    const rdp = await open(RDP)
    await copyOn(rdp, 'R')
    closeButton().focus()
    await remove(rdp)
    await flushPromises()
    expect(cards()).toHaveLength(0)
    expect(document.activeElement).toBe(display(0))
  })

  it('焦點不在卡片內時，出現與消失都不移動焦點', async () => {
    const rdp = await open(RDP)
    const target = toolButton(0, 'paste').element
    target.focus()
    await copyOn(rdp, 'R')
    expect(document.activeElement).toBe(target)
    closeButton().click()
    await flushPromises()
    expect([cards().length, document.activeElement === target]).toEqual([0, true])
  })

  it('圖形頁籤：從工具列最後一顆按鈕按 Tab，依序走到每張卡的關閉鈕，再到遠端畫面', async () => {
    const rdp = await open(RDP)
    const vnc = await open(VNC)
    await copyOn(rdp, 'R')
    await copyOn(vnc, 'V')
    const last = panel(1).findAll('.client-toolbar button').at(-1).element
    last.focus()
    expect([pressTab(), pressTab()]).toEqual([closeButton(0), closeButton(1)])
    expect([pressTab({ shiftKey: true }), pressTab({ shiftKey: true })]).toEqual([closeButton(0), last])
    expect([pressTab(), pressTab(), pressTab()]).toEqual([closeButton(0), closeButton(1), display(1)])
    expect(vnc.sendKeyEvent).not.toHaveBeenCalled()
    expect(rdp.sendKeyEvent).not.toHaveBeenCalled()
  })

  it('文字終端機頁籤：從頁籤列最後一顆按鈕按 Tab，依序走到每張卡的關閉鈕，再到終端機', async () => {
    const rdp = await open(RDP)
    const vnc = await open(VNC)
    await open(SSH)
    await copyOn(rdp, 'R')
    await copyOn(vnc, 'V')
    tabStops().filter((el) => !el.closest('.tab-panels')).at(-1).focus()
    expect([pressTab(), pressTab(), pressTab()]).toEqual([closeButton(0), closeButton(1), wrapper.find('.terminal-input').element])
  })

  it('用 Tab 走到最後一張並關閉：前面還有卡片時到前面那張，都關完才到遠端畫面', async () => {
    const rdp = await open(RDP)
    const vnc = await open(VNC)
    await copyOn(rdp, 'R')
    await copyOn(vnc, 'V')
    panel(1).findAll('.client-toolbar button').at(-1).element.focus()
    pressTab()
    pressTab()
    await pressEnter()
    expect(texts()).toEqual([said('rdp-test')])
    expect(document.activeElement).toBe(closeButton())
    await pressEnter()
    expect(document.activeElement).toBe(display(1))
  })

  it.each([
    ['遠端畫面', async () => {}, () => display(1)],
    ['文字終端機', () => open(SSH), () => wrapper.find('.terminal-input').element],
  ])('焦點在%s時，卡片出現與消失都不讓它失去焦點', async (_name, prepare, find) => {
    const rdp = await open(RDP)
    await open(VNC)
    await prepare()
    const target = find()
    target.focus()
    const lost = vi.fn()
    target.addEventListener('blur', lost)
    await copyOn(rdp, 'R')
    expect(cards()).toHaveLength(1)
    rdp.onstatechange(5)
    await flushPromises()
    expect(cards()).toHaveLength(0)
    expect([document.activeElement === target, lost.mock.calls.length]).toEqual([true, 0])
  })

  it('用滑鼠關閉不改變最近一次動作：原本在操作的連線仍可直接放進本機', async () => {
    const rdp = await open(RDP)
    const vnc = await open(VNC)
    await copyOn(rdp, 'R')
    const down = (el) => el.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))
    down(display(1))
    down(display(1))
    down(closeButton())
    closeButton().click()
    await flushPromises()
    await copyOn(vnc, 'V')
    expect([cards().length, local]).toEqual([0, 'V'])
  })
})
