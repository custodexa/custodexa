// 圖形連線的檔案按鈕、面板、上傳與斷線詢問。佇列與進度見 useSessionDownloads.spec.js。
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus, { ElMessage, ElMessageBox } from 'element-plus'

enableAutoUnmount(afterEach)

vi.mock('@/api/files', () => ({ getTransferCapabilities: vi.fn() }))
vi.mock('@/api/connect', () => ({ createConnectTokenWithConsent: vi.fn().mockResolvedValue({ connect_token: 'test' }) }))
vi.mock('@/api/sessionDownloads', () => ({
  listSessionFiles: vi.fn(),
  getSessionDownloads: vi.fn(),
  requestSessionDownload: vi.fn(),
  cancelSessionDownload: vi.fn(),
  submitDownloadForm: vi.fn(),
}))

const { clients, streams } = vi.hoisted(() => ({ clients: [], streams: [] }))

import { getTransferCapabilities } from '@/api/files'
import { getSessionDownloads, listSessionFiles, requestSessionDownload, submitDownloadForm } from '@/api/sessionDownloads'

// 鍵盤與寫檔用隨附的真實程式庫，其餘以替身取代：寫檔的錯誤只從哪個回呼出來，替身說了不算
const source = readFileSync(resolve(process.cwd(), 'public/guacamole-1.5.5.min.js'), 'utf8')
const { Keyboard, BlobWriter, Status } = new Function(`${source}; return Guacamole;`)()

const newStream = () => {
  const stream = { sendBlob: vi.fn(), sendEnd: vi.fn(), onack: null }
  streams.push(stream)
  return stream
}
class ClientMock {
  static State = { CONNECTING: 1, CONNECTED: 3, DISCONNECTED: 5 }
  constructor(tunnel) {
    clients.push(this)
    this.tunnel = tunnel
    const element = document.createElement('div')
    this.getDisplay = () => ({ getElement: () => element, getWidth: () => 800, getHeight: () => 600, getScale: () => 1, scale() {} })
    this.createFileStream = vi.fn(newStream)
    this.sendKeyEvent = vi.fn()
    this.sendSize = vi.fn()
    this.connect = vi.fn()
    this.disconnect = vi.fn()
  }
}
window.Guacamole = {
  WebSocketTunnel: class { constructor() { this.uuid = '42' } },
  Client: ClientMock,
  Mouse: class {},
  Keyboard,
  BlobWriter,
}

const { default: GuacamoleClient } = await import('../GuacamoleClient.vue')

const CAPS = { clipboard_send: true, clipboard_recv: true, file_upload: true, file_download: true, file_delete: true }
const caps = (over = {}) => ({ capabilities: { ...CAPS, ...over } })
const statusOf = (over = {}) => ({ via: 'rdp-shared', shared_drive: 'available', file_account: '', downloads: [], ...over })
const POLICY = '此操作已被安全政策禁止（資料傳輸管控）'

let resizeCallback
let wrapper
const btn = (id) => wrapper.find(`[data-test="${id}-button"]`)
const off = (id) => btn(id).attributes('aria-disabled') === 'true'
const notice = () => wrapper.find('[data-test="file-notice"]')
const panel = () => wrapper.findComponent({ name: 'SessionFilePanel' })

async function connect(props = {}) {
  wrapper = mount(GuacamoleClient, {
    attachTo: document.body, props: { assetId: 7, protocol: 'rdp', assetName: 'win', ...props }, global: { plugins: [ElementPlus] },
  })
  resizeCallback([{ contentRect: { width: 800, height: 600 } }])
  await flushPromises()
  clients.at(-1).onstatechange(3)
  await flushPromises()
  return clients.at(-1)
}
async function observe(payload) {
  getTransferCapabilities.mockResolvedValue(payload)
  await vi.advanceTimersByTimeAsync(30000)
  await flushPromises()
}
async function enqueue(...names) {
  if (!panel().exists()) await btn('download').trigger('click')
  for (const name of names) panel().vm.$emit('download', { path: name, name, folder: '', size: 1000 })
  await flushPromises()
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] })
  clients.length = 0
  streams.length = 0
  getTransferCapabilities.mockReset().mockResolvedValue(caps())
  getSessionDownloads.mockReset().mockResolvedValue(statusOf())
  listSessionFiles.mockReset().mockResolvedValue({ path: '', entries: [], total: 0, truncated: false, skipped: 0 })
  requestSessionDownload.mockReset().mockResolvedValue({ transfer: 1, ticket: 'secret-ticket', size: 1000 })
  submitDownloadForm.mockReset()
  vi.stubGlobal('ResizeObserver', class {
    constructor(callback) { this.callback = callback }
    observe(element) { if (element.classList.contains('display-container')) resizeCallback = this.callback }
    unobserve() {}
    disconnect() {}
  })
})
afterEach(() => {
  wrapper?.unmount()
  ElMessage.closeAll()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
  document.body.innerHTML = ''
})

describe('按鈕', () => {
  it('連線後以通道的連線編號查一次狀態；沒有收到遠端磁碟的宣告時仍可上傳', async () => {
    await connect()
    expect(getSessionDownloads.mock.calls).toEqual([['42']])
    expect([off('upload'), off('download')]).toEqual([false, false])
    await vi.advanceTimersByTimeAsync(20000)
    expect(getSessionDownloads).toHaveBeenCalledTimes(1)
  })

  it('第一次查詢中停用並說明，失敗後可按，恢復後照狀態', async () => {
    let reject
    getSessionDownloads.mockReturnValueOnce(new Promise((_r, j) => { reject = j }))
    await connect()
    expect([off('upload'), off('download')]).toEqual([true, true])
    expect(btn('download').attributes('aria-label')).toContain('正在取得檔案傳輸狀態…')
    reject(new Error('network'))
    await flushPromises()
    expect([off('upload'), off('download')]).toEqual([false, false])
    getSessionDownloads.mockResolvedValue(statusOf({ via: '', shared_drive: 'not_configured' }))
    await vi.advanceTimersByTimeAsync(5000)
    await flushPromises()
    expect([off('upload'), off('download')]).toEqual([false, true])
    expect(btn('download').attributes('aria-label')).toContain('這個部署沒有啟用檔案下載，請洽管理員。')
  })

  it.each([
    ['low_space', '伺服器空間不足，這次連線沒有 Shared 磁碟，不能上傳或下載檔案。', '請洽管理員，空間恢復後重新連線。'],
    ['unavailable', '伺服器的檔案傳輸目錄無法使用，這次連線沒有 Shared 磁碟，不能上傳或下載檔案。', '請洽管理員，修復後重新連線。'],
  ])('%s：兩個都停用並附原因與作法，鍵盤聚焦讀得到；訊息只寫第一句，數秒後消失', async (sharedDrive, first, second) => {
    getSessionDownloads.mockResolvedValue(statusOf({ via: '', shared_drive: sharedDrive }))
    await connect()
    const focused = document.activeElement
    for (const id of ['upload', 'download']) {
      expect(off(id)).toBe(true)
      expect(btn(id).attributes('disabled')).toBeUndefined()
      expect(btn(id).attributes('aria-label')).toContain(first + second)
      btn(id).element.focus()
      expect(document.activeElement).toBe(btn(id).element)
      await vi.advanceTimersByTimeAsync(300)
      await flushPromises()
      expect([...document.querySelectorAll('.file-tool-tip')].some((el) => el.textContent.includes(first + second))).toBe(true)
    }
    const picker = vi.spyOn(wrapper.find('input[type="file"]').element, 'click')
    await btn('upload').trigger('click')
    await btn('download').trigger('click')
    expect(picker).not.toHaveBeenCalled()
    expect(panel().exists()).toBe(false)
    expect(focused).toBe(document.body)
    await vi.advanceTimersByTimeAsync(10000)
    expect(notice().exists()).toBe(false)
  })

  it('剛連上的訊息不接收滑鼠、不移動焦點、不改變送往遠端的尺寸', async () => {
    getSessionDownloads.mockResolvedValue(statusOf({ via: '', shared_drive: 'low_space' }))
    const client = await connect()
    expect(notice().text()).toBe('伺服器空間不足，這次連線沒有 Shared 磁碟，不能上傳或下載檔案。')
    expect(document.activeElement).toBe(document.body)
    expect(client.sendSize).not.toHaveBeenCalled()
    const css = readFileSync(resolve(process.cwd(), 'src/components/GuacamoleClient.vue'), 'utf8')
    expect(css.match(/\.file-notice \{[^}]*\}/)[0]).toMatch(/position: absolute;[^}]*pointer-events: none;/s)
  })

  it('兩個方向都被政策關閉時不提空間；只有一個方向時各說各的', async () => {
    getSessionDownloads.mockResolvedValue(statusOf({ via: '', shared_drive: 'low_space' }))
    getTransferCapabilities.mockResolvedValue(caps({ file_upload: false, file_download: false }))
    await connect()
    expect(notice().exists()).toBe(false)
    expect(btn('upload').attributes('aria-label')).toBe(`上傳檔案 ${POLICY}`)
    expect(btn('download').attributes('aria-label')).toBe(`下載檔案 ${POLICY}`)
    await observe(caps({ file_upload: false }))
    expect(btn('upload').attributes('aria-label')).toContain(POLICY)
    expect(btn('download').attributes('aria-label')).toContain('伺服器空間不足')
  })

  it('VNC 沒有啟用檔案傳輸時不顯示下載', async () => {
    getSessionDownloads.mockResolvedValue(statusOf({ via: '', shared_drive: '' }))
    await connect({ protocol: 'vnc' })
    expect([btn('upload').exists(), btn('download').exists()]).toEqual([false, false])
  })
})

describe('面板', () => {
  it('開關面板不改變遠端尺寸，下載繼續；關閉後焦點回到按鈕', async () => {
    const client = await connect()
    await enqueue('a.log', 'b.log')
    expect(btn('download').text()).toBe('下載檔案2')
    expect(btn('download').attributes('aria-expanded')).toBe('true')
    panel().vm.$emit('close')
    await flushPromises()
    expect(panel().exists()).toBe(false)
    expect(document.activeElement).toBe(btn('download').element)
    expect(btn('download').text()).toBe('下載檔案2')
    expect(wrapper.emitted('downloads-change').at(-1)).toEqual([2])
    expect(client.sendSize).not.toHaveBeenCalled()
  })

  it('表單送往固定存在的 iframe，票證不出現在頁面與網址', async () => {
    await connect()
    await enqueue('a.log')
    const { frameName } = submitDownloadForm.mock.calls[0][0]
    panel().vm.$emit('close')
    await flushPromises()
    expect(wrapper.find('iframe').attributes('name')).toBe(frameName)
    expect(document.documentElement.outerHTML + location.href).not.toContain('secret-ticket')
  })

  it('政策收緊：還有紀錄時按鈕可按，清除後停用；重新開放後恢復', async () => {
    await connect()
    await enqueue('a.log')
    await observe(caps({ file_download: false }))
    expect(off('download')).toBe(false)
    expect(panel().props('canDownload')).toBe(false)
    getSessionDownloads.mockResolvedValue(statusOf({ downloads: [{ transfer: 1, state: 'ended', completed: true, released: true, size: 1000, sent: 1000 }] }))
    await vi.advanceTimersByTimeAsync(1000)
    await flushPromises()
    expect(off('download')).toBe(false)
    panel().vm.$emit('clear')
    await flushPromises()
    expect(off('download')).toBe(true)
    expect(btn('download').attributes('aria-label')).toBe(`下載檔案 ${POLICY}`)
    await observe(caps())
    expect(off('download')).toBe(false)
  })

  it.each(['rdp', 'vnc'])('%s：連線時上傳與下載都關閉，之後只開放下載，同一次連線就能下載', async (protocol) => {
    getTransferCapabilities.mockResolvedValue(caps({ file_upload: false, file_download: false }))
    if (protocol === 'vnc') getSessionDownloads.mockResolvedValue(statusOf({ via: 'vnc-sftp', shared_drive: '', file_account: 'ops' }))
    const client = await connect({ protocol })
    // VNC 的上傳按鈕要等遠端檔案系統的宣告才出現
    if (protocol === 'vnc') client.onfilesystem({}, 'disk')
    await flushPromises()
    expect([off('upload'), off('download')]).toEqual([true, true])
    await btn('download').trigger('click')
    expect(panel().exists()).toBe(false)
    await observe(caps({ file_upload: false }))
    expect([off('upload'), off('download')]).toEqual([true, false])
    await enqueue('a.log')
    expect(panel().props('canDownload')).toBe(true)
    expect(submitDownloadForm).toHaveBeenCalledTimes(1)
    expect(clients).toHaveLength(1)
  })

  it('政策收緊時排隊中的不再等待：立即寫明原因，按鈕上只剩進行中的；重試時前面還有下載就不排隊', async () => {
    await connect()
    getSessionDownloads.mockResolvedValue(statusOf({ downloads: [{ transfer: 1, state: 'sending', released: true, completed: false, size: 1000, sent: 10 }] }))
    await enqueue('a.log', 'b.log')
    expect(btn('download').text()).toBe('下載檔案2')
    await observe(caps({ file_download: false }))
    const states = () => panel().props('rows').map((r) => [r.status, r.reason])
    expect(states()[1]).toEqual(['notStarted', 'global_policy'])
    expect(btn('download').text()).toBe('下載檔案1')
    panel().vm.$emit('retry', panel().props('rows')[1].id)
    await flushPromises()
    expect(states()[1]).toEqual(['notStarted', 'global_policy'])
    expect(requestSessionDownload).toHaveBeenCalledTimes(1)
  })

  it('伺服器以政策擋下時立即顯示，不等下一次查詢', async () => {
    await connect()
    requestSessionDownload.mockRejectedValue({ response: { data: { code: 'RULE_TRANSFER_DENIED' } } })
    await enqueue('a.log')
    expect(panel().props('canDownload')).toBe(false)
  })

  it('能力查詢失敗時沿用上次的結果並標示', async () => {
    await connect()
    await btn('download').trigger('click')
    await observe(null)
    expect(panel().props()).toMatchObject({ canDownload: true, capabilitiesStale: true })
  })

  it('最近一次是禁止、之後查詢失敗：按鈕打不開面板，由按鈕說明這是上次的結果；查到後拿掉', async () => {
    await connect()
    await observe(caps({ file_download: false }))
    expect(btn('download').attributes('aria-label')).toBe(`下載檔案 ${POLICY}`)
    await observe(null)
    const label = `下載檔案 還沒取得最新的傳輸權限，目前依上次的結果顯示。${POLICY}`
    expect(btn('download').attributes('aria-label')).toBe(label)
    btn('download').element.focus()
    await vi.advanceTimersByTimeAsync(300)
    await flushPromises()
    expect([...document.querySelectorAll('.file-tool-tip')].some((el) => label.endsWith(el.textContent.trim()))).toBe(true)
    await observe(caps({ file_download: false }))
    expect(btn('download').attributes('aria-label')).toBe(`下載檔案 ${POLICY}`)
  })

  it('上傳最近一次是禁止、之後查詢失敗：說明這是上次的結果；連線時就關閉而已開放的不寫', async () => {
    await connect()
    await observe(caps({ file_upload: false }))
    expect(btn('upload').attributes('aria-label')).toBe(`上傳檔案 ${POLICY}`)
    await observe(null)
    expect(btn('upload').attributes('aria-label')).toBe(`上傳檔案 還沒取得最新的傳輸權限，目前依上次的結果顯示。${POLICY}`)
    wrapper.unmount()
    getTransferCapabilities.mockResolvedValue(caps({ file_upload: false }))
    await connect()
    await observe(caps())
    await observe(null)
    expect(btn('upload').attributes('aria-label')).toBe(`上傳檔案 ${POLICY}`)
  })

  // 打開面板會另外查一次，和定期查詢可以同時在途
  async function twoReads() {
    const pending = []
    getTransferCapabilities.mockImplementation(() => new Promise((resolve, reject) => { pending.push({ resolve, reject }) }))
    await vi.advanceTimersByTimeAsync(30000)
    await btn('download').trigger('click')
    await flushPromises()
    expect(pending).toHaveLength(2)
    return pending
  }

  it('較早送出的查詢晚回來：不蓋過政策拒絕', async () => {
    await connect()
    requestSessionDownload.mockRejectedValue({ response: { data: { code: 'RULE_TRANSFER_DENIED' } } })
    const [older, newer] = await twoReads()
    await enqueue('a.log')
    expect(panel().props('canDownload')).toBe(false)
    older.resolve(caps())
    newer.resolve(caps())
    await flushPromises()
    expect(panel().props()).toMatchObject({ canDownload: false, capabilitiesStale: false })
    await observe(caps())
    expect(panel().props('canDownload')).toBe(true)
  })

  it('較早送出的查詢晚回來：失敗不把較新的結果標成過期，成功不把較新的失敗當成已更新', async () => {
    await connect()
    const [older, newer] = await twoReads()
    newer.resolve(caps({ file_download: false }))
    await flushPromises()
    older.reject(new Error('timeout'))
    await flushPromises()
    expect(panel().exists() && panel().props()).toMatchObject({ canDownload: false, capabilitiesStale: false })
    panel().vm.$emit('close')
    getTransferCapabilities.mockResolvedValue(caps())
    await observe(caps())
    const [first, second] = await twoReads()
    second.reject(new Error('timeout'))
    await flushPromises()
    first.resolve(caps())
    await flushPromises()
    expect(panel().props('capabilitiesStale')).toBe(true)
  })

  it('斷線後報讀區清空；重新連線不念上一次的結果', async () => {
    const client = await connect()
    await enqueue('a.log')
    const region = wrapper.find('[data-test="download-announcer"]')
    expect(region.text()).toContain('a.log')
    client.onstatechange(5)
    await flushPromises()
    expect(wrapper.find('[data-test="download-announcer"]').element).toBe(region.element)
    expect(region.element.textContent.trim()).toBe('')
  })

  it('連續兩次同檔同結果都報讀：重試後立刻又被政策擋下，文字相同仍有新的節點', async () => {
    await connect()
    requestSessionDownload.mockRejectedValue({ response: { data: { code: 'RULE_TRANSFER_DENIED' } } })
    await enqueue('a.log')
    const node = () => wrapper.find('[data-test="download-announcer"]').element.firstElementChild
    const first = node()
    expect(first.textContent).toContain('a.log')
    panel().vm.$emit('retry', panel().props('rows')[0].id)
    await flushPromises()
    expect(node().textContent).toBe(first.textContent)
    expect(node()).not.toBe(first)
  })

  it('報讀：前面還有下載時重試，立刻又得到同一個結果，仍有新的節點', async () => {
    await connect()
    getSessionDownloads.mockResolvedValue(statusOf({ downloads: [{ transfer: 1, state: 'sending', released: true, completed: false, size: 1000, sent: 10 }] }))
    await enqueue('a.log', 'b.log')
    await observe(caps({ file_download: false }))
    const node = () => wrapper.find('[data-test="download-announcer"]').element.firstElementChild
    const first = node()
    expect(first.textContent).toMatch(/^b\.log 沒有開始/)
    panel().vm.$emit('retry', panel().props('rows')[1].id)
    await flushPromises()
    expect(node().textContent).toBe(first.textContent)
    expect(node()).not.toBe(first)
  })

  it('狀態改變播報一次，每秒的進度不播報', async () => {
    await connect()
    await enqueue('a.log')
    const said = () => wrapper.find('[data-test="download-announcer"]').text()
    expect(said()).toContain('a.log 等待瀏覽器開始下載')
    const sending = (sent) => statusOf({ downloads: [{ transfer: 1, state: 'sending', released: true, size: 1000, sent }] })
    getSessionDownloads.mockResolvedValue(sending(100))
    await vi.advanceTimersByTimeAsync(1000)
    await flushPromises()
    const first = said()
    expect(first).toContain('10%')
    getSessionDownloads.mockResolvedValue(sending(700))
    await vi.advanceTimersByTimeAsync(1000)
    await flushPromises()
    expect(wrapper.find('[role="progressbar"]').attributes('aria-valuenow')).toBe('70')
    expect(said()).toBe(first)
  })
})

describe('斷線', () => {
  it('沒有下載時直接斷線', async () => {
    const confirm = vi.spyOn(ElMessageBox, 'confirm')
    const client = await connect()
    await wrapper.find('.client-toolbar .el-button--danger').trigger('click')
    expect(confirm).not.toHaveBeenCalled()
    expect(client.disconnect).toHaveBeenCalled()
  })

  it('還有下載時先問，數字與按鈕相同；繼續使用時不變，確認才斷線並清空', async () => {
    const confirm = vi.spyOn(ElMessageBox, 'confirm').mockRejectedValueOnce('cancel').mockResolvedValueOnce('confirm')
    const client = await connect()
    await enqueue('a.log', 'b.log')
    const disconnect = wrapper.find('.client-toolbar .el-button--danger')
    await disconnect.trigger('click')
    await flushPromises()
    expect(confirm.mock.calls[0].slice(0, 2)).toEqual(['還有 2 個檔案沒有下載完，斷線會停止下載。', '現在要斷線嗎？'])
    expect(confirm.mock.calls[0][2]).toMatchObject({ confirmButtonText: '斷線', cancelButtonText: '繼續使用' })
    expect(client.disconnect).not.toHaveBeenCalled()
    await disconnect.trigger('click')
    await flushPromises()
    expect(client.disconnect).toHaveBeenCalled()
    expect(panel().exists()).toBe(false)
    expect(wrapper.emitted('downloads-change').at(-1)).toEqual([0])
  })

  it.each([['斷線', (c) => c.onstatechange(5)], ['錯誤', (c) => c.onerror({ code: 519, message: 'x' })]])('遠端%s後停止查詢並關閉面板', async (_name, end) => {
    const client = await connect()
    await enqueue('a.log')
    end(client)
    await flushPromises()
    getSessionDownloads.mockClear()
    await vi.advanceTimersByTimeAsync(10000)
    expect(getSessionDownloads).not.toHaveBeenCalled()
    expect(panel().exists()).toBe(false)
  })
})

describe('上傳', () => {
  const OK = new Status(0, 'OK')
  // 選檔後停在等待第一個確認；內容預設一塊就送得完
  async function pick(protocol = 'rdp', client = null, data = 'x') {
    const target = client || await connect({ protocol })
    const message = vi.spyOn(ElMessage, 'error')
    const input = wrapper.find('input[type="file"]')
    Object.defineProperty(input.element, 'files', { configurable: true, value: [new File([data], '設定 1.zip', { type: '' })] })
    await input.trigger('change')
    return { client: target, message, stream: streams.at(-1) }
  }
  const sent = (stream, n) => vi.waitFor(() => expect(stream.sendBlob).toHaveBeenCalledTimes(n))
  // 收到第一個確認、第一塊已送出
  async function upload(protocol, client, data) {
    const picked = await pick(protocol, client, data)
    picked.stream.onack(OK)
    await sent(picked.stream, 1)
    return picked
  }
  // 等到已經開始的讀檔全部結束：不等的話，「沒有送內容」只是還沒讀完
  let reading = 0
  beforeEach(() => {
    const read = FileReader.prototype.readAsArrayBuffer
    reading = 0
    vi.spyOn(FileReader.prototype, 'readAsArrayBuffer').mockImplementation(function (blob) {
      reading++
      this.addEventListener('loadend', () => { reading-- }, { once: true })
      return read.call(this, blob)
    })
  })
  const settle = async () => {
    await flushPromises()
    await vi.waitFor(() => expect(reading).toBe(0))
    await flushPromises()
  }
  const received = (stream) => stream.sendBlob.mock.calls.map(([data]) => atob(data)).join('')
  const BIG = Array.from({ length: 20000 }, (_, i) => String.fromCharCode(97 + i % 23)).join('') // 四塊
  const shown = () => [...document.querySelectorAll('.el-message--error')].map((el) => el.textContent)

  it('RDP 以檔案串流送出，不需要遠端磁碟的宣告', async () => {
    const { client, stream } = await upload()
    expect(client.createFileStream).toHaveBeenCalledWith('application/octet-stream', '設定 1.zip')
    expect(stream.sendBlob).toHaveBeenCalledTimes(1)
    stream.onack(new Status(0, 'OK'))
    expect(stream.sendEnd).toHaveBeenCalledTimes(1)
  })

  it('VNC 仍走遠端檔案系統', async () => {
    const client = await connect({ protocol: 'vnc', sftpEnabled: true })
    const object = { createOutputStream: vi.fn(newStream) }
    client.onfilesystem(object, 'sftp')
    await flushPromises()
    await upload('vnc', client)
    expect(object.createOutputStream).toHaveBeenCalledWith('application/octet-stream', '/設定 1.zip')
    expect(client.createFileStream).not.toHaveBeenCalled()
  })

  it('收到第一個確認之前不送內容；多塊的檔案逐塊送完，只結束一次', async () => {
    const { stream } = await pick('rdp', null, BIG)
    await settle()
    expect(stream.sendBlob).not.toHaveBeenCalled()
    stream.onack(OK)
    for (let n = 1; n <= 4; n++) {
      await sent(stream, n)
      await settle()
      expect(stream.sendBlob).toHaveBeenCalledTimes(n) // 上一塊確認之前不送下一塊
      expect(stream.sendEnd).not.toHaveBeenCalled()
      stream.onack(OK)
    }
    expect(stream.sendEnd).toHaveBeenCalledTimes(1)
    expect(received(stream)).toBe(BIG)
    expect(document.querySelectorAll('.el-message--success')).toHaveLength(2) // 已連線、已上傳
  })

  it.each([['開始前', 0], ['傳送中', 1]])('%s兩個確認連續到達：不中斷，內容不重複也不缺', async (_name, before) => {
    const { stream } = await pick('rdp', null, BIG)
    if (before) { stream.onack(OK); await sent(stream, 1) }
    // 程式庫在確認的回呼裡丟出例外，整條連線會被關閉
    expect(() => { stream.onack(OK); stream.onack(OK) }).not.toThrow()
    for (let n = before + 1; n <= 4; n++) { await sent(stream, n); stream.onack(OK) }
    expect(received(stream)).toBe(BIG)
    expect(stream.sendEnd).toHaveBeenCalledTimes(1)
  })

  it('第一個確認就是錯誤：不送內容，也不送結束指令，只提示一次', async () => {
    const { stream, message } = await pick('rdp', null, BIG)
    stream.onack(new Status(771, 'FAIL (CANNOT OPEN)'))
    stream.onack(OK)
    await settle()
    expect(stream.sendBlob).not.toHaveBeenCalled()
    expect(stream.sendEnd).not.toHaveBeenCalled()
    expect(message).toHaveBeenCalledTimes(1)
  })

  it('空檔案：沒有內容，確認後送出結束指令並提示完成', async () => {
    const { stream } = await pick('rdp', null, '')
    expect(stream.sendEnd).not.toHaveBeenCalled()
    stream.onack(OK)
    await settle()
    expect(stream.sendBlob).not.toHaveBeenCalled()
    expect(stream.sendEnd).toHaveBeenCalledTimes(1)
    expect([...document.querySelectorAll('.el-message--success')].at(-1).textContent).toContain('設定 1.zip')
  })

  it.each([['開始', pick], ['其中一塊', upload]])('%s的確認一直沒有到：提示失敗，之後才到的確認不再送內容', async (_name, start) => {
    const { stream, message } = await start('rdp', null, BIG)
    const before = stream.sendBlob.mock.calls.length
    await vi.advanceTimersByTimeAsync(59000)
    expect(message).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(2000)
    expect(message.mock.calls).toEqual([[expect.stringContaining('設定 1.zip')]])
    stream.onack(OK)
    await settle()
    expect(stream.sendBlob).toHaveBeenCalledTimes(before)
    expect(stream.sendEnd).not.toHaveBeenCalled()
    expect(message).toHaveBeenCalledTimes(1)
  })

  it('每塊都有確認就不算逾時，總時間不限', async () => {
    const { stream, message } = await upload('rdp', null, BIG)
    for (let n = 2; n <= 4; n++) { await vi.advanceTimersByTimeAsync(50000); stream.onack(OK); await sent(stream, n) }
    stream.onack(OK)
    expect(stream.sendEnd).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(120000)
    expect(message).not.toHaveBeenCalled()
  })

  it.each([['第一塊', pick, 0], ['下一塊', upload, 1]])('讀取本機檔案的%s超過 60 秒：不算等待確認，讀完後照常送完', async (_name, start, before) => {
    const { stream, message } = await start('rdp', null, BIG)
    const read = FileReader.prototype.readAsArrayBuffer
    let resume
    FileReader.prototype.readAsArrayBuffer.mockImplementationOnce(function (blob) { resume = () => read.call(this, blob) })
    stream.onack(OK)
    await vi.advanceTimersByTimeAsync(180000)
    expect(message).not.toHaveBeenCalled()
    expect(stream.sendBlob).toHaveBeenCalledTimes(before)
    resume()
    for (let n = before + 1; n <= 4; n++) { await sent(stream, n); stream.onack(OK) }
    expect(received(stream)).toBe(BIG)
    expect(stream.sendEnd).toHaveBeenCalledTimes(1)
  })

  it.each([
    ['遠端斷線', (c) => c.onstatechange(5)],
    ['連線錯誤', (c) => c.onerror({ code: 519, message: 'x' })],
    ['使用者斷線', () => wrapper.find('.client-toolbar .el-button--danger').trigger('click')],
  ])('上傳途中%s：提示上傳失敗一次，不再送內容', async (_name, end) => {
    const { client, stream, message } = await upload('rdp', null, BIG)
    stream.onack(OK) // 下一塊正在讀取
    await end(client)
    await settle()
    expect(message.mock.calls.filter(([m]) => String(m).includes('上傳失敗'))).toEqual([['上傳失敗：未連線']])
    expect(stream.sendBlob).toHaveBeenCalledTimes(1)
    expect(stream.sendEnd).not.toHaveBeenCalled()
  })

  it('已完成的上傳，斷線時不再提示；同一個檔案可以再選一次', async () => {
    const { client, stream, message } = await upload()
    stream.onack(OK)
    expect(wrapper.find('input[type="file"]').element.value).toBe('')
    const again = await upload('rdp', client)
    expect(again.stream).not.toBe(stream)
    again.stream.onack(OK)
    expect(again.stream.sendEnd).toHaveBeenCalledTimes(1)
    client.onstatechange(5)
    await settle()
    expect(message).not.toHaveBeenCalled()
  })

  it('空間不足：指出檔名，停留到使用者關閉，按鈕保持可按', async () => {
    const { stream } = await pick()
    stream.onack(new Status(513, 'shared_low_space'))
    // 被擋的串流後面送出的內容也會各回一次錯誤
    stream.onack(new Status(513, 'shared_low_space'))
    await vi.advanceTimersByTimeAsync(60000)
    await flushPromises()
    expect(shown().join()).toBe('沒有上傳「設定 1.zip」：伺服器空間不足。請稍後再試，或洽管理員。下載不受影響。')
    expect(document.querySelector('.el-message--error .el-message__closeBtn')).not.toBeNull()
    expect(document.querySelector('.el-message--info')).toBeNull()
    expect(off('upload')).toBe(false)
  })

  it('政策與閘道寫檔失敗用不同的句子，即使狀態碼相同', async () => {
    const denied = await pick()
    denied.stream.onack(new Status(771, 'global_policy'))
    expect(denied.message).toHaveBeenLastCalledWith('檔案傳輸已被安全政策禁止（資料傳輸管控）')
    expect(denied.stream.sendEnd).not.toHaveBeenCalled()
    const broken = await upload('rdp', denied.client)
    broken.stream.onack(new Status(771, 'FAIL (CANNOT OPEN)'))
    expect(broken.message.mock.calls.at(-1)[0]).toContain('設定 1.zip')
    expect(broken.message.mock.calls.at(-1)[0]).not.toContain('安全政策')
    // 送了結束指令，沒寫完的檔案會被當成已完整送達
    expect(broken.stream.sendEnd).not.toHaveBeenCalled()
  })
})

describe('鍵盤', () => {
  const press = (el, type) => el.dispatchEvent(new KeyboardEvent(type, { key: 'Enter', code: 'Enter', keyCode: 13, bubbles: true, cancelable: true }))

  it('面板內的按下與放開都不送往遠端，點回畫面後恢復', async () => {
    const client = await connect()
    await btn('download').trigger('click')
    await flushPromises()
    const refresh = wrapper.find('[data-test="refresh"]').element
    refresh.focus()
    press(refresh, 'keydown')
    press(refresh, 'keyup')
    expect(client.sendKeyEvent).not.toHaveBeenCalled()
    const display = wrapper.find('.display-container').element
    display.focus()
    press(display, 'keydown')
    press(display, 'keyup')
    expect(client.sendKeyEvent.mock.calls).toEqual([[1, 0xff0d], [0, 0xff0d]])
  })

  it('關閉面板後焦點在下載按鈕；按下遠端畫面就把焦點移過去，打字送往遠端', async () => {
    const client = await connect()
    await btn('download').trigger('click')
    await flushPromises()
    await wrapper.find('.fp-close').trigger('click')
    await flushPromises()
    expect(document.activeElement).toBe(btn('download').element)
    press(document.activeElement, 'keydown')
    press(document.activeElement, 'keyup')
    expect(client.sendKeyEvent).not.toHaveBeenCalled()
    await wrapper.find('.display-container').trigger('pointerdown')
    press(document.activeElement, 'keydown')
    press(document.activeElement, 'keyup')
    expect(client.sendKeyEvent.mock.calls).toEqual([[1, 0xff0d], [0, 0xff0d]])
  })

  it('切到別的分頁時放開按鍵，之後不再送', async () => {
    const client = await connect()
    press(document.body, 'keydown')
    await wrapper.setProps({ active: false })
    expect(client.sendKeyEvent.mock.calls).toEqual([[1, 0xff0d], [0, 0xff0d]])
    press(document.body, 'keydown')
    press(document.body, 'keyup')
    expect(client.sendKeyEvent).toHaveBeenCalledTimes(2)
  })
})
