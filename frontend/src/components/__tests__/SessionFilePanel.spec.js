// 檔案面板：清單的各種狀態、傳輸列的文字與動作、焦點與讀屏。
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus, { ElTooltip } from 'element-plus'

vi.mock('@/api/sessionDownloads', () => ({ listSessionFiles: vi.fn() }))

import { listSessionFiles } from '@/api/sessionDownloads'
import { NOT_COMPLETED_REASONS, NOT_STARTED_REASONS } from '@/utils/downloadStates'
import { t } from '@/i18n'
import SessionFilePanel from '../SessionFilePanel.vue'

enableAutoUnmount(afterEach)

const MTIME = new Date(2026, 11, 23, 10, 2).getTime() / 1000
const file = (name, over = {}) => ({ name, is_dir: false, size: 12288, mod_time: MTIME, invalid_name: false, ...over })
const dir = (name, over = {}) => file(name, { is_dir: true, size: 0, ...over })
const listing = (entries, over = {}) => ({ path: '', entries, total: entries.length, truncated: false, skipped: 0, ...over })
const fail = (code, params) => Promise.reject(code ? { response: { data: { code, params } } } : new Error('network'))

let rowId = 0
const row = (over = {}) => {
  rowId += 1
  return { id: rowId, order: rowId, path: 'app-error.log', name: 'app-error.log', folder: '', size: 1000, sent: 0, grew: false, reason: '', status: 'queued', ...over }
}

async function open(props = {}) {
  const wrapper = mount(SessionFilePanel, {
    attachTo: document.body,
    props: { sessionId: '42', protocol: 'rdp', status: 'ready', rows: [], ...props },
    global: { plugins: [ElementPlus] },
  })
  await flushPromises()
  return wrapper
}
const text = (w, id) => w.find(`[data-test="${id}"]`).text()
const has = (w, id) => w.find(`[data-test="${id}"]`).exists()
const byText = (w, label) => w.findAll('button').filter((b) => b.text() === label)
const crumb = (w) => w.find('.fp-crumbs').text().replace(/\s+/g, ' ')

beforeEach(() => {
  listSessionFiles.mockReset().mockResolvedValue(listing([]))
})
afterEach(() => vi.restoreAllMocks())

describe('清單', () => {
  it('列出資料夾與檔案，附大小與時間；資料夾沒有下載', async () => {
    listSessionFiles.mockResolvedValue(listing([dir('設定備份'), file('web.config')]))
    const w = await open()
    expect(listSessionFiles).toHaveBeenCalledWith('42', '')
    const [folder, config] = w.findAll('.fp-item')
    expect(folder.find('.fp-meta').text()).toBe('2026/12/23 10:02')
    expect(folder.find('.fp-action').exists()).toBe(false)
    expect(config.find('.fp-meta').text()).toContain('12.0 KB')
    expect(config.find('.fp-action').text()).toBe('下載')
  })

  it('進入子資料夾再要求下載，送出完整路徑與原本的名稱', async () => {
    listSessionFiles.mockImplementation((_id, path) => Promise.resolve(listing(path ? [file('a\u202Eb.txt')] : [dir('設定備份')])))
    const w = await open()
    await byText(w, '設定備份')[0].trigger('click')
    await flushPromises()
    expect(listSessionFiles).toHaveBeenLastCalledWith('42', '設定備份')
    expect(crumb(w)).toBe('Shared 磁碟 / 設定備份')
    expect(w.find('.fp-item .fp-name').text()).toContain('a_b.txt')
    await byText(w, '下載')[0].trigger('click')
    expect(w.emitted('download')).toEqual([[{ path: '設定備份/a\u202Eb.txt', name: 'a\u202Eb.txt', folder: '設定備份', size: 12288 }]])
    await byText(w, 'Shared 磁碟')[0].trigger('click')
    expect(listSessionFiles).toHaveBeenLastCalledWith('42', '')
  })

  it('較舊的回應晚到時不覆蓋目前的資料夾', async () => {
    const pending = {}
    listSessionFiles.mockImplementation((_id, path) => new Promise((resolve) => { pending[path] = resolve }))
    const w = await open()
    pending['']?.(listing([dir('慢'), dir('快')]))
    await flushPromises()
    await byText(w, '慢')[0].trigger('click')
    await byText(w, 'Shared 磁碟')[0].trigger('click')
    pending[''](listing([file('根目錄.txt')]))
    await flushPromises()
    pending['慢'](listing([file('舊回應.txt')]))
    await flushPromises()
    expect(w.text()).toContain('根目錄.txt')
    expect(w.text()).not.toContain('舊回應.txt')
  })

  it('空的根目錄、空的資料夾與 VNC 的空目錄各有說法', async () => {
    let w = await open()
    expect(text(w, 'list-blank')).toContain('Shared 磁碟裡沒有檔案')
    listSessionFiles.mockResolvedValueOnce(listing([dir('空')]))
    w = await open()
    await byText(w, '空')[0].trigger('click')
    await flushPromises()
    expect(text(w, 'list-blank')).toBe('這個資料夾是空的')
    w = await open({ protocol: 'vnc', fileAccount: 'opsuser' })
    expect(text(w, 'list-blank')).toBe('這個資料夾是空的')
    expect(text(w, 'guide')).toBe('檔案傳輸帳號 opsuser 的家目錄。寫入中的檔案請等寫完再下載。')
    expect(crumb(w)).toBe('家目錄')
  })

  it('全部項目都不能下載時，不說成空的資料夾', async () => {
    listSessionFiles.mockResolvedValue(listing([], { skipped: 3 }))
    const w = await open()
    expect(text(w, 'list-blank')).toContain('沒有可以下載的檔案')
    expect(text(w, 'list-blank')).toContain('沒有列出 3 個無法下載的項目。')
    expect(has(w, 'list-notes')).toBe(false)
  })

  it('截斷與略過的說明列在清單下方', async () => {
    listSessionFiles.mockResolvedValue(listing([file('a')], { truncated: true, skipped: 2 }))
    const w = await open()
    expect(text(w, 'list-notes')).toContain('只列出前 5,000 項')
    expect(text(w, 'list-notes')).toContain('沒有列出 2 個')
  })

  it('讀取中', async () => {
    listSessionFiles.mockReturnValue(new Promise(() => {}))
    expect(text(await open(), 'list-blank')).toBe('讀取中…')
  })

  it('無法辨識的檔名不能下載，讀得到原因；資料夾不做成連結', async () => {
    listSessionFiles.mockResolvedValue(listing([dir('���', { invalid_name: true }), file('���.txt', { invalid_name: true })]))
    const w = await open()
    expect(w.find('.is-dir button').exists()).toBe(false)
    expect(w.find('.is-dir .fp-name').attributes('data-tip')).toBe(t('graphicsFiles.badName'))
    expect(w.find('.is-dir .fp-name').attributes('tabindex')).toBe('0')
    const action = byText(w, '下載')[0]
    expect(action.attributes('aria-disabled')).toBe('true')
    expect(action.attributes('disabled')).toBeUndefined()
    expect(action.attributes('aria-label')).toContain('檔名無法辨識')
    await action.trigger('click')
    expect(w.emitted('download')).toBeUndefined()
  })

  it.each([
    ['', '讀不到這個資料夾', 'graphicsFiles.listErrorBody'],
    ['NOTFOUND_SESSION_FILE', '讀不到這個資料夾', 'graphicsFiles.listErrorBody'],
    ['AUTH_USER_INACTIVE', '讀不到這個資料夾', 'graphicsFiles.userInactive'],
    ['AUTH_ACCOUNT_LOCKED', '讀不到這個資料夾', 'apiError.AUTH_ACCOUNT_LOCKED'],
    ['AUTH_SOURCE_NOT_ALLOWED', '讀不到這個資料夾', 'fileManager.sourceDeniedDesc'],
    ['RULE_SESSION_FILE_TARGET_UNREACHABLE', '無法讀取遠端檔案', 'graphicsFiles.targetUnreachable'],
    ['RULE_SSH_HOST_KEY_MISMATCH_REFUSED', '無法讀取遠端檔案', 'graphicsFiles.hostKeyMismatch'],
    ['RULE_SESSION_FILE_ASSET_CHANGED', '無法讀取遠端檔案', 'graphicsFiles.assetChanged'],
  ])('讀取失敗 %s', async (code, title, key) => {
    listSessionFiles.mockImplementation(() => fail(code))
    const w = await open()
    expect(text(w, 'list-blank')).toContain(title)
    expect(text(w, 'list-blank')).toContain(t(key))
    listSessionFiles.mockResolvedValue(listing([file('恢復.txt')]))
    await w.find('[data-test="refresh"]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('恢復.txt')
  })

  it('被政策擋下時通知外層；沒有可讀的檔案時重新查狀態', async () => {
    listSessionFiles.mockImplementation(() => fail('RULE_TRANSFER_DENIED'))
    expect((await open()).emitted('policy-denied')).toHaveLength(1)
    listSessionFiles.mockImplementation(() => fail('RULE_SESSION_FILE_UNAVAILABLE', { status: 'low_space' }))
    const w = await open()
    expect(w.emitted('reload-status')).toHaveLength(1)
    // 回應帶的狀態代碼只用來重新查狀態，不會寫在畫面上
    expect(text(w, 'list-blank')).not.toMatch(/low_space|status|狀態：/)
  })

  it('還沒取得狀態時說明並可重新整理，取得後自動讀清單', async () => {
    const w = await open({ status: 'error' })
    expect(text(w, 'list-blank')).toContain('還沒取得檔案傳輸狀態')
    expect(has(w, 'guide')).toBe(false)
    expect(listSessionFiles).not.toHaveBeenCalled()
    await w.find('[data-test="refresh"]').trigger('click')
    expect(w.emitted('reload-status')).toHaveLength(1)
    await w.setProps({ status: 'ready' })
    await flushPromises()
    expect(listSessionFiles).toHaveBeenCalledTimes(1)
    expect(has(w, 'guide')).toBe(true)
  })

  it('空間不足的作法按了才展開', async () => {
    const w = await open()
    const toggle = w.find('.fp-expand')
    const body = w.find(`[id="${toggle.attributes('aria-controls')}"]`)
    expect(toggle.attributes('aria-expanded')).toBe('false')
    expect(body.isVisible()).toBe(false)
    await toggle.trigger('click')
    expect(toggle.attributes('aria-expanded')).toBe('true')
    expect(body.isVisible()).toBe(true)
  })
})

describe('政策', () => {
  it('關閉時只剩說明與傳輸列，不讀清單；重新開放後讀清單', async () => {
    const w = await open({ canDownload: false, rows: [row({ status: 'sending', sent: 700 })] })
    expect(text(w, 'policy-closed')).toContain('安全政策已關閉下載')
    expect(has(w, 'refresh')).toBe(false)
    expect(has(w, 'file-list')).toBe(false)
    expect(has(w, 'list-blank')).toBe(false)
    expect(byText(w, '取消')).toHaveLength(1)
    expect(listSessionFiles).not.toHaveBeenCalled()
    await w.setProps({ canDownload: true })
    await flushPromises()
    expect(listSessionFiles).toHaveBeenCalledTimes(1)
  })
  it('權限可能過期時標示', async () => {
    expect(has(await open(), 'capabilities-stale')).toBe(false)
    expect(text(await open({ capabilitiesStale: true }), 'capabilities-stale')).toBe('還沒取得最新的傳輸權限，目前依上次的結果顯示。')
  })
})

describe('傳輸列', () => {
  const only = async (over, props) => {
    const w = await open({ rows: [row(over)], ...props })
    return { w, status: w.find('.fp-status'), action: w.find('.fp-transfer .fp-action') }
  }

  it.each([
    ['queued', {}, '排隊中'],
    ['waiting', {}, '等待瀏覽器開始下載。瀏覽器詢問時，請允許下載多個檔案。'],
    ['sending', { size: 2048, sent: 1024 }, '50%，已送出 1.0 KB／2.0 KB'],
  ])('%s 可以取消', async (status, over, expected) => {
    const { w, status: line, action } = await only({ status, ...over })
    expect(line.text()).toBe(expected)
    expect(action.text()).toBe('取消')
    await action.trigger('click')
    expect(w.emitted('cancel')).toHaveLength(1)
    expect(has(w, 'clear-finished')).toBe(false)
  })

  it('已送出：請使用者自己確認，沒有動作，不宣稱已存檔', async () => {
    const { w, status, action } = await only({ status: 'sent', size: 2048, sent: 2048 })
    expect(status.text()).toBe('已送出 2.0 KB。請到瀏覽器確認已存檔。')
    expect(status.classes()).not.toContain('is-error')
    expect(action.exists()).toBe(false)
    expect(has(w, 'saved-hint')).toBe(true)
  })

  it('空檔寫已送出 0 B，傳送中不顯示百分比', async () => {
    expect((await only({ status: 'sent', size: 0, sent: 0 })).status.text()).toBe('已送出 0 B。請到瀏覽器確認已存檔。')
    const { w, status } = await only({ status: 'sending', size: 0, sent: 0 })
    expect(status.text()).not.toContain('%')
    expect(w.find('[role="progressbar"]').exists()).toBe(false)
  })

  it('下載期間變大的另有說明', async () => {
    expect((await only({ status: 'sent', size: 2048, sent: 2048, grew: true })).status.text())
      .toBe('檔案在下載期間變大，已依開始時的大小送出 2.0 KB。請到瀏覽器確認已存檔。')
  })

  const ACTIONS = { retry: '重試', refresh: '重新整理' }
  it.each(Object.entries(NOT_STARTED_REASONS))('沒有開始：%s', async (reason, { key, prefixed, action: expected }) => {
    const { status, action } = await only({ status: 'notStarted', reason })
    expect(status.text()).toBe((prefixed ? '沒有開始：' : '') + t(key))
    expect(status.text().startsWith('沒有開始：')).toBe(true)
    expect(status.classes()).toContain('is-error')
    if (expected) expect(action.text()).toBe(ACTIONS[expected])
    else expect(action.exists()).toBe(false)
  })
  it.each(Object.keys(NOT_COMPLETED_REASONS))('沒有完成：%s，送出 0 也一樣', async (reason) => {
    const { w, status, action } = await only({ status: 'notCompleted', reason, sent: 0 })
    expect(status.text().startsWith('沒有完成：')).toBe(true)
    expect(action.text()).toBe('重試')
    await action.trigger('click')
    expect(w.emitted('retry')).toHaveLength(1)
  })
  it('已取消可以重試，不標成錯誤', async () => {
    const { status, action } = await only({ status: 'canceled' })
    expect(status.text()).toBe('已取消。瀏覽器若留下不完整的檔案，請刪除。')
    expect(status.classes()).not.toContain('is-error')
    expect(action.text()).toBe('重試')
  })

  it('重新整理回到該檔案的資料夾，不是目前的資料夾', async () => {
    listSessionFiles.mockResolvedValue(listing([dir('目前')]))
    const w = await open({ rows: [row({ status: 'notStarted', reason: 'file_changed', path: '設定備份/舊/web.config', name: 'web.config', folder: '設定備份/舊' })] })
    await byText(w, '目前')[0].trigger('click')
    await w.find('.fp-transfer .fp-action').trigger('click')
    expect(listSessionFiles).toHaveBeenLastCalledWith('42', '設定備份/舊')
  })

  it('進行中的在最上面，其次是排隊次序，已結束的由新到舊', async () => {
    const rows = [
      row({ name: '先結束', status: 'sent', order: 1 }),
      row({ name: '後結束', status: 'notStarted', reason: 'file_busy', order: 2 }),
      row({ name: '排隊二', status: 'queued', order: 5 }),
      row({ name: '進行中', status: 'sending', order: 4 }),
      row({ name: '排隊一', status: 'queued', order: 3 }),
    ]
    const w = await open({ rows })
    expect(w.findAll('.fp-transfer .fp-sr').map((n) => n.text().split(' / ').at(-1))).toEqual(['進行中', '排隊一', '排隊二', '後結束', '先結束'])
    await w.find('[data-test="clear-finished"]').trigger('click')
    expect(w.emitted('clear')).toHaveLength(1)
  })

  it('進度取不到時標明是幾點的狀態，仍可取消', async () => {
    const updatedAt = new Date(2026, 11, 23, 15, 11, 40).getTime()
    const { w, action } = await only({ status: 'sending', sent: 700 }, { stale: true, updatedAt })
    expect(text(w, 'progress-stale')).toBe('還沒取得最新進度，以下是 15:11:40 的狀態。系統會自動再查。')
    expect(action.text()).toBe('取消')
  })
})

describe('鍵盤與讀屏', () => {
  it('開啟時焦點移入面板，整個面板標為頁面自己的按鍵範圍', async () => {
    const w = await open()
    expect(document.activeElement).toBe(w.element)
    expect(w.attributes('data-local-keys')).toBeDefined()
  })

  it('動作的名稱帶檔名與所在資料夾，進度有名稱與數值', async () => {
    const w = await open({ rows: [row({ status: 'sending', sent: 700, folder: '設定備份', path: '設定備份/app-error.log' })] })
    expect(w.find('.fp-transfer .fp-action').attributes('aria-label')).toBe('取消 app-error.log (Shared 磁碟 / 設定備份)')
    const bar = w.find('[role="progressbar"]')
    expect(bar.attributes('aria-valuenow')).toBe('70')
    expect(bar.attributes('aria-label')).toBe('Shared 磁碟 / 設定備份 / app-error.log')
    const name = w.find('.fp-transfer .fp-name')
    expect(name.attributes('data-tip')).toBe('Shared 磁碟 / 設定備份 / app-error.log')
    expect(name.attributes('tabindex')).toBe('0')
  })

  it('進入資料夾後焦點在目前資料夾的名稱上', async () => {
    listSessionFiles.mockResolvedValue(listing([dir('設定備份')]))
    const w = await open()
    byText(w, '設定備份')[0].element.focus()
    await byText(w, '設定備份')[0].trigger('click')
    await flushPromises()
    expect(document.activeElement.textContent).toBe('設定備份')
    expect(document.activeElement.getAttribute('aria-current')).toBe('location')
  })

  it('有焦點的列被移除時焦點留在面板；焦點已在別處時不搶', async () => {
    const w = await open({ rows: [row()] })
    w.find('.fp-transfer .fp-action').element.focus()
    await w.setProps({ rows: [] })
    expect(document.activeElement).toBe(w.element)
    document.activeElement.blur()
    await w.setProps({ rows: [row()] })
    expect(document.activeElement).toBe(document.body)
  })

  it('聚焦取消鍵時該列完成，焦點回到面板；先移到面板外的不搶回', async () => {
    const outside = document.body.appendChild(document.createElement('button'))
    const active = row({ status: 'sending', sent: 700 })
    const w = await open({ rows: [active] })
    w.find('.fp-transfer .fp-action').element.focus()
    await w.setProps({ rows: [{ ...active, status: 'sent' }] })
    expect(document.activeElement).toBe(w.element)
    await w.setProps({ rows: [active] })
    w.find('.fp-transfer .fp-action').element.focus()
    outside.focus()
    await w.setProps({ rows: [{ ...active, status: 'sent' }] })
    expect(document.activeElement).toBe(outside)
    outside.remove()
  })

  // Chromium 移除或搬動有焦點的元素時會同步送出 blur，jsdom 不會
  function blurOnDetach() {
    for (const method of ['insertBefore', 'removeChild']) {
      const original = Node.prototype[method]
      vi.spyOn(Node.prototype, method).mockImplementation(function (node, ...rest) {
        if (node.isConnected && node.contains(document.activeElement)) document.activeElement.blur()
        return original.call(this, node, ...rest)
      })
    }
  }

  it('有提示的名稱連同整列被移除時，焦點回到面板', async () => {
    blurOnDetach()
    const w = await open({ rows: [row({ status: 'sent' })] })
    w.find('.fp-transfer .fp-name').element.focus()
    await flushPromises()
    await w.setProps({ rows: [] })
    await flushPromises()
    expect(w.findComponent(ElTooltip).props('visible')).toBe(false)
    expect(document.activeElement).toBe(w.element)
  })

  it('列重新排序時，焦點與提示留在原本的名稱上', async () => {
    blurOnDetach()
    const active = row({ status: 'sending', sent: 700 })
    const waiting = row({ path: 'wait.log', name: 'wait.log' })
    const w = await open({ rows: [active, waiting] })
    const name = w.findAll('.fp-transfer .fp-name')[1].element
    name.focus()
    await flushPromises()
    // 傳送中的完成後排到後面，等待中的被搬到最前面
    await w.setProps({ rows: [{ ...active, status: 'sent' }, waiting] })
    await flushPromises()
    expect(w.find('.fp-transfer .fp-name').element).toBe(name)
    expect(document.activeElement).toBe(name)
    expect(w.findComponent(ElTooltip).props()).toMatchObject({ visible: true, content: 'Shared 磁碟 / wait.log' })
  })

  // 真實按 Tab 時，提示消失引發的更新發生在 blur 之後、focus 之前，當下 activeElement 是 body。
  // 直接呼叫下一個元素的 focus() 不會經過這個狀態，所以這裡先 blur 並等更新完成。
  it('按 Tab 離開有提示的名稱時，中途的更新不把焦點拉回面板', async () => {
    const w = await open({ rows: [row()] })
    w.find('.fp-transfer .fp-name').element.focus()
    await flushPromises()
    expect(w.findComponent(ElTooltip).props('visible')).toBe(true)
    document.activeElement.blur()
    await flushPromises()
    expect(w.findComponent(ElTooltip).props('visible')).toBe(false)
    expect(document.activeElement).toBe(document.body)
  })

  describe('提示', () => {
    const FULL = ['Shared 磁碟 / 甲地 / app-error.log', 'Shared 磁碟 / 乙地 / app-error.log']
    async function openWithTips() {
      const w = await open({ rows: ['乙地', '甲地'].map((folder) => row({ folder, path: `${folder}/app-error.log`, status: 'sent' })) })
      const shown = async () => {
        await flushPromises()
        const tip = w.findComponent(ElTooltip)
        return tip.props('visible') ? tip.props('content') : null
      }
      return { w, names: w.findAll('.fp-transfer .fp-name'), shown }
    }

    it('滑鼠移入時出現，在同一個名稱內移動時保留，移出後消失', async () => {
      const { w, names: [name], shown } = await openWithTips()
      expect(await shown()).toBeNull()
      await name.trigger('mouseover')
      expect(await shown()).toBe(FULL[0])
      expect([...document.querySelectorAll('.file-panel-tip')].map((el) => el.textContent).join()).toContain(FULL[0])
      await name.trigger('mouseout', { relatedTarget: name.element.firstElementChild })
      expect(await shown()).toBe(FULL[0])
      await name.trigger('mouseout', { relatedTarget: w.element })
      expect(await shown()).toBeNull()
    })

    it('Tab 移入時出現，移到另一個名稱時換成它的全名，移到沒有提示的按鈕時消失', async () => {
      const { w, names, shown } = await openWithTips()
      names[0].element.focus()
      expect(await shown()).toBe(FULL[0])
      names[1].element.focus()
      expect(await shown()).toBe(FULL[1])
      w.find('.fp-close').element.focus()
      expect(await shown()).toBeNull()
    })

    it('Tab 移出面板後消失', async () => {
      const outside = document.body.appendChild(document.createElement('button'))
      const { names, shown } = await openWithTips()
      names[0].element.focus()
      expect(await shown()).toBe(FULL[0])
      outside.focus()
      expect(await shown()).toBeNull()
      outside.remove()
    })
  })

  it('按 Esc 關閉', async () => {
    const w = await open()
    await w.trigger('keydown', { key: 'Escape' })
    expect(w.emitted('close')).toHaveLength(1)
  })
})

it('長檔名依實際寬度省略中間，提示給全名，下載仍用原名', async () => {
  const LONG = '支付閘道應用主機-組態匯出-完整版-2026-12-22-v3.xml'
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({ font: '', measureText: (s) => ({ width: Array.from(s).length * 10 }) })
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(300)
  listSessionFiles.mockResolvedValue(listing([file(LONG)]))
  const w = await open()
  await flushPromises()
  const shown = w.find('.fp-item .fp-name [aria-hidden]').text()
  expect(shown).toMatch(/^支付閘道.*…-?2026-12-22-v3\.xml$/)
  expect(Array.from(shown)).toHaveLength(30)
  expect(w.find('.fp-item .fp-name').attributes('data-tip')).toBe(LONG)
  await byText(w, '下載')[0].trigger('click')
  expect(w.emitted('download')[0][0].name).toBe(LONG)
})
