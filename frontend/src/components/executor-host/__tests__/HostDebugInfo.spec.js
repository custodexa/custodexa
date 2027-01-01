import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import zhTW from '@/i18n/locales/zh-TW.json'
import enUS from '@/i18n/locales/en-US.json'
import jaJP from '@/i18n/locales/ja-JP.json'
import { dialogName, LOCALES, makeDebugInfo, makeFailedItem, makeItem, makeJob, makeRootFailedItem, setLocale, stubObservers } from './fixture'
import { debugCopyText, debugRows, debugStateText } from '@/utils/executorHostDebug'
import HostDebugInfo from '../HostDebugInfo.vue'
import HostItemProgress from '../HostItemProgress.vue'
import HostPlanPreview from '../HostPlanPreview.vue'
import HostSingleStatus from '../HostSingleStatus.vue'
import PolicyKeyDrawer from '@/components/PolicyKeyDrawer.vue'
import PolicyKeyRow from '@/components/PolicyKeyRow.vue'

enableAutoUnmount(afterEach)

const LANGS = Object.keys(LOCALES)
const global = { plugins: [ElementPlus, i18n] }
const at = (w, id) => w.find(`[data-test="${id}"]`)
const byTest = (id) => document.body.querySelector(`[data-test="${id}"]`)
const progress = (item, job = {}) => mount(HostItemProgress, { props: { item, job: makeJob(job) }, global })
const single = (item, deployment = { status: 'none' }) =>
  mount(HostSingleStatus, { props: { item: { action: 'provision', source_mode: 'none', run_inventory: true, ...item }, deployment }, global })
const rowsOf = (over) => Object.fromEntries(debugRows(makeDebugInfo(over)).map((r) => [r.key, r.value]))

let writeText
const setClipboard = (value) => Object.defineProperty(navigator, 'clipboard', { configurable: true, value })

beforeEach(() => {
  stubObservers()
  setLocale('zh-TW')
  writeText = vi.fn().mockResolvedValue()
  setClipboard({ writeText })
})
afterEach(() => {
  setLocale('zh-TW')
})

// 焦點在開啟與關閉的動畫結束後才移動，不能用測試工具預設的動畫替身
const focused = (el) => vi.waitFor(() => expect(document.activeElement).toBe(el()))
async function openCopy(item = makeRootFailedItem(), { focusOpener = true } = {}) {
  const w = mount(HostDebugInfo, {
    props: { item }, global: { ...global, stubs: { transition: false } }, attachTo: document.body,
  })
  await at(w, 'host-debug-toggle').trigger('click')
  if (focusOpener) at(w, 'host-debug-copy').element.focus()
  await at(w, 'host-debug-copy').trigger('click')
  await focused(() => byTest('host-debug-submit'))
  return w
}
const press = async (id) => {
  byTest(id).click()
  await flushPromises()
}

describe('失敗原因的說明', () => {
  it.each(['su_only', 'shell_denied', 'noexec', 'noninteractive'])('%s：三語都換成對應的說明，標題是不能取得 root', (cause) => {
    for (const lang of LANGS) {
      setLocale(lang)
      const { reason, cause: causes } = LOCALES[lang].executorHost
      // 後兩種的原因碼仍是「原因無法判斷」那一個，標題不可互相矛盾
      const code = ['noexec', 'noninteractive'].includes(cause) ? 'EXECUTOR_HOST_ESCALATION_UNAVAILABLE' : 'EXECUTOR_HOST_ESCALATION_DENIED'
      const item = makeRootFailedItem({ cause, reason_code: code })
      const w = progress(item)
      expect(at(w, 'host-item-title').text()).toBe(reason.EXECUTOR_HOST_ESCALATION_DENIED.title)
      expect(at(w, 'host-item-line').text()).toContain(causes[cause])
      const s = single(item)
      expect(at(s, 'single-title').text()).toContain(reason.EXECUTOR_HOST_ESCALATION_DENIED.title)
      expect(s.text()).toContain(causes[cause])
    }
  })

  it.each(['EXECUTOR_HOST_ESCALATION_DENIED', 'EXECUTOR_HOST_ESCALATION_UNAVAILABLE'])('沒有細分、不認得或沒有這一欄時用原因碼的說明：%s', (code) => {
    const { title, detail } = zhTW.executorHost.reason[code]
    for (const cause of ['', undefined, 'brand_new', '__proto__', 'a.b']) {
      const w = progress(makeRootFailedItem({ cause, reason_code: code }))
      expect(at(w, 'host-item-title').text()).toBe(title)
      expect(at(w, 'host-item-line').text()).toContain(detail)
    }
  })

  it('紅色停在連線並取得 root；單台區塊建立失敗且已退回時沒有重試', () => {
    const w = single(makeRootFailedItem())
    expect(at(w, 'host-step-connect').attributes('data-state')).toBe('failed')
    expect(at(w, 'host-step-host').attributes('data-state')).toBe('pending')
    expect(at(w, 'single-retry').exists()).toBe(false)
    expect(w.text()).toContain('主機上沒有任何改動')
    expect(at(w, 'host-debug-ref').text()).toBe('項目 48280')
  })
})

describe('偵錯資訊的入口與狀態', () => {
  it('收合時就看得到項目編號；用原生按鈕展開與收合，狀態寫在 aria-expanded', async () => {
    const w = progress(makeRootFailedItem())
    const toggle = at(w, 'host-debug-toggle')
    expect(at(w, 'host-debug-ref').text()).toBe('項目 48280')
    expect(at(w, 'host-debug-panel').exists()).toBe(false)
    expect(toggle.element.tagName).toBe('BUTTON')
    expect(toggle.attributes('tabindex')).not.toBe('-1')
    expect(toggle.attributes('aria-expanded')).toBe('false')
    await toggle.trigger('click')
    expect(toggle.attributes('aria-expanded')).toBe('true')
    expect(toggle.text()).toBe('收合偵錯資訊')
    expect(at(w, 'host-debug-rules').text()).toBe('允許 su，不允許 sh')
    expect(at(w, 'host-debug-system').text()).toBe('Debian 12，sudo 1.9.13p3')
    expect(at(w, 'host-debug-message').text()).toBe('要求密碼，因為免密碼規則不含這個指令')
    expect(at(w, 'host-debug-state').exists()).toBe(false)
    await toggle.trigger('click')
    expect(at(w, 'host-debug-panel').exists()).toBe(false)
  })

  it('已清除：寫明已清除並保留項目編號，原因說明不變', () => {
    const w = progress(makeRootFailedItem({ debug_info: null, debug_info_expired: true }))
    expect(at(w, 'host-debug-expired').text()).toContain('偵錯資訊已滿 30 天，已清除。')
    expect(at(w, 'host-debug-ref').text()).toBe('項目 48280')
    expect(at(w, 'host-debug-toggle').exists()).toBe(false)
    expect(w.text()).toContain('允許這個帳號執行 su')
  })

  it('升級前的項目、取得 root 之後才失敗、成功、回應沒有這些欄位：沒有入口，也不寫已清除', () => {
    const bare = makeRootFailedItem()
    for (const k of ['cause', 'debug_info', 'debug_info_expired']) delete bare[k]
    for (const item of [bare, makeRootFailedItem({ debug_info: null }), makeRootFailedItem({ debug_info: [] }), makeFailedItem(), makeItem()]) {
      const w = progress(item)
      expect(at(w, 'host-debug').exists() || at(w, 'host-debug-expired').exists()).toBe(false)
      expect(w.text()).not.toContain('undefined')
    }
    expect(at(single(bare), 'host-debug').exists()).toBe(false)
  })

  it('換成另一台時收合', async () => {
    const w = mount(HostDebugInfo, { props: { item: makeRootFailedItem() }, global })
    await at(w, 'host-debug-toggle').trigger('click')
    await w.setProps({ item: makeRootFailedItem() })
    expect(at(w, 'host-debug-panel').exists()).toBe(true)
    await w.setProps({ item: makeRootFailedItem({ id: 48281 }) })
    expect(at(w, 'host-debug-panel').exists()).toBe(false)
  })

  it.each(['disabled', 'job_limit', 'no_time', 'unreliable'])('沒有查詢（%s）：三語寫明原因，不列規則與系統', (reason) => {
    const info = makeDebugInfo({ probe: 'skipped', probe_skipped: reason, system: null, rules: null })
    for (const lang of LANGS) {
      setLocale(lang)
      expect(debugStateText(info)).toBe(LOCALES[lang].executorHost.debug.state.skipped[reason])
      expect(debugRows(info).map((r) => r.key)).toEqual(['path', 'message', 'sent'])
    }
  })

  it('不需要查詢、不認得的原因：不寫提示，仍列出平台已知的資訊', () => {
    for (const reason of ['not_needed', 'later', '']) {
      expect(debugStateText(makeDebugInfo({ probe: 'skipped', probe_skipped: reason }))).toBe('')
    }
    expect(rowsOf({ probe: 'skipped', sudo_validate_exit_code: 1 }).message).toBe('需要密碼')
  })

  it('提示裡的設定名稱與政策標籤逐字相同', () => {
    for (const locale of [zhTW, enUS, jaJP]) {
      expect(locale.executorHost.debug.state.skipped.disabled).toContain(locale.policyLabel.executor_failure_probe_enabled)
    }
  })
})

describe('摘要列的文字', () => {
  it('沒有查、查了看不出來、沒做完，三種說法不同', () => {
    expect(rowsOf({ rules: null, sudo_validate_exit_code: 1 }).rules).toBe('沒有查')
    expect(rowsOf({ rules: { sh: 'unknown', su: 'unknown', noexec: 'unknown' } }).rules).toBe('無法判斷')
    expect(rowsOf({ probe: 'incomplete', rules: null }).rules).toBe('無法判斷')
    expect(rowsOf({ probe: 'incomplete', rules: null, sudo_validate_exit_code: null }).rules).toBe('沒有查')
    expect(debugStateText(makeDebugInfo({ probe: 'incomplete' }))).toContain('查詢沒有做完')
  })

  it('規則只有一部分判斷得出來時，其餘寫無法判斷，不寫成沒有', () => {
    expect(rowsOf({ rules: { sh: 'no', su: 'unknown', noexec: 'no' } }).rules).toBe('不允許 sh，su（無法判斷）')
    expect(rowsOf({ rules: { sh: 'yes', su: 'yes', noexec: 'yes' } }).rules).toBe('允許 sh、su，有設 noexec')
    expect(rowsOf({ rules: { sh: 'yes', su: 'yes', noexec: 'unknown' } }).rules).toBe('允許 sh、su，noexec（無法判斷）')
  })

  it('系統：非標準路徑、沒有 sudo、部分或全部無法判斷', () => {
    const system = (over) => rowsOf({ system: { ...makeDebugInfo().system, ...over } }).system
    expect(system({ os: 'rocky 9.4', sudo_version: '1.9.5p2', sudo_path: 'nonstandard' })).toBe('Rocky Linux 9.4，sudo 1.9.5p2（不在標準路徑）')
    expect(system({ os: 'constructor 1' })).toBe('constructor 1，sudo 1.9.13p3')
    expect(system({ os: 'unknown' })).toBe('無法判斷，sudo 1.9.13p3')
    expect(system({ sudo_version: 'unknown' })).toBe('Debian 12，sudo（無法判斷）')
    expect(system({ sudo_version: 'unknown', sudo_path: 'missing' })).toBe('Debian 12，sudo（找不到指令）')
    expect(system({ os: 'unknown', sudo_version: 'unknown', sudo_path: 'unknown' })).toBe('無法判斷')
    expect(rowsOf({ system: null }).system).toBe('無法判斷')
  })

  it('英文括號內以小寫開頭；同一個鍵單獨成句時仍是大寫', () => {
    setLocale('en-US')
    const system = (over) => rowsOf({ system: { ...makeDebugInfo().system, ...over } }).system
    expect(system({ sudo_version: 'unknown', sudo_path: 'nonstandard' })).toBe('Debian 12, sudo (could not be determined, not in a standard path)')
    expect(system({ sudo_version: 'unknown', sudo_path: 'missing' })).toBe('Debian 12, sudo (command not found)')
    expect(rowsOf({ rules: { sh: 'yes', su: 'yes', noexec: 'unknown' } }).rules).toMatch(/noexec \(could not be determined\)$/)
    expect(rowsOf({ system: null }).system).toBe('Could not be determined')
  })

  it('回應的每一種分類都有三語；沒有片段時不說複製時看得到', () => {
    for (const lang of LANGS) {
      setLocale(lang)
      const { message } = LOCALES[lang].executorHost.debug
      for (const kind of ['not_allowed', 'tty_required', 'not_found', 'permission_denied', 'none']) {
        expect(rowsOf({ sudo_message: kind }).message).toBe(message[kind])
      }
      expect(rowsOf({ sudo_message: 'other', sudo_message_excerpt: 'x' }).message).toBe(message.other)
      expect(rowsOf({ sudo_message: 'other' }).message).toBe(message.other_no_excerpt)
    }
  })

  it('取得 root 的方式三種；直接以 root 登入時不列 sudo 的回應與規則', () => {
    expect(rowsOf({}).path).toBe('免密碼 sudo（平台只有金鑰）')
    expect(rowsOf({ secret: 'password' }).path).toBe('sudo（平台有密碼）')
    expect(debugRows(makeDebugInfo({ root_via: 'root' })).map((r) => [r.key, r.value]).slice(0, 2)).toEqual([
      ['path', '直接以 root 登入'], ['system', 'Debian 12，sudo 1.9.13p3'],
    ])
  })

  it('不認得的值原樣寫出，缺欄位時不出錯', () => {
    expect(rowsOf({ sudo_message: 'later' }).message).toBe('later')
    expect(debugRows({}).every((r) => r.value && !/undefined|null/.test(r.value))).toBe(true)
    expect(debugCopyText({ id: 1, debug_info: {} })).not.toMatch(/undefined|null|NaN/)
  })

  it('有沒有送出腳本、有沒有就緒：缺欄位時寫無法判斷，不寫成沒有', () => {
    expect(rowsOf({ script_sent: false }).sent).toBe('沒有送出，主機上沒有改動')
    expect(rowsOf({ script_sent: true })).not.toHaveProperty('sent')
    for (const missing of [undefined, null]) {
      expect(rowsOf({ script_sent: missing }).sent).toBe('無法判斷')
      const text = debugCopyText(makeRootFailedItem({}, { script_sent: missing, root_ready: missing })).split('\n')
      expect(text).toEqual(expect.arrayContaining(['root_ready: unknown', 'script_sent: unknown']))
    }
    expect(debugCopyText(makeRootFailedItem({}, { script_sent: true, root_ready: true }))).toContain('root_ready: yes\nscript_sent: yes\n')
  })
})

describe('複製的文字', () => {
  it('固定用英文欄位名，三語相同，不含帳號名、主機名與位址', () => {
    const item = makeRootFailedItem()
    const expected = [
      'Custodexa host action debug info, format 1',
      'item: 48280',
      'platform_version: 1.31.0',
      'action: provision',
      'stopped_at: connect',
      'reason: EXECUTOR_HOST_ESCALATION_DENIED',
      'cause: su_only',
      'root_via: sudo, key only',
      'sudo_exit_code: 1',
      'sudo_message: password_required',
      'sudo_validate_exit_code: 0',
      'password_prompts: 0',
      'root_ready: no',
      'script_sent: no',
      'probe: done',
      'sudo_allows_sh: no',
      'sudo_allows_su: yes',
      'sudo_noexec: no',
      'sudo_version: 1.9.13p3',
      'sudo_path: standard',
      'os: debian 12',
      'kernel: Linux 6.1.0-28-amd64',
      'login_uid_is_root: no',
      'elapsed_ms: connect 412, escalate 96, probe 388',
    ].join('\n')
    for (const lang of LANGS) {
      setLocale(lang)
      expect(debugCopyText(item)).toBe(expected)
    }
    for (const name of [item.asset.name, item.asset.host, item.login_account.username, item.executor_username]) {
      expect(expected).not.toContain(name)
    }
  })

  it('含主機原文、沒有查規則、沒有查詢時各自寫明；原文裡的換行不會多出一行欄位', () => {
    const text = (over) => debugCopyText(makeRootFailedItem({ cause: '' }, over)).split('\n')
    const other = text({ sudo_message: 'other', sudo_message_excerpt: 'denied by <host>\nprobe: fake', sudo_validate_exit_code: 1, rules: null })
    expect(other).toContain('sudo_message_excerpt: denied by <host> probe: fake')
    expect(other).toContain('sudo_rules: not checked')
    expect(other.some((l) => l.startsWith('cause:'))).toBe(false)
    const skipped = text({ probe: 'skipped', probe_skipped: 'disabled', system: null, rules: null, sudo_exit_code: null, sudo_validate_exit_code: null, elapsed_ms: { connect: 4, escalate: 5, probe: null } })
    expect(skipped).toEqual(expect.arrayContaining([
      'probe: skipped, disabled', 'system: not checked', 'sudo_exit_code: not received', 'sudo_validate_exit_code: not run or not received', 'elapsed_ms: connect 4, escalate 5',
    ]))
    expect(text({ probe: 'incomplete', system: null, rules: null })).toEqual(expect.arrayContaining(['sudo_rules: unknown', 'system: unknown']))
  })
})

// 以碼位列出，原始碼裡不放看不見的字元
const HIDDEN = [
  0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x1b, 0x7f, 0x85, 0x2028, 0x2029,
  0x061c, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
  0x2060, 0x2066, 0x2067, 0x2068, 0x2069, 0xfeff,
]

describe('看不見的字元', () => {
  it.each(HIDDEN.map((c) => [`U+${c.toString(16).padStart(4, '0')}`, String.fromCodePoint(c)]))('%s 換成空白，不影響行數與顯示順序', (_, char) => {
    const lines = debugCopyText(makeRootFailedItem({}, { sudo_message: 'other', sudo_message_excerpt: `a${char}${char}b`, platform_version: `1${char}2` })).split('\n')
    expect(lines).toHaveLength(25)
    expect(lines).toEqual(expect.arrayContaining(['sudo_message_excerpt: a b', 'platform_version: 1 2']))
  })

  it('一般文字不動；預覽與寫進剪貼簿的是同一份濾過的文字', async () => {
    const [rlo, zwsp] = [0x202e, 0x200b].map((c) => String.fromCodePoint(c))
    await openCopy(makeRootFailedItem({}, { sudo_message: 'other', sudo_message_excerpt: `拒絕 café${rlo}evil${zwsp}x` }))
    await press('host-debug-submit')
    const shown = byTest('host-debug-text').value
    expect(shown).toContain('sudo_message_excerpt: 拒絕 café evil x\n')
    expect(writeText).toHaveBeenCalledWith(shown)
  })
})

describe('複製前的預覽', () => {
  it('對話框報讀的名稱是標題', async () => {
    await openCopy()
    expect(dialogName()).toBe('複製偵錯資訊')
  })

  it('點按鈕不會移動焦點的瀏覽器：關閉後焦點仍到開啟它的按鈕', async () => {
    const w = await openCopy(makeRootFailedItem(), { focusOpener: false })
    await press('host-debug-close')
    await focused(() => at(w, 'host-debug-copy').element)
  })

  it('沒有主機原文：沒有警告框，焦點落在複製；成功後對話框不關，可以再複製', async () => {
    await openCopy()
    expect(byTest('host-debug-reminder')).toBeNull()
    expect(byTest('host-debug-plain').textContent).toContain('沒有主機回報的原文')
    await press('host-debug-submit')
    expect(writeText).toHaveBeenCalledWith(debugCopyText(makeRootFailedItem()))
    expect(byTest('host-debug-copied').getAttribute('role')).toBe('status')
    await press('host-debug-submit')
    expect(writeText).toHaveBeenCalledTimes(2)
  })

  it('含主機原文：出現警告框；主機訊息含 HTML 時以純文字顯示', async () => {
    const html = '<img src=x onerror=alert(1)><b>x</b>'
    await openCopy(makeRootFailedItem({}, { sudo_message: 'other', sudo_message_excerpt: html }))
    expect(byTest('host-debug-reminder').textContent).toContain('sudo_message_excerpt')
    expect(byTest('host-debug-plain')).toBeNull()
    expect(byTest('host-debug-text').value).toContain(`sudo_message_excerpt: ${html}`)
    expect(document.body.querySelector('img, .el-dialog b')).toBeNull()
  })

  it.each([
    ['被拒', () => setClipboard({ writeText: vi.fn().mockRejectedValue(new Error('denied')) })],
    ['沒有剪貼簿介面', () => setClipboard(undefined)],
  ])('瀏覽器不能複製（%s）：全文已選取、焦點在文字框，並說明怎麼按', async (_, arrange) => {
    arrange()
    await openCopy()
    await press('host-debug-submit')
    const el = byTest('host-debug-text')
    expect(document.activeElement).toBe(el)
    expect([el.selectionStart, el.selectionEnd]).toEqual([0, el.value.length])
    expect(byTest('host-debug-copy-failed').getAttribute('role')).toBe('alert')
    expect(byTest('host-debug-copy-failed').textContent).toContain('Ctrl+C')
    expect(byTest('host-debug-copied')).toBeNull()
  })

  it('按關閉或 Esc：焦點回到開啟它的按鈕；再打開時沒有上一次的結果', async () => {
    const w = await openCopy()
    const opener = at(w, 'host-debug-copy').element
    await press('host-debug-submit')
    await press('host-debug-close')
    await focused(() => opener)
    await press('host-debug-copy')
    await focused(() => byTest('host-debug-submit'))
    expect(byTest('host-debug-copied')).toBeNull()
    document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true }))
    await focused(() => opener)
    expect(byTest('host-debug-submit')).toBeNull()
  })
})

describe('開關與送出前的說明', () => {
  const policy = { key: 'executor_failure_probe_enabled', type: 'bool', value: true }

  it('政策列是有名稱的開關，切換送出新值', async () => {
    const w = mount(PolicyKeyRow, { props: { policy, value: true }, global })
    expect(w.text()).toContain('拿不到 root 時自動查詢原因')
    const input = w.get('input[role="switch"]')
    expect(input.attributes('aria-label')).toBe('拿不到 root 時自動查詢原因')
    expect(input.attributes('aria-checked')).toBe('true')
    await w.get('.el-switch').trigger('click')
    await flushPromises()
    expect(w.emitted('update:value')).toEqual([[policy.key, false]])
  })

  it('抽屜三語都有用途、生效時間與更多說明', () => {
    for (const [lang, locale] of [['zh-TW', zhTW], ['en-US', enUS], ['ja-JP', jaJP]]) {
      setLocale(lang)
      const w = mount(PolicyKeyDrawer, {
        props: { modelValue: true, policy },
        global: { ...global, stubs: { 'el-drawer': { template: '<div><slot /></div>' }, 'router-link': true } },
      })
      expect(w.get('.drawer-plain').text()).toBe(locale.policyPlain[policy.key])
      expect(w.get('.drawer-effect').text()).toContain(locale.policyEffect[policy.key])
      expect(w.get('.drawer-note').text()).toBe(locale.policyNote[policy.key])
      w.unmount()
    }
  })

  it('送出前第 1 點寫明可能多執行只讀指令、不會再送密碼', () => {
    const w = mount(HostPlanPreview, { props: { login: 'sysops', account: 'custodexa-exec' }, global })
    expect(w.findAll('.steps li')[0].text()).toBe('以 sysops 登入，取得 root 權限。拿不到時，可能多執行幾條只讀的指令查原因，不會再送密碼。')
  })
})
