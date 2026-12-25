import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus, { ElMessage } from 'element-plus'
import SystemAlertCatalog from '../SystemAlertCatalog.vue'
import { setLanguage, t } from '@/i18n'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'

// 系統告警目錄：依類型換句的說明、預設分級的標示、調整分級的影響預覽與儲存失敗。
enableAutoUnmount(afterEach)
vi.stubGlobal('MutationObserver', class { observe() {} disconnect() {} takeRecords() { return [] } })
vi.setConfig({ testTimeout: 20_000 })

const getTypesMock = vi.fn()
const updateMock = vi.fn()
const getChannelsMock = vi.fn()
vi.mock('@/api/systemAlerts', () => ({
  getSystemAlertTypes: (...a) => getTypesMock(...a),
  updateSystemAlertSeverity: (...a) => updateMock(...a),
}))
vi.mock('@/api/alerts', () => ({ getChannels: (...a) => getChannelsMock(...a) }))

const row = (key, group, def, eff = def) => ({ key, group, default_severity: def, effective_severity: eff, adjusted: def !== eff })
const ROWS = [
  row('recording_deleted', 'security_settings', 'high'),
  row('management_role_granted', 'identity_privilege', 'medium'),
  row('self_privilege_decreased', 'identity_privilege', 'low'),
  row('notification_channel_changed', 'notification', 'high', 'medium'),
  row('system_alert_severity_changed', 'notification', 'high'),
]
const LONG = '資安值班-夜間與假日輪值頻道（台北機房）'
const ch = (name, min_severity, enabled = true) => ({ name, min_severity, enabled })
const CHANNELS = [
  ch('soc-webhook', 'low'), ch('sec-oncall', 'medium'), ch('ops-pager', 'high'), ch(LONG, 'high'),
  ch('audit-team', 'low'), ch('legacy-hook', 'high', false),
]

const q = (sel) => document.body.querySelector(sel)
const text = (el) => el.textContent.replace(/\s+/g, ' ').trim()
const impact = () => q('[data-test="severity-impact"]')
const impactShown = () => impact() !== null && impact().style.display !== 'none'
const impactRow = (key) => {
  const dd = q(`[data-test="severity-impact-${key}"]`)
  return dd ? [text(dd.previousElementSibling), dd.children.length ? [...dd.children].map(text) : text(dd)] : null
}
const pick = async (level) => {
  q(`[data-test="catalog-level-${level}"] input`).click()
  await flushPromises()
}
const openDialog = async (key, level) => {
  const wrapper = mount(SystemAlertCatalog, { attachTo: document.body, global: { plugins: [ElementPlus] } })
  await flushPromises()
  await wrapper.get(`[data-test="catalog-adjust-${key}"]`).trigger('click')
  await flushPromises()
  if (level) await pick(level)
  return wrapper
}

beforeEach(() => {
  vi.clearAllMocks()
  getTypesMock.mockReset().mockResolvedValue({ types: ROWS })
  updateMock.mockReset().mockResolvedValue({})
  getChannelsMock.mockReset().mockResolvedValue({ data: CHANNELS })
  resetCapabilities()
  setCapabilitiesForTests(['systemalert:manage', 'notification_channel:manage'])
})
afterEach(() => {
  setLanguage('zh-TW')
  document.body.innerHTML = ''
})

describe('依類型換句', () => {
  it('目錄：只有兩個例外類型多一行推送說明', async () => {
    const wrapper = mount(SystemAlertCatalog, { attachTo: document.body, global: { plugins: [ElementPlus] } })
    await flushPromises()
    const notes = wrapper.findAll('[data-test^="catalog-push-"]')
    expect(notes.map((n) => [n.attributes('data-test'), n.text()])).toEqual([
      ['catalog-push-notification_channel_changed', t('systemAlerts.catalog.pushChannelChanged')],
      ['catalog-push-system_alert_severity_changed', t('systemAlerts.catalog.pushAlways')],
    ])
  })

  it.each([
    ['recording_deleted', 'dialogNote'],
    ['notification_channel_changed', 'dialogNoteChannelChanged'],
    ['system_alert_severity_changed', 'dialogNoteAlwaysPushed'],
  ])('對話框（%s）：第一句依類型，第二句共用', async (key, note) => {
    await openDialog(key)
    expect(text(q('[data-test="catalog-dialog-note"]'))).toBe(t(`systemAlerts.catalog.${note}`))
    expect(text(q('[data-test="catalog-dialog-note-recorded"]'))).toBe(t('systemAlerts.catalog.dialogNoteRecorded'))
  })
})

describe('「（預設）」標在該類型的預設分級', () => {
  it.each([
    ['recording_deleted', 'high'],
    ['management_role_granted', 'medium'],
    ['self_privilege_decreased', 'low'],
    // 目前分級已調為中，預設仍是高
    ['notification_channel_changed', 'high'],
  ])('%s 的預設是 %s，其他兩級不標', async (key, def) => {
    await openDialog(key)
    const marked = ['high', 'medium', 'low'].filter((l) => q(`[data-test="catalog-level-${l}"]`).textContent.includes('（預設）'))
    expect(marked).toEqual([def])
  })

  it('英文的標示與說明之間有空格', async () => {
    setLanguage('en-US')
    await openDialog('management_role_granted')
    expect(q('[data-test="catalog-level-medium"]').textContent).toContain('labelled "Medium" (default)')
    expect(q('[data-test="catalog-level-high"]').textContent).not.toContain('default')
  })
})

describe('影響預覽', () => {
  it('選回目前的分級時不顯示，選了不同的才顯示', async () => {
    await openDialog('recording_deleted')
    expect(impactShown()).toBe(false)
    await pick('medium')
    expect(impactShown()).toBe(true)
    await pick('high')
    expect(impactShown()).toBe(false)
    expect(getChannelsMock).toHaveBeenCalledTimes(1)
    expect(getChannelsMock).toHaveBeenCalledWith({ skipErrorToast: true })
  })

  it('調低兩級：不再推送的依設定分組，仍會推送的只列名稱；停用的通道不列', async () => {
    await openDialog('recording_deleted', 'low')
    expect(text(impact())).toContain('依各通道目前的設定，改為「低」之後：')
    expect(impactRow('lose')).toEqual(['不再推送（3 個）', ['中、高等級：sec-oncall', `只有高等級：ops-pager、${LONG}`]])
    expect(impactRow('keep')).toEqual(['仍會推送（2 個）', 'soc-webhook、audit-team'])
    expect(impactRow('gain')).toBeNull()
    expect(impactRow('never')).toBeNull()
    expect(impact().textContent).not.toContain('legacy-hook')
  })

  it('原本就沒有推送的分開列，不算這次造成的', async () => {
    await openDialog('management_role_granted', 'low')
    expect(impactRow('lose')).toEqual(['不再推送（1 個）', ['中、高等級：sec-oncall']])
    expect(impactRow('never')).toEqual(['原本就沒有推送（2 個）', [`只有高等級：ops-pager、${LONG}`]])
  })

  it('調高：列出會開始推送的通道', async () => {
    await openDialog('management_role_granted', 'high')
    expect(impactRow('gain')).toEqual(['會開始推送（2 個）', [`只有高等級：ops-pager、${LONG}`]])
    expect(impactRow('keep')).toEqual(['仍會推送（3 個）', 'soc-webhook、sec-oncall、audit-team'])
    expect(impactRow('lose')).toBeNull()
  })

  it('推送的通道不變', async () => {
    getChannelsMock.mockResolvedValue({ data: [ch('a', 'low'), ch('b', 'low')] })
    await openDialog('recording_deleted', 'medium')
    expect(text(impact())).toBe('依各通道目前的設定，改為「中」之後推送的通道不變。')
  })

  it('改了之後一個都不剩：寫明沒有任何通道，告警仍會記在告警頁', async () => {
    getChannelsMock.mockResolvedValue({ data: [ch('noc-oncall', 'high'), ch('it-director', 'high')] })
    await openDialog('recording_deleted', 'medium')
    expect(impactRow('lose')).toEqual(['不再推送（2 個）', ['只有高等級：noc-oncall、it-director']])
    expect(impactRow('keep')).toEqual(['仍會推送', '沒有任何通道。告警仍會記在告警頁。'])
  })

  it('調高後才有通道會收：不寫「沒有任何通道」', async () => {
    getChannelsMock.mockResolvedValue({ data: [ch('noc-oncall', 'high')] })
    await openDialog('management_role_granted', 'high')
    expect(impactRow('gain')[0]).toBe('會開始推送（1 個）')
    expect(impactRow('keep')).toBeNull()
  })

  it.each([['沒有通道', []], ['只有停用的通道', [ch('legacy-hook', 'low', false)]]])('%s：說明目前沒有啟用中的通知通道', async (_, data) => {
    getChannelsMock.mockResolvedValue({ data })
    await openDialog('recording_deleted', 'low')
    expect(text(impact())).toBe(t('systemAlerts.catalog.impact.noChannel'))
  })

  it('還在讀取、讀不到、重新讀取三種狀態分開；讀不到時仍可儲存', async () => {
    let fail
    getChannelsMock.mockReturnValueOnce(new Promise((_, reject) => { fail = reject }))
    await openDialog('recording_deleted', 'medium')
    expect(text(impact())).toBe(t('systemAlerts.catalog.impact.loading'))
    fail(new Error('network'))
    await flushPromises()
    expect(text(impact())).toContain(t('systemAlerts.catalog.impact.loadFailed'))
    expect(q('[data-test="catalog-save"]').disabled).toBe(false)
    q('[data-test="severity-impact-reload"]').click()
    await flushPromises()
    expect(impactRow('lose')[0]).toBe('不再推送（2 個）')
  })

  it('回應形狀不對視為讀不到，不說成沒有通道', async () => {
    getChannelsMock.mockResolvedValue({ data: null })
    await openDialog('recording_deleted', 'low')
    expect(impact().dataset.state).toBe('failed')
  })

  it('沒有通道管理權限：不顯示，也不讀通道清單', async () => {
    setCapabilitiesForTests(['systemalert:manage'])
    await openDialog('recording_deleted', 'low')
    expect(impact()).toBeNull()
    expect(getChannelsMock).not.toHaveBeenCalled()
  })

  it('告警分級調整不受推送設定限制：不顯示，也不讀通道清單', async () => {
    await openDialog('system_alert_severity_changed', 'low')
    expect(impact()).toBeNull()
    expect(getChannelsMock).not.toHaveBeenCalled()
  })

  it('通知通道變更照列其他通道的影響', async () => {
    await openDialog('notification_channel_changed', 'low')
    expect(impactRow('lose')).toEqual(['不再推送（1 個）', ['中、高等級：sec-oncall']])
    expect(impactRow('never')[0]).toBe('原本就沒有推送（2 個）')
  })

  // 三個門檻各一個通道、三級各一次：改到該級之後會收到的通道，須與後端 TestSystemAlertThreshold 的九格一致
  it.each([
    ['high', ['c-low', 'c-medium', 'c-high']],
    ['medium', ['c-low', 'c-medium']],
    ['low', ['c-low']],
  ])('改為 %s 之後會收到的通道與後端規則一致', async (to, receivers) => {
    const from = to === 'low' ? 'high' : 'low'
    getTypesMock.mockResolvedValue({ types: [row('recording_deleted', 'security_settings', 'high', from)] })
    getChannelsMock.mockResolvedValue({ data: [ch('c-low', 'low'), ch('c-medium', 'medium'), ch('c-high', 'high')] })
    await openDialog('recording_deleted', to)
    const received = ['gain', 'keep'].map((k) => q(`[data-test="severity-impact-${k}"]`)?.textContent || '').join(' ')
    expect(['c-low', 'c-medium', 'c-high'].filter((n) => received.includes(n))).toEqual(receivers)
  })

  it('關閉再開會重讀通道清單', async () => {
    const wrapper = await openDialog('recording_deleted', 'low')
    wrapper.findComponent({ name: 'ElDialog' }).vm.$emit('update:modelValue', false)
    await flushPromises()
    getChannelsMock.mockResolvedValue({ data: [ch('only', 'low')] })
    await wrapper.get('[data-test="catalog-adjust-recording_deleted"]').trigger('click')
    await flushPromises()
    await pick('low')
    expect(impact().dataset.state).toBe('same')
    expect(getChannelsMock).toHaveBeenCalledTimes(2)
  })
})

describe('分級沒有改變', () => {
  // 目前分級是中、預設是高：比的是目前分級，不是預設
  it.each([
    ['recording_deleted', 'high', 'low'],
    ['notification_channel_changed', 'medium', 'high'],
    ['system_alert_severity_changed', 'high', 'medium'],
  ])('%s：儲存停用、不送出；改選別的可以按，改回原級又停用', async (key, current, other) => {
    updateMock.mockResolvedValue({})
    const save = () => q('[data-test="catalog-save"]')
    await openDialog(key)
    expect(q(`[data-test="catalog-level-${current}"] input`).checked).toBe(true)
    expect(save().disabled).toBe(true)
    save().click()
    await flushPromises()
    expect(updateMock).not.toHaveBeenCalled()

    await pick(other)
    expect(save().disabled).toBe(false)
    await pick(current)
    expect(save().disabled).toBe(true)
    await pick(other)
    save().click()
    await flushPromises()
    expect(updateMock).toHaveBeenCalledTimes(1)
    expect(updateMock.mock.calls[0].slice(0, 2)).toEqual([key, other])
  })
})

describe('儲存失敗', () => {
  it('沒有伺服器訊息：說分級沒有調整，不說載入失敗；對話框與選擇留著', async () => {
    const error = vi.spyOn(ElMessage, 'error').mockImplementation(() => {})
    updateMock.mockRejectedValue(new Error('network'))
    await openDialog('recording_deleted', 'medium')
    q('[data-test="catalog-save"]').click()
    await flushPromises()
    expect(error).toHaveBeenCalledTimes(1)
    expect(error).toHaveBeenCalledWith('分級沒有調整，請稍後再試')
    expect(q('[data-test="catalog-level-medium"] input').checked).toBe(true)
    expect(q('[data-test="catalog-save"]').disabled).toBe(false)
    error.mockRestore()
  })

  it('有伺服器訊息：照現況顯示該訊息', async () => {
    const error = vi.spyOn(ElMessage, 'error').mockImplementation(() => {})
    updateMock.mockRejectedValue({ response: { status: 500, data: { code: 'INTERNAL_SYSTEM_ALERT_RAISE', error: 'x' } } })
    await openDialog('recording_deleted', 'medium')
    q('[data-test="catalog-save"]').click()
    await flushPromises()
    expect(error).toHaveBeenCalledWith(t('apiError.INTERNAL_SYSTEM_ALERT_RAISE'))
    error.mockRestore()
  })
})

// 儲存送出後按「取消」，或再開另一個類型：先前那次儲存的回應不能影響後來開的對話框
describe('儲存途中取消或換到別的類型', () => {
  const AFTER = [
    ['沒開別的', null],
    ['開另一個類型', 'management_role_granted'],
    ['再開同一個類型', 'recording_deleted'],
  ]
  const dialogOpen = (wrapper) => wrapper.findComponent({ name: 'ElDialog' }).props('modelValue')
  const start = async (next) => {
    let reply
    updateMock.mockImplementationOnce(() => new Promise((resolve, reject) => { reply = { resolve, reject } }))
    const wrapper = await openDialog('recording_deleted', 'medium')
    getTypesMock.mockClear()
    q('[data-test="catalog-save"]').click()
    await flushPromises()
    wrapper.findComponent({ name: 'ElDialog' }).vm.$emit('update:modelValue', false)
    await flushPromises()
    if (next) {
      await wrapper.get(`[data-test="catalog-adjust-${next}"]`).trigger('click')
      await flushPromises()
      await pick('low')
    }
    return { wrapper, reply }
  }
  const expectUntouched = (wrapper, next) => {
    expect(updateMock.mock.calls.map((c) => c.slice(0, 2))).toEqual([['recording_deleted', 'medium']])
    expect(dialogOpen(wrapper)).toBe(!!next)
    if (next) expect(q('[data-test="catalog-level-low"] input').checked).toBe(true)
  }
  let toast
  beforeEach(() => {
    toast = { error: vi.spyOn(ElMessage, 'error').mockImplementation(() => {}), success: vi.spyOn(ElMessage, 'success').mockImplementation(() => {}) }
  })
  afterEach(() => {
    toast.error.mockRestore()
    toast.success.mockRestore()
  })

  it.each(AFTER)('%s：成功時重讀列表，不動對話框', async (_, next) => {
    const { wrapper, reply } = await start(next)
    reply.resolve({})
    await flushPromises()
    expect(toast.success).toHaveBeenCalledTimes(1)
    expect(getTypesMock).toHaveBeenCalledTimes(1)
    expectUntouched(wrapper, next)
    if (next) expect(q('[data-test="catalog-save"]').disabled).toBe(false)
  })

  it.each(AFTER)('%s：失敗時有提示，不動對話框', async (_, next) => {
    const { wrapper, reply } = await start(next)
    reply.reject(new Error('network'))
    await flushPromises()
    expect(toast.error).toHaveBeenCalledWith('分級沒有調整，請稍後再試')
    expectUntouched(wrapper, next)
  })

  it('沒有離開：成功後關閉並重讀列表', async () => {
    const wrapper = await openDialog('recording_deleted', 'medium')
    getTypesMock.mockClear()
    q('[data-test="catalog-save"]').click()
    await flushPromises()
    expect(dialogOpen(wrapper)).toBe(false)
    expect(getTypesMock).toHaveBeenCalledTimes(1)
  })
})

// 被變更的通道不受分級影響：調整「通知通道變更」時，預覽的整體句子要排除它，不能與對話框說明矛盾
describe('影響預覽：通知通道變更用自己的句子', () => {
  const CHANGED = 'notification_channel_changed' // 目前分級是中
  const NOTE = '被變更的那個通道不受分級影響，照樣排入它變更前與變更後的目的地發送（目的地設定讀不出來的除外）；其他通道依各自的「推送哪些告警」設定。'
  const head = () => text(impact().firstElementChild)
  afterEach(() => expect(text(q('[data-test="catalog-dialog-note"]'))).toContain(NOTE))

  it('有變化：開頭排除被變更的通道，各列照舊', async () => {
    await openDialog(CHANGED, 'low')
    expect(head()).toBe('被變更的通道除外，依各通道目前的設定，改為「低」之後：')
    expect(impactRow('lose')).toEqual(['不再推送（1 個）', ['中、高等級：sec-oncall']])
    expect(impactRow('keep')).toEqual(['仍會推送（2 個）', 'soc-webhook、audit-team'])
  })

  it('其他通道全不收：說沒有其他通道，不說沒有任何通道', async () => {
    getChannelsMock.mockResolvedValue({ data: [ch('sec-oncall', 'medium'), ch('ops-pager', 'high')] })
    await openDialog(CHANGED, 'low')
    expect(head()).toBe('被變更的通道除外，依各通道目前的設定，改為「低」之後：')
    expect(impactRow('keep')).toEqual(['仍會推送', '沒有其他通道。告警仍會記在告警頁。'])
    expect(impact().textContent).not.toContain('沒有任何通道')
  })

  it('推送的通道不變', async () => {
    getChannelsMock.mockResolvedValue({ data: [ch('soc-webhook', 'low'), ch('sec-oncall', 'medium')] })
    await openDialog(CHANGED, 'high')
    expect(text(impact())).toBe('被變更的通道除外，依各通道目前的設定，改為「高」之後推送的通道不變。')
  })

  it('沒有啟用中的通道', async () => {
    getChannelsMock.mockResolvedValue({ data: [ch('legacy-hook', 'low', false)] })
    await openDialog(CHANGED, 'high')
    expect(text(impact())).toBe('目前沒有啟用中的通知通道。除了被變更的通道，不論哪一級都不會推送。告警仍會記在告警頁。')
  })

  it('讀取失敗：說明被變更的通道不受影響，仍可重新讀取', async () => {
    getChannelsMock.mockRejectedValue(new Error('network'))
    await openDialog(CHANGED, 'high')
    expect(text(impact())).toContain('讀不到通知通道，無法列出影響。這不影響儲存：被變更的通道不受分級影響，其他通道仍依各自的設定。')
    expect(q('[data-test="severity-impact-reload"]')).not.toBeNull()
  })
})

describe('影響預覽：其他類型照用通用句子', () => {
  it.each([
    ['有變化', [ch('soc-webhook', 'low'), ch('sec-oncall', 'medium')], '依各通道目前的設定，改為「低」之後：'],
    ['一個都不剩', [ch('ops-pager', 'high')], '沒有任何通道。告警仍會記在告警頁。'],
    ['不變', [ch('soc-webhook', 'low')], '依各通道目前的設定，改為「低」之後推送的通道不變。'],
    ['沒有啟用中的通道', [ch('legacy-hook', 'low', false)], '目前沒有啟用中的通知通道，不論哪一級都不會推送。'],
    ['讀取失敗', null, '這不影響儲存：推送到哪些通道仍依各通道的設定。'],
  ])('%s', async (_, data, sentence) => {
    getChannelsMock.mockResolvedValue({ data })
    await openDialog('recording_deleted', 'low')
    expect(text(impact())).toContain(sentence)
    expect(impact().textContent).not.toContain('被變更的通道')
  })
})

describe('共用磁碟空間不足的目錄列', () => {
  it('排在「並行實例偵測」之後，名稱與說明三語都有，可調整分級，沒有額外的推送說明', async () => {
    getTypesMock.mockResolvedValue({
      types: [row('concurrent_instance_detected', 'security_settings', 'high'), row('shared_drive_low_space', 'security_settings', 'high')],
    })
    setCapabilitiesForTests(['systemalert:manage'])
    const TEXT = {
      'zh-TW': ['Shared 磁碟空間不足', 'Shared 所在磁碟的剩餘空間低於設定值'],
      'en-US': ['Low disk space for Shared', 'Free space on the disk that holds Shared fell below the configured minimum'],
      'ja-JP': ['Shared のディスク空き容量不足', 'Shared があるディスクの空き容量が設定値を下回った'],
    }
    for (const [lang, [name, desc]] of Object.entries(TEXT)) {
      setLanguage(lang)
      const wrapper = mount(SystemAlertCatalog, { global: { plugins: [ElementPlus] } })
      await flushPromises()
      const rows = wrapper.findAll('[data-test^="catalog-row-"]')
      expect(rows.map((r) => r.attributes('data-test'))).toEqual(['catalog-row-concurrent_instance_detected', 'catalog-row-shared_drive_low_space'])
      expect(rows[1].get('.catalog-type__name').text()).toBe(name)
      expect(rows[1].get('.catalog-type__desc').text()).toBe(desc)
      expect(rows[1].find('[data-test="catalog-adjust-shared_drive_low_space"]').exists()).toBe(true)
      expect(rows[1].find('[data-test^="catalog-push-"]').exists()).toBe(false)
      wrapper.unmount()
    }
    setLanguage('zh-TW')
  })
})
