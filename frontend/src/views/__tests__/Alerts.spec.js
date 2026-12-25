import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus, { ElMessageBox } from 'element-plus'
import Alerts from '../Alerts.vue'
import NotificationChannels from '../NotificationChannels.vue'
import NotificationChannelPanel from '@/components/alerts/NotificationChannelPanel.vue'
import { t } from '@/i18n'
import { resetCapabilities } from '@/composables/useCapabilities'
import { grantFor } from '@/composables/__tests__/capabilityFixtures'

// 本檔掛載後從不卸載，殘留元件在 document 上累積使單測耗時隨測試序單調
// 上升（單獨跑實測 709ms→6962ms，約 10 倍）——全量並行時末幾格逼近逾時上限而轉紅
// （單跑穩綠）。與 Assets.spec.js／AuditLogs.spec.js 同型根因，治法相同：逐測卸載。
enableAutoUnmount(afterEach)

// happy-dom 的 MutationObserver 與 el-table key-render-helper 不相容，
// 以 no-op stub 取代（不影響渲染結果驗證）
class MutationObserverStub {
  observe() {}
  disconnect() {}
  takeRecords() {
    return []
  }
}
vi.stubGlobal('MutationObserver', MutationObserverStub)

// Alerts 掛載全量 ElementPlus（含 el-table/el-dialog/多選 select），
// 容器內單測本就貼近預設 5s 上限，依負載飄移易誤紅——放寬本檔 timeout
vi.setConfig({ testTimeout: 20_000 })

const searchAlertsMock = vi.fn()
const getAlertRulesMock = vi.fn()
const createAlertRuleMock = vi.fn()
const updateAlertRuleMock = vi.fn()
const deleteAlertRuleMock = vi.fn()
const getChannelsMock = vi.fn()
const createChannelMock = vi.fn()
const updateChannelMock = vi.fn()
const deleteChannelMock = vi.fn()
const testChannelMock = vi.fn()
const routerPushMock = vi.fn()

vi.mock('@/api/alerts', () => ({
  searchAlerts: (...args) => searchAlertsMock(...args),
  getAlertRules: (...args) => getAlertRulesMock(...args),
  createAlertRule: (...args) => createAlertRuleMock(...args),
  updateAlertRule: (...args) => updateAlertRuleMock(...args),
  deleteAlertRule: (...args) => deleteAlertRuleMock(...args),
  getChannels: (...args) => getChannelsMock(...args),
  createChannel: (...args) => createChannelMock(...args),
  updateChannel: (...args) => updateChannelMock(...args),
  deleteChannel: (...args) => deleteChannelMock(...args),
  testChannel: (...args) => testChannelMock(...args),
  getChannelDeliveries: vi.fn().mockResolvedValue({ data: [], total: 0 }),
}))

// 儀表板落點帶入的 query：各測試自行設定，afterEach 還原
let routeQuery = {}
vi.mock('vue-router', () => ({
  useRouter: () => ({ push: routerPushMock, currentRoute: { value: { query: routeQuery } } }),
}))

const sampleAlerts = [
  {
    id: 1,
    rule_id: 1,
    rule_name: '刪除根目錄',
    session_id: 'sess-001',
    user_id: 7,
    asset_id: 3,
    command: 'rm -rf /',
    severity: 'high',
    triggered_at: '2026-06-12T08:00:00Z',
  },
  {
    id: 2,
    rule_id: 2,
    rule_name: '提權變更',
    session_id: 'sess-002',
    user_id: 8,
    asset_id: 4,
    command: 'chmod 777 /etc/passwd',
    severity: 'medium',
    triggered_at: '2026-06-12T08:01:00Z',
    // 規則名純淨，阻斷與否由 blocked 欄表達
    blocked: true,
  },
]

const sampleRules = [
  { id: 1, name: '刪除根目錄', pattern: 'rm\\s+-rf\\s+/', severity: 'high', enabled: true },
  { id: 2, name: '格式化磁碟', pattern: 'mkfs', severity: 'high', protocols: 'ssh,k8s', enabled: false },
]

const setUserRoles = (roles) => {
  localStorage.setItem('user', JSON.stringify({ username: 'tester', roles }))
  grantFor(roles)
}

const mountAlerts = () =>
  mount(Alerts, {
    global: {
      plugins: [ElementPlus],
    },
  })

// 通道面板已搬到系統設定的獨立頁（頁殼掛載時載入列表）；下列通道案例改掛該頁，斷言不變
const mountChannels = () =>
  mount(NotificationChannels, {
    global: {
      plugins: [ElementPlus],
    },
  })

// 通道面板是獨立元件：通道表單與動作的狀態在它的 vm 上
const channelPanel = (wrapper) => wrapper.findComponent(NotificationChannelPanel).vm

describe('Alerts', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    resetCapabilities()
    searchAlertsMock.mockResolvedValue({ data: sampleAlerts, total: 2 })
    getAlertRulesMock.mockResolvedValue({ data: sampleRules })
  })

  it('fetches alerts on mount with default pagination params', async () => {
    setUserRoles(['auditor'])

    const wrapper = mountAlerts()
    await flushPromises()

    expect(searchAlertsMock).toHaveBeenCalledWith({
      page: 1,
      page_size: 20,
    })
    expect(wrapper.text()).toContain('危險指令與系統安全事件的告警記錄')
    expect(wrapper.text()).toContain('rm -rf /')
    expect(wrapper.text()).toContain('刪除根目錄')
  })

  it('renders severity tags with correct types', async () => {
    setUserRoles(['auditor'])

    const wrapper = mountAlerts()
    await flushPromises()

    expect(wrapper.find('.el-tag--danger').exists()).toBe(true)
    expect(wrapper.find('.el-tag--warning').exists()).toBe(true)
    expect(wrapper.text()).toContain('高')
    expect(wrapper.text()).toContain('中')
  })

  it('sends severity filter when searching', async () => {
    setUserRoles(['auditor'])

    const wrapper = mountAlerts()
    await flushPromises()
    searchAlertsMock.mockClear()

    wrapper.vm.filters.severity = 'high'
    wrapper.vm.handleSearch()
    await flushPromises()

    expect(searchAlertsMock).toHaveBeenCalledWith({
      page: 1,
      page_size: 20,
      severity: 'high',
    })
  })

  it('filters sensitive content access alerts and labels their event kind', async () => {
    setUserRoles(['auditor'])
    searchAlertsMock.mockResolvedValue({ data: [{
      id: 9, kind: 'sensitive_reveal', rule_name: '', session_id: 'sess-001',
      triggered_at: '2026-06-12T08:01:00Z', severity: 'medium',
    }], total: 1 })
    const wrapper = mountAlerts()
    await flushPromises()
    expect(wrapper.get('[data-test="alert-sensitive-reveal-kind"]').text()).toBe(t('alerts.kindSensitiveReveal'))
    searchAlertsMock.mockClear()
    wrapper.vm.filters.kind = 'sensitive_reveal'
    wrapper.vm.handleSearch()
    await flushPromises()
    expect(searchAlertsMock).toHaveBeenCalledWith({ page: 1, page_size: 20, kind: 'sensitive_reveal' })
  })

  it('picks the reveal description by source: keystroke_record gets its own sentence, others keep the original', async () => {
    setUserRoles(['auditor'])
    searchAlertsMock.mockResolvedValue({ data: [
      { id: 9, kind: 'sensitive_reveal', reason_code: 'keystroke_record', rule_name: '', session_id: 'sess-001', triggered_at: '2026-06-12T08:01:00Z', severity: 'medium' },
      { id: 10, kind: 'sensitive_reveal', reason_code: 'sensitive_reveal', rule_name: '', session_id: 'sess-002', triggered_at: '2026-06-12T08:02:00Z', severity: 'medium' },
    ], total: 2 })
    const wrapper = mountAlerts()
    await flushPromises()
    const texts = wrapper.findAll('[data-test="alert-sensitive-reveal"]').map(n => n.text())
    expect(texts).toEqual([t('alerts.sensitiveRevealKeystrokeDescription'), t('alerts.sensitiveRevealDescription')])
    expect(texts[0]).not.toBe(texts[1])
  })

  it('navigates to session detail when clicking 檢視連線', async () => {
    setUserRoles(['auditor'])

    const wrapper = mountAlerts()
    await flushPromises()

    const detailButton = wrapper
      .findAll('button')
      .find((button) => button.text().includes('檢視連線'))
    expect(detailButton).toBeTruthy()

    await detailButton.trigger('click')
    expect(routerPushMock).toHaveBeenCalledWith('/sessions/sess-001')
  })

  it('hides rules tab and skips rules fetch for non-admin users', async () => {
    setUserRoles(['auditor'])

    const wrapper = mountAlerts()
    await flushPromises()

    const tabLabels = wrapper.findAll('.el-tabs__item').map((tab) => tab.text())
    expect(tabLabels).not.toContain('規則管理')
    expect(getAlertRulesMock).not.toHaveBeenCalled()
  })

  it('shows rules tab and fetches rules for admin users', async () => {
    setUserRoles(['admin'])

    const wrapper = mountAlerts()
    await flushPromises()

    const tabLabels = wrapper.findAll('.el-tabs__item').map((tab) => tab.text())
    expect(tabLabels).toContain('規則管理')
    expect(getAlertRulesMock).toHaveBeenCalled()
    expect(wrapper.text()).toContain('mkfs')
  })

  it('preserves output direction and rejects output blocking in the form', async () => {
    setUserRoles(['admin'])
    const wrapper = mountAlerts()
    await flushPromises()
    wrapper.vm.openEditDialog({ ...sampleRules[0], direction: 'output', action: 'alert' })
    await flushPromises()
    expect(wrapper.vm.ruleForm.direction).toBe('output')
    expect(wrapper.text()).toContain('比對方向')
    wrapper.vm.ruleForm.action = 'block'
    await wrapper.vm.handleSaveRule()
    expect(updateAlertRuleMock).not.toHaveBeenCalled()
    wrapper.vm.ruleForm.action = 'alert'
    await wrapper.vm.handleSaveRule()
    expect(updateAlertRuleMock).toHaveBeenCalledWith(1, expect.objectContaining({ direction: 'output', action: 'alert' }))
  })

  it('creates a new rule via dialog and refreshes the rule list', async () => {
    setUserRoles(['admin'])
    createAlertRuleMock.mockResolvedValue({ id: 3 })

    const wrapper = mountAlerts()
    await flushPromises()
    getAlertRulesMock.mockClear()

    wrapper.vm.openCreateDialog()
    await flushPromises()

    wrapper.vm.ruleForm.name = '管線執行下載腳本'
    wrapper.vm.ruleForm.pattern = 'curl.*\\|.*sh'
    wrapper.vm.ruleForm.severity = 'medium'
    wrapper.vm.ruleForm.protocols = ['mysql', 'postgres']
    wrapper.vm.ruleForm.enabled = true

    await wrapper.vm.handleSaveRule()
    await flushPromises()

    expect(createAlertRuleMock).toHaveBeenCalledWith({
      name: '管線執行下載腳本',
      pattern: 'curl.*\\|.*sh',
      severity: 'medium',
      action: 'alert',
      direction: 'input',
      subject_kind: 'all',
      protocols: 'mysql,postgres',
      enabled: true,
    })
    expect(wrapper.vm.ruleDialogVisible).toBe(false)
    expect(getAlertRulesMock).toHaveBeenCalled()
  })

  it('keeps dialog open when create fails (e.g. invalid regex 400)', async () => {
    setUserRoles(['admin'])
    createAlertRuleMock.mockRejectedValue(new Error('無效的正規表達式'))

    const wrapper = mountAlerts()
    await flushPromises()

    wrapper.vm.openCreateDialog()
    await flushPromises()

    wrapper.vm.ruleForm.name = '壞規則'
    wrapper.vm.ruleForm.pattern = '([invalid'

    await wrapper.vm.handleSaveRule()
    await flushPromises()

    expect(createAlertRuleMock).toHaveBeenCalled()
    expect(wrapper.vm.ruleDialogVisible).toBe(true)
  })

  it('updates rule via edit dialog with existing values', async () => {
    setUserRoles(['admin'])
    updateAlertRuleMock.mockResolvedValue({})

    const wrapper = mountAlerts()
    await flushPromises()

    wrapper.vm.openEditDialog(sampleRules[1])
    await flushPromises()
    expect(wrapper.vm.ruleForm.name).toBe('格式化磁碟')
    // protocols 字串回填為多選陣列
    expect(wrapper.vm.ruleForm.protocols).toEqual(['ssh', 'k8s'])

    wrapper.vm.ruleForm.severity = 'low'
    await wrapper.vm.handleSaveRule()
    await flushPromises()

    expect(updateAlertRuleMock).toHaveBeenCalledWith(2, {
      name: '格式化磁碟',
      pattern: 'mkfs',
      severity: 'low',
      action: 'alert',
      direction: 'input',
      subject_kind: 'all',
      protocols: 'ssh,k8s',
      enabled: false,
    })
  })

  it('preserves subject selection through editing and enabled toggles', async () => {
    setUserRoles(['admin'])
    const wrapper = mountAlerts()
    await flushPromises()
    const row = { ...sampleRules[0], subject_kind: 'agent', action: 'block' }
    wrapper.vm.openEditDialog(row)
    await flushPromises()
    expect(wrapper.vm.ruleForm.subject_kind).toBe('agent')
    wrapper.vm.ruleForm.subject_kind = 'human'
    await wrapper.vm.handleSaveRule()
    await flushPromises()
    expect(updateAlertRuleMock).toHaveBeenCalledWith(1, expect.objectContaining({ subject_kind: 'human' }))
    await wrapper.vm.handleToggleEnabled(row, false)
    await flushPromises()
    expect(updateAlertRuleMock).toHaveBeenLastCalledWith(1, expect.objectContaining({ subject_kind: 'agent', enabled: false }))
  })

  it('channel edit keeps secret unless cleared explicitly (空 secret 沿用、clear_secret 顯式清除)', async () => {
    setUserRoles(['admin'])
    updateChannelMock.mockResolvedValue({})

    const wrapper = mountChannels()
    await flushPromises()

    // url 為遮罩值（後端回應不含全文）
    const row = { id: 9, name: 'ops', url: 'https://hooks.example.com/****t/x', type: 'webhook', has_secret: true, enabled: true }

    // 開啟編輯：has_secret 帶入表單供狀態顯示，hasSecret 不進 payload；
    // url 不回填（遮罩值進 maskedUrl 僅供顯示）
    channelPanel(wrapper).openChannelDialog(row)
    await flushPromises() // 表單掛載後 rules 生效（C6：submit 走 validate）
    expect(channelPanel(wrapper).channelForm.hasSecret).toBe(true)
    expect(channelPanel(wrapper).channelForm.url).toBe('')
    expect(channelPanel(wrapper).channelForm.maskedUrl).toBe('https://hooks.example.com/****t/x')

    // 只改名、不重填 secret/url：payload 帶空 secret 與空 url + clear_secret=false（後端沿用既有值）；
    // risk_acknowledged=false（傳輸閘：首次存檔不預設確認）；skipErrorToast 供 warn 確認流程攔截
    channelPanel(wrapper).channelForm.name = 'ops-renamed'
    await channelPanel(wrapper).handleSaveChannel()
    await flushPromises()
    expect(updateChannelMock).toHaveBeenCalledWith(
      9,
      {
        name: 'ops-renamed',
        url: '',
        secret: '',
        enabled: true,
        type: 'webhook',
        clear_secret: false,
        risk_acknowledged: false,
        // 表單恆有語系值，未動時沿用列上的既有設定
        language: 'zh-TW',
        // 推送門檻同理：列上缺值時回填預設「全部告警」
        min_severity: 'low',
      },
      { skipErrorToast: true }
    )

    // 勾選清除簽名：clear_secret=true
    updateChannelMock.mockClear()
    channelPanel(wrapper).openChannelDialog(row)
    await flushPromises()
    channelPanel(wrapper).channelForm.clearSecret = true
    await channelPanel(wrapper).handleSaveChannel()
    await flushPromises()
    expect(updateChannelMock).toHaveBeenCalledWith(9, expect.objectContaining({ clear_secret: true }), expect.anything())
  })

  it('creates a slack channel with type=slack in payload', async () => {
    setUserRoles(['admin'])
    createChannelMock.mockResolvedValue({})

    const wrapper = mountChannels()
    await flushPromises()

    channelPanel(wrapper).openChannelDialog()
    await flushPromises() // 表單掛載後 rules 生效（C6：submit 走 validate）
    channelPanel(wrapper).channelForm.name = 'ops-slack'
    channelPanel(wrapper).channelForm.type = 'slack'
    channelPanel(wrapper).channelForm.url = 'https://hooks.slack.com/services/x'
    await channelPanel(wrapper).handleSaveChannel()
    await flushPromises()

    expect(createChannelMock).toHaveBeenCalledWith(
      expect.objectContaining({ name: 'ops-slack', type: 'slack', url: 'https://hooks.slack.com/services/x' }),
      expect.anything(),
    )
    // hasSecret 僅供顯示，不得進 payload
    expect(createChannelMock.mock.calls[0][0]).not.toHaveProperty('hasSecret')
  })

  it('toggles rule enabled state via updateAlertRule', async () => {
    setUserRoles(['admin'])
    updateAlertRuleMock.mockResolvedValue({})

    const wrapper = mountAlerts()
    await flushPromises()

    await wrapper.vm.handleToggleEnabled(sampleRules[0], false)
    await flushPromises()

    expect(updateAlertRuleMock).toHaveBeenCalledWith(1, {
      name: '刪除根目錄',
      pattern: 'rm\\s+-rf\\s+/',
      severity: 'high',
      enabled: false,
      action: 'alert',
      direction: 'input',
      subject_kind: 'all',
    })
  })

  it('survives alerts API failure without crashing and stops loading', async () => {
    setUserRoles(['auditor'])
    searchAlertsMock.mockRejectedValue(new Error('network down'))

    const wrapper = mountAlerts()
    await flushPromises()

    expect(wrapper.text()).toContain('危險指令與系統安全事件的告警記錄')
    expect(wrapper.vm.alertsLoading).toBe(false)
  })

  // rule_name 去污染後，「已阻斷」改由 blocked 欄的 tag 表達
  it('renders 已阻斷 tag only for alerts whose blocked flag is set', async () => {
    setUserRoles(['auditor'])

    const wrapper = mountAlerts()
    await flushPromises()

    expect(wrapper.text()).toContain('已阻斷')
    // 規則名不得再帶「（已阻斷）」後綴（後端已去污染）
    expect(wrapper.text()).not.toContain('（已阻斷）')
    // 樣本兩筆僅第二筆 blocked：tag 只出現一次
    const blockedTags = wrapper.findAll('.blocked-tag')
    expect(blockedTags).toHaveLength(1)
    expect(blockedTags[0].text()).toBe('已阻斷')
  })

  // per-channel 語系
  it('channel dialog offers the three backend languages and defaults to zh-TW', async () => {
    setUserRoles(['admin'])
    createChannelMock.mockResolvedValue({})

    const wrapper = mountChannels()
    await flushPromises()

    channelPanel(wrapper).openChannelDialog()
    await flushPromises()
    expect(channelPanel(wrapper).channelForm.language).toBe('zh-TW')
    // 選項以各語言自身文字呈現（不隨介面語言翻譯）；el-dialog／el-select 的
    // 內容分別落在 wrapper 與 teleport 到 body 的 popper，兩處合併後斷言
    const dialogText = wrapper.text() + document.body.textContent
    expect(dialogText).toContain('訊息語言')
    expect(dialogText).toContain('僅影響 Slack')
    for (const label of ['繁體中文', 'English', '日本語']) {
      expect(dialogText, `語系選項缺 ${label}`).toContain(label)
    }

    channelPanel(wrapper).channelForm.name = 'ops-ja'
    channelPanel(wrapper).channelForm.type = 'slack'
    channelPanel(wrapper).channelForm.url = 'https://hooks.slack.com/services/x'
    channelPanel(wrapper).channelForm.language = 'ja-JP'
    await channelPanel(wrapper).handleSaveChannel()
    await flushPromises()

    expect(createChannelMock).toHaveBeenCalledWith(
      expect.objectContaining({ language: 'ja-JP' }),
      expect.anything(),
    )
  })

  it('channel edit prefills language from the row and falls back to zh-TW when absent', async () => {
    setUserRoles(['admin'])

    const wrapper = mountChannels()
    await flushPromises()

    channelPanel(wrapper).openChannelDialog({ id: 5, name: 'ops-en', type: 'slack', url: '***', enabled: true, language: 'en-US' })
    await flushPromises()
    expect(channelPanel(wrapper).channelForm.language).toBe('en-US')

    // 舊列（後端尚未回 language）不得把 undefined 送進 payload
    channelPanel(wrapper).openChannelDialog({ id: 6, name: 'legacy', type: 'webhook', url: '***', enabled: true })
    await flushPromises()
    expect(channelPanel(wrapper).channelForm.language).toBe('zh-TW')
  })

  // 推送門檻（依等級過濾通知）
  it('channel min_severity is sent from the dialog and never by the enable toggle', async () => {
    setUserRoles(['admin'])
    createChannelMock.mockResolvedValue({})
    updateChannelMock.mockResolvedValue({})
    getChannelsMock.mockResolvedValue({
      data: [{ id: 11, name: 'p1-oncall', type: 'slack', url: '***', enabled: true, language: 'zh-TW', min_severity: 'high' }],
    })

    const wrapper = mountChannels()
    await flushPromises()

    // 新增：預設全部告警，選項與範圍說明照畫稿
    channelPanel(wrapper).openChannelDialog()
    await flushPromises()
    expect(channelPanel(wrapper).channelForm.minSeverity).toBe('low')
    const dialogText = wrapper.text() + document.body.textContent
    for (const label of ['推送哪些告警', '全部告警', '中、高等級', '只有高等級', '一般告警與系統告警都依此設定篩選，被略過的仍記在告警頁', '以下不受此設定限制']) {
      expect(dialogText, `對話框缺「${label}」`).toContain(label)
    }
    channelPanel(wrapper).channelForm.name = 'p1'
    channelPanel(wrapper).channelForm.url = 'https://hooks.example.com/p1'
    channelPanel(wrapper).channelForm.minSeverity = 'high'
    await channelPanel(wrapper).handleSaveChannel()
    await flushPromises()
    expect(createChannelMock).toHaveBeenCalledWith(
      expect.objectContaining({ min_severity: 'high' }),
      expect.anything(),
    )

    // 編輯：自列回填
    channelPanel(wrapper).openChannelDialog({ id: 11, name: 'p1-oncall', type: 'slack', url: '***', enabled: true, min_severity: 'medium' })
    await flushPromises()
    expect(channelPanel(wrapper).channelForm.minSeverity).toBe('medium')

    // 列表的啟用開關只送 name／type／enabled：帶了 min_severity 就會把門檻重設
    // 關閉啟用會先跳確認框（取消尚未送出的一般通知）；此處直接確認
    const confirmSpy = vi.spyOn(ElMessageBox, 'confirm').mockResolvedValue('confirm')
    const row = { id: 11, name: 'p1-oncall', type: 'slack', enabled: true, min_severity: 'high' }
    await channelPanel(wrapper).handleChannelToggle(row, false)
    confirmSpy.mockRestore()
    await flushPromises()
    const togglePayload = updateChannelMock.mock.calls.at(-1)[1]
    expect(togglePayload).not.toHaveProperty('min_severity')

    // 列表「推送」欄
    await channelPanel(wrapper).fetchChannels()
    await flushPromises()
    expect(channelPanel(wrapper).channelMinSeverityLabel('high')).toBe('只有高等級')
    expect(channelPanel(wrapper).channelMinSeverityLabel(undefined)).toBe('全部告警')
  })

  it('shows empty state when no alerts exist', async () => {
    setUserRoles(['auditor'])
    searchAlertsMock.mockResolvedValue({ data: [], total: 0 })

    const wrapper = mountAlerts()
    await flushPromises()

    expect(wrapper.text()).toContain('尚無告警記錄')
  })

  describe('儀表板落點條件', () => {
    const START = '2026-10-19T00:00:00.000000+08:00'
    const END = '2026-10-19T23:59:59.999500+08:00'
    afterEach(() => {
      routeQuery = {}
    })

    it('帶入的日界線原字串（含微秒）與未審閱條件原樣送出列表請求', async () => {
      setUserRoles(['auditor'])
      routeQuery = { unreviewed: 'true', start_time: START, end_time: END }
      mountAlerts()
      await flushPromises()
      expect(searchAlertsMock).toHaveBeenCalledWith({
        page: 1,
        page_size: 20,
        unreviewed: 'true',
        start_time: START,
        end_time: END,
      })
    })

    it('重置後不再帶入儀表板條件', async () => {
      setUserRoles(['auditor'])
      routeQuery = { unreviewed: 'true', start_time: START, end_time: END }
      const wrapper = mountAlerts()
      await flushPromises()
      searchAlertsMock.mockClear()
      const reset = wrapper.findAll('button').find((b) => b.text() === t('common.reset'))
      await reset.trigger('click')
      await flushPromises()
      expect(searchAlertsMock).toHaveBeenLastCalledWith({ page: 1, page_size: 20 })
    })
  })
})
