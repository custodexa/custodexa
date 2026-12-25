// 修改、停用、刪除通知通道時的提示：每一種變更說明會產生哪一則告警、排入哪裡、其他通道看什麼，
// 以及同一張表單同時改幾件事時，提示之間不互相矛盾。文字以固定片段比對，不只比對鍵。
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus, { ElMessage, ElMessageBox } from 'element-plus'
import NotificationChannelPanel from '../NotificationChannelPanel.vue'
import { t } from '@/i18n'
import { SLACK_APP_DEFAULT_URL, maskChannelUrl } from '@/constants/notification-channels'

enableAutoUnmount(afterEach)

class MutationObserverStub {
  observe() {}
  disconnect() {}
  takeRecords() {
    return []
  }
}
vi.stubGlobal('MutationObserver', MutationObserverStub)
vi.setConfig({ testTimeout: 20_000 })

const api = {
  getChannels: vi.fn(),
  createChannel: vi.fn(),
  updateChannel: vi.fn(),
  deleteChannel: vi.fn(),
  testChannel: vi.fn(),
  getChannelDeliveries: vi.fn(),
}
vi.mock('@/api/alerts', () => ({
  getChannels: (...a) => api.getChannels(...a),
  createChannel: (...a) => api.createChannel(...a),
  updateChannel: (...a) => api.updateChannel(...a),
  deleteChannel: (...a) => api.deleteChannel(...a),
  testChannel: (...a) => api.testChannel(...a),
  getChannelDeliveries: (...a) => api.getChannelDeliveries(...a),
}))

const slackApp = {
  id: 3, name: 'sec-oncall', type: 'slack_app', url: maskChannelUrl(SLACK_APP_DEFAULT_URL), target: 'C07QX4M2B9A', has_secret: true,
  enabled: true, language: 'zh-TW', min_severity: 'medium', destination_changed_at: null,
  direct_message_enabled: false, direct_message_url_allowed: true, health: null,
}
const slackAppDm = { ...slackApp, direct_message_enabled: true }
const webhook = {
  id: 1, name: 'soc-webhook', type: 'webhook', url: 'https://soc.example.com/****hook', target: '', has_secret: true,
  enabled: true, language: 'zh-TW', min_severity: 'low', destination_changed_at: null,
  direct_message_enabled: false, direct_message_url_allowed: false, health: null,
}
const slackHook = { ...webhook, id: 2, name: 'ops-slack', type: 'slack', url: 'https://hooks.slack.com/****Q2xd', has_secret: false }

const RELAY = 'https://slack-relay.example.com/api'
const RAISED = '會產生「通知通道變更」告警'
const UNREADABLE = '目的地設定讀不出來'
const OTHERS_IN_FORM = '其他通道依各自的「推送哪些告警」設定。'
const OTHERS_IN_LIST = '其他通道依各自的「推送」設定。'
const STALE = /安全人員|各收到一則|照常收到/

const q = (name) => document.body.querySelector(`[data-test="channel-${name}"]`)
const text = (name) => q(name)?.textContent.replace(/[^\S\n]+/g, ' ').trim() ?? null

let confirm
let w
const edit = async (row, change) => {
  api.getChannels.mockResolvedValue({ data: [row].filter(Boolean) })
  w = mount(NotificationChannelPanel, { attachTo: document.body, global: { plugins: [ElementPlus] } })
  await w.vm.refresh()
  w.vm.openChannelDialog(row)
  await flushPromises()
  if (change) await set(change)
}
const set = async (change) => {
  Object.assign(w.vm.channelForm, change)
  await flushPromises()
}
const changeType = async (type) => {
  w.vm.channelForm.type = type
  w.vm.onTypeChange(type)
  await flushPromises()
}
const pending = (general, snapshot) =>
  api.getChannelDeliveries.mockResolvedValue({ data: [], total: 0, pending_counts: { general, system_security_alert: snapshot } })

beforeEach(() => {
  vi.clearAllMocks()
  document.body.innerHTML = ''
  api.updateChannel.mockResolvedValue({})
  api.createChannel.mockResolvedValue({})
  pending(0, 0)
  confirm = vi.spyOn(ElMessageBox, 'confirm').mockRejectedValue('cancel')
})
afterEach(() => confirm.mockRestore())

describe('單一變更的提示', () => {
  const expectFormNotice = (s) => {
    expect(s).toContain(RAISED)
    expect(s).toContain(UNREADABLE)
    expect(s).toContain(OTHERS_IN_FORM)
    expect(s).not.toMatch(STALE)
  }

  it('改網址', async () => {
    await edit(webhook, { url: 'https://soc2.example.com/hook' })
    expectFormNotice(text('url-change-notice'))
    expect(text('url-change-notice')).toContain('排入舊的與新的目的地發送')
    expect(text('old-url')).toBe(webhook.url)
    expect(text('new-url')).toBe('https://soc2.example.com/hook')
  })

  it('改 Slack 位址', async () => {
    await edit(slackApp, { url: RELAY })
    expectFormNotice(text('url-change-token-notice'))
    expect(text('url-change-token-notice')).toContain('改位址時要同時填入 token')
  })

  it('改目標頻道', async () => {
    await edit(slackApp, { target: 'C0123456789' })
    expectFormNotice(text('target-change-notice'))
    expect(text('target-change-notice')).toContain('只改目標頻道時不必重填 token')
  })

  it.each([
    ['沒開對個人派送的 Slack 應用程式改成 Webhook', slackApp, 'webhook'],
    ['Webhook 改成 Slack Incoming Webhook', webhook, 'slack'],
    ['Slack Incoming Webhook 改成 Slack 應用程式', slackHook, 'slack_app'],
  ])('改類型（%s）：說明告警去向，不顯示改網址的提示', async (_, row, type) => {
    await edit(row)
    expect(q('type-change-notice')).toBeNull()
    await changeType(type)
    expectFormNotice(text('type-change-alert'))
    expect(text('type-change-notice')).toContain('重新填')
    expect(q('dm-auto-off')).toBeNull()
    expect(q('url-change-notice')).toBeNull()
    expect(q('url-change-token-notice')).toBeNull()
    expect(q('target-change-notice')).toBeNull()
  })

  it('改類型（原本開啟對個人派送）：去向只寫在改類型的提示，關閉私訊的提示不重複', async () => {
    await edit(slackAppDm)
    await changeType('webhook')
    expectFormNotice(text('type-change-alert'))
    const off = text('dm-auto-off')
    expect(off).toContain('關閉私訊本身不影響頻道通知；關閉時會一併寫進這次的「通知通道變更」告警。')
    expect(off).not.toContain('排入')
    expect(off).not.toMatch(STALE)
  })

  it('關閉對個人派送：確認框寫明變更前與變更後的目的地', async () => {
    await edit(slackAppDm, { dm: false })
    await w.vm.handleSaveChannel()
    expect(confirm).toHaveBeenCalledTimes(1)
    const message = confirm.mock.calls[0][0]
    expectFormNotice(message)
    expect(message).toContain('關閉「sec-oncall」的對個人派送？')
    expect(message).toContain('排入這個通道變更前與變更後的目的地發送')
    expect(api.updateChannel).not.toHaveBeenCalled()
  })

  it('開啟對個人派送的說明：不說頻道會收到每一則', async () => {
    await edit(slackApp, { dm: true })
    expect(text('dm-how')).toContain('私訊是審核類通知另外多送的一份，不改變頻道原有的推送設定。')
    expect(text('dm-how')).not.toMatch(STALE)
  })

  it('從列表停用：確認框三行，換行生效；只有已排入的系統安全告警仍會發送', async () => {
    await edit(webhook)
    await w.vm.handleChannelToggle(webhook, false)
    const [message, , options] = confirm.mock.calls[0]
    const lines = message.split('\n')
    expect(lines).toHaveLength(3)
    expect(lines[0]).toBe('停用通道「soc-webhook」？停用後，除了這個通道本身的變更告警，新的告警與系統事件都不再排入這個通道。')
    expect(lines[1]).toBe('尚未送出的一般告警與系統事件會取消；已排入的系統安全告警仍會發送。')
    expect(lines[2]).toContain(RAISED)
    expect(lines[2]).toContain('停用期間再修改或刪除這個通道時也一樣')
    expect(lines[2]).toContain(OTHERS_IN_LIST)
    expect(message).not.toMatch(STALE)
    expect(options.customClass).toBe('channel-disable-confirm')
    expect(api.updateChannel).not.toHaveBeenCalled()
  })

  it('刪除：確認框逐行說明去向與取消的範圍', async () => {
    await edit(webhook)
    await w.vm.handleDeleteChannel(webhook)
    const [message, , options] = confirm.mock.calls[0]
    const lines = message.split('\n')
    expect(lines).toHaveLength(4)
    expect(lines[1]).toContain(RAISED)
    expect(lines[1]).toContain('排入這個通道原本的目的地發送')
    expect(lines[1]).toContain(UNREADABLE)
    expect(lines[1]).toContain(OTHERS_IN_LIST)
    expect(lines[2]).toBe('尚未送出的一般告警與系統事件會取消；已排入的系統安全告警仍會發送。')
    expect(message).not.toMatch(STALE)
    expect(options.customClass).toBe('channel-delete-confirm')
    expect(api.deleteChannel).not.toHaveBeenCalled()
  })
})

describe('編輯表單關閉「啟用」', () => {
  it('由啟用改為停用：欄位下方說明後果，儲存不另跳確認框；改回啟用就收起', async () => {
    await edit(webhook)
    expect(q('disable-notice')).toBeNull()
    await set({ enabled: false })
    const notice = text('disable-notice')
    expect(notice).toContain('儲存後會停用這個通道。')
    const lines = q('disable-notice').querySelector('.notice-lines').textContent.trim().split('\n')
    expect(lines).toHaveLength(3)
    expect(lines[1]).toBe('尚未送出的一般告警與系統事件會取消；已排入的系統安全告警仍會發送。')
    expect(lines[2]).toContain(RAISED)
    expect(lines[2]).toContain(OTHERS_IN_FORM)
    expect(notice).not.toMatch(STALE)

    await set({ enabled: true })
    expect(q('disable-notice')).toBeNull()

    await set({ enabled: false })
    await w.vm.handleSaveChannel()
    await flushPromises()
    expect(confirm).not.toHaveBeenCalled()
    expect(api.updateChannel).toHaveBeenCalledTimes(1)
    expect(api.updateChannel.mock.calls[0][1].enabled).toBe(false)
    expect('origEnabled' in api.updateChannel.mock.calls[0][1]).toBe(false)
  })

  it('原本就停用的通道：不顯示，改成啟用再關掉也不顯示', async () => {
    await edit({ ...webhook, enabled: false })
    expect(q('disable-notice')).toBeNull()
    await set({ enabled: true })
    expect(q('disable-notice')).toBeNull()
    await set({ enabled: false })
    expect(q('disable-notice')).toBeNull()
  })

  it('新增通道時關閉啟用：不顯示', async () => {
    await edit(null, { enabled: false })
    expect(w.vm.editingChannelId).toBeNull()
    expect(q('enabled-switch')).not.toBeNull()
    expect(q('disable-notice')).toBeNull()
  })
})

describe('同時改幾件事', () => {
  it('改 Slack 位址與目標頻道：兩個提示都說要重新輸入 token', async () => {
    await edit(slackApp, { url: RELAY, target: 'C0123456789' })
    expect(text('url-change-token-notice')).toContain(t('alerts.urlChangedNeedToken'))
    expect(text('url-change-token-notice')).toContain('要同時填入 token')
    expect(text('target-change-notice')).toContain('若同時改 Slack 位址，請重新輸入 token')
    expect(text('target-change-notice')).not.toContain('token 不用重填')
  })

  it('改網址與停用：待送提示只算系統安全告警，不說會用新網址；改回啟用恢復兩類', async () => {
    pending(5, 2)
    await edit(webhook, { url: 'https://soc2.example.com/hook' })
    expect(text('pending-notice')).toContain('還沒送到的 5 則通知，下一次重送就會用新網址')
    await set({ enabled: false })
    expect(q('disable-notice')).not.toBeNull()
    expect(q('url-change-notice')).not.toBeNull()
    expect(text('pending-notice')).toContain('2 則系統安全告警仍依排入當時的設定，送往舊網址。')
    expect(text('pending-notice')).not.toContain('會用新網址')
    await set({ enabled: true })
    expect(text('pending-notice')).toContain('下一次重送就會用新網址')
  })

  it('改網址與停用：沒有待送的系統安全告警時，不顯示待送提示', async () => {
    pending(5, 0)
    await edit(webhook, { url: 'https://soc2.example.com/hook' })
    expect(text('pending-notice')).toContain('下一次重送就會用新網址')
    await set({ enabled: false })
    expect(q('pending-notice')).toBeNull()
  })

  it('關閉對個人派送並換網址：先看到表單提示，按儲存再確認；取消就不送出', async () => {
    await edit(slackAppDm, { dm: false, url: RELAY, secret: 'xoxb-test' })
    expect(text('url-change-token-notice')).toContain('排入舊的與新的目的地發送')
    expect(confirm).not.toHaveBeenCalled()
    await w.vm.handleSaveChannel()
    expect(confirm).toHaveBeenCalledTimes(1)
    expect(confirm.mock.calls[0][0]).toContain('只關閉私訊不影響頻道通知。')
    expect(confirm.mock.calls[0][0]).toContain('變更前與變更後的目的地')
    expect(api.updateChannel).not.toHaveBeenCalled()

    confirm.mockResolvedValueOnce('confirm')
    await w.vm.handleSaveChannel()
    await flushPromises()
    expect(api.updateChannel.mock.calls[0][1]).toMatchObject({ url: RELAY, direct_message_enabled: false })
  })
})

describe('待送提示：只說儲存後真的會照新網址重送的', () => {
  const NEW_URL = '下一次重送就會用新網址'
  const SNAPSHOT_3 = '3 則系統安全告警仍依排入當時的設定，送往舊網址。'
  const HOOK2 = 'https://soc2.example.com/hook'
  // Slack 官方主機一定在允許清單內：換到這裡不會自動關閉私訊
  const ALLOWED = 'https://slack.com/api/'

  // 後端的一般筆數含私訊，畫面分不出有幾則會取消
  it.each([
    ['手動關閉私訊', { dm: false, url: ALLOWED }, false],
    ['換到不確定是否允許的位址，私訊可能自動關閉', { url: RELAY }, true],
    ['手動關閉私訊，位址也不確定是否允許', { dm: false, url: RELAY }, true],
  ])('%s：只有一般筆數時不顯示，混合時只說系統安全告警', async (_, change, autoOff) => {
    pending(1, 0)
    await edit(slackAppDm, change)
    expect(q('pending-notice')).toBeNull()
    if (autoOff) expect(text('dm-auto-off')).toContain('取消尚未送出的私訊')
    w.unmount()

    pending(2, 3)
    await edit(slackAppDm, change)
    expect(text('pending-notice')).toContain(SNAPSHOT_3)
    expect(text('pending-notice')).not.toContain(NEW_URL)
  })

  it('私訊維持開啟且位址確定允許、或原本就沒開私訊：照常說會用新網址', async () => {
    pending(2, 0)
    await edit(slackAppDm, { url: ALLOWED })
    expect(text('pending-notice')).toContain(NEW_URL)
    await set({ dm: false })
    expect(q('pending-notice')).toBeNull()
    await set({ dm: true })
    expect(text('pending-notice')).toContain(NEW_URL)
    w.unmount()

    await edit(slackApp, { url: RELAY })
    expect(text('pending-notice')).toContain(NEW_URL)
  })

  it('原本已停用且保持停用：不說會用新網址，系統安全告警照列；改成啟用才說', async () => {
    const off = { ...webhook, enabled: false }
    pending(1, 0)
    await edit(off, { url: HOOK2 })
    expect(q('disable-notice')).toBeNull()
    expect(q('pending-notice')).toBeNull()
    await set({ enabled: true })
    expect(text('pending-notice')).toContain('還沒送到的 1 則通知，' + NEW_URL)
    w.unmount()

    pending(1, 3)
    await edit(off, { url: HOOK2 })
    expect(text('pending-notice')).toContain(SNAPSHOT_3)
    expect(text('pending-notice')).not.toContain(NEW_URL)
  })

  describe('筆數屬於這一次開啟', () => {
    const OTHER = { ...webhook, id: 8, name: 'other-hook' }
    let replies
    const reply = (i, snapshot) => replies[i].resolve({ data: [], pending_counts: { general: 0, system_security_alert: snapshot } })
    const reopen = async (row) => {
      w.vm.channelDialogVisible = false
      await flushPromises()
      w.vm.openChannelDialog(row)
      await flushPromises()
      await set({ url: HOOK2 })
    }
    beforeEach(() => {
      replies = []
      api.getChannelDeliveries.mockImplementation(() => new Promise((resolve, reject) => replies.push({ resolve, reject })))
    })

    it.each([['換另一個通道', OTHER], ['同一個通道關掉再開', webhook]])('%s：先前開啟的回應晚到，成功或失敗都不採用', async (_, second) => {
      // 先前的成功晚到
      await edit(webhook, { url: HOOK2 })
      await reopen(second)
      expect(replies).toHaveLength(2)
      reply(1, 0)
      await flushPromises()
      expect(q('pending-notice')).toBeNull()
      reply(0, 7)
      await flushPromises()
      expect(q('pending-notice')).toBeNull()

      // 先前的失敗晚到：不清掉這一次讀到的筆數
      await reopen(webhook)
      await reopen(second)
      expect(replies).toHaveLength(4)
      reply(3, 3)
      await flushPromises()
      expect(text('pending-notice')).toContain(SNAPSHOT_3)
      replies[2].reject(new Error('late'))
      await flushPromises()
      expect(text('pending-notice')).toContain(SNAPSHOT_3)
    })

    it('先前開啟的回應先到、這一次的還沒回：不顯示先前的筆數', async () => {
      await edit(webhook, { url: HOOK2 })
      await reopen(OTHER)
      reply(0, 7)
      await flushPromises()
      expect(q('pending-notice')).toBeNull()
      reply(1, 3)
      await flushPromises()
      expect(text('pending-notice')).toContain(SNAPSHOT_3)
    })
  })
})

// 儲存送出後按「取消」，或再開另一個通道：先前那次儲存的回應不能影響後來開的對話框
describe('儲存途中取消或換到別的通道', () => {
  const OTHER = { ...webhook, id: 8, name: 'other-hook' }
  const HOOK2 = 'http://soc2.example.com/hook'
  const reject400 = (code, extra = {}) => ({ response: { status: 400, data: { code, ...extra } } })
  const RISK = reject400('VALIDATION_TRANSMISSION_ACK_REQUIRED', { risks: [] })
  // 取消之後：沒開別的、開另一個通道、再開同一個通道
  const AFTER = [['沒開別的', null], ['開另一個通道', OTHER], ['再開同一個通道', webhook]]
  let sent
  let toast
  const start = async (row = webhook, change = { url: HOOK2 }) => {
    await edit(row, change)
    api.getChannels.mockClear()
    const done = w.vm.handleSaveChannel()
    await flushPromises()
    expect(sent).toHaveLength(1)
    // 包一層：直接回傳 promise 會變成等儲存完成
    return { done }
  }
  const leave = async (next) => {
    w.vm.channelDialogVisible = false
    await flushPromises()
    if (!next) return
    w.vm.openChannelDialog(next)
    await flushPromises()
    await set({ name: 'typed-later' })
  }
  // 後來開的對話框維持原樣；沒開就維持關閉
  const expectUntouched = (next) => {
    expect(w.vm.channelDialogVisible).toBe(!!next)
    expect(w.vm.dmError).toBe('')
    if (!next) return
    expect(w.vm.editingChannelId).toBe(next.id)
    expect(w.vm.channelForm.name).toBe('typed-later')
  }
  const calls = () => api.updateChannel.mock.calls.map(([id, body]) => [id, body.name, body.url, body.risk_acknowledged])

  beforeEach(() => {
    sent = []
    const hold = () => new Promise((resolve, reject) => sent.push({ resolve, reject }))
    api.updateChannel.mockImplementation(hold)
    api.createChannel.mockImplementation(hold)
    toast = { error: vi.spyOn(ElMessage, 'error').mockImplementation(() => {}), success: vi.spyOn(ElMessage, 'success').mockImplementation(() => {}) }
  })
  afterEach(() => {
    toast.error.mockRestore()
    toast.success.mockRestore()
    api.updateChannel.mockReset()
    api.createChannel.mockReset()
  })

  it.each(AFTER)('%s：需確認風險的回應丟掉，不跳確認、不再送', async (_, next) => {
    confirm.mockResolvedValue('confirm')
    const { done } = await start()
    await leave(next)
    sent[0].reject(RISK)
    await flushPromises()
    expect(confirm).not.toHaveBeenCalled()
    expect(calls()).toEqual([[1, 'soc-webhook', HOOK2, false]])
    await done
    expect(toast.error).not.toHaveBeenCalled()
    expect(toast.success).not.toHaveBeenCalled()
    expectUntouched(next)
    expect(w.vm.channelSaving).toBe(false)
  })

  it.each(AFTER)('%s：成功時重讀列表，不動對話框', async (_, next) => {
    const { done } = await start()
    await leave(next)
    sent[0].resolve({})
    await done
    await flushPromises()
    expect(calls()).toEqual([[1, 'soc-webhook', HOOK2, false]])
    expect(toast.success).toHaveBeenCalledWith('通道已更新')
    expect(api.getChannels).toHaveBeenCalledTimes(1)
    expectUntouched(next)
    expect(w.vm.channelSaving).toBe(false)
  })

  it.each(AFTER)('%s：失敗時有提示，不動對話框', async (_, next) => {
    const { done } = await start()
    await leave(next)
    sent[0].reject({ response: { status: 500, data: {} } })
    await done
    expect(toast.error).toHaveBeenCalledTimes(1)
    expect(calls()).toHaveLength(1)
    expectUntouched(next)
  })

  describe.each(AFTER)('對個人派送被拒（%s）', (_, next) => {
    it.each([
      ['VALIDATION_CHANNEL_DM_CONFLICT', { params: { name: 'dm-owner' } }, () => t('alerts.dm.conflict', { name: 'dm-owner' })],
      ['VALIDATION_CHANNEL_DM_URL_NOT_ALLOWED', {}, () => t('alerts.dm.notAllowed')],
    ])('%s：用提示訊息顯示，不寫進後來開的對話框', async (code, extra, message) => {
      const { done } = await start(slackApp, { dm: true })
      await leave(next)
      sent[0].reject(reject400(code, extra))
      await done
      expect(toast.error).toHaveBeenCalledTimes(1)
      expect(toast.error).toHaveBeenCalledWith(message())
      expectUntouched(next)
    })
  })

  it.each(AFTER)('新增途中取消後%s：風險確認的回應不會變成修改別的通道', async (_, next) => {
    confirm.mockResolvedValue('confirm')
    const { done } = await start(null, { name: 'brand-new', url: HOOK2 })
    await leave(next)
    sent[0].reject(RISK)
    await flushPromises()
    expect(api.createChannel).toHaveBeenCalledTimes(1)
    expect(api.updateChannel).not.toHaveBeenCalled()
    await done
    expectUntouched(next)
  })

  it('新增途中取消後開別的通道：成功訊息仍是新增', async () => {
    const { done } = await start(null, { name: 'brand-new', url: HOOK2 })
    await leave(OTHER)
    sent[0].resolve({})
    await done
    expect(toast.success).toHaveBeenCalledWith(t('alerts.channelCreated'))
    expectUntouched(OTHER)
  })

  it.each(AFTER)('風險確認框還開著就離開（%s）：按下確認也不送第二次', async (_, next) => {
    let agree
    confirm.mockImplementation(() => new Promise((resolve) => { agree = resolve }))
    const { done } = await start()
    sent[0].reject(RISK)
    await flushPromises()
    expect(confirm).toHaveBeenCalledTimes(1)
    await leave(next)
    agree('confirm')
    await flushPromises()
    expect(api.updateChannel).toHaveBeenCalledTimes(1)
    await done
    expectUntouched(next)
  })

  it.each(AFTER)('還在檢查欄位就離開（%s）：不送出', async (_, next) => {
    await edit(webhook, { url: HOOK2 })
    const done = w.vm.handleSaveChannel()
    w.vm.channelDialogVisible = false
    if (next) w.vm.openChannelDialog(next)
    await flushPromises()
    expect(api.updateChannel).not.toHaveBeenCalled()
    await done
  })

  it.each(AFTER)('關閉私訊的確認框還開著就離開（%s）：按下確認也不送出', async (_, next) => {
    let agree
    confirm.mockImplementation(() => new Promise((resolve) => { agree = resolve }))
    await edit(slackAppDm, { dm: false })
    const done = w.vm.handleSaveChannel()
    await flushPromises()
    expect(confirm).toHaveBeenCalledTimes(1)
    await leave(next)
    agree('confirm')
    await flushPromises()
    expect(api.updateChannel).not.toHaveBeenCalled()
    await done
    expectUntouched(next)
  })

  it('沒有離開：確認風險後的第二次送出用同一個編號與按下儲存時的內容，成功後關閉', async () => {
    confirm.mockResolvedValue('confirm')
    const { done } = await start()
    await set({ name: 'typed-while-saving', url: 'http://elsewhere.example.com/' })
    sent[0].reject(RISK)
    await flushPromises()
    expect(sent).toHaveLength(2)
    sent[1].resolve({})
    await done
    expect(calls()).toEqual([[1, 'soc-webhook', HOOK2, false], [1, 'soc-webhook', HOOK2, true]])
    expect(w.vm.channelDialogVisible).toBe(false)
  })

  it('沒有離開：等確認或等回應時表單又改了，送出的內容與成功訊息仍以按下儲存時為準', async () => {
    let agree
    confirm.mockImplementation(() => new Promise((resolve) => { agree = resolve }))
    await edit(slackAppDm, { dm: false })
    const updating = w.vm.handleSaveChannel()
    await flushPromises()
    await set({ name: 'typed-while-confirming' })
    agree('confirm')
    await flushPromises()
    expect(api.updateChannel.mock.calls[0][1].name).toBe('sec-oncall')
    sent[0].resolve({})
    await updating
    w.unmount()

    sent = []
    const { done } = await start(null, { name: 'brand-new', url: HOOK2 })
    await set({ type: 'slack_app' })
    sent[0].resolve({})
    await done
    expect(toast.success).toHaveBeenLastCalledWith(t('alerts.channelCreated'))
  })

  it('沒有離開：對個人派送被拒仍顯示在開關下方，不另跳提示', async () => {
    const { done } = await start(slackApp, { dm: true })
    sent[0].reject(reject400('VALIDATION_CHANNEL_DM_URL_NOT_ALLOWED'))
    await done
    expect(w.vm.dmError).toBe(t('alerts.dm.notAllowed'))
    expect(toast.error).not.toHaveBeenCalled()
    expect(w.vm.channelDialogVisible).toBe(true)
  })
})
