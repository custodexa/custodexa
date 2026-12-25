import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import SystemAlertDetailDrawer from '../SystemAlertDetailDrawer.vue'
import { setLanguage, t } from '@/i18n'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'

// 明細抽屜：因通道的推送設定而沒有推送的通道、兩類例外的說明、兩個依權限顯示的連結。
enableAutoUnmount(afterEach)
vi.stubGlobal('MutationObserver', class { observe() {} disconnect() {} takeRecords() { return [] } })

const getDetailMock = vi.fn()
vi.mock('@/api/systemAlerts', () => ({ getSystemAlertDetail: (...a) => getDetailMock(...a) }))
const RouterLinkStub = { name: 'RouterLinkStub', props: ['to'], template: '<a><slot /></a>' }

const LONG = '資安值班-夜間與假日輪值頻道（台北機房）'
const sent = (name) => ({
  dest_type: 'webhook', dest_name: name, state: 'delivered', attempts: 1,
  delivered_at: '2026-12-22T02:42:08Z', next_attempt_at: '2026-12-22T02:42:07Z',
})
const skip = (channel_id, name, min_severity = 'high') => ({ channel_id, name, min_severity })
const detail = (over = {}) => ({
  alert_id: 41, alert_type: 'management_role_granted', group: 'identity_privilege', severity: 'medium',
  triggered_at: '2026-12-22T02:42:07Z', actor: 'admin', target_kind: 'user', target_id: '58',
  params: { recipient: 'dc2.node.admin', role_name: 'asset_admin' }, audit_log_id: 51207,
  deliveries: [sent('soc-webhook')], skipped_channels: [skip(7, 'ops-pager'), skip(9, LONG)], ...over,
})

const q = (sel) => document.body.querySelector(sel)
const qa = (sel) => [...document.body.querySelectorAll(sel)]
const text = (el) => el.textContent.replace(/\s+/g, ' ').trim()
const open = async (over) => {
  getDetailMock.mockResolvedValue(detail(over))
  const wrapper = mount(SystemAlertDetailDrawer, {
    props: { modelValue: true, alertId: 41 },
    attachTo: document.body,
    global: { plugins: [ElementPlus], stubs: { RouterLink: RouterLinkStub, 'router-link': RouterLinkStub } },
  })
  await flushPromises()
  return wrapper
}

beforeEach(() => {
  getDetailMock.mockReset()
  resetCapabilities()
  setCapabilitiesForTests(['audit:view'])
})
afterEach(() => setLanguage('zh-TW'))

describe('沒有推送的通道', () => {
  it('部分沒有推送：送達照列，另列原因、依設定分組的名稱與說明', async () => {
    await open()
    expect(q('[data-test="sa-deliveries"]').textContent).toContain('soc-webhook')
    expect(q('[data-test="sa-no-delivery"]')).toBeNull()
    expect(text(q('[data-test="sa-skipped-intro"]'))).toBe('這些通道當時設定的「推送哪些告警」不含「中」等級，所以沒有推送：')
    const groups = qa('[data-test="sa-skipped-group"]')
    expect(groups).toHaveLength(1)
    expect(text(groups[0].children[0])).toBe('只有高等級（2）')
    expect([...groups[0].children[1].children].map(text)).toEqual(['ops-pager', LONG])
    expect(text(q('[data-test="sa-skipped-foot"]'))).toBe(t('systemAlerts.detail.skippedFoot'))
  })

  it('兩種設定並存：由寬到嚴分兩組，只有一個通道的組不寫數量', async () => {
    await open({ severity: 'low', skipped_channels: [skip(1, 'ops-pager'), skip(2, 'sec-oncall', 'medium'), skip(3, 'noc')] })
    expect(qa('[data-test="sa-skipped-group"]').map((g) => text(g.children[0]))).toEqual(['中、高等級', '只有高等級（2）'])
  })

  it('全部沒有推送：說明啟用中的通道當時都不收這一級，不說「沒有啟用中的通道」，原因句不重複', async () => {
    await open({ deliveries: [] })
    const row = q('[data-test="sa-deliveries"]').textContent
    expect(row).toContain(t('systemAlerts.delivery.allSkipped', { level: '中' }))
    expect(row).not.toContain(t('systemAlerts.delivery.noDestination'))
    expect(q('[data-test="sa-skipped-intro"]')).toBeNull()
    expect(qa('[data-test="sa-skipped-group"]')).toHaveLength(1)
    expect(q('[data-test="sa-skipped-foot"]')).not.toBeNull()
  })

  it.each([['產生當時沒有啟用中的通道', []], ['沒有記錄這項資料的舊告警', null]])(
    '%s、也沒有投遞紀錄：沿用「沒有啟用中的通知通道」，沒有「沒有推送」一列',
    async (_, skipped_channels) => {
      await open({ deliveries: [], skipped_channels })
      expect(text(q('[data-test="sa-no-delivery"]'))).toBe(t('systemAlerts.delivery.noDestination'))
      expect(q('[data-test="sa-skipped"]')).toBeNull()
      expect(q('[data-test="sa-tech"]').textContent).not.toContain(t('systemAlerts.detail.skippedLabel'))
    }
  )

  it('有投遞紀錄的舊告警：與改版前相同，沒有「沒有推送」一列', async () => {
    await open({ skipped_channels: null })
    expect(q('[data-test="sa-deliveries"]').textContent).toContain('soc-webhook')
    expect(q('[data-test="sa-skipped"]')).toBeNull()
  })

  it('沒送成與沒有推送並存：各在各的一列', async () => {
    await open({
      deliveries: [{ dest_type: 'webhook', dest_name: 'dba-alerts', state: 'abandoned', attempts: 0, end_reason: 'snapshot_unreadable' }],
      skipped_channels: [skip(3, 'it-director')],
    })
    const deliveries = q('[data-test="sa-deliveries"]').textContent
    expect(deliveries).toContain('dba-alerts')
    expect(deliveries).toContain(t('systemAlerts.delivery.abandoned'))
    expect(deliveries).not.toContain('it-director')
    expect(q('[data-test="sa-skipped"]').textContent).toContain('it-director')
    expect(q('[data-test="sa-skipped"]').textContent).not.toContain('dba-alerts')
  })

  it.each([
    ['en-US', 'did not include medium alerts', 'High only (2)'],
    ['ja-JP', '「中」レベルが含まれていなかった', '高レベルのみ（2）'],
  ])('%s：等級名稱與數量代入該語言的句子', async (lang, intro, group) => {
    setLanguage(lang)
    await open()
    expect(q('[data-test="sa-skipped-intro"]').textContent).toContain(intro)
    expect(text(q('[data-test="sa-skipped-group"]').children[0])).toBe(group)
  })
})

describe('兩個連結依權限顯示', () => {
  it.each([
    ['兩項權限都有', ['notification_channel:manage', 'systemalert:manage'], true, true],
    ['只能管理通知通道', ['notification_channel:manage'], true, false],
    ['只能調整分級', ['systemalert:manage'], false, true],
    ['兩項都沒有', [], false, false],
  ])('%s', async (_, perms, channels, severity) => {
    setCapabilitiesForTests(['audit:view', ...perms])
    const wrapper = await open()
    expect(q('[data-test="sa-link-channels"]') !== null).toBe(channels)
    expect(q('[data-test="sa-link-severity"]') !== null).toBe(severity)
    // 說明句不隨權限消失
    expect(q('[data-test="sa-skipped-foot"]')).not.toBeNull()
    const to = Object.fromEntries(
      wrapper.findAllComponents(RouterLinkStub).map((l) => [l.attributes('data-test'), l.props('to')])
    )
    if (channels) expect(to['sa-link-channels']).toEqual({ path: '/notification-channels' })
    if (severity) expect(to['sa-link-severity']).toEqual({ path: '/alerts', query: { tab: 'systemAlerts' } })
  })

  it('沒有被略過的通道時，有權限也不顯示連結', async () => {
    setCapabilitiesForTests(['audit:view', 'notification_channel:manage', 'systemalert:manage'])
    await open({ skipped_channels: [] })
    expect(q('[data-test="sa-link-channels"]')).toBeNull()
    expect(q('[data-test="sa-link-severity"]')).toBeNull()
  })
})

describe('不受推送設定限制的兩類', () => {
  const channelChanged = (change, over = {}) => ({
    alert_type: 'notification_channel_changed', target_kind: 'notification_channel', target_id: '7',
    params: { change, channel_name: 'ops-pager' }, skipped_channels: [skip(9, LONG)], ...over,
  })

  it.each([
    ['updated', 'exceptChannelUpdated'],
    ['enabled', 'exceptChannelUpdated'],
    ['disabled', 'exceptChannelUpdated'],
    ['created', 'exceptChannelCreated'],
    ['deleted', 'exceptChannelDeleted'],
  ])('通知通道變更（%s）說明被變更的通道，其他通道仍列在沒有推送', async (change, key) => {
    await open(channelChanged(change))
    expect(text(q('[data-test="sa-push-exception"]'))).toBe(t(`systemAlerts.detail.${key}`))
    expect(q('[data-test="sa-skipped"]').textContent).toContain(LONG)
  })

  it.each(['updated', 'disabled', 'deleted'])('通知通道變更（%s）：明細分不出讀不出來的目的地，用條件句，不說已排入', async (change) => {
    await open(channelChanged(change))
    const note = text(q('[data-test="sa-push-exception"]'))
    expect(note).toContain('只要設定讀得出來就排入發送')
    expect(note).not.toContain('已排入')
  })

  it('告警分級調整：低分級也排入每個啟用中的通道，沒有「沒有推送」一列', async () => {
    await open({ alert_type: 'system_alert_severity_changed', severity: 'low', params: {}, skipped_channels: [] })
    expect(q('.sa-drawer__headline').textContent).toContain('告警分級調整')
    expect(text(q('[data-test="sa-push-exception"]'))).toBe(t('systemAlerts.detail.exceptSeverityChanged'))
    expect(q('[data-test="sa-skipped"]')).toBeNull()
  })

  it.each([
    ['一般類型', {}],
    ['沒有記錄推送資料的舊告警', channelChanged('updated', { skipped_channels: null })],
    ['沒有任何投遞紀錄', channelChanged('deleted', { deliveries: [] })],
  ])('%s不出現例外說明', async (_, over) => {
    await open(over)
    expect(q('[data-test="sa-push-exception"]')).toBeNull()
  })
})
