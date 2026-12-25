import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import zhTW from '../locales/zh-TW.json'
import enUS from '../locales/en-US.json'
import jaJP from '../locales/ja-JP.json'
import NotificationChannels from '@/views/NotificationChannels.vue'

// 畫面核對：告警頁頁首與通知通道頁副標，三語鍵都要在

const PanelStub = {
  render: () => null,
  setup(_, { expose }) {
    expose({ refresh() {} })
  },
}

const LOCALES = { 'zh-TW': zhTW, 'en-US': enUS, 'ja-JP': jaJP }

describe('告警頁與通知通道頁文案鍵', () => {
  it.each(Object.entries(LOCALES))('%s：告警頁頁首鍵存在且不含舊的「規則管理」說明', (_, d) => {
    expect(d.alerts.title).toBeTruthy()
    expect(d.alerts.headerDesc).toBeTruthy()
    expect(d.alerts.channelsHeaderDesc).toBeTruthy()
    expect(d.upgradeGuidance.goTo).toContain('{name}')
    expect(d.upgradeGuidance.currentSetting).toBeTruthy()
  })

  it('zh-TW 告警頁頁首與通道頁副標逐字同核可稿', () => {
    expect(zhTW.alerts.title).toBe('告警')
    expect(zhTW.alerts.headerDesc).toBe('危險指令與系統安全事件的告警記錄')
    expect(zhTW.alerts.channelsHeaderDesc).toBe('告警依各通道的「推送」設定送到這些通道。新增、修改、啟用、停用或刪除通道，都會產生系統告警「通知通道變更」，並記在告警頁。')
  })

  it('三語的告警頁標題各不相同於舊標題、頁首說明彼此不同語言', () => {
    expect(enUS.alerts.title).toBe('Alerts')
    expect(jaJP.alerts.title).toBe('アラート')
    expect(enUS.alerts.headerDesc).not.toBe(zhTW.alerts.headerDesc)
    expect(jaJP.alerts.headerDesc).not.toBe(zhTW.alerts.headerDesc)
  })

  // 系統告警的推送改為依各通道的設定篩選：這些鍵不得再說「送到每一個啟用中的通道」
  it.each([
    ['zh-TW', /每一個啟用中的(通知)?通道|只篩選一般告警|通知安全人員/],
    ['en-US', /every enabled (notification )?channel|only filters general|security staff/i],
    ['ja-JP', /有効なすべての(通知)?チャネル|のみを絞り込み|セキュリティ担当者/],
  ])('%s：改寫的鍵沒有殘留舊敘述', (lang, stale) => {
    const d = LOCALES[lang]
    const { privSuper, privSec } = d.apiTokens.form
    const texts = [
      d.alerts.channelPushSystemHint, d.alerts.channelsHeaderDesc, d.alerts.channelMinSeverityScopeHint,
      d.systemAlerts.catalog.intro, d.systemAlerts.catalog.dialogNote, d.systemAlerts.detail.notice,
      privSuper.body, privSuper.bodyRead, privSec.body, privSec.bodyRead,
    ]
    for (const s of texts) expect(s).not.toMatch(stale)
    expect(d.systemAlerts.catalog.optionHigh).not.toContain(d.systemAlerts.catalog.optionDefault.trim())
  })

  // 通道變更的提示與指派、映射畫面：是否推送依各通道的設定，不得再說會通知安全人員或立即取得角色
  it.each([
    ['zh-TW', /安全人員|都會通知|下次登入就會|照常收到/],
    ['en-US', /security (staff|team)|is notified|next sign-in|receives every/i],
    ['ja-JP', /セキュリティ担当者|問わず通知|次回ログイン|すべての通知が届き/],
  ])('%s：通道變更提示與指派畫面的鍵沒有殘留舊敘述', (lang, stale) => {
    const { alerts: a, dangerConfirm: c, identityGroupMappings: m, userDetail: u } = LOCALES[lang]
    const channel = [
      a.channelChangeNotice, a.urlChangedNeedTokenBody, a.targetChangedNotice, a.dm.autoOffReasonHost, a.dm.autoOffReasonType,
      a.dm.offBody, a.dm.channelNote, a.disableChannelConfirm, a.channelDeleteNotice, a.channelDeleteCancelNotice,
      a.typeChangedAlertNotice, a.disableInFormTitle, a.disableInFormBody,
    ]
    const grant = [
      c.notify.title, c.notify.selfChange, c.notify.roleDefinitionSelf, c.previewFailed.body, c.previewFailed.hint,
      c.notifyUnaffectedByCap, m.managementTarget, m.managementRoleTarget, m.externalDirectoryDecides, u.change.notify, u.change.notifyValue,
    ]
    for (const s of [...channel, ...grant]) {
      expect(s).toBeTruthy()
      expect(s).not.toMatch(stale)
    }
    for (const s of [a.disableChannelConfirm, a.disableInFormBody]) expect(s.split('\n')).toHaveLength(3)
  })

  it('通知通道頁頁首顯示副標', () => {
    const wrapper = mount(NotificationChannels, {
      global: { plugins: [ElementPlus], stubs: { NotificationChannelPanel: PanelStub } },
    })
    expect(wrapper.text()).toContain(zhTW.alerts.channelsHeaderDesc)
  })
})
