import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount, DOMWrapper } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import SystemAlertDetailDrawer from '../SystemAlertDetailDrawer.vue'
import { setLanguage } from '@/i18n'

// 共用磁碟空間不足的明細：第一句寫剩餘與設定值、固定提示換成後果與處理方式、
// 操作日誌寫明沒有對應的紀錄；其他類型不變
enableAutoUnmount(afterEach)
vi.stubGlobal('MutationObserver', class { observe() {} disconnect() {} takeRecords() { return [] } })
vi.setConfig({ testTimeout: 20_000 })

const getDetailMock = vi.fn()
vi.mock('@/api/alerts', () => ({ reviewAlert: vi.fn() }))
vi.mock('@/api/systemAlerts', () => ({ getSystemAlertDetail: (...a) => getDetailMock(...a) }))
vi.mock('vue-router', () => ({ useRouter: () => ({ push: vi.fn() }) }))

const SHARED = {
  alert_id: 9, alert_type: 'shared_drive_low_space', severity: 'high', triggered_at: '2026-12-23T08:02:31Z',
  actor: 'system', target_kind: 'system_setting', target_id: '0', audit_log_id: null, deliveries: [],
  // 告警參數一律是字串
  params: { free_bytes: '4509715660', min_free_bytes: '5368709120', resume_bytes: '6442450944' },
}
const NOTICE = '請確認這項操作是否經過核准'
const MISSING = '找不到對應的操作日誌'

const show = async (detail) => {
  getDetailMock.mockResolvedValue(detail)
  mount(SystemAlertDetailDrawer, {
    props: { modelValue: true, alertId: detail.alert_id },
    attachTo: document.body,
    global: { plugins: [ElementPlus], stubs: { RouterLink: { props: ['to'], template: '<a><slot /></a>' } } },
  })
  await flushPromises()
  return new DOMWrapper(document.body).find('[data-test="system-alert-drawer"]')
}

beforeEach(() => {
  document.body.innerHTML = ''
})
afterEach(() => setLanguage('zh-TW'))

describe('共用磁碟空間不足的明細', () => {
  it('第一句有剩餘空間與設定值；警示寫後果、恢復值與處理方式，不顯示固定提示', async () => {
    const drawer = await show(SHARED)
    expect(drawer.text()).toContain('Shared 磁碟空間不足')
    expect(drawer.find('[data-test="sa-first-layer"]').text()).toBe(
      'Shared 所在磁碟剩餘 4.2 GB，低於設定的 5.0 GB。新的 RDP 連線沒有 Shared；已有 Shared 的連線暫停新的上傳，原本能下載的仍可下載。',
    )
    const warn = drawer.find('[data-test="sa-shared-drive-warning"]').text()
    expect(warn).toContain('已有 Shared 的連線，仍能從遠端複製檔案進去')
    expect(warn).toContain('剩餘 6.0 GB 以上就解除限制')
    expect(drawer.text()).not.toContain(NOTICE)
  })

  it('操作日誌一列寫明由系統檢查時產生，不寫找不到', async () => {
    const drawer = await show(SHARED)
    expect(drawer.find('[data-test="sa-audit-log"]').text()).toBe('系統檢查磁碟空間時產生，沒有對應的操作日誌。')
    expect(drawer.text()).not.toContain(MISSING)
  })

  it.each([['en-US', 'has 4.2 GB free, below the configured 5.0 GB'], ['ja-JP', '空き容量は 4.2 GB で、設定値の 5.0 GB']])(
    '%s 同樣帶入數值',
    async (lang, part) => {
      setLanguage(lang)
      const drawer = await show(SHARED)
      expect(drawer.find('[data-test="sa-first-layer"]').text()).toContain(part)
    },
  )

  it('其他類型不變：說明、固定提示與「找不到對應的操作日誌」照舊', async () => {
    const drawer = await show({ ...SHARED, alert_type: 'concurrent_instance_detected', params: {} })
    expect(drawer.find('[data-test="sa-first-layer"]').text()).toContain('啟動時偵測到可能有其他實例連到同一資料庫')
    expect(drawer.find('[data-test="sa-shared-drive-warning"]').exists()).toBe(false)
    expect(drawer.text()).toContain(NOTICE)
    expect(drawer.find('[data-test="sa-audit-log"]').text()).toContain(MISSING)
  })
})
