import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { createRouter, createMemoryHistory } from 'vue-router'
import ElementPlus from 'element-plus'
import Alerts from '../Alerts.vue'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'

// 明細的「前往系統告警分級」：同頁切到「系統告警」頁籤並關上明細；從別頁帶 ?tab 進來也落在該頁籤。
enableAutoUnmount(afterEach)
vi.stubGlobal('MutationObserver', class { observe() {} disconnect() {} takeRecords() { return [] } })
vi.setConfig({ testTimeout: 20_000 })

const alertRow = {
  id: 31, kind: 'system_security', rule_name: 'management_role_granted', reason_code: 'management_role_granted',
  severity: 'medium', user_id: 7, command: '', triggered_at: '2026-12-22T02:42:07Z', reviewed_at: null, disposition: '',
}
vi.mock('@/api/alerts', () => ({
  searchAlerts: vi.fn(async () => ({ data: [alertRow], total: 1 })),
  getAlertRules: vi.fn(async () => ({ data: [] })),
  getChannels: vi.fn(async () => ({ data: [] })),
  reviewAlert: vi.fn(), createAlertRule: vi.fn(), updateAlertRule: vi.fn(), deleteAlertRule: vi.fn(),
}))
vi.mock('@/api/systemAlerts', () => ({
  getSystemAlertTypes: vi.fn(async () => ({ types: [] })),
  updateSystemAlertSeverity: vi.fn(),
  getSystemAlertDetail: vi.fn(async () => ({
    alert_id: 31, alert_type: 'management_role_granted', severity: 'medium', triggered_at: '2026-12-22T02:42:07Z',
    actor: 'admin', target_kind: 'user', target_id: '58', params: {}, deliveries: [],
    skipped_channels: [{ channel_id: 7, name: 'ops-pager', min_severity: 'high' }],
  })),
}))

const q = (sel) => document.body.querySelector(sel)
const tabOf = (w) => w.findComponent({ name: 'ElTabs' }).props('modelValue')
const drawerOpen = (w) => w.findComponent({ name: 'SystemAlertDetailDrawer' }).props('modelValue')
const mountAt = async (url) => {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/alerts', component: Alerts }, { path: '/:p(.*)*', component: { template: '<i />' } }],
  })
  await router.push(url)
  await router.isReady()
  const wrapper = mount(Alerts, { attachTo: document.body, global: { plugins: [ElementPlus, router] } })
  await flushPromises()
  return { wrapper, router }
}
const openDetail = async (wrapper) => {
  await wrapper.get('[data-test="alert-system-detail"]').trigger('click')
  await flushPromises()
}
const clickLink = async () => {
  q('[data-test="sa-link-severity"]').click()
  await flushPromises()
}

beforeEach(() => {
  resetCapabilities()
  setCapabilitiesForTests(['audit:view', 'systemalert:manage'])
})

describe('前往系統告警分級', () => {
  it('同頁點連結：切到系統告警頁籤、關上明細；切回後再點一次仍有效', async () => {
    const { wrapper, router } = await mountAt('/alerts')
    expect(tabOf(wrapper)).toBe('alerts')
    for (let i = 0; i < 2; i += 1) {
      await openDetail(wrapper)
      expect(drawerOpen(wrapper)).toBe(true)
      await clickLink()
      expect(tabOf(wrapper)).toBe('systemAlerts')
      expect(drawerOpen(wrapper)).toBe(false)
      expect(router.currentRoute.value.fullPath).toBe('/alerts')
      wrapper.findComponent({ name: 'ElTabs' }).vm.$emit('update:modelValue', 'alerts')
      await flushPromises()
      expect(tabOf(wrapper)).toBe('alerts')
    }
  })

  it('從別頁帶 ?tab=systemAlerts 進來：落在系統告警頁籤，其餘查詢參數保留', async () => {
    const { wrapper, router } = await mountAt('/alerts?tab=systemAlerts&unreviewed=true')
    expect(tabOf(wrapper)).toBe('systemAlerts')
    expect(router.currentRoute.value.query).toEqual({ unreviewed: 'true' })
  })

  it('沒有調整分級的權限：帶參數進來也留在告警記錄', async () => {
    setCapabilitiesForTests(['audit:view'])
    const { wrapper } = await mountAt('/alerts?tab=systemAlerts')
    expect(tabOf(wrapper)).toBe('alerts')
  })

  it('離開到別頁、別頁自己帶 tab 參數時不改寫它的網址', async () => {
    const { router } = await mountAt('/alerts')
    await router.push('/users/7?tab=systemAlerts')
    await flushPromises()
    expect(router.currentRoute.value.fullPath).toBe('/users/7?tab=systemAlerts')
  })
})
