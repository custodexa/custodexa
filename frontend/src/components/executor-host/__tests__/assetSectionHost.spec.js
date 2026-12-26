import { isWindowsFamily } from '@/constants/assetExecutor'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { assetRef, deferred, httpError, makeCounts, makeFailedItem, makeItem, makeJob, setLocale, stubObservers } from './fixture'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import { cancelHostJob, createHostJob, getHostJob, listHostJobItems } from '@/api/executorHostJobs'
import { getAssetExecutor } from '@/api/assetExecutor'
import { listAssetAccounts } from '@/api/assetAccounts'
import AssetExecutorSection from '@/components/asset/AssetExecutorSection.vue'

// 資產抽屜的專用帳號區塊接上主機動作之後：入口、鎖定、結果，以及關閉抽屜後不再讀取。
vi.mock('@/api/assetExecutor', () => ({
  getAssetExecutor: vi.fn(), deleteAssetExecutor: vi.fn(), exportAssetExecutorPublicKey: vi.fn(), putAssetExecutor: vi.fn(),
}))
vi.mock('@/api/executorHostJobs', () => ({
  precheckHostJob: vi.fn(), createHostJob: vi.fn(), getHostJob: vi.fn(), listHostJobItems: vi.fn(), cancelHostJob: vi.fn(),
}))
vi.mock('@/api/assetAccounts', () => ({ listAssetAccounts: vi.fn() }))
vi.mock('@/api/credentials', () => ({ listCredentials: vi.fn().mockResolvedValue({ data: [] }) }))
enableAutoUnmount(afterEach)

const deployment = (over = {}) => ({
  status: 'deployed', origin: 'created', deployed_at: '2026-12-21T09:52:31+08:00', source_state: 'unrestricted', source_count: 0, source_outdated: false, ...over,
})
const configured = (over = {}) => ({
  configured: true, account_id: 7, username: 'custodexa-exec', secret_type: 'ssh_key', source: 'generate', has_public_key: true,
  credential: { credential_id: 31, shared_credential: false, binding_count: 1 }, fingerprint: 'SHA256:abcd', deployment: deployment(), ...over,
})
const running = makeItem({ status: 'running', current_step: 'host', steps: [], ended_at: null })
const queued = makeItem({ status: 'queued', steps: [], started_at: null, ended_at: null })

const find = (w, id) => w.find(`[data-test="${id}"]`)
async function mountSection(res, props = {}) {
  vi.mocked(getAssetExecutor).mockResolvedValue(res)
  const w = mount(AssetExecutorSection, {
    props: { assetId: 11, assetName: 'app-11', host: assetRef().host, protocol: 'ssh', windowsFamily: false, hostKeyRecorded: true, ...props },
    slots: { 'login-status': '<p data-test="login-slot" />' },
    global: { plugins: [ElementPlus, i18n] },
    attachTo: document.body,
  })
  await flushPromises()
  return w
}
const tick = async (ms) => {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  stubObservers()
  setLocale('zh-TW')
  setCapabilitiesForTests(['asset:executor-manage', 'credential:create', 'credential:bind', 'credential:update'])
  for (const fn of [getAssetExecutor, getHostJob, listHostJobItems, cancelHostJob]) vi.mocked(fn).mockReset()
  vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ item_count: 1, status: 'running', can_cancel: true, counts: makeCounts({ queued: 1 }) }) })
  vi.mocked(listAssetAccounts).mockReset().mockResolvedValue({ data: [{ id: 1, username: 'sysops', is_default: true, has_password: true }] })
})
afterEach(() => {
  vi.useRealTimers()
  resetCapabilities()
})

describe('還沒有專用帳號', () => {
  it('由平台建立與原有的設定並列；沒有部署狀態列', async () => {
    const w = await mountSection({ configured: false, latest_host_item: null })
    expect(find(w, 'host-entry-create').exists()).toBe(true)
    expect(find(w, 'executor-set').exists()).toBe(true)
    expect(find(w, 'executor-help-link').exists()).toBe(true)
    expect(getHostJob).not.toHaveBeenCalled()
  })

  it('在多台的工作裡排隊：入口停用並寫原因，這裡不給取消', async () => {
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ status: 'running', can_cancel: true, counts: makeCounts({ queued: 373 }) }) })
    const w = await mountSection({ configured: false, latest_host_item: queued })
    expect(find(w, 'host-entry-create').attributes('disabled')).toBeDefined()
    expect(find(w, 'host-entry-note').text()).toContain('#1293')
    expect(find(w, 'single-cancel').exists()).toBe(false)
  })
})

describe('工作還沒結束', () => {
  it('停用更換與清除並寫原因，取得公鑰維持可按，測試登入框先收起', async () => {
    const w = await mountSection(configured({ deployment: deployment({ status: 'pending' }), latest_host_item: running }))
    expect(find(w, 'executor-replace').attributes('disabled')).toBeDefined()
    expect(find(w, 'executor-clear').attributes('disabled')).toBeDefined()
    expect(find(w, 'executor-get-public-key').attributes('disabled')).toBeUndefined()
    expect(find(w, 'executor-locked').exists()).toBe(true)
    expect(find(w, 'login-slot').exists()).toBe(false)
  })

  it('每 3 秒讀一次；抽屜關閉後不再讀，再打開重新讀取並接上進度', async () => {
    const w = await mountSection(configured({ latest_host_item: running }))
    const before = vi.mocked(getAssetExecutor).mock.calls.length
    await tick(3000)
    expect(vi.mocked(getAssetExecutor).mock.calls.length).toBe(before + 1)
    await w.setProps({ active: false })
    const closed = vi.mocked(getAssetExecutor).mock.calls.length
    await tick(30000)
    expect(vi.mocked(getAssetExecutor).mock.calls.length).toBe(closed)
    await w.setProps({ active: true, openKey: 1 })
    await flushPromises()
    expect(find(w, 'executor-locked').exists()).toBe(true)
  })

  it('關閉抽屜後，晚到的取消與重試回應不會再開始讀取', async () => {
    for (const [res, id, api, data] of [
      [{ configured: false, latest_host_item: queued }, 'single-cancel', cancelHostJob, { cancelled_count: 1, running_count: 0 }],
      [configured({ latest_host_item: makeFailedItem({ action: 'redeploy' }) }), 'single-retry', createHostJob, { id: 1400, status: 'running', item_count: 1, counts: makeCounts({ queued: 1 }) }],
    ]) {
      const late = deferred()
      vi.mocked(api).mockReset().mockReturnValue(late.promise)
      const w = await mountSection(res)
      await find(w, id).trigger('click')
      expect(api).toHaveBeenCalledTimes(1)
      await w.setProps({ active: false })
      const calls = vi.mocked(getAssetExecutor).mock.calls.length
      late.resolve({ data })
      await flushPromises()
      await tick(30000)
      expect(vi.mocked(getAssetExecutor).mock.calls.length, id).toBe(calls)
      w.unmount()
    }
  })

  it('建立完成：標題列寫已建立、更換與清除恢復、通知上層', async () => {
    const w = await mountSection(configured({ deployment: deployment({ status: 'pending' }), latest_host_item: running }))
    vi.mocked(getAssetExecutor).mockResolvedValue(configured({ latest_host_item: null }))
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ item_count: 1, counts: makeCounts({ succeeded: 1 }) }) })
    vi.mocked(listHostJobItems).mockResolvedValue({ data: [makeItem()], total: 1 })
    await tick(3000)
    expect(find(w, 'executor-just-tag').exists()).toBe(true)
    expect(find(w, 'executor-replace').attributes('disabled')).toBeUndefined()
    expect(w.emitted('changed')).toBeTruthy()
  })
})

describe('結束之後', () => {
  it('結果不確定：不寫成失敗，測試登入框收起', async () => {
    const item = makeFailedItem({ status: 'interrupted', outcome_unknown: true, reason_code: 'EXECUTOR_HOST_INTERRUPTED' })
    const w = await mountSection(configured({ deployment: deployment({ status: 'pending' }), latest_host_item: item }))
    expect(w.text()).toContain('不確定')
    expect(find(w, 'login-slot').exists()).toBe(false)
  })

  it('主機已建好、測試登入沒做成：由停下的框說明，不叫人到主機加公鑰', async () => {
    const item = makeFailedItem({ failed_step: 'login_check', reason_code: 'EXECUTOR_HOST_ACCOUNT_BUSY', login_check: null })
    const w = await mountSection(configured({ deployment: deployment({ status: 'deployed' }), latest_host_item: item }))
    expect(find(w, 'single-stopped').exists()).toBe(true)
    expect(find(w, 'login-slot').exists()).toBe(false)
  })

  it('沒有主機動作的紀錄：保留測試登入框與原有按鈕', async () => {
    const w = await mountSection(configured({ deployment: deployment({ status: 'none', origin: '' }), latest_host_item: null }))
    expect(find(w, 'login-slot').exists()).toBe(true)
    expect(find(w, 'executor-replace').attributes('disabled')).toBeUndefined()
    expect(find(w, 'executor-locked').exists()).toBe(false)
  })

  it('SSH 搭配 WinRM 停用主機動作，保留已部署與進行中的紀錄', async () => {
    const props = { windowsFamily: isWindowsFamily({ protocol: 'ssh', rotation_channel: 'windows_winrm' }) }
    const empty = await mountSection({ configured: false }, props)
    expect(find(empty, 'host-entry-create').attributes('disabled')).toBeDefined()
    for (const status of ['none', 'deployed', 'pending']) {
      const w = await mountSection(configured({ deployment: deployment({ status }) }), props)
      expect(find(w, 'deployment-row').exists()).toBe(status !== 'none')
    }
  })

  it('平台不能部署的主機沒有部署紀錄：不顯示部署狀態列；有紀錄的照樣顯示', async () => {
    const none = deployment({ status: 'none', origin: '' })
    const password = configured({ secret_type: 'password', has_public_key: false, deployment: none })
    expect(find(await mountSection(password), 'deployment-row').exists()).toBe(true)
    expect(find(await mountSection(password, { protocol: 'rdp' }), 'deployment-row').exists()).toBe(false)
    expect(find(await mountSection(configured({ deployment: none }), { windowsFamily: true }), 'deployment-row').exists()).toBe(false)
    expect(find(await mountSection(configured(), { windowsFamily: true }), 'deployment-row').exists()).toBe(true)
  })

  it('不在範圍內：整區不顯示，也不再讀取', async () => {
    vi.mocked(getAssetExecutor).mockReset()
    const w = await mountSection(configured({ latest_host_item: running }))
    vi.mocked(getAssetExecutor).mockRejectedValue(httpError(404, 'NOTFOUND_ASSET'))
    await tick(3000)
    expect(find(w, 'executor-section').exists()).toBe(false)
    const calls = vi.mocked(getAssetExecutor).mock.calls.length
    await tick(60000)
    expect(vi.mocked(getAssetExecutor).mock.calls.length).toBe(calls)
  })
})
