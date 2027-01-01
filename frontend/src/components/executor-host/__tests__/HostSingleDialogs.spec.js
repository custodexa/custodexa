import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { assetRef, deferred, dialogName, httpError, makeFailedItem, makeJob, setLocale, stubObservers } from './fixture'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import { createHostJob, getHostJob, precheckHostJob } from '@/api/executorHostJobs'
import { listAssetAccounts } from '@/api/assetAccounts'
import { getAssetExecutor } from '@/api/assetExecutor'
import HostSingleDialogs from '../HostSingleDialogs.vue'

vi.mock('@/api/executorHostJobs', () => ({ precheckHostJob: vi.fn(), createHostJob: vi.fn(), getHostJob: vi.fn() }))
vi.mock('@/api/assetExecutor', () => ({ getAssetExecutor: vi.fn() }))
vi.mock('@/api/assetAccounts', () => ({ listAssetAccounts: vi.fn() }))
vi.mock('@/api/credentials', () => ({ listCredentials: vi.fn().mockResolvedValue({ data: [] }) }))
enableAutoUnmount(afterEach)

const ACCOUNTS = [{ id: 1, username: 'sysops', is_default: true, has_password: true }]
const deployment = (over = {}) => ({ status: 'deployed', origin: 'created', deployed_at: null, source_state: 'unrestricted', source_count: 0, source_outdated: false, ...over })
const executor = (over = {}) => ({
  configured: true, username: 'custodexa-exec', secret_type: 'ssh_key', source: 'generate', has_public_key: true, credential: {}, deployment: deployment(), ...over,
})
const precheck = (over = {}, item = {}) => ({ data: {
  selected_count: 1, run_count: 1, skip_count: 0, unavailable_count: 0, first_contact_count: 0, shared_key_total: null, source_list_count: 3,
  source: null, remove: null, skip_reasons: [],
  items: [{ asset: assetRef(), result: 'run', reason_code: '', first_contact: false, login_account: { id: 1, username: 'sysops' }, ...item }], ...over,
} })
const accepted = { data: { id: 1300, status: 'running', item_count: 1, counts: { queued: 1, skipped: 0 }, skip_reasons: [] } }

const byTest = (id) => document.body.querySelector(`[data-test="${id}"]`)
const inDialog = (dialog, id) => byTest(dialog).querySelector(`[data-test="${id}"]`)
const press = async (el) => {
  el.click()
  await flushPromises()
}
async function settle() {
  await flushPromises()
  await vi.advanceTimersByTimeAsync(300)
  await flushPromises()
}
const body = (n = 0) => vi.mocked(createHostJob).mock.calls[n][0]
function open(exec = executor()) {
  return mount(HostSingleDialogs, {
    props: { assetId: 11, host: 'app-11.dc1.example.internal', executor: exec },
    global: { plugins: [ElementPlus, i18n] },
    attachTo: document.body,
  })
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  stubObservers()
  setLocale('zh-TW')
  setCapabilitiesForTests(['asset:executor-manage', 'credential:create', 'credential:bind'])
  vi.mocked(listAssetAccounts).mockReset().mockResolvedValue({ data: ACCOUNTS })
  vi.mocked(precheckHostJob).mockReset().mockResolvedValue(precheck())
  vi.mocked(createHostJob).mockReset().mockResolvedValue(accepted)
  vi.mocked(getHostJob).mockReset()
})
afterEach(() => {
  vi.useRealTimers()
  resetCapabilities()
})

describe('重試這一台', () => {
  const item = (over) => makeFailedItem({ action: 'provision', source_mode: 'apply', run_inventory: true, adopt: false, ...over })

  it('尚未確認的部署送出的是建立，沿用這次的選項；回應前連按只送一次', async () => {
    const gate = deferred()
    vi.mocked(createHostJob).mockReturnValue(gate.promise)
    const w = open(executor({ deployment: deployment({ status: 'pending' }) }))
    void w.vm.retry(item())
    void w.vm.retry(item())
    await flushPromises()
    expect(createHostJob).toHaveBeenCalledTimes(1)
    expect(body()).toMatchObject({ action: 'provision', asset_ids: [11], key_source: 'generate', account_name: 'custodexa-exec', source_mode: 'apply', run_inventory: true })
    expect(body()).not.toHaveProperty('login_account_id')
    gate.resolve(accepted)
    await flushPromises()
    expect(w.emitted('submitted')).toEqual([[accepted.data]])
    expect(w.emitted('busy')[0]).toEqual(['retry'])
    expect(w.emitted('busy').at(-1)).toEqual([''])
  })

  it('已確認過的送重新部署；登入帳號只有當初指定的才帶', async () => {
    const w = open()
    await w.vm.retry(item({ action: 'redeploy', source_mode: 'keep', login_account: { id: 190, username: 'ops', origin: 'specified' } }))
    expect(body()).toMatchObject({ action: 'redeploy', source_mode: 'keep', login_account_id: 190 })
    expect(body()).not.toHaveProperty('key_source')
  })

  it('重新部署選了維持：原工作對不知道目前設定的處理一併沿用', async () => {
    const w = open()
    await w.vm.retry(item({ action: 'redeploy', source_mode: 'keep', source_unknown_mode: 'apply' }))
    expect(body()).toMatchObject({ source_mode: 'keep', source_unknown_mode: 'apply' })
  })

  // 尚未確認時送建立，而建立不收「維持」：改送上次替不知道目前設定的主機選的處理。伺服器這時把目前設定當成不知道，
  // 從工作頁重試採用的也是同一個值。沒有可用的值（這次先不做、沒有記錄）就讓人選，不送出去
  const LAST = {
    '建立，套用清單': ['provision', 'apply', ''],
    '建立，不限定': ['provision', 'none', ''],
    '重新部署，套用清單': ['redeploy', 'apply', ''],
    '重新部署，不限定': ['redeploy', 'none', ''],
    '重新部署，維持，不知道的套用清單': ['redeploy', 'keep', 'apply'],
    '重新部署，維持，不知道的不限定': ['redeploy', 'keep', 'none'],
    '重新部署，維持，不知道的先不做': ['redeploy', 'keep', 'skip'],
    '重新部署，維持，沒有記錄不知道的怎麼處理': ['redeploy', 'keep', ''],
    '只做測試登入與盤點': ['verify', '', ''],
  }
  const RESUME = {
    '建立，套用清單': 'apply', '建立，不限定': 'none', '重新部署，套用清單': 'apply', '重新部署，不限定': 'none',
    '重新部署，維持，不知道的套用清單': 'apply', '重新部署，維持，不知道的不限定': 'none',
    '重新部署，維持，不知道的先不做': null, '重新部署，維持，沒有記錄不知道的怎麼處理': null,
  }
  const lastItem = (name) => {
    const [action, source_mode, source_unknown_mode] = LAST[name]
    return item({ action, source_mode, source_unknown_mode })
  }

  it.each(Object.keys(RESUME))('部署尚未確認，上次是「%s」：送得出去的才送，其餘讓人選', async (name) => {
    const w = open(executor({ deployment: deployment({ status: 'pending', source_state: '' }) }))
    await w.vm.retry(lastItem(name))
    await settle()
    if (RESUME[name]) {
      expect(body()).toEqual({ action: 'provision', asset_ids: [11], key_source: 'generate', account_name: 'custodexa-exec', source_mode: RESUME[name], run_inventory: true })
      expect(byTest('redeploy-submit')).toBeNull()
      return
    }
    expect(createHostJob).not.toHaveBeenCalled()
    expect(byTest('redeploy-submit').disabled).toBe(true)
    // 紀錄有，只是還沒有確定的結果，不能寫成沒有部署紀錄
    expect(byTest('source-unknown-note').textContent).toContain('上一次重新部署沒有收到確定的結果')
    w.findComponent({ name: 'SourceModePicker' }).vm.$emit('update:modelValue', 'none')
    await settle()
    await press(byTest('redeploy-submit'))
    expect(body()).toEqual({ action: 'redeploy', asset_ids: [11], source_mode: 'none' })
  })

  it.each(['deployed', 'none'].flatMap((status) => Object.keys(LAST).filter((n) => LAST[n][0] !== 'verify').map((n) => [status, n])))(
    '部署狀態 %s，上次是「%s」：送重新部署，來源的選擇照上次', async (status, name) => {
      const [, mode, unknown] = LAST[name]
      const w = open(executor({ deployment: deployment({ status }) }))
      await w.vm.retry(lastItem(name))
      expect(body()).toEqual({ action: 'redeploy', asset_ids: [11], source_mode: mode, ...(mode === 'keep' ? { source_unknown_mode: unknown || 'skip' } : {}) })
    })

  it.each(['pending', 'deployed', 'none'])('部署狀態 %s，上次只做測試登入與盤點：照樣只做這個，不帶來源', async (status) => {
    const w = open(executor({ deployment: deployment({ status }) }))
    await w.vm.retry(lastItem('只做測試登入與盤點'))
    expect(body()).toEqual({ action: 'verify', asset_ids: [11], run_inventory: true })
  })

  it('要人選來源時，上次選過接管的一併帶出來，送出前再確認後果', async () => {
    const w = open(executor({ deployment: deployment({ status: 'pending', source_state: '' }) }))
    await w.vm.retry(item({ action: 'redeploy', source_mode: 'keep', source_unknown_mode: 'skip', adopt: true }))
    await settle()
    expect(createHostJob).not.toHaveBeenCalled()
    w.findComponent({ name: 'SourceModePicker' }).vm.$emit('update:modelValue', 'none')
    await settle()
    await press(byTest('redeploy-submit'))
    await settle()
    expect(createHostJob).not.toHaveBeenCalled()
    expect(byTest('adopt-dialog')).not.toBeNull()
  })

  it('移除不直接送，重新走一次移除確認', async () => {
    const w = open()
    await w.vm.retry(item({ action: 'remove' }))
    await settle()
    expect(createHostJob).not.toHaveBeenCalled()
    expect(byTest('remove-dialog')).not.toBeNull()
  })

  it('共用金鑰（看得到與看不到都一樣）：直接送 generate 與已登錄的帳號名，不帶憑證編號，也不出現台數確認', async () => {
    for (const credential of [{ credential_id: 70, shared_credential: true }, { credential_out_of_scope: true }]) {
      vi.mocked(createHostJob).mockClear()
      const w = open(executor({ source: 'shared', credential, deployment: deployment({ status: 'pending' }) }))
      await w.vm.retry(item())
      await settle()
      expect(createHostJob).toHaveBeenCalledTimes(1)
      expect(body()).toMatchObject({ action: 'provision', key_source: 'generate', account_name: executor().username })
      expect(body()).not.toHaveProperty('shared_credential_id')
      expect(body()).not.toHaveProperty('confirmed_total')
      expect(byTest('total-confirm')).toBeNull()
      expect(w.emitted('submitted')).toHaveLength(1)
      w.unmount()
    }
  })

  it('登錄已經退回：不直接送，打開建立對話框並帶入上一次的設定', async () => {
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ key_source: 'generate', account_name: 'svc-exec' }) })
    const w = open({ configured: false })
    await w.vm.retry(item({ reverted: true, source_mode: 'apply', run_inventory: false }))
    await settle()
    expect(createHostJob).not.toHaveBeenCalled()
    await press(byTest('provision-submit'))
    expect(body()).toMatchObject({ action: 'provision', key_source: 'generate', account_name: 'svc-exec', source_mode: 'apply', run_inventory: false })
  })

  it('等待期間換到別台或關閉抽屜：晚到的回應不送到這一台，也不開對話框', async () => {
    for (const change of [{ assetId: 12 }, { active: false }]) {
      const late = deferred()
      vi.mocked(createHostJob).mockReturnValueOnce(late.promise)
      const w = open()
      void w.vm.retry(item({ action: 'redeploy' }))
      await w.setProps(change)
      late.resolve(accepted)
      await flushPromises()
      expect(w.emitted('submitted')).toBeUndefined()
      expect(w.emitted('busy').at(-1)).toEqual([''])
      w.unmount()

      const summary = deferred()
      vi.mocked(getHostJob).mockReturnValue(summary.promise)
      const again = open({ configured: false })
      void again.vm.retry(item({ reverted: true }))
      void again.vm.takeOver(item({ reason_code: 'EXECUTOR_HOST_ACCOUNT_EXISTS' }))
      await again.setProps(change)
      summary.resolve({ data: makeJob({ key_source: 'generate', account_name: 'svc-exec' }) })
      await flushPromises()
      expect(byTest('provision-submit')).toBeNull()
      expect(byTest('adopt-dialog')).toBeNull()
      again.unmount()
    }
  })

  it('送出失敗：原因交回停下的框，不說已送出', async () => {
    vi.mocked(createHostJob).mockRejectedValue(new Error('network'))
    const w = open()
    await w.vm.retry(item({ action: 'redeploy' }))
    expect(w.emitted('submitted')).toBeUndefined()
    expect(w.emitted('action-error').at(-1)[0]).toContain('不確定有沒有送出')
  })
})

describe('重新部署的對話框', () => {
  it.each([['有部署紀錄', undefined, 'title'], ['沒有部署紀錄', null, 'titleFirst']])('報讀的名稱是標題：%s', async (_, record, key) => {
    const w = open(record === null ? executor({ deployment: deployment({ status: 'none' }) }) : executor())
    w.vm.openRedeploy()
    await settle()
    expect(dialogName()).toBe(i18n.global.t(`executorHost.redeploy.${key}`))
  })
})

describe('接管', () => {
  const exists = () => makeFailedItem({ action: 'provision', reason_code: 'EXECUTOR_HOST_ACCOUNT_EXISTS', source_mode: 'none', run_inventory: true, reverted: true, not_ready: false, retry_category: 'host_check' })

  it('沒有勾選了解後果不能送；勾了才送出帶接管的建立，選項沿用上一次', async () => {
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ key_source: 'generate', account_name: 'svc-exec' }) })
    const w = open({ configured: false })
    await w.vm.takeOver(exists())
    await settle()
    const btn = () => inDialog('adopt-dialog', 'confirm-submit')
    expect(byTest('adopt-consequence').textContent).toContain('不經平台取得 root')
    expect(btn().disabled).toBe(true)
    await press(btn())
    expect(createHostJob).not.toHaveBeenCalled()
    await press(inDialog('adopt-dialog', 'adopt-check').querySelector('input') || inDialog('adopt-dialog', 'adopt-check'))
    await press(btn())
    expect(body()).toMatchObject({ action: 'provision', adopt: true, key_source: 'generate', account_name: 'svc-exec', source_mode: 'none' })
  })

  it('看不到上一次的共用金鑰：不猜，寫明不能從這裡接管', async () => {
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ key_source: 'shared', shared_credential: null, shared_credential_hidden: true }) })
    const w = open({ configured: false })
    await w.vm.takeOver(exists())
    expect(byTest('adopt-dialog')).toBeNull()
    expect(w.emitted('action-error').at(-1)[0]).toContain('讀不到上一次用的金鑰設定')
  })
})

describe('送出前檢查沒有完成', () => {
  const skipped = () => precheck({ run_count: 0, skip_count: 1 }, { result: 'skip', reason_code: 'EXECUTOR_HOST_SKIP_ITEM_ACTIVE' })
  const exists = () => makeFailedItem({ action: 'provision', reason_code: 'EXECUTOR_HOST_ACCOUNT_EXISTS', source_mode: 'none', run_inventory: true, reverted: true, not_ready: false, retry_category: 'host_check' })
  const CASES = {
    重新部署: {
      open: async (w) => w.vm.openRedeploy(),
      button: () => byTest('redeploy-submit'), contact: () => byTest('redeploy-first-contact'), text: () => byTest('redeploy-top').textContent,
    },
    測試登入: {
      open: async (w) => w.vm.openVerify(),
      button: () => inDialog('verify-dialog', 'confirm-submit'), contact: () => byTest('verify-first-contact'), text: () => byTest('confirm-error').textContent,
    },
    接管: {
      open: async (w) => {
        await w.vm.takeOver(exists())
        await flushPromises()
        await press(inDialog('adopt-dialog', 'adopt-check').querySelector('input'))
      },
      button: () => inDialog('adopt-dialog', 'confirm-submit'), contact: () => byTest('adopt-first-contact'), text: () => byTest('confirm-error').textContent,
    },
  }
  const start = async (c) => {
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ key_source: 'generate', account_name: 'svc-exec' }) })
    const w = open()
    await c.open(w)
    await settle()
  }

  it.each(Object.keys(CASES))('%s：回應之前不能送；第一次連線的提示出現後才能送', async (name) => {
    const c = CASES[name]
    const d = deferred()
    vi.mocked(precheckHostJob).mockReturnValue(d.promise)
    await start(c)
    expect(c.button().disabled).toBe(true)
    await press(c.button())
    expect(createHostJob).not.toHaveBeenCalled()
    d.resolve(precheck({ first_contact_count: 1 }, { first_contact: true }))
    await flushPromises()
    expect(c.contact().textContent).toContain('還沒有記錄主機指紋')
    expect(c.button().disabled).toBe(false)
  })

  it.each(Object.keys(CASES))('%s：檢查失敗不能送，重新檢查後才能送', async (name) => {
    const c = CASES[name]
    vi.mocked(precheckHostJob).mockRejectedValue(new Error('network'))
    await start(c)
    expect(c.text()).toContain('沒有完成檢查')
    expect(c.button().disabled).toBe(true)
    vi.mocked(precheckHostJob).mockResolvedValue(precheck())
    await press(byTest('precheck-again'))
    await settle()
    expect(c.button().disabled).toBe(false)
  })

  it.each(Object.keys(CASES))('%s：會略過時不能送，並寫原因', async (name) => {
    const c = CASES[name]
    vi.mocked(precheckHostJob).mockResolvedValue(skipped())
    await start(c)
    expect(c.text()).toContain('有部署工作還沒結束')
    expect(c.button().disabled).toBe(true)
    await press(c.button())
    expect(createHostJob).not.toHaveBeenCalled()
  })

  it('重新部署：讀不到來源位址項數時說讀不到，不說正在讀取', async () => {
    vi.mocked(precheckHostJob).mockRejectedValue(new Error('network'))
    await start(CASES.重新部署)
    expect(byTest('choice-reason-apply').textContent).toContain('讀不到')
  })
})

describe('重新部署', () => {
  it('知道目前的來源限定：預選維持；送出不帶接管', async () => {
    const w = open()
    w.vm.openRedeploy()
    await settle()
    expect(byTest('redeploy-submit').disabled).toBe(false)
    await press(byTest('redeploy-submit'))
    expect(body()).toMatchObject({ action: 'redeploy', source_mode: 'keep' })
    expect(body().adopt).not.toBe(true)
  })

  it('來源限定不確定：不預選，要人指定後才能送', async () => {
    const w = open(executor({ deployment: deployment({ source_state: 'uncertain' }) }))
    w.vm.openRedeploy()
    await settle()
    expect(byTest('redeploy-submit').disabled).toBe(true)
    expect(byTest('source-unknown-note')).not.toBeNull()
    w.findComponent({ name: 'SourceModePicker' }).vm.$emit('update:modelValue', 'none')
    await settle()
    expect(byTest('redeploy-submit').disabled).toBe(false)
  })

  it('沒有部署紀錄選接管：送出前再確認一次後果', async () => {
    const w = open(executor({ deployment: { status: 'none' } }))
    w.vm.openRedeploy()
    await settle()
    w.findComponent({ name: 'SourceModePicker' }).vm.$emit('update:modelValue', 'none')
    await press(byTest('choice-adopt'))
    await settle()
    await press(byTest('redeploy-submit'))
    await settle()
    expect(createHostJob).not.toHaveBeenCalled()
    expect(byTest('adopt-dialog')).not.toBeNull()
  })
})

describe('在主機上移除', () => {
  const removal = (created, adopted, item = {}, confirmation = 'v1:a') => precheck({ remove: { created, adopted, confirmation } }, { executor_username: 'custodexa-exec', ...item })
  const button = () => inDialog('remove-dialog', 'confirm-submit')
  const dialogText = () => byTest('remove-dialog').textContent
  const openRemove = async (exec) => {
    const w = open(exec)
    w.vm.openRemove()
    await settle()
    return w
  }
  beforeEach(() => {
    vi.mocked(precheckHostJob).mockResolvedValue(removal(1, 0))
    vi.mocked(getAssetExecutor).mockReset().mockResolvedValue(executor())
  })

  it('平台建立的：列出會刪與不會刪的；確認後帶確認過的台數送出', async () => {
    const w = await openRemove()
    expect(byTest('remove-deleted').textContent).toContain('全部內容，無法復原')
    expect(byTest('remove-kept').textContent).toContain('sysops')
    expect(byTest('remove-exception')).toBeNull()
    await press(button())
    expect(body()).toEqual({ action: 'remove', asset_ids: [11], confirmed_remove: { created: 1, adopted: 0, confirmations: ['v1:a'] } })
    expect(w.emitted('submitted')).toHaveLength(1)
  })

  it('接管而來的：只寫拿掉平台加上的，不寫刪除帳號', async () => {
    vi.mocked(precheckHostJob).mockResolvedValue(removal(0, 1))
    await openRemove(executor({ deployment: deployment({ origin: 'adopted' }) }))
    expect(byTest('remove-deleted')).toBeNull()
    expect(byTest('remove-untouched').textContent).toContain('家目錄')
    const exception = byTest('remove-exception')
    expect(exception?.textContent || '').toContain('再由平台重新建立，會連同家目錄一起刪除，無法復原')
    expect(byTest('remove-untouched').nextElementSibling).toBe(exception)
    await press(button())
    expect(body().confirmed_remove).toEqual({ created: 0, adopted: 1, confirmations: ['v1:a'] })
  })

  it('抽屜裡的是舊資料：標題、帳號、金鑰與後果都以這次的檢查為準', async () => {
    vi.mocked(precheckHostJob).mockResolvedValue(removal(1, 0, { executor_username: 'svc-new' }))
    vi.mocked(getAssetExecutor).mockResolvedValue(executor({ username: 'svc-new', source: 'shared', credential: { shared_credential: true } }))
    await openRemove(executor({ deployment: deployment({ origin: 'adopted' }) }))
    expect(dialogText()).toContain('在主機上移除 svc-new？')
    expect(dialogText()).toContain('共用的金鑰留在憑證庫')
    expect(byTest('remove-deleted').textContent).toContain('帳號 svc-new')
    expect(dialogText()).not.toContain('custodexa-exec')
    expect(byTest('remove-untouched')).toBeNull()
  })

  it('檢查回來之前：不寫任何後果，不能送', async () => {
    const d = deferred()
    vi.mocked(precheckHostJob).mockReturnValue(d.promise)
    await openRemove()
    expect(dialogText()).toContain('正在讀取這台的狀態')
    expect(dialogText()).not.toContain('custodexa-exec')
    expect(byTest('remove-deleted')).toBeNull()
    expect(button().disabled).toBe(true)
    await press(button())
    expect(createHostJob).not.toHaveBeenCalled()
    d.resolve(removal(1, 0))
    await flushPromises()
    expect(button().disabled).toBe(false)
  })

  it.each([
    ['檢查', () => vi.mocked(precheckHostJob).mockRejectedValueOnce(new Error('network'))],
    ['專用帳號', () => vi.mocked(getAssetExecutor).mockRejectedValueOnce(new Error('network'))],
  ])('讀不到%s：不能送，重新檢查後才列出後果', async (_, arrange) => {
    arrange()
    await openRemove()
    expect(byTest('confirm-error').textContent).toContain('沒有完成檢查')
    expect(byTest('remove-deleted')).toBeNull()
    expect(button().disabled).toBe(true)
    await press(byTest('precheck-again'))
    expect(byTest('remove-deleted')).not.toBeNull()
    expect(button().disabled).toBe(false)
  })

  it('送出時台數已不同：不算送出，換成現在的內容，再按一次才帶新的台數', async () => {
    vi.mocked(createHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 0, adopted: 1 }))
    const w = await openRemove()
    vi.mocked(precheckHostJob).mockResolvedValue(removal(0, 1))
    await press(button())
    expect(w.emitted('submitted')).toBeUndefined()
    expect(createHostJob).toHaveBeenCalledTimes(1)
    expect(byTest('confirm-error').textContent).toContain('現在是由平台建立 0 台、接管而來 1 台，請重新確認')
    expect(byTest('remove-deleted')).toBeNull()
    expect(byTest('remove-taken')).not.toBeNull()
    await press(button())
    expect(body(1).confirmed_remove).toEqual({ created: 0, adopted: 1, confirmations: ['v1:a'] })
  })

  it('台數相同但對象換了：換成現在的帳號，重新檢查完成前不能送，再按一次才帶新的確認值', async () => {
    vi.mocked(createHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 1, adopted: 0 }))
    const w = await openRemove()
    const again = deferred()
    vi.mocked(precheckHostJob).mockReturnValue(again.promise)
    vi.mocked(getAssetExecutor).mockResolvedValue(executor({ username: 'svc-new', source: 'shared', credential: { shared_credential: true } }))
    await press(button())
    expect(button().disabled).toBe(true)
    await press(button())
    again.resolve(removal(1, 0, { executor_username: 'svc-new' }, 'v1:b'))
    await flushPromises()
    expect(createHostJob).toHaveBeenCalledTimes(1)
    expect(dialogText()).toContain('在主機上移除 svc-new？')
    expect(byTest('confirm-error').textContent).toContain('要移除的內容變了')
    await press(button())
    expect(body(1).confirmed_remove).toEqual({ created: 1, adopted: 0, confirmations: ['v1:b'] })
    // 金鑰去向的說明用確認當下讀到的，不用抽屜先前的
    expect(w.emitted('submitted')).toEqual([[accepted.data, { source: 'shared' }]])
  })

  it('重新檢查時來源又變了：說明與內容都用最後一次檢查的', async () => {
    vi.mocked(createHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 0, adopted: 1 }))
    await openRemove()
    vi.mocked(precheckHostJob).mockResolvedValue(removal(1, 0, { executor_username: 'svc-new' }))
    await press(button())
    expect(byTest('confirm-error').textContent).toContain('要移除的內容變了。現在是由平台建立 1 台、接管而來 0 台')
    expect(byTest('remove-deleted').textContent).toContain('帳號 svc-new')
  })

  it('檢查為略過時不能送，寫原因', async () => {
    vi.mocked(precheckHostJob).mockResolvedValue(precheck({ run_count: 0, skip_count: 1, remove: { created: 0, adopted: 0 } }, { result: 'skip', reason_code: 'EXECUTOR_HOST_NEW_REASON', executor_username: '' }))
    await openRemove()
    expect(button().disabled).toBe(true)
    expect(byTest('remove-deleted')).toBeNull()
    expect(byTest('confirm-error').textContent).toContain('EXECUTOR_HOST_NEW_REASON')
    expect(byTest('confirm-error').textContent.replace('EXECUTOR_HOST_NEW_REASON', '').trim().length).toBeGreaterThan(10)
  })
})

it('測試登入與盤點：不寫入主機，送出的是測試', async () => {
  const w = open()
  w.vm.openVerify()
  await settle()
  expect(byTest('verify-dialog').textContent).toContain('不會寫入主機')
  await press(inDialog('verify-dialog', 'confirm-submit'))
  expect(body()).toEqual({ action: 'verify', asset_ids: [11], run_inventory: true })
})
