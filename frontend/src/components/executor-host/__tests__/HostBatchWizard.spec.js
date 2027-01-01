import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { assetRef, deferred, dialogName, httpError, setLocale, stubObservers } from './fixture'
import { GLOBAL_OWNER, ownershipStub } from './ownershipStub'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import { createHostJob, precheckHostJob } from '@/api/executorHostJobs'
import HostBatchWizard from '../HostBatchWizard.vue'

vi.mock('@/api/executorHostJobs', () => ({ precheckHostJob: vi.fn(), createHostJob: vi.fn() }))
vi.mock('@/api/credentials', () => ({ listCredentials: vi.fn().mockResolvedValue({ data: [] }) }))
enableAutoUnmount(afterEach)

const SHARED = { id: 70, name: '共用鑰 2026', username: 'svc-bastion', purpose: 'executor', secret_type: 'ssh_key', private_key_fingerprint: 'SHA256:x', binding_count: 86 }
const ids = (n) => Array.from({ length: n }, (_, i) => i + 1)
// 依送來的清單回台數，像伺服器一樣
const answer = (over = {}) => (body) => Promise.resolve({ data: {
  selected_count: body.asset_ids.length, run_count: body.asset_ids.length, skip_count: 0, unavailable_count: 0, first_contact_count: 0,
  shared_key_total: null, source_list_count: 3, source: null, remove: body.action === 'remove' ? { created: body.asset_ids.length, adopted: 0, confirmation: 'v1:first' } : null, skip_reasons: [],
  items: body.asset_ids.slice(0, 5).map((id) => ({ asset: assetRef(id), result: 'run', reason_code: '', first_contact: false })), ...over,
} })
const accepted = { data: { id: 1301, status: 'running', item_count: 4, counts: { queued: 4, skipped: 0 }, skip_reasons: [] } }

const byTest = (id) => document.body.querySelector(`[data-test="${id}"]`)
const press = async (id) => {
  byTest(id).click()
  await flushPromises()
}
const checked = async () => {
  const box = byTest('total-check')
  ;(box.querySelector('input') || box).click()
  await flushPromises()
}
async function open(selectedIds, importContext=null) {
  const w = mount(HostBatchWizard, {
    props: { modelValue: true, selectedIds, importContext, 'onUpdate:modelValue': (v) => w.setProps({ modelValue: v }) },
    global: { plugins: [ElementPlus, i18n], stubs: { CredentialOwnershipSelect: ownershipStub({ current: GLOBAL_OWNER }) } },
    attachTo: document.body,
  })
  await flushPromises()
  return w
}
async function toConfirm() {
  await press('wizard-to-check')
  await press('wizard-to-confirm')
}
const lastPrecheck = () => vi.mocked(precheckHostJob).mock.calls.at(-1)[0]
const sent = (n = 0) => vi.mocked(createHostJob).mock.calls[n][0]

beforeEach(() => {
  stubObservers()
  setLocale('zh-TW')
  setCapabilitiesForTests(['asset:executor-manage', 'credential:create', 'credential:bind'])
  vi.mocked(precheckHostJob).mockReset().mockImplementation(answer())
  vi.mocked(createHostJob).mockReset().mockResolvedValue(accepted)
})
afterEach(resetCapabilities)

describe('送去檢查與送出的清單', () => {
  it('SSH 搭配 WinRM 的編號照送，依伺服器預檢顯示略過', async () => {
    const win = { id: 17, protocol: 'ssh', rotation_channel: 'windows_winrm' }
    const reason = 'EXECUTOR_HOST_SKIP_PLATFORM_UNSUPPORTED'
    vi.mocked(precheckHostJob).mockImplementation(answer({
      run_count: 1, skip_count: 1, skip_reasons: [{ reason_code: reason, count: 1 }],
      items: [{ asset: assetRef(1), result: 'run' }, { asset: assetRef(win.id), result: 'skip', reason_code: reason }],
    }))
    await open([1, win.id])
    await press('wizard-to-check')
    expect(lastPrecheck().asset_ids).toEqual([1, win.id])
    expect(document.body.textContent).toContain('不是以 SSH 管理的 Linux 主機')
  })

  it('英文送出按鈕依選取總數，兩台只跑一台仍為 hosts', async () => {
    setLocale('en-US')
    const reason = 'EXECUTOR_HOST_SKIP_PLATFORM_UNSUPPORTED'
    vi.mocked(precheckHostJob).mockImplementation(answer({
      run_count: 1, skip_count: 1, skip_reasons: [{ reason_code: reason, count: 1 }],
      items: [{ asset: assetRef(1), result: 'run' }, { asset: assetRef(2), result: 'skip', reason_code: reason }],
    }))
    await open([1, 2])
    await toConfirm()
    expect(byTest('wizard-submit').textContent).toContain('Submit 2 hosts, 1 will run')
  })

  it.each([100, 101, 500])('%i 台：兩邊是同一份、台數正確', async (n) => {
    await open(ids(n))
    await toConfirm()
    expect(byTest('wizard-submit').textContent).toContain(String(n))
    await press('wizard-submit')
    expect(lastPrecheck().asset_ids).toEqual(ids(n))
    expect(sent().asset_ids).toEqual(ids(n))
  })

  it('跨頁重複勾選：去重後 500 台可以送', async () => {
    await open([...ids(500), 1, 2, 500])
    expect(byTest('wizard-size')).toBeNull()
    await toConfirm()
    await press('wizard-submit')
    expect(sent().asset_ids).toEqual(ids(500))
  })

  it('501 台：不能往下，也不送任何請求', async () => {
    await open(ids(501))
    expect(byTest('wizard-to-check').disabled).toBe(true)
    expect(byTest('wizard-size').textContent).toContain('501')
    await press('wizard-to-check')
    expect(precheckHostJob).not.toHaveBeenCalled()
    expect(createHostJob).not.toHaveBeenCalled()
  })
})

describe('檢查與送出', () => {
  it('回應前連按只送一次；成功後交出工作並關閉', async () => {
    const gate = deferred()
    vi.mocked(createHostJob).mockReturnValue(gate.promise)
    const w = await open(ids(4))
    await toConfirm()
    byTest('wizard-submit').click()
    byTest('wizard-submit').click()
    await flushPromises()
    expect(createHostJob).toHaveBeenCalledTimes(1)
    gate.resolve(accepted)
    await flushPromises()
    expect(w.emitted('submitted')).toEqual([[accepted.data]])
    expect(w.props('modelValue')).toBe(false)
  })

  it('有資產已不在範圍內：不能往下，也不自動剔除', async () => {
    vi.mocked(precheckHostJob).mockImplementation(answer({ unavailable_count: 2, run_count: 2 }))
    const w = await open(ids(4))
    await press('wizard-to-check')
    expect(byTest('check-unavailable').textContent).toContain('2')
    expect(byTest('wizard-to-confirm').disabled).toBe(true)
    await press('wizard-back-assets')
    expect(w.emitted('refresh-assets')).toHaveLength(1)
  })

  it('不知道目前來源限定的台數只列一次；其他略過原因照列', async () => {
    const unknown = { reason_code: 'EXECUTOR_HOST_SKIP_SOURCE_UNKNOWN', count: 2 }
    const source = { restricted: 1, restricted_outdated: 0, unrestricted: 1, unknown: 2 }
    vi.mocked(precheckHostJob).mockImplementation(answer({ run_count: 2, skip_count: 2, source, skip_reasons: [unknown] }))
    await open(ids(4))
    await press('choice-redeploy')
    await press('wizard-to-check')
    expect(byTest('check-unknown').textContent).toContain('2')
    expect(byTest('check-reasons')).toBeNull()

    vi.mocked(precheckHostJob).mockImplementation(answer({ run_count: 1, skip_count: 3, source, skip_reasons: [unknown, { reason_code: 'EXECUTOR_HOST_SKIP_ITEM_ACTIVE', count: 1 }] }))
    await press('choice-skip')
    await press('wizard-back')
    await press('wizard-to-check')
    expect(byTest('check-reasons').textContent).toContain('有部署工作還沒結束')
    expect(byTest('check-reasons').textContent).not.toContain('不知道目前的來源限定')
  })

  it('檢查失敗：說沒有完成，不沿用先前的台數', async () => {
    await open(ids(4))
    await press('wizard-to-check')
    await press('wizard-back')
    vi.mocked(precheckHostJob).mockRejectedValue(new Error('network'))
    await press('wizard-to-check')
    expect(byTest('wizard-check-error')).not.toBeNull()
    expect(byTest('check-run')).toBeNull()
    expect(byTest('wizard-to-confirm').disabled).toBe(true)
  })

  it('共用金鑰：總台數以伺服器為準；數字變了就清掉勾選，回上一步也作廢', async () => {
    vi.mocked(precheckHostJob).mockImplementation(answer({ shared_key_total: 90 }))
    const w = await open(ids(4))
    await press('choice-shared')
    w.findComponent({ name: 'SharedKeySelect' }).vm.$emit('update:modelValue', SHARED)
    await flushPromises()
    await toConfirm()
    expect(byTest('total-confirm').textContent).toContain('90')
    expect(byTest('wizard-submit').disabled).toBe(true)
    await checked()
    vi.mocked(createHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_SHARED_HOST_COUNT', { count: 95 }))
    await press('wizard-submit')
    expect(sent().confirmed_total).toBe(90)
    expect(byTest('wizard-submit').disabled).toBe(true)
    await checked()
    expect(byTest('wizard-submit').disabled).toBe(false)
    await press('wizard-back')
    await press('wizard-to-confirm')
    expect(byTest('wizard-submit').disabled).toBe(true)
  })

  it('整批都是接著做：伺服器不給總台數，不要求確認也不寫 0 台，送出不帶確認台數', async () => {
    const w = await open(ids(4))
    await press('choice-shared')
    w.findComponent({ name: 'SharedKeySelect' }).vm.$emit('update:modelValue', SHARED)
    await flushPromises()
    await toConfirm()
    expect(byTest('total-confirm')).toBeNull()
    expect(byTest('wizard-submit').disabled).toBe(false)
    await press('wizard-submit')
    expect(sent()).not.toHaveProperty('confirmed_total')
  })
})

describe('換動作與換步', () => {
  it('對話框報讀的名稱是標題', async () => {
    await open(ids(4))
    expect(dialogName()).toBe(i18n.global.t('executorHost.wizard.title', { n: 4 }, 4))
  })

  it('來源清單讀取失敗：重新部署說讀不到，不一直顯示正在讀取', async () => {
    vi.mocked(precheckHostJob).mockRejectedValue(new Error('network'))
    await open(ids(4))
    await press('choice-redeploy')
    expect(byTest('choice-reason-apply').textContent).toContain('讀不到')
    expect(byTest('choice-reason-apply').textContent).not.toContain('正在讀取')
  })

  it.each(['remove', 'verify', 'redeploy'])('建立的欄位被拒後改選 %s：先前的錯誤作廢，可以往下', async (action) => {
    await open(ids(4))
    vi.mocked(precheckHostJob).mockRejectedValueOnce(httpError(400, 'VALIDATION_EXECUTOR_HOST_JOB_FIELD', { field: 'account_name' }))
    await press('wizard-to-check')
    expect(byTest('host-account-error')).not.toBeNull()
    expect(byTest('wizard-to-check').disabled).toBe(true)
    await press(`choice-${action}`)
    expect(byTest('wizard-to-check').disabled).toBe(false)
  })

  it('換步後焦點在新步驟的標題', async () => {
    await open(ids(4))
    const focused = () => document.activeElement.textContent.trim()
    await press('wizard-to-check')
    expect(focused()).toBe('2. 送出前檢查')
    await press('wizard-to-confirm')
    expect(focused()).toBe('3. 確認並送出')
    await press('wizard-back')
    expect(focused()).toBe('2. 送出前檢查')
  })
})

describe('多台移除', () => {
  it('沒有輸入正確台數不能送；輸入後才送出移除', async () => {
    await open(ids(12))
    await press('choice-remove')
    await toConfirm()
    expect(byTest('remove-kinds').textContent).toContain('由平台建立')
    const input = byTest('remove-type')
    const el = input.matches('input') ? input : input.querySelector('input')
    for (const wrong of ['', '1', '012', '13']) {
      el.value = wrong
      el.dispatchEvent(new Event('input'))
      await flushPromises()
      expect(byTest('wizard-submit').disabled).toBe(true)
    }
    await press('wizard-submit')
    expect(createHostJob).not.toHaveBeenCalled()
    el.value = '12'
    el.dispatchEvent(new Event('input'))
    await flushPromises()
    await press('wizard-submit')
    expect(sent()).toEqual({ action: 'remove', asset_ids: ids(12), confirmed_remove: { created: 12, adopted: 0, confirmations: ['v1:first'] } })
  })

  const type = async (value) => {
    const box = byTest('remove-type')
    const el = box.matches('input') ? box : box.querySelector('input')
    el.value = value
    el.dispatchEvent(new Event('input'))
    await flushPromises()
  }

  it('送出時台數已不同：重新檢查、換成現在的台數，要重新輸入', async () => {
    await open(ids(12))
    await press('choice-remove')
    await toConfirm()
    await type('12')
    vi.mocked(createHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 11, adopted: 1 }))
    vi.mocked(precheckHostJob).mockImplementation(answer({ remove: { created: 11, adopted: 1, confirmation: 'v1:second' } }))
    await press('wizard-submit')
    expect(byTest('wizard-error').textContent).toContain('現在是由平台建立 11 台、接管而來 1 台，請重新確認')
    expect(byTest('count-row-adopted').textContent).toMatch(/1\s*$/)
    expect(byTest('wizard-submit').disabled).toBe(true)
    await type('12')
    await press('wizard-submit')
    expect(sent(1).confirmed_remove).toEqual({ created: 11, adopted: 1, confirmations: ['v1:second'] })
  })

  const typeBox = () => {
    const box = byTest('remove-type')
    return box.matches('input') ? box : box.querySelector('input')
  }
  it.each([
    ['來源的台數又變了', { created: 10, adopted: 2, confirmation: 'v1:second' }],
    ['台數剛好相同，對象換了', { created: 12, adopted: 0, confirmation: 'v1:second' }],
  ])('重新檢查期間不能輸入；拿到結果後要重新輸入（%s）', async (_, remove) => {
    await open(ids(12))
    await press('choice-remove')
    await toConfirm()
    await type('12')
    vi.mocked(createHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 11, adopted: 1 }))
    const again = deferred()
    vi.mocked(precheckHostJob).mockReturnValueOnce(again.promise)
    await press('wizard-submit')
    expect(typeBox().disabled).toBe(true)
    await type('12')
    again.resolve(await answer({ remove })({ action: 'remove', asset_ids: ids(12) }))
    await flushPromises()
    expect(typeBox().disabled).toBe(false)
    expect(typeBox().value).toBe('')
    expect(byTest('wizard-submit').disabled).toBe(true)
    // 說明裡的台數與表格同一份，不留送出被拒當時的數字
    expect(byTest('wizard-error').textContent).toContain(`現在是由平台建立 ${remove.created} 台、接管而來 ${remove.adopted} 台`)
    await press('wizard-submit')
    expect(createHostJob).toHaveBeenCalledTimes(1)
    await type('12')
    await press('wizard-submit')
    expect(sent(1).confirmed_remove).toEqual({ created: remove.created, adopted: remove.adopted, confirmations: ['v1:second'] })
  })

  it('台數已不同而重新檢查沒有完成：回到檢查步驟，不能送', async () => {
    await open(ids(12))
    await press('choice-remove')
    await toConfirm()
    await type('12')
    vi.mocked(createHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_HOST_REMOVE_COUNT', { created: 11, adopted: 1 }))
    vi.mocked(precheckHostJob).mockRejectedValue(new Error('network'))
    await press('wizard-submit')
    expect(byTest('wizard-check-error')).not.toBeNull()
    expect(byTest('wizard-to-confirm').disabled).toBe(true)
  })
})

it('匯入結果選重新部署時不預選來源，只能選套用或不限定，送出仍回傳工作', async () => {
  const w = await open([101, 102], { action: 'redeploy', id: '#41', account: 'svc', n: 2, first: true })
  expect(document.body.textContent).toContain('這次匯入的資產')
  expect(byTest('choice-keep')).toBeNull()
  expect(byTest('wizard-to-check').disabled).toBe(true)
  await press('choice-none')
  await toConfirm()
  expect(document.body.textContent).toContain('重新部署（會寫入主機）')
  expect(byTest('sum-account').textContent).toContain('svc')
  await press('wizard-submit')
  expect(sent()).toMatchObject({ action: 'redeploy', asset_ids: [101, 102] })
  expect(w.emitted('submitted')[0][0].id).toBe(1301)
})
