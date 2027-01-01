import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { assetRef, deferred, dialogName, httpError, setLocale, stubObservers } from './fixture'
import { GLOBAL_OWNER, ownershipStub } from './ownershipStub'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import { createHostJob, precheckHostJob } from '@/api/executorHostJobs'
import { listAssetAccounts } from '@/api/assetAccounts'
import { listCredentials } from '@/api/credentials'
import HostProvisionDialog from '../HostProvisionDialog.vue'

vi.mock('@/api/executorHostJobs', () => ({ precheckHostJob: vi.fn(), createHostJob: vi.fn() }))
vi.mock('@/api/assetAccounts', () => ({ listAssetAccounts: vi.fn() }))
vi.mock('@/api/credentials', () => ({ listCredentials: vi.fn() }))
enableAutoUnmount(afterEach)

const ACCOUNTS = [
  { id: 1, username: 'sysops', is_default: true, has_password: true },
  { id: 2, username: 'deploy', is_default: false, has_private_key: true },
  { id: 3, username: 'readonly', is_default: false },
]
const SHARED = { id: 70, name: '共用鑰 2026', username: 'svc-bastion', purpose: 'executor', secret_type: 'ssh_key', private_key_fingerprint: 'SHA256:x', binding_count: 86 }
const precheck = (over = {}, item = {}) => ({ data: {
  selected_count: 1, run_count: 1, skip_count: 0, unavailable_count: 0, first_contact_count: 0,
  shared_key_total: null, source_list_count: 3, source: null, remove: null, skip_reasons: [],
  items: [{ asset: assetRef(), result: 'run', reason_code: '', first_contact: false, ...item }], ...over,
} })
const accepted = { data: { id: 1297, status: 'running', item_count: 1, counts: { queued: 1, skipped: 0 }, skip_reasons: [] } }

const states = { current: GLOBAL_OWNER }
const q = (sel) => document.body.querySelector(sel)
const byTest = (id) => q(`[data-test="${id}"]`)
const click = async (id) => {
  byTest(id).click()
  await flushPromises()
}
async function settle() {
  await flushPromises()
  await vi.advanceTimersByTimeAsync(300)
  await flushPromises()
}
async function open() {
  const w = mount(HostProvisionDialog, {
    props: { modelValue: true, assetId: 11, host: 'app-11.dc1.example.internal', 'onUpdate:modelValue': (v) => w.setProps({ modelValue: v }) },
    global: { plugins: [ElementPlus, i18n], stubs: { CredentialOwnershipSelect: ownershipStub(states) } },
    attachTo: document.body,
  })
  await settle()
  return w
}
const submitDisabled = () => byTest('provision-submit').disabled
async function pickShared(w) {
  await click('choice-shared')
  w.findComponent({ name: 'SharedKeySelect' }).vm.$emit('update:modelValue', SHARED)
  await settle()
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  stubObservers()
  setLocale('zh-TW')
  states.current = GLOBAL_OWNER
  setCapabilitiesForTests(['asset:executor-manage', 'credential:create', 'credential:bind'])
  vi.mocked(listAssetAccounts).mockReset().mockResolvedValue({ data: ACCOUNTS })
  vi.mocked(listCredentials).mockReset().mockResolvedValue({ data: [SHARED, { ...SHARED, id: 71, purpose: 'login' }, { ...SHARED, id: 72, private_key_fingerprint: '' }] })
  vi.mocked(precheckHostJob).mockReset().mockResolvedValue(precheck())
  vi.mocked(createHostJob).mockReset().mockResolvedValue(accepted)
})
afterEach(() => {
  vi.useRealTimers()
  resetCapabilities()
})

describe('預設與送出', () => {
  it('對話框報讀的名稱是標題', async () => {
    await open()
    expect(dialogName()).toBe(i18n.global.t('executorHost.provision.title'))
  })

  it('開啟就以預設選項檢查一次；送出帶契約欄位、不帶用不到的欄位', async () => {
    const w = await open()
    expect(precheckHostJob).toHaveBeenCalledTimes(1)
    const body = { action: 'provision', asset_ids: [11], key_source: 'generate', account_name: 'custodexa-exec', source_mode: 'none', run_inventory: true }
    expect(vi.mocked(precheckHostJob).mock.calls[0][0]).toEqual(body)
    expect(byTest('host-restrict-hint').textContent).toContain('目前 3 項')
    await click('provision-submit')
    expect(vi.mocked(createHostJob).mock.calls[0][0]).toEqual(body)
    expect(w.emitted('submitted')[0][0].id).toBe(1297)
    expect(w.props('modelValue')).toBe(false)
  })

  it('改選非預設帳號才指定登入帳號', async () => {
    const w = await open()
    w.findComponent({ name: 'HostLoginAccountSelect' }).vm.$emit('update:modelValue', ACCOUNTS[1])
    await settle()
    await click('provision-submit')
    expect(vi.mocked(createHostJob).mock.calls[0][0].login_account_id).toBe(2)
  })

  it('回應之前連按只送一次', async () => {
    const d = deferred()
    vi.mocked(createHostJob).mockReturnValue(d.promise)
    await open()
    const btn = byTest('provision-submit')
    btn.click()
    btn.click()
    await flushPromises()
    btn.click()
    expect(createHostJob).toHaveBeenCalledTimes(1)
    d.resolve(accepted)
    await flushPromises()
  })

  it('第一次連線依登入帳號的秘密寫明會送出什麼', async () => {
    vi.mocked(precheckHostJob).mockResolvedValue(precheck({ first_contact_count: 1 }, { first_contact: true }))
    await open()
    expect(byTest('provision-first-contact').textContent).toContain('送出 sysops 的密碼')
  })
})

describe('送出前檢查沒有完成', () => {
  it('回應之前不能送；第一次連線的提示出現後才能送', async () => {
    const d = deferred()
    vi.mocked(precheckHostJob).mockReturnValue(d.promise)
    await open()
    expect(submitDisabled()).toBe(true)
    expect(byTest('provision-submit').className).toContain('is-loading')
    await click('provision-submit')
    expect(createHostJob).not.toHaveBeenCalled()
    d.resolve(precheck({ first_contact_count: 1 }, { first_contact: true }))
    await flushPromises()
    expect(byTest('provision-first-contact')).not.toBeNull()
    expect(submitDisabled()).toBe(false)
  })

  it('改了選項到重新檢查完之前不能送', async () => {
    const w = await open()
    expect(submitDisabled()).toBe(false)
    w.findComponent({ name: 'HostProvisionOptions' }).vm.$emit('patch', { runInventory: false })
    await flushPromises()
    expect(submitDisabled()).toBe(true)
    await settle()
    expect(submitDisabled()).toBe(false)
  })

  it('檢查失敗：寫明沒有完成，不能送；重新檢查後才能送', async () => {
    vi.mocked(precheckHostJob).mockRejectedValue(new Error('network'))
    await open()
    expect(byTest('provision-top').textContent).toContain('沒有完成檢查')
    expect(submitDisabled()).toBe(true)
    vi.mocked(precheckHostJob).mockResolvedValue(precheck())
    await click('precheck-again')
    expect(byTest('provision-top')).toBeNull()
    expect(submitDisabled()).toBe(false)
  })

  it('這台已不在範圍內：不能送並寫原因', async () => {
    vi.mocked(precheckHostJob).mockResolvedValue(precheck({ run_count: 0, unavailable_count: 1, items: [] }))
    await open()
    expect(byTest('provision-top').textContent).toContain('你目前沒有這台的專用帳號管理權限')
    expect(submitDisabled()).toBe(true)
  })

  it('檢查時帳號名稱被拒：寫在欄位下', async () => {
    vi.mocked(precheckHostJob).mockRejectedValue(httpError(400, 'VALIDATION_EXECUTOR_HOST_JOB_FIELD', { field: 'account_name' }))
    await open()
    expect(byTest('host-account-error').textContent).toContain('只能用小寫英文字母')
    expect(submitDisabled()).toBe(true)
  })
})

describe('擋下的情形', () => {
  it('帳號名稱不合規：欄位下說明規則，不能送出', async () => {
    const w = await open()
    w.findComponent({ name: 'HostProvisionOptions' }).vm.$emit('patch', { accountName: 'Custodexa Exec' })
    await settle()
    expect(byTest('host-account-error').textContent).toContain('只能用小寫英文字母')
    expect(submitDisabled()).toBe(true)
  })

  it('來源清單是空的：不能勾選並給前往連結；還沒讀到時不說成空的', async () => {
    const d = deferred()
    vi.mocked(precheckHostJob).mockReturnValue(d.promise)
    await open()
    expect(byTest('host-restrict-hint').textContent).toContain('正在讀取')
    expect(byTest('host-restrict-policy')).toBeNull()
    d.resolve(precheck({ source_list_count: 0 }))
    await flushPromises()
    expect(byTest('host-restrict-hint').textContent).toContain('還沒有設定')
    expect(byTest('host-restrict-policy').getAttribute('href')).toBe('/security-policies')
    expect(byTest('host-restrict').querySelector('input').disabled).toBe(true)
  })

  it('這台剛被別人設定：202 但略過視為沒有建立，對話框不關、請上層重讀', async () => {
    vi.mocked(createHostJob).mockResolvedValue({ data: { id: 1, item_count: 1, counts: { skipped: 1 }, skip_reasons: [{ reason_code: 'EXECUTOR_HOST_SKIP_EXECUTOR_EXISTS', count: 1 }] } })
    const w = await open()
    await click('provision-submit')
    expect(byTest('provision-top').textContent).toContain('尚未建立：這台剛被其他管理員設定了')
    expect(w.emitted('submitted')).toBeUndefined()
    expect(w.emitted('state-changed')).toHaveLength(1)
    expect(w.props('modelValue')).toBe(true)
    expect(submitDisabled()).toBe(true)
  })

  it('沒有收到回應：不說沒有送出，請人先看工作清單', async () => {
    vi.mocked(createHostJob).mockRejectedValue(new Error('timeout'))
    await open()
    await click('provision-submit')
    const text = byTest('provision-top').textContent
    expect(text).toContain('不確定有沒有送出')
    expect(text).not.toContain('尚未建立')
  })

  it('權限剛被調整', async () => {
    vi.mocked(createHostJob).mockRejectedValue(httpError(403, 'FORBIDDEN'))
    await open()
    await click('provision-submit')
    expect(byTest('provision-top').textContent).toContain('你目前沒有這台的專用帳號管理權限')
  })
})

describe('共用金鑰', () => {
  it('既有共用金鑰：只列可用的；總台數勾選後才能送出，並帶伺服器回的數字', async () => {
    vi.mocked(precheckHostJob).mockResolvedValue(precheck({ shared_key_total: 87 }))
    const w = await open()
    await click('choice-shared')
    await flushPromises()
    expect(w.findComponent({ name: 'SharedKeySelect' }).findAllComponents({ name: 'ElOption' }).map((o) => o.props('value'))).toEqual([70])
    expect(submitDisabled()).toBe(true)
    expect(byTest('host-dialog-note').textContent).toContain('先選一把共用金鑰')
    await pickShared(w)
    expect(byTest('total-confirm').textContent).toContain('預計有 87 台')
    expect(submitDisabled()).toBe(true)
    byTest('total-check').querySelector('input').click()
    await flushPromises()
    expect(submitDisabled()).toBe(false)
    await click('provision-submit')
    const body = vi.mocked(createHostJob).mock.calls[0][0]
    expect(body).toMatchObject({ key_source: 'shared', shared_credential_id: 70, confirmed_total: 87 })
    expect(body).not.toHaveProperty('account_name')
  })

  it('總台數已變：勾選清空、改用新數字，重新確認後才以新數字送出', async () => {
    vi.mocked(precheckHostJob).mockResolvedValue(precheck({ shared_key_total: 87 }))
    vi.mocked(createHostJob).mockRejectedValueOnce(httpError(409, 'RULE_EXECUTOR_SHARED_HOST_COUNT', { count: 88 }))
    const w = await open()
    await pickShared(w)
    byTest('total-check').querySelector('input').click()
    await flushPromises()
    await click('provision-submit')
    expect(byTest('total-changed').textContent).toContain('剛才確認的是 87 台，目前預計共 88 台')
    expect(byTest('total-check').querySelector('input').checked).toBe(false)
    expect(submitDisabled()).toBe(true)
    byTest('total-check').querySelector('input').click()
    await flushPromises()
    await click('provision-submit')
    expect(vi.mocked(createHostJob).mock.calls[1][0].confirmed_total).toBe(88)
  })

  it('改了別的選項：先前的勾選作廢，要重新檢查', async () => {
    vi.mocked(precheckHostJob).mockResolvedValue(precheck({ shared_key_total: 87 }))
    const w = await open()
    await pickShared(w)
    byTest('total-check').querySelector('input').click()
    await flushPromises()
    w.findComponent({ name: 'HostProvisionOptions' }).vm.$emit('patch', { runInventory: false })
    await settle()
    expect(byTest('total-check').querySelector('input').checked).toBe(false)
    expect(submitDisabled()).toBe(true)
  })

  it('產生一把共用：不另外勾選，但沒有檢查結果前不能送出，且帶伺服器回的總台數', async () => {
    const d = deferred()
    const w = await open()
    vi.mocked(precheckHostJob).mockReturnValue(d.promise)
    await click('choice-generate_shared')
    await settle()
    expect(submitDisabled()).toBe(true)
    d.resolve(precheck({ shared_key_total: 1 }))
    await flushPromises()
    expect(byTest('total-check')).toBeNull()
    expect(submitDisabled()).toBe(false)
    await click('provision-submit')
    expect(vi.mocked(createHostJob).mock.calls[0][0]).toMatchObject({ key_source: 'generate_shared', confirmed_total: 1, shared_credential_ownership: { kind: 'global' } })
    expect(w.emitted('submitted')).toHaveLength(1)
  })

  it.each([
    ['讀取中', { loading: true }, '正在讀取可以選的節點'],
    ['讀取失敗', { loading: false, failed: true, allowGlobal: false }, '還沒讀到可以選的節點'],
    ['沒有可選', { loading: false, none: true, scoped: true, allowGlobal: false }, '沒有可以選的節點'],
    ['還沒選', { loading: false, scoped: true, allowGlobal: false, ready: false }, '先選這把新金鑰歸屬哪個節點'],
  ])('歸屬%s：不能送出，也不當成全域', async (_n, state, text) => {
    states.current = state
    await open()
    vi.mocked(precheckHostJob).mockClear()
    await click('choice-generate_shared')
    await settle()
    expect(byTest('host-dialog-note').textContent).toContain(text)
    expect(submitDisabled()).toBe(true)
    expect(precheckHostJob).not.toHaveBeenCalled()
  })
})

describe('權限與規則內容', () => {
  it('沒有建立憑證的權限：兩種產生停用並寫原因，預選既有共用', async () => {
    setCapabilitiesForTests(['asset:executor-manage', 'credential:bind'])
    await open()
    expect(byTest('choice-generate').disabled).toBe(true)
    expect(byTest('choice-generate_shared').disabled).toBe(true)
    expect(byTest('choice-shared').getAttribute('aria-checked')).toBe('true')
  })

  it('規則內容展開後列出兩條完整規則', async () => {
    await open()
    expect(byTest('host-plan-rules')).toBeNull()
    await click('host-plan-toggle')
    expect(byTest('host-plan-rules').querySelector('pre').textContent).toBe(
      'custodexa-exec ALL=(root) NOPASSWD: /usr/sbin/chpasswd\ncustodexa-exec ALL=(root) NOPASSWD: /usr/bin/tar -cf - -C /etc sudoers sudoers.d')
  })

  it.each(['en-US', 'ja-JP'])('%s：畫面沒有落回鍵名', async (lang) => {
    setLocale(lang)
    await open()
    expect(document.body.textContent).not.toMatch(/executorHost\.|assetExecutor\./)
  })
})
