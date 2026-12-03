import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus, { ElMessage } from 'element-plus'
import i18n from '@/i18n'
import Profile from '../Profile.vue'
import PasskeyAddDialog from '@/components/passkey/PasskeyAddDialog.vue'
import { ElDialogStub } from '@/__fixtures__/dialogStub'

// 個人資料頁的兩步驟驗證卡。
// 驗證器 App 的既有流程（產生、重設、啟用）見 Profile.spec.js。
enableAutoUnmount(afterEach)

const getCurrentUserMock = vi.fn()
const getMFASetupMock = vi.fn()
const disableMFAMock = vi.fn()
const listMock = vi.fn()
const registerOptionsMock = vi.fn()
const registerFinishMock = vi.fn()
const confirmOptionsMock = vi.fn()
const renameMock = vi.fn()
const deleteMock = vi.fn()
const createMock = vi.fn()
const assertionMock = vi.fn()
let supported = true

vi.mock('@/api/auth', () => ({
  getCurrentUser: (...a) => getCurrentUserMock(...a),
  getMFASetup: (...a) => getMFASetupMock(...a),
  enableMFA: vi.fn(),
  disableMFA: (...a) => disableMFAMock(...a),
  changePassword: vi.fn(),
  updateProfileDisplayName: vi.fn(),
}))
vi.mock('@/api/passkeys', () => ({
  listPasskeys: (...a) => listMock(...a),
  passkeyRegisterOptions: (...a) => registerOptionsMock(...a),
  passkeyRegisterFinish: (...a) => registerFinishMock(...a),
  passkeyConfirmOptions: (...a) => confirmOptionsMock(...a),
  renamePasskey: (...a) => renameMock(...a),
  deletePasskey: (...a) => deleteMock(...a),
}))
vi.mock('@/api/apiTokens', () => ({
  getMyApiTokens: vi.fn().mockResolvedValue({ data: [], eligibility: { can_create: false }, restore: {} }),
  createMyApiToken: vi.fn(),
  revokeMyApiToken: vi.fn(),
  API_TOKEN_VERIFY_PATH: '/api/v1/api-tokens/verify',
}))
vi.mock('qrcode', () => ({ default: { toCanvas: vi.fn().mockResolvedValue(undefined) } }))
vi.mock('@/utils/webauthn', async (importOriginal) => {
  const real = await importOriginal()
  return {
    ...real,
    isWebAuthnSupported: () => supported,
    createPasskey: (...a) => createMock(...a),
    getPasskeyAssertion: (...a) => assertionMock(...a),
  }
})

const { WebAuthnError, WEBAUTHN_RESULT } = await vi.importActual('@/utils/webauthn')
const zh = (k, p) => i18n.global.t(k, p)
const ORIGIN = () => window.location.origin

const key = (id, name, extra = {}) => ({
  id, name, created_at: '2026-10-02T09:14:00+08:00', last_used_at: '2026-12-01T09:02:00+08:00', usable_now: true, ...extra,
})
const KEYS4 = [
  key(1, '辦公室的金鑰'),
  key(2, 'iPhone'),
  key(3, '舊系統時期的金鑰', { usable_now: false }),
  key(4, '備用金鑰（鎖在抽屜，平常不用）', { last_used_at: null }),
]
const list = (data, extra = {}) => ({ data, total: data.length, limit: 10, available: true, unavailable_reason: '', ...extra })
const user = (extra = {}) => ({ id: 7, username: 'chen.wei', email: 'c@example.com', roles: ['user'], totp_enabled: false, permissions: [], ...extra })
const apiError = (status, code) => ({ response: { status, data: { code } } })

const mountProfile = async ({ me = user(), keys = [], listExtra = {} } = {}) => {
  getCurrentUserMock.mockResolvedValue(me)
  listMock.mockResolvedValue(list(keys, listExtra))
  const w = mount(Profile, { global: { plugins: [ElementPlus], stubs: { ElDialog: ElDialogStub } } })
  await flushPromises()
  return w
}
const q = (w, test) => w.find(`[data-test="${test}"]`)
const input = (w, test) => w.find(`input[data-test="${test}"]`)
const disabled = (el) => el.attributes('disabled') !== undefined

describe('個人資料頁 兩步驟驗證卡（11.1）', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    supported = true
  })

  it('空狀態：驗證器 App 未啟用、可設定；passkey 一區顯示空狀態；頁首未啟用', async () => {
    const w = await mountProfile()
    expect(q(w, 'mfa-card').classes()).toContain('profile-wide')
    expect(q(w, 'mfa-status-tag').text()).toBe(zh('profile.statusDisabled'))
    expect(q(w, 'mfa-setup').text()).toBe(zh('profile.generateSecret'))
    expect(q(w, 'pk-empty').text()).toBe(zh('passkey.profile.empty'))
    expect(disabled(q(w, 'pk-add'))).toBe(false)
    expect(q(w, 'pk-count').exists()).toBe(false)
  })

  it('頁首狀態與手機條件：綠色標籤只寫已啟用，旁邊列出兩種；「用手機有什麼條件？」展開第二層', async () => {
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: [key(1, '辦公室的金鑰', { last_used_at: null })] })
    expect(q(w, 'mfa-status-tag').text()).toBe(zh('passkey.profile.on'))
    expect(q(w, 'mfa-status-parts').text()).toBe('驗證器 App、passkey 1 把')
    expect(q(w, 'pk-count').text()).toBe('1／10')
    expect(w.text()).toContain(zh('passkey.profile.neverUsed'))
    expect(q(w, 'pk-phone-body').exists()).toBe(false)
    await q(w, 'pk-phone-toggle').trigger('click')
    expect(q(w, 'pk-phone-body').text()).toBe(zh('passkey.profile.phoneBody'))
    expect(q(w, 'pk-phone-toggle').text()).toBe(zh('passkey.profile.phoneHide'))
  })

  it('4 把含 1 把登錄於另一個位址：黃色標籤、仍可改名與刪除；頁首不扣掉那一把', async () => {
    const w = await mountProfile({ keys: KEYS4 })
    expect(q(w, 'mfa-status-parts').text()).toBe('passkey 4 把')
    const old = w.findAll('[data-test="pk-row-old"]')
    expect(old).toHaveLength(1)
    expect(old[0].text()).toBe(zh('passkey.profile.oldTag'))
    expect(w.findAll('[data-test="pk-row-delete"]').every((b) => !disabled(b))).toBe(true)
    expect(w.findAll('[data-test="pk-row-name"]').map((n) => n.text())).toContain('備用金鑰（鎖在抽屜，平常不用）')
  })

  it('10 把：新增停用，上限說明用灰字', async () => {
    const keys = Array.from({ length: 10 }, (_, i) => key(i + 1, `金鑰 ${i + 1}`))
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys })
    expect(disabled(q(w, 'pk-add'))).toBe(true)
    expect(q(w, 'pk-limit').text()).toBe(zh('passkey.profile.limitReached'))
    expect(q(w, 'pk-count').text()).toBe('10／10')
  })

  it('系統網址不能用 passkey：沒有新增鈕、沒有空狀態與手機條件，只說明原因', async () => {
    const w = await mountProfile({ me: user({ totp_enabled: true }), listExtra: { available: false, unavailable_reason: 'base_url_ip_address' } })
    expect(q(w, 'pk-add').exists()).toBe(false)
    expect(q(w, 'pk-empty').exists()).toBe(false)
    expect(q(w, 'pk-phone-toggle').exists()).toBe(false)
    const note = q(w, 'pk-unavailable')
    expect(note.text()).toContain(zh('passkey.profile.unavailableTitle'))
    expect(note.text()).toContain(ORIGIN())
  })

  it('可以管理其他使用者、沒有驗證器 App：新增停用並說明；設定驗證器 App 照常可按', async () => {
    const w = await mountProfile({ me: user({ permissions: ['user:manage'] }) })
    expect(disabled(q(w, 'pk-add'))).toBe(true)
    expect(q(w, 'pk-admin-no-totp').text()).toContain(zh('passkey.profile.adminNoTotpTitle'))
    expect(q(w, 'pk-empty').exists()).toBe(false)
    expect(disabled(q(w, 'mfa-setup'))).toBe(false)
  })

  it('可以管理其他使用者、有 passkey：重新設定與停用都停用，下方說明換驗證器的做法', async () => {
    const w = await mountProfile({ me: user({ totp_enabled: true, permissions: ['user:manage'] }), keys: KEYS4.slice(0, 2) })
    expect(disabled(q(w, 'mfa-reset-open'))).toBe(true)
    expect(disabled(q(w, 'mfa-disable-open'))).toBe(true)
    expect(q(w, 'mfa-keep-totp').text()).toBe(zh('passkey.profile.adminKeepTotp'))
  })

  it('一般使用者不受管理者規則限制：重新設定與停用可按、新增可按', async () => {
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    expect(disabled(q(w, 'mfa-reset-open'))).toBe(false)
    expect(disabled(q(w, 'mfa-disable-open'))).toBe(false)
    expect(disabled(q(w, 'pk-add'))).toBe(false)
  })

  it('停用驗證器 App：按下才展開密碼欄；有 passkey 說明仍有效，沒有則說只需密碼', async () => {
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    expect(q(w, 'mfa-disable-form').exists()).toBe(false)
    await q(w, 'mfa-disable-open').trigger('click')
    expect(q(w, 'mfa-disable-note').text()).toBe(zh('passkey.profile.disableKeepPasskeys'))
    expect(q(w, 'mfa-disable-open').exists()).toBe(false)
    expect(disabled(q(w, 'mfa-disable-submit'))).toBe(true)

    disableMFAMock.mockResolvedValue({})
    w.vm.disablePassword = 'pw-123'
    await w.vm.handleDisableMFA()
    await flushPromises()
    expect(disableMFAMock).toHaveBeenCalledWith({ password: 'pw-123' })
    expect(q(w, 'mfa-disable-form').exists()).toBe(false)

    const noPk = await mountProfile({ me: user({ totp_enabled: true }) })
    await q(noPk, 'mfa-disable-open').trigger('click')
    expect(q(noPk, 'mfa-disable-note').text()).toBe(zh('passkey.profile.disableNoPasskeys'))
  })

  it('瀏覽器不支援：新增停用並說明，改名與刪除照常', async () => {
    supported = false
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    expect(disabled(q(w, 'pk-add'))).toBe(true)
    expect(q(w, 'pk-browser').text()).toBe(zh('passkey.profile.browserUnsupported'))
    expect(disabled(w.find('[data-test="pk-row-rename"]'))).toBe(false)
    expect(disabled(w.find('[data-test="pk-row-delete"]'))).toBe(false)
  })

  it('只剩無法使用的 passkey、沒有驗證器 App：頂端黃色提示，設定、新增、刪除都停用，改名照常', async () => {
    const w = await mountProfile({ keys: [key(3, '舊金鑰', { usable_now: false }), key(5, '舊 iPhone', { usable_now: false })] })
    expect(q(w, 'mfa-only-old').text()).toContain(zh('passkey.profile.onlyOldTitle'))
    expect(q(w, 'mfa-only-old').html()).toContain('el-alert--warning')
    expect(disabled(q(w, 'mfa-setup'))).toBe(true)
    expect(disabled(q(w, 'pk-add'))).toBe(true)
    expect(w.findAll('[data-test="pk-row-delete"]').every(disabled)).toBe(true)
    expect(w.findAll('[data-test="pk-row-rename"]').every((b) => !disabled(b))).toBe(true)
  })
})

describe('新增、改名、刪除與三種用途的確認（11.2）', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    supported = true
    registerOptionsMock.mockResolvedValue({ publicKey: { challenge: 'r' }, origin: window.location.origin })
    confirmOptionsMock.mockResolvedValue({ publicKey: { challenge: 'c' }, origin: window.location.origin })
  })

  const openAdd = async (w) => {
    await q(w, 'pk-add').trigger('click')
    await flushPromises()
  }

  it('E-1 有驗證器 App：命名與驗證碼同一步，兩者都填才可按；送出時確認隨登錄選項請求', async () => {
    const success = vi.spyOn(ElMessage, 'success')
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    await openAdd(w)
    expect(w.text()).toContain(zh('passkey.dialog.step1Confirm'))
    expect(disabled(q(w, 'pk-add-submit'))).toBe(true)
    await input(w, 'pk-add-name').setValue('出差用的第二把金鑰')
    expect(disabled(q(w, 'pk-add-submit'))).toBe(true)
    await input(w, 'pk-add-code').setValue('482915')
    expect(disabled(q(w, 'pk-add-submit'))).toBe(false)

    createMock.mockResolvedValue({ id: 'new-cred' })
    registerFinishMock.mockResolvedValue({ data: { id: 9, name: '出差用的第二把金鑰', usable_now: true } })
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(registerOptionsMock).toHaveBeenCalledWith({ code: '482915' })
    expect(confirmOptionsMock).not.toHaveBeenCalled()
    expect(registerFinishMock).toHaveBeenCalledWith('出差用的第二把金鑰', { id: 'new-cred' })
    expect(success).toHaveBeenCalledWith(zh('passkey.dialog.addedToast', { name: '出差用的第二把金鑰' }))
    expect(listMock).toHaveBeenCalledTimes(2)
  })

  it('E-2、E-3 只有 passkey：先說明會跳兩次視窗；先以既有 passkey 確認、再登錄新的', async () => {
    const w = await mountProfile({ keys: [key(1, '辦公室的金鑰')] })
    await openAdd(w)
    expect(input(w, 'pk-add-code').exists()).toBe(false)
    const two = q(w, 'pk-add-two-windows').text()
    expect(two).toContain(zh('passkey.dialog.twoWindowsFirst', { name: '辦公室的金鑰' }))
    expect(q(w, 'pk-add-submit').text()).toBe(zh('passkey.dialog.confirmAndStart'))

    let releaseCreate
    assertionMock.mockResolvedValue({ id: 'assert' })
    createMock.mockReturnValue(new Promise((r) => { releaseCreate = r }))
    registerFinishMock.mockResolvedValue({ data: { id: 2, name: '手機' } })
    await input(w, 'pk-add-name').setValue('手機')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(confirmOptionsMock).toHaveBeenCalledWith('register')
    expect(registerOptionsMock).toHaveBeenCalledWith({ passkey_assertion: { id: 'assert' } })
    // 第 2 次視窗期間：顯示已確認與第 2 次的進度
    expect(q(w, 'pk-add-confirmed').text()).toBe(zh('passkey.dialog.confirmed'))
    expect(q(w, 'pk-add-wait').text()).toBe(zh('passkey.dialog.progress2'))
    releaseCreate({ id: 'cred' })
    await flushPromises()
    expect(registerFinishMock).toHaveBeenCalledWith('手機', { id: 'cred' })
  })

  it('E-4、E-7 第一次新增：免確認、步驟寫命名並登錄；完成後說明從下次登入起要用它', async () => {
    createMock.mockResolvedValue({ id: 'cred' })
    registerFinishMock.mockResolvedValue({ data: { id: 1, name: '辦公室的金鑰' } })
    const w = await mountProfile()
    await openAdd(w)
    expect(w.text()).toContain(zh('passkey.dialog.step1Register'))
    expect(input(w, 'pk-add-code').exists()).toBe(false)
    expect(disabled(q(w, 'pk-add-submit'))).toBe(true)
    await input(w, 'pk-add-name').setValue('辦公室的金鑰')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(registerOptionsMock).toHaveBeenCalledWith({})
    const done = q(w, 'pk-add-first-done')
    expect(done.text()).toContain(zh('passkey.dialog.firstDoneTitle', { name: '辦公室的金鑰' }))
    expect(done.text()).toContain(zh('passkey.dialog.firstDoneSpare'))
  })

  it('E-7 第一次新增完成後清單多了一把，步驟列仍寫命名並登錄，不改口成命名並確認', async () => {
    createMock.mockResolvedValue({ id: 'cred' })
    registerFinishMock.mockResolvedValue({ data: { id: 1, name: '辦公室的金鑰' } })
    const w = await mountProfile()
    await openAdd(w)
    await input(w, 'pk-add-name').setValue('辦公室的金鑰')
    // 完成後重新讀清單會多出剛登錄的這一把
    listMock.mockResolvedValue(list([key(1, '辦公室的金鑰')]))
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-add-first-done').exists()).toBe(true)
    expect(w.findAll('[data-test="pk-row-delete"]').length).toBe(1)
    const steps = w.find('[data-test="pk-add-dialog"] .pk-steps')
    expect(steps.text()).toContain(zh('passkey.dialog.step1Register'))
    expect(steps.text()).not.toContain(zh('passkey.dialog.step1Confirm'))
  })

  it('F-4 刪除一把還能用的（只有 passkey）：說明句舉的是要刪的這一把', async () => {
    const w = await mountProfile({ keys: KEYS4 })
    await w.findAll('[data-test="pk-row-delete"]')[1].trigger('click')
    await flushPromises()
    expect(w.text()).toContain(zh('passkey.dialog.deleteDescPk', { name: 'iPhone' }))
  })

  it('E-5 名稱重複（不分大小寫、去前後空白）：送出前就擋下，驗證碼不會被用掉', async () => {
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    await openAdd(w)
    await input(w, 'pk-add-name').setValue('  IPHONE ')
    await input(w, 'pk-add-code').setValue('482915')
    expect(q(w, 'pk-add-name-error').text()).toBe(zh('passkey.dialog.nameTaken', { name: 'IPHONE' }))
    expect(disabled(q(w, 'pk-add-submit'))).toBe(true)
    expect(registerOptionsMock).not.toHaveBeenCalled()
  })

  it('E-9 驗證碼不正確：欄位下方沿用現況訊息，驗證碼清空、名稱保留', async () => {
    registerOptionsMock.mockRejectedValue(apiError(400, 'RULE_MFA_INVALID_CODE'))
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    await openAdd(w)
    await input(w, 'pk-add-name').setValue('新金鑰')
    await input(w, 'pk-add-code').setValue('000000')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-add-code-error').text()).toBe(zh('apiError.RULE_MFA_INVALID_CODE'))
    expect(input(w, 'pk-add-code').element.value).toBe('')
    expect(input(w, 'pk-add-name').element.value).toBe('新金鑰')
    expect(createMock).not.toHaveBeenCalled()
  })

  it('E-9 有驗證器 App 的人在瀏覽器視窗取消：驗證碼已用掉，欄位清空並說明等下一組，填好新的一組前不可按', async () => {
    createMock.mockRejectedValue(new WebAuthnError(WEBAUTHN_RESULT.CANCELLED))
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    await openAdd(w)
    await input(w, 'pk-add-name').setValue('新金鑰')
    await input(w, 'pk-add-code').setValue('482915')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    const notice = q(w, 'pk-add-notice')
    expect(notice.html()).toContain('el-alert--info')
    expect(notice.text()).toContain(zh('passkey.dialog.cancelTotpDesc'))
    expect(input(w, 'pk-add-code').element.value).toBe('')
    expect(input(w, 'pk-add-name').element.value).toBe('新金鑰')
    expect(disabled(q(w, 'pk-add-submit'))).toBe(true)
    expect(registerFinishMock).not.toHaveBeenCalled()
    await input(w, 'pk-add-code').setValue('118833')
    expect(disabled(q(w, 'pk-add-submit'))).toBe(false)
  })

  it('E-9 只有 passkey 的人取消：淡藍綠提示，沒有新增，再按會從確認重新開始', async () => {
    assertionMock.mockRejectedValueOnce(new WebAuthnError(WEBAUTHN_RESULT.CANCELLED))
    const w = await mountProfile({ keys: [key(1, '辦公室的金鑰')] })
    await openAdd(w)
    await input(w, 'pk-add-name').setValue('手機')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-add-notice').text()).toContain(zh('passkey.dialog.cancelPkOnlyDesc'))
    expect(registerOptionsMock).not.toHaveBeenCalled()
    expect(disabled(q(w, 'pk-add-submit'))).toBe(false)
  })

  it('E-9 只有 passkey 的人確認不成立：紅色同一句，不帶「或改用驗證碼」', async () => {
    assertionMock.mockResolvedValue({ id: 'a' })
    registerOptionsMock.mockRejectedValue(apiError(401, 'RULE_PASSKEY_VERIFY_FAILED'))
    const w = await mountProfile({ keys: [key(1, '辦公室的金鑰')] })
    await openAdd(w)
    await input(w, 'pk-add-name').setValue('手機')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    const notice = q(w, 'pk-add-notice')
    expect(notice.html()).toContain('el-alert--error')
    expect(notice.text()).toBe(zh('passkey.login.failTitle') + zh('passkey.login.failDesc'))
  })

  it('E-9 同一把重複登錄：不寫名稱，按鈕換成「關閉」與「換一把再試」', async () => {
    createMock.mockRejectedValue(new WebAuthnError(WEBAUTHN_RESULT.ALREADY_REGISTERED))
    const w = await mountProfile({ keys: [key(1, '辦公室的金鑰')] })
    await openAdd(w)
    await input(w, 'pk-add-name').setValue('辦公室的金鑰（新）')
    assertionMock.mockResolvedValue({ id: 'a' })
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-add-notice').text()).toContain(zh('passkey.dialog.alreadyTitle'))
    expect(q(w, 'pk-add-try-another').exists()).toBe(true)
    expect(q(w, 'pk-add-submit').exists()).toBe(false)
    await q(w, 'pk-add-try-another').trigger('click')
    expect(q(w, 'pk-add-submit').exists()).toBe(true)
  })

  it('伺服器擋下上限（兩個分頁同時新增）：顯示上限說明', async () => {
    createMock.mockResolvedValue({ id: 'c' })
    registerFinishMock.mockRejectedValue(apiError(400, 'RULE_PASSKEY_LIMIT_REACHED'))
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    await openAdd(w)
    await input(w, 'pk-add-name').setValue('第三把')
    await input(w, 'pk-add-code').setValue('482915')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-add-notice').text()).toContain(zh('passkey.dialog.limitServer'))
  })

  it('自其他網址開啟：取得選項後發現網址不符就不呼叫瀏覽器，卡片改顯示正式網址並停用新增', async () => {
    registerOptionsMock.mockResolvedValue({ publicKey: {}, origin: 'https://custodexa.example.com' })
    const w = await mountProfile()
    await openAdd(w)
    await input(w, 'pk-add-name').setValue('金鑰')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(createMock).not.toHaveBeenCalled()
    expect(q(w, 'pk-wrong-origin').text()).toContain('https://custodexa.example.com')
    expect(disabled(q(w, 'pk-add'))).toBe(true)
  })

  it('F-1、F-2 改名：預填目前名稱；沒改或重複時不能儲存；儲存後清單就地更新', async () => {
    renameMock.mockResolvedValue({ data: { id: 2, name: '我的 iPhone 15' } })
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    await w.findAll('[data-test="pk-row-rename"]')[1].trigger('click')
    await flushPromises()
    expect(input(w, 'pk-rename-name').element.value).toBe('iPhone')
    expect(disabled(q(w, 'pk-rename-save'))).toBe(true)
    await input(w, 'pk-rename-name').setValue('辦公室的金鑰')
    expect(q(w, 'pk-rename-error').text()).toBe(zh('passkey.dialog.nameTaken', { name: '辦公室的金鑰' }))
    expect(disabled(q(w, 'pk-rename-save'))).toBe(true)
    await input(w, 'pk-rename-name').setValue('我的 iPhone 15')
    await q(w, 'pk-rename-save').trigger('click')
    await flushPromises()
    expect(renameMock).toHaveBeenCalledWith(2, '我的 iPhone 15')
    expect(w.findAll('[data-test="pk-row-name"]').map((n) => n.text())).toContain('我的 iPhone 15')
  })

  it('F-3 刪除（有驗證器 App）：以驗證碼確認、只用於這一把；錯誤時欄位下方紅字', async () => {
    deleteMock.mockRejectedValueOnce(apiError(400, 'RULE_MFA_INVALID_CODE'))
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    await w.findAll('[data-test="pk-row-delete"]')[1].trigger('click')
    await flushPromises()
    expect(w.text()).toContain(zh('passkey.dialog.deleteTitle', { name: 'iPhone' }))
    expect(w.text()).toContain(zh('passkey.dialog.codeHelpDelete'))
    expect(disabled(q(w, 'pk-delete-submit'))).toBe(true)
    await input(w, 'pk-delete-code').setValue('000000')
    await q(w, 'pk-delete-submit').trigger('click')
    await flushPromises()
    expect(deleteMock).toHaveBeenCalledWith(2, { code: '000000' })
    expect(q(w, 'pk-delete-code-error').text()).toBe(zh('apiError.RULE_MFA_INVALID_CODE'))

    deleteMock.mockResolvedValueOnce({})
    await input(w, 'pk-delete-code').setValue('482915')
    await q(w, 'pk-delete-submit').trigger('click')
    await flushPromises()
    expect(deleteMock).toHaveBeenLastCalledWith(2, { code: '482915' })
    expect(listMock).toHaveBeenCalledTimes(2)
  })

  it('F-4 刪除（只有 passkey）：為這一把取確認、以任一把可用的確認後刪除；說明寫出確認只用於這一把', async () => {
    assertionMock.mockResolvedValue({ id: 'a' })
    deleteMock.mockResolvedValue({})
    const w = await mountProfile({ keys: KEYS4 })
    await w.findAll('[data-test="pk-row-delete"]')[2].trigger('click')
    await flushPromises()
    expect(w.text()).toContain(zh('passkey.dialog.deletePurpose', { name: '舊系統時期的金鑰' }))
    expect(w.text()).toContain(zh('passkey.dialog.deleteDescPk', { name: '辦公室的金鑰' }))
    await q(w, 'pk-delete-confirm').trigger('click')
    await flushPromises()
    expect(confirmOptionsMock).toHaveBeenCalledWith('delete', 3)
    expect(deleteMock).toHaveBeenCalledWith(3, { passkey_assertion: { id: 'a' } })
  })

  it('F-5 刪到最後一把（沒有驗證器 App）：黃色提示後果；有驗證器 App 時不出現', async () => {
    const w = await mountProfile({ keys: [key(1, '辦公室的金鑰')] })
    await q(w, 'pk-row-delete').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-delete-last').text()).toContain(zh('passkey.dialog.lastTitle'))

    const withTotp = await mountProfile({ me: user({ totp_enabled: true }), keys: [key(1, '辦公室的金鑰')] })
    await q(withTotp, 'pk-row-delete').trigger('click')
    await flushPromises()
    expect(q(withTotp, 'pk-delete-last').exists()).toBe(false)
  })

  it('F-6 沒有可用的確認方式：伺服器拒絕後只說明找管理者，只有「關閉」', async () => {
    assertionMock.mockResolvedValue({ id: 'a' })
    deleteMock.mockRejectedValue(apiError(400, 'RULE_PASSKEY_ADMIN_REQUIRED'))
    const w = await mountProfile({ keys: KEYS4 })
    await w.findAll('[data-test="pk-row-delete"]')[2].trigger('click')
    await flushPromises()
    await q(w, 'pk-delete-confirm').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-delete-no-confirm').text()).toBe(zh('passkey.dialog.noConfirm'))
    expect(q(w, 'pk-delete-confirm').exists()).toBe(false)
  })

  it('K-1 到 K-3 只有 passkey 的人設定驗證器 App：先確認（用途 totp），確認隨設定請求送出，之後就地顯示 QR code', async () => {
    assertionMock.mockResolvedValue({ id: 'a' })
    getMFASetupMock.mockResolvedValue({ secret: 'NEWSECRET', otpauth_url: 'otpauth://totp/x' })
    const w = await mountProfile({ keys: KEYS4.slice(0, 2) })
    await q(w, 'mfa-setup').trigger('click')
    await flushPromises()
    expect(getMFASetupMock).not.toHaveBeenCalled()
    expect(w.text()).toContain(zh('passkey.dialog.bindDesc'))
    expect(w.text()).toContain(zh('passkey.dialog.bindPurpose'))
    await q(w, 'pk-totp-confirm').trigger('click')
    await flushPromises()
    expect(confirmOptionsMock).toHaveBeenCalledWith('totp')
    expect(getMFASetupMock).toHaveBeenCalledWith({ passkey_assertion: { id: 'a' } }, { skipErrorToast: true })
    expect(q(w, 'mfa-setup-panel').text()).toContain('NEWSECRET')
    expect(q(w, 'mfa-setup').exists()).toBe(false)
    // K-5 右：出現 QR code 後取消，回到未啟用
    await q(w, 'mfa-setup-cancel').trigger('click')
    expect(q(w, 'mfa-setup-panel').exists()).toBe(false)
    expect(q(w, 'mfa-setup').exists()).toBe(true)
  })

  it('K-5 取消與確認不成立：取消淡藍綠、不計入；確認不成立紅色同一句', async () => {
    assertionMock.mockRejectedValueOnce(new WebAuthnError(WEBAUTHN_RESULT.CANCELLED))
    const w = await mountProfile({ keys: KEYS4.slice(0, 2) })
    await q(w, 'mfa-setup').trigger('click')
    await flushPromises()
    await q(w, 'pk-totp-confirm').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-totp-confirm-notice').text()).toContain(zh('passkey.dialog.bindCancelDesc'))

    assertionMock.mockResolvedValue({ id: 'a' })
    getMFASetupMock.mockRejectedValue(apiError(401, 'RULE_PASSKEY_VERIFY_FAILED'))
    await q(w, 'pk-totp-confirm').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-totp-confirm-notice').text()).toBe(zh('passkey.login.failTitle') + zh('passkey.login.failDesc'))
  })

  it('帳號沒有任何第二步時設定驗證器 App 不經確認（沿用現況）', async () => {
    getMFASetupMock.mockResolvedValue({ secret: 'S', otpauth_url: 'otpauth://totp/x' })
    const w = await mountProfile()
    await q(w, 'mfa-setup').trigger('click')
    await flushPromises()
    expect(getMFASetupMock).toHaveBeenCalledWith()
    expect(confirmOptionsMock).not.toHaveBeenCalled()
  })

})

// 清單回應帶 origin 時一載入就判斷是否自其他網址開啟；
// 自助停用驗證器 App 後還有 passkey 時，提示只說停用了驗證器 App
describe('個人資料頁 第一段的後續', () => {
  const OTHER = 'https://custodexa.example.com'
  beforeEach(() => {
    vi.clearAllMocks()
    supported = true
  })

  it('清單帶的 origin 與目前網址不同：一載入就顯示自其他網址開啟的說明，新增停用，不必先按新增', async () => {
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2), listExtra: { origin: OTHER } })
    const note = q(w, 'pk-wrong-origin')
    expect(note.exists()).toBe(true)
    expect(note.text()).toContain(zh('passkey.profile.wrongUrlTitle'))
    expect(note.text()).toContain(OTHER)
    expect(note.text()).toContain(ORIGIN())
    expect(disabled(q(w, 'pk-add'))).toBe(true)
    expect(registerOptionsMock).not.toHaveBeenCalled()
    expect(confirmOptionsMock).not.toHaveBeenCalled()
  })

  it('自其他網址開啟、有驗證器 App：刪除以驗證碼確認，不擋；改名照常', async () => {
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2), listExtra: { origin: OTHER } })
    expect(w.findAll('[data-test="pk-row-delete"]').every((b) => !disabled(b))).toBe(true)
    expect(w.findAll('[data-test="pk-row-rename"]').every((b) => !disabled(b))).toBe(true)
  })

  it('自其他網址開啟、只有 passkey：刪除與設定驗證器 App 都要用 passkey 確認，動手前擋下', async () => {
    const w = await mountProfile({ keys: KEYS4.slice(0, 2), listExtra: { origin: OTHER } })
    expect(w.findAll('[data-test="pk-row-delete"]').every((b) => disabled(b))).toBe(true)
    expect(disabled(q(w, 'mfa-setup'))).toBe(true)
    await w.vm.handleGenerateMFASetup()
    await flushPromises()
    expect(confirmOptionsMock).not.toHaveBeenCalled()
    expect(getMFASetupMock).not.toHaveBeenCalled()
  })

  it('origin 與目前網址相同或回應沒有 origin：維持第一段的行為', async () => {
    for (const listExtra of [{ origin: ORIGIN() }, {}]) {
      const w = await mountProfile({ keys: KEYS4.slice(0, 2), listExtra })
      expect(q(w, 'pk-wrong-origin').exists()).toBe(false)
      expect(disabled(q(w, 'pk-add'))).toBe(false)
      expect(disabled(q(w, 'mfa-setup'))).toBe(false)
      expect(w.findAll('[data-test="pk-row-delete"]').every((b) => !disabled(b))).toBe(true)
      w.unmount()
    }
  })

  it('停用驗證器 App 後還有 passkey：提示「已停用驗證器 App」；沒有 passkey：維持「兩步驟驗證已停用」', async () => {
    const success = vi.spyOn(ElMessage, 'success')
    disableMFAMock.mockResolvedValue({})
    const w = await mountProfile({ me: user({ totp_enabled: true }), keys: KEYS4.slice(0, 2) })
    w.vm.disablePassword = 'pw-123'
    await w.vm.handleDisableMFA()
    await flushPromises()
    expect(success).toHaveBeenLastCalledWith('已停用驗證器 App')

    const noPk = await mountProfile({ me: user({ totp_enabled: true }) })
    noPk.vm.disablePassword = 'pw-123'
    await noPk.vm.handleDisableMFA()
    await flushPromises()
    expect(success).toHaveBeenLastCalledWith(zh('profile.mfaDisabledMessage'))
    success.mockRestore()
  })
})

// 新增 passkey 對話框的安全金鑰引導句：跳出的視窗不是預期的那一個時，使用者在畫面上找得到怎麼辦
describe('新增 passkey 對話框 使用安全金鑰的引導', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    supported = true
    registerOptionsMock.mockResolvedValue({ publicKey: { challenge: 'r' }, origin: window.location.origin })
    confirmOptionsMock.mockResolvedValue({ publicKey: { challenge: 'c' }, origin: window.location.origin })
  })

  const hint = (w) => q(w, 'pk-security-key-hint')
  const mountDialog = async (props = {}) => {
    const w = mount(PasskeyAddDialog, {
      props: { modelValue: false, ...props },
      global: { plugins: [ElementPlus], stubs: { ElDialog: ElDialogStub } },
    })
    await w.setProps({ modelValue: true })
    await flushPromises()
    return w
  }

  it('有驗證器 App：引導句接在既有說明之後、同為次要說明的樣式，等待中仍留著', async () => {
    const w = await mountDialog({ totpEnabled: true, passkeys: [key(1, '辦公室的金鑰')] })
    expect(hint(w).text()).toBe(zh('passkey.securityKeyHint'))
    expect(hint(w).classes()).toEqual(['pk-hint'])
    expect(hint(w).element.previousElementSibling.textContent.trim()).toBe(zh('passkey.dialog.keyHint'))

    let release
    createMock.mockReturnValue(new Promise((r) => { release = r }))
    registerFinishMock.mockResolvedValue({ data: { id: 2, name: '手機' } })
    await input(w, 'pk-add-name').setValue('手機')
    await input(w, 'pk-add-code').setValue('482915')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(hint(w).element.previousElementSibling.textContent.trim()).toBe(zh('passkey.login.waitingHint'))
    expect(hint(w).text()).toBe(zh('passkey.securityKeyHint'))
    release({ id: 'cred' })
    await flushPromises()
  })

  it('第一次新增與只有 passkey 的人也看得到；第一次新增完成後不再出現', async () => {
    const pkOnly = await mountDialog({ passkeys: [key(1, '辦公室的金鑰')] })
    expect(hint(pkOnly).text()).toBe(zh('passkey.securityKeyHint'))
    expect(hint(pkOnly).element.previousElementSibling.getAttribute('data-test')).toBe('pk-add-two-windows')

    const first = await mountDialog()
    expect(hint(first).text()).toBe(zh('passkey.securityKeyHint'))
    createMock.mockResolvedValue({ id: 'cred' })
    registerFinishMock.mockResolvedValue({ data: { id: 1, name: '手機', usable_now: true } })
    await input(first, 'pk-add-name').setValue('手機')
    await q(first, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(q(first, 'pk-add-first-done').exists()).toBe(true)
    expect(hint(first).exists()).toBe(false)
  })

  it('瀏覽器不支援 passkey：不出現', async () => {
    supported = false
    const w = await mountDialog({ totpEnabled: true })
    expect(w.find('.dialog-stub').exists()).toBe(true)
    expect(hint(w).exists()).toBe(false)
  })

  it('同一把重複登錄：改看換一把的說明，不出現', async () => {
    createMock.mockRejectedValue(new WebAuthnError(WEBAUTHN_RESULT.ALREADY_REGISTERED))
    const w = await mountDialog({ passkeys: [] })
    await input(w, 'pk-add-name').setValue('手機')
    await q(w, 'pk-add-submit').trigger('click')
    await flushPromises()
    expect(q(w, 'pk-add-try-another').exists()).toBe(true)
    expect(hint(w).exists()).toBe(false)
  })
})
