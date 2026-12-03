import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import LoginSecondStep from '../LoginSecondStep.vue'

enableAutoUnmount(afterEach)

const verifyMFAMock = vi.fn()
const optionsMock = vi.fn()
const verifyMock = vi.fn()
const assertionMock = vi.fn()
let supported = true

vi.mock('@/api/auth', () => ({
  verifyMFA: (...a) => verifyMFAMock(...a),
}))
vi.mock('@/api/passkeys', () => ({
  mfaPasskeyOptions: (...a) => optionsMock(...a),
  mfaPasskeyVerify: (...a) => verifyMock(...a),
}))
vi.mock('@/utils/webauthn', async (importOriginal) => {
  const real = await importOriginal()
  return {
    ...real,
    isWebAuthnSupported: () => supported,
    getPasskeyAssertion: (...a) => assertionMock(...a),
  }
})

const { WebAuthnError, WEBAUTHN_RESULT } = await vi.importActual('@/utils/webauthn')

const ORIGIN = () => window.location.origin
const OPTIONS = () => ({ publicKey: { challenge: 'abc' }, origin: ORIGIN() })
const apiError = (status, code) => ({ response: { status, data: { code } } })

const mountStep = (props = {}) =>
  mount(LoginSecondStep, {
    props: { pendingToken: 'pending-jwt', methods: ['totp'], ...props },
    global: { plugins: [ElementPlus] },
    attachTo: document.body,
  })

const zh = (key, params) => i18n.global.t(key, params)
const pkButton = (w) => w.find('[data-test="pk-use"]')

describe('LoginSecondStep 登入第二步', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    supported = true
    optionsMock.mockResolvedValue(OPTIONS())
  })

  it('只有驗證器 App（A-1）：與現況相同，沒有任何 passkey 字樣，也不取 passkey 選項', async () => {
    const w = mountStep({ methods: ['totp'] })
    await flushPromises()
    expect(w.text()).toContain(zh('login.mfaHint'))
    expect(w.find('.mfa-input').exists()).toBe(true)
    expect(w.text()).not.toMatch(/passkey|安全金鑰/)
    expect(optionsMock).not.toHaveBeenCalled()
    expect(document.activeElement).toBe(w.find('.mfa-input input').element)
  })

  it('舊後端沒有 mfa_methods 時視為只有驗證碼', async () => {
    const w = mountStep({ methods: null })
    await flushPromises()
    expect(w.find('.mfa-input').exists()).toBe(true)
    expect(pkButton(w).exists()).toBe(false)
  })

  it('只有 passkey（A-2）：主按鈕與說明，沒有驗證碼欄；進入時先取好選項但不呼叫瀏覽器', async () => {
    const w = mountStep({ methods: ['passkey'] })
    await flushPromises()
    expect(w.text()).toContain(zh('passkey.login.onlyPkHint'))
    expect(pkButton(w).text()).toContain(zh('passkey.login.useButton'))
    expect(w.find('[data-test="pk-sub"]').text()).toBe(zh('passkey.login.useButtonSub'))
    expect(w.find('.mfa-input').exists()).toBe(false)
    expect(optionsMock).toHaveBeenCalledWith('pending-jwt')
    expect(assertionMock).not.toHaveBeenCalled()
  })

  it('兩種都有（A-3）：passkey 是主按鈕、驗證碼框有游標，「驗證」未滿 6 碼停用', async () => {
    const w = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    expect(w.text()).toContain(zh('passkey.login.bothHint'))
    expect(w.text()).toContain(zh('passkey.login.orCode'))
    expect(pkButton(w).exists()).toBe(true)
    expect(document.activeElement).toBe(w.find('.mfa-input input').element)
    expect(w.find('.mfa-verify-btn').attributes('disabled')).toBeDefined()
  })

  it('等待操作金鑰（A-4）：按鈕轉圈換字、說明換句、驗證碼區淡化且不能操作', async () => {
    let resolve
    assertionMock.mockReturnValue(new Promise((r) => { resolve = r }))
    const w = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    await pkButton(w).trigger('click')
    await flushPromises()
    expect(pkButton(w).text()).toContain(zh('passkey.login.waitingButton'))
    expect(w.find('[data-test="pk-sub"]').text()).toBe(zh('passkey.login.waitingHint'))
    expect(w.find('.pk-code').classes()).toContain('pk-dim')
    expect(w.find('.mfa-input input').attributes('disabled')).toBeDefined()
    resolve({ id: 'x' })
    verifyMock.mockResolvedValue({ token: 't', user: { username: 'u' } })
    await flushPromises()
  })

  it('成功：用先取好的選項呼叫瀏覽器，送出驗證並交出登入回應', async () => {
    const cred = { id: 'cred', response: {} }
    assertionMock.mockResolvedValue(cred)
    verifyMock.mockResolvedValue({ token: 'final', user: { username: 'lin.mei' } })
    const w = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    await pkButton(w).trigger('click')
    await flushPromises()
    expect(optionsMock).toHaveBeenCalledTimes(1)
    expect(assertionMock).toHaveBeenCalledWith(OPTIONS())
    expect(verifyMock).toHaveBeenCalledWith('pending-jwt', cred)
    expect(w.emitted('success')[0][0]).toEqual({ token: 'final', user: { username: 'lin.mei' } })
  })

  it('取消或等候太久（A-5 左）：淡藍綠提示、不用紅色，留在這一頁並重新取好選項可以馬上再試', async () => {
    assertionMock.mockRejectedValueOnce(new WebAuthnError(WEBAUTHN_RESULT.CANCELLED))
    const w = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    await pkButton(w).trigger('click')
    await flushPromises()
    const alert = w.find('[data-test="pk-cancelled"]')
    expect(alert.exists()).toBe(true)
    expect(alert.html()).toContain('el-alert--info')
    expect(alert.text()).toContain(zh('passkey.login.cancelTitle'))
    expect(w.find('[data-test="pk-failed"]').exists()).toBe(false)
    expect(verifyMock).not.toHaveBeenCalled()
    expect(optionsMock).toHaveBeenCalledTimes(2)

    // 再按一次：提示消失、這次成功
    assertionMock.mockResolvedValueOnce({ id: 'c2' })
    verifyMock.mockResolvedValue({ token: 'ok', user: { username: 'u' } })
    await pkButton(w).trigger('click')
    await flushPromises()
    expect(w.find('[data-test="pk-cancelled"]').exists()).toBe(false)
    expect(w.emitted('success')).toBeTruthy()
  })

  it('挑戰值過期（等候太久）與取消同一句，不顯示紅色', async () => {
    assertionMock.mockResolvedValue({ id: 'c' })
    verifyMock.mockRejectedValue(apiError(400, 'RULE_PASSKEY_CHALLENGE_EXPIRED'))
    const w = mountStep({ methods: ['passkey'] })
    await flushPromises()
    await pkButton(w).trigger('click')
    await flushPromises()
    expect(w.find('[data-test="pk-cancelled"]').exists()).toBe(true)
    expect(w.find('[data-test="pk-failed"]').exists()).toBe(false)
  })

  it('伺服器驗不過（A-5 中）：紅色、不分原因；兩種都有帶「或改用驗證碼」，只有 passkey 不帶', async () => {
    assertionMock.mockResolvedValue({ id: 'c' })
    verifyMock.mockRejectedValue(apiError(401, 'RULE_PASSKEY_VERIFY_FAILED'))
    const both = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    await pkButton(both).trigger('click')
    await flushPromises()
    const a = both.find('[data-test="pk-failed"]')
    expect(a.html()).toContain('el-alert--error')
    expect(a.text()).toContain(zh('passkey.login.failTitle'))
    expect(a.text()).toContain(zh('passkey.login.failDescWithCode'))

    const only = mountStep({ methods: ['passkey'] })
    await flushPromises()
    await pkButton(only).trigger('click')
    await flushPromises()
    expect(only.find('[data-test="pk-failed"]').text()).toContain(zh('passkey.login.failDesc'))
    expect(only.find('[data-test="pk-failed"]').text()).not.toContain('驗證碼')
  })

  it('不同的失敗原因（簽章不符、格式不對、其他錯誤）顯示同一句', async () => {
    for (const err of [apiError(401, 'RULE_PASSKEY_VERIFY_FAILED'), apiError(400, 'VALIDATION_PASSKEY_RESPONSE'), new Error('net')]) {
      assertionMock.mockResolvedValue({ id: 'c' })
      verifyMock.mockRejectedValue(err)
      const w = mountStep({ methods: ['passkey'] })
      await flushPromises()
      await pkButton(w).trigger('click')
      await flushPromises()
      expect(w.find('[data-test="pk-failed"]').text()).toBe(zh('passkey.login.failTitle') + zh('passkey.login.failDesc'))
      w.unmount()
    }
  })

  it('停在這一步超過 5 分鐘（A-5 右）：passkey 或驗證碼回待驗證憑證過期都換成逾時卡片，按鈕回帳密', async () => {
    verifyMFAMock.mockRejectedValue(apiError(401, 'AUTH_MFA_PENDING_TOKEN_INVALID'))
    const w = mountStep({ methods: ['totp'] })
    await flushPromises()
    await w.find('.mfa-input input').setValue('123456')
    await w.find('.mfa-verify-btn').trigger('click')
    await flushPromises()
    const alert = w.find('[data-test="pk-expired"]')
    expect(alert.text()).toContain(zh('passkey.login.expiredTitle'))
    expect(w.find('.mfa-input').exists()).toBe(false)
    await w.find('.login-btn').trigger('click')
    expect(w.emitted('back')).toBeTruthy()

    optionsMock.mockRejectedValue(apiError(401, 'AUTH_MFA_PENDING_TOKEN_INVALID'))
    const pk = mountStep({ methods: ['passkey'] })
    await flushPromises()
    expect(pk.find('[data-test="pk-expired"]').exists()).toBe(true)
  })

  it('沒有可用方式（A-6）：依原因說明找誰，不發正式登入，只有返回鈕', async () => {
    const domain = mountStep({ methods: [], unavailableReason: 'passkey_registered_elsewhere' })
    await flushPromises()
    expect(domain.find('[data-test="pk-blocked"]').text()).toContain(zh('passkey.login.blockedDomain'))
    expect(domain.find('[data-test="pk-blocked"]').html()).toContain('el-alert--warning')
    expect(domain.find('.mfa-input').exists()).toBe(false)
    expect(pkButton(domain).exists()).toBe(false)

    for (const reason of ['base_url_not_configured', 'base_url_invalid', 'base_url_not_https', 'base_url_ip_address']) {
      const w = mountStep({ methods: [], unavailableReason: reason })
      await flushPromises()
      expect(w.find('[data-test="pk-blocked"]').text()).toContain(zh('passkey.login.blockedHttp'))
      w.unmount()
    }
    expect(optionsMock).not.toHaveBeenCalled()
  })

  it('只有 passkey 而瀏覽器不支援（A-6 右）：換瀏覽器的說明，不叫人找管理者', async () => {
    supported = false
    const w = mountStep({ methods: ['passkey'] })
    await flushPromises()
    const text = w.find('[data-test="pk-blocked"]').text()
    expect(text).toContain(zh('passkey.login.browserTitle'))
    expect(text).toContain(zh('passkey.login.browserDesc'))
    expect(text).not.toContain('管理者')
    expect(optionsMock).not.toHaveBeenCalled()
  })

  it('兩種都有而瀏覽器不支援（A-8 左）：passkey 入口不出現，留一行說明，驗證碼照常', async () => {
    supported = false
    const w = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    expect(pkButton(w).exists()).toBe(false)
    expect(w.find('[data-test="pk-browser-note"]').text()).toBe(zh('passkey.login.bothBrowser'))
    expect(w.find('.mfa-input').exists()).toBe(true)
  })

  it('取選項時伺服器說沒有一把能用：兩種都有就只剩驗證碼並說明（A-8 右），只有 passkey 就被擋下', async () => {
    optionsMock.mockRejectedValue(apiError(400, 'RULE_PASSKEY_NONE_USABLE'))
    const both = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    expect(pkButton(both).exists()).toBe(false)
    expect(both.find('[data-test="pk-other-domain-note"]').text()).toBe(zh('passkey.login.otherDomainOnlyCode'))

    const only = mountStep({ methods: ['passkey'] })
    await flushPromises()
    expect(only.find('[data-test="pk-blocked"]').text()).toContain(zh('passkey.login.blockedDomain'))
  })

  it('自其他網址進站（A-7）：不呼叫瀏覽器，換成正式網址說明與前往按鈕；有驗證碼的人仍可就地輸入', async () => {
    optionsMock.mockResolvedValue({ publicKey: {}, origin: 'https://custodexa.example.com' })
    const assign = vi.fn()
    const original = window.location.assign
    window.location.assign = assign
    try {
      const w = mountStep({ methods: ['totp', 'passkey'] })
      await flushPromises()
      const note = w.find('[data-test="pk-wrong-origin"]')
      expect(note.text()).toContain(zh('passkey.login.wrongUrlTitle'))
      expect(note.text()).toContain(ORIGIN())
      expect(pkButton(w).exists()).toBe(false)
      expect(w.find('.mfa-input').exists()).toBe(true)
      const go = w.find('[data-test="pk-go-official"]')
      expect(go.text()).toContain(zh('passkey.login.wrongUrlGo', { host: 'custodexa.example.com' }))
      await go.trigger('click')
      expect(assign).toHaveBeenCalledWith('https://custodexa.example.com/login')
      expect(assertionMock).not.toHaveBeenCalled()

      const only = mountStep({ methods: ['passkey'] })
      await flushPromises()
      expect(only.find('[data-test="pk-wrong-origin"]').exists()).toBe(true)
      expect(only.find('.mfa-input').exists()).toBe(false)
    } finally {
      window.location.assign = original
    }
  })

  it('鎖定（A-9）：passkey 驗證回 423 時交出鎖定訊息，由登入頁退回帳密步驟', async () => {
    assertionMock.mockResolvedValue({ id: 'c' })
    verifyMock.mockRejectedValue({ response: { status: 423, data: { code: 'AUTH_ACCOUNT_LOCKED' } } })
    const w = mountStep({ methods: ['passkey'] })
    await flushPromises()
    await pkButton(w).trigger('click')
    await flushPromises()
    expect(w.emitted('locked')[0][0]).toBe(zh('apiError.AUTH_ACCOUNT_LOCKED'))
  })

  it('驗證碼輸錯：清空重輸、不換頁（沿用現況）', async () => {
    verifyMFAMock.mockRejectedValue(apiError(400, 'RULE_MFA_INVALID_CODE'))
    const w = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    await w.find('.mfa-input input').setValue('000000')
    await w.find('.mfa-verify-btn').trigger('click')
    await flushPromises()
    expect(verifyMFAMock).toHaveBeenCalledWith({ pending_token: 'pending-jwt', code: '000000' })
    expect(w.find('.mfa-input input').element.value).toBe('')
    expect(w.emitted('success')).toBeFalsy()
  })

  // 登入回應在 mfa_methods 非空時也可能帶 passkey_registered_elsewhere
  it('登入回應直接說 passkey 登錄於另一個網址（A-8 右）：只剩驗證碼並說明，不取 passkey 選項', async () => {
    const w = mountStep({ methods: ['totp'], unavailableReason: 'passkey_registered_elsewhere' })
    await flushPromises()
    expect(pkButton(w).exists()).toBe(false)
    expect(w.find('[data-test="pk-other-domain-note"]').text()).toBe(zh('passkey.login.otherDomainOnlyCode'))
    expect(w.find('.mfa-input').exists()).toBe(true)
    expect(optionsMock).not.toHaveBeenCalled()
  })

  it('只有驗證器 App、沒有原因（A-1）：不出現那一行', async () => {
    const w = mountStep({ methods: ['totp'], unavailableReason: '' })
    await flushPromises()
    expect(w.find('[data-test="pk-other-domain-note"]').exists()).toBe(false)
  })
})

// 使用安全金鑰的引導句：跳出的視窗不是預期的那一個時，使用者在畫面上找得到怎麼辦
describe('LoginSecondStep 使用安全金鑰的引導', () => {
  const hint = (w) => w.find('[data-test="pk-security-key-hint"]')

  beforeEach(() => {
    vi.clearAllMocks()
    supported = true
    optionsMock.mockResolvedValue(OPTIONS())
  })

  it('passkey 可用：引導句排在按鈕下方說明之後，等待中仍留著', async () => {
    let resolve
    assertionMock.mockReturnValue(new Promise((r) => { resolve = r }))
    const w = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    expect(hint(w).text()).toBe(zh('passkey.securityKeyHint'))
    expect(hint(w).classes()).toContain('pk-sub')
    expect(w.find('[data-test="pk-sub"]').element.nextElementSibling).toBe(hint(w).element)

    await pkButton(w).trigger('click')
    await flushPromises()
    expect(w.find('[data-test="pk-sub"]').text()).toBe(zh('passkey.login.waitingHint'))
    expect(hint(w).text()).toBe(zh('passkey.securityKeyHint'))
    resolve({ id: 'x' })
    verifyMock.mockResolvedValue({ token: 't', user: { username: 'u' } })
    await flushPromises()
  })

  it('瀏覽器不支援 passkey：兩種都有或只有 passkey 都不出現', async () => {
    supported = false
    const both = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    expect(hint(both).exists()).toBe(false)
    const only = mountStep({ methods: ['passkey'] })
    await flushPromises()
    expect(hint(only).exists()).toBe(false)
  })

  it('此刻用不到 passkey：只有驗證碼、取選項時被拒、自其他網址進站都不出現', async () => {
    const totpOnly = mountStep({ methods: ['totp'] })
    await flushPromises()
    expect(hint(totpOnly).exists()).toBe(false)

    optionsMock.mockRejectedValueOnce(apiError(400, 'RULE_PASSKEY_NONE_USABLE'))
    const revoked = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    expect(hint(revoked).exists()).toBe(false)

    optionsMock.mockResolvedValueOnce({ publicKey: {}, origin: 'https://custodexa.example.com' })
    const wrong = mountStep({ methods: ['totp', 'passkey'] })
    await flushPromises()
    expect(hint(wrong).exists()).toBe(false)
  })
})
