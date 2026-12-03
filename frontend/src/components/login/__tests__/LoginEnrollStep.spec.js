import { describe, it, expect, vi, beforeEach, afterEach, onTestFinished } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import LoginEnrollStep from '../LoginEnrollStep.vue'

enableAutoUnmount(afterEach)

const enrollSetupMock = vi.fn()
const enrollConfirmMock = vi.fn()
const pkOptionsMock = vi.fn()
const pkFinishMock = vi.fn()
const createMock = vi.fn()
let supported = true

vi.mock('@/api/auth', () => ({
  mfaEnrollSetup: (...a) => enrollSetupMock(...a),
  mfaEnrollConfirm: (...a) => enrollConfirmMock(...a),
}))
vi.mock('@/api/passkeys', () => ({
  enrollPasskeyOptions: (...a) => pkOptionsMock(...a),
  enrollPasskeyFinish: (...a) => pkFinishMock(...a),
}))
vi.mock('@/utils/webauthn', async (importOriginal) => {
  const real = await importOriginal()
  return { ...real, isWebAuthnSupported: () => supported, createPasskey: (...a) => createMock(...a) }
})
vi.mock('qrcode', () => ({ default: { toCanvas: vi.fn().mockResolvedValue(undefined) } }))

const { WebAuthnError, WEBAUTHN_RESULT } = await vi.importActual('@/utils/webauthn')
const zh = (k, p) => i18n.global.t(k, p)

const mountStep = (props = {}) =>
  mount(LoginEnrollStep, {
    props: { token: 'enroll-jwt', methods: ['totp', 'passkey'], ...props },
    global: { plugins: [ElementPlus] },
    attachTo: document.body,
  })

describe('LoginEnrollStep 強制註冊與補綁驗證器 App', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    supported = true
    enrollSetupMock.mockResolvedValue({ secret: 'JBSWY3DPEHPK3PXP', otpauth_url: 'otpauth://totp/x' })
  })

  it('選擇方式（C-1）：兩個整塊可按的選項，驗證器 App 在上；此時不取密鑰', async () => {
    const w = mountStep()
    await flushPromises()
    expect(w.text()).toContain(zh('passkey.enroll.chooseTitle'))
    const opts = w.findAll('.enroll-opt')
    expect(opts).toHaveLength(2)
    expect(opts[0].text()).toContain(zh('passkey.enroll.optTotpTitle'))
    expect(opts[1].text()).toContain(zh('passkey.enroll.optPkTitle'))
    expect(opts[1].text()).not.toMatch(/GoTrust|YubiKey/)
    expect(enrollSetupMock).not.toHaveBeenCalled()
  })

  it('選了驗證器 App（C-2）：新的提示句、QR code 與金鑰，底部多「改選其他方式」', async () => {
    const w = mountStep()
    await flushPromises()
    await w.find('[data-test="enroll-opt-totp"]').trigger('click')
    await flushPromises()
    expect(enrollSetupMock).toHaveBeenCalledWith('enroll-jwt')
    expect(w.find('[data-test="enroll-totp-alert"]').text()).toContain(zh('passkey.enroll.totpTitle'))
    expect(w.text()).toContain('JBSWY3DPEHPK3PXP')
    expect(w.find('.mfa-qr').exists()).toBe(true)
    const back = w.find('[data-test="enroll-choose-other"]')
    expect(back.text()).toBe(zh('passkey.enroll.chooseOther'))
    await back.trigger('click')
    expect(w.findAll('.enroll-opt')).toHaveLength(2)
  })

  it('只有驗證器 App 可選（enrollment_methods 只有 totp，或舊後端）：直接進入設定、沿用現況提示、沒有「改選其他方式」', async () => {
    for (const methods of [['totp'], null]) {
      const w = mountStep({ methods })
      await flushPromises()
      expect(w.find('.enroll-opt').exists()).toBe(false)
      expect(w.find('[data-test="enroll-totp-alert"]').text()).toContain(zh('login.enrollAlertTitle'))
      expect(w.find('[data-test="enroll-choose-other"]').exists()).toBe(false)
      w.unmount()
    }
  })

  it('瀏覽器不支援 passkey 時不出現選擇畫面，直接進入驗證器 App 設定', async () => {
    supported = false
    const w = mountStep()
    await flushPromises()
    expect(w.find('.enroll-opt').exists()).toBe(false)
    expect(enrollSetupMock).toHaveBeenCalled()
  })

  it('選了 passkey（C-3）：名稱欄空白時「開始登錄」停用；填了名稱才可按', async () => {
    const w = mountStep()
    await flushPromises()
    await w.find('[data-test="enroll-opt-passkey"]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain(zh('passkey.enroll.pkTitle'))
    expect(w.find('input[data-test="enroll-pk-name"]').attributes('placeholder')).toBe(zh('passkey.enroll.namePlaceholder'))
    expect(w.find('[data-test="enroll-pk-start"]').attributes('disabled')).toBeDefined()
    await w.find('input[data-test="enroll-pk-name"]').setValue('辦公室的安全金鑰')
    expect(w.find('[data-test="enroll-pk-start"]').attributes('disabled')).toBeUndefined()
  })

  it('等待操作金鑰（C-4）：名稱欄鎖住、按鈕轉圈換字、說明不提 PIN、不出現「改選其他方式」', async () => {
    let resolve
    pkOptionsMock.mockResolvedValue({ publicKey: {}, origin: window.location.origin })
    createMock.mockReturnValue(new Promise((r) => { resolve = r }))
    const w = mountStep()
    await flushPromises()
    await w.find('[data-test="enroll-opt-passkey"]').trigger('click')
    await w.find('input[data-test="enroll-pk-name"]').setValue('辦公室的安全金鑰')
    await w.find('[data-test="enroll-pk-start"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-test="enroll-pk-start"]').text()).toContain(zh('passkey.login.waitingButton'))
    expect(w.text()).toContain(zh('passkey.enroll.waitingHint'))
    expect(w.text()).not.toContain('PIN')
    expect(w.find('[data-test="enroll-choose-other"]').exists()).toBe(false)
    expect(w.find('input[data-test="enroll-pk-name"]').attributes('disabled')).toBeDefined()
    resolve({ id: 'c' })
    pkFinishMock.mockResolvedValue({ token: 't', user: { username: 'u' } })
    await flushPromises()
  })

  it('完成（C-5）：以名稱與憑證完成登錄，交出登入回應與名稱', async () => {
    pkOptionsMock.mockResolvedValue({ publicKey: {}, origin: window.location.origin })
    createMock.mockResolvedValue({ id: 'cred' })
    pkFinishMock.mockResolvedValue({ token: 'final', user: { username: 'chen.wei' } })
    const w = mountStep()
    await flushPromises()
    await w.find('[data-test="enroll-opt-passkey"]').trigger('click')
    await w.find('input[data-test="enroll-pk-name"]').setValue('  辦公室的安全金鑰 ')
    await w.find('[data-test="enroll-pk-start"]').trigger('click')
    await flushPromises()
    expect(pkOptionsMock).toHaveBeenCalledWith('enroll-jwt')
    expect(pkFinishMock).toHaveBeenCalledWith('enroll-jwt', '辦公室的安全金鑰', { id: 'cred' })
    expect(w.emitted('success')[0]).toEqual([{ token: 'final', user: { username: 'chen.wei' } }, { passkeyName: '辦公室的安全金鑰' }])
  })

  it('取消或等候太久（C-3 右）：留在這一頁、名稱保留、提示再按一次「開始登錄」', async () => {
    pkOptionsMock.mockResolvedValue({ publicKey: {}, origin: window.location.origin })
    createMock.mockRejectedValue(new WebAuthnError(WEBAUTHN_RESULT.CANCELLED))
    const w = mountStep()
    await flushPromises()
    await w.find('[data-test="enroll-opt-passkey"]').trigger('click')
    await w.find('input[data-test="enroll-pk-name"]').setValue('辦公室的安全金鑰')
    await w.find('[data-test="enroll-pk-start"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-test="enroll-pk-cancelled"]').text()).toContain(zh('passkey.enroll.cancelDesc'))
    expect(w.find('input[data-test="enroll-pk-name"]').element.value).toBe('辦公室的安全金鑰')
    expect(pkFinishMock).not.toHaveBeenCalled()
  })

  // 自其他網址進站：伺服器回的唯一允許來源與目前網址不同時，不呼叫瀏覽器，給正式網址（沿用登入第二步 A-7 的文字）
  it('來源不符：不呼叫瀏覽器、顯示正式網址的指引；仍可改選驗證器 App', async () => {
    pkOptionsMock.mockResolvedValue({ publicKey: {}, origin: 'https://custodexa.example.com' })
    createMock.mockResolvedValue({ id: 'cred' })
    const w = mountStep()
    await flushPromises()
    await w.find('[data-test="enroll-opt-passkey"]').trigger('click')
    await w.find('input[data-test="enroll-pk-name"]').setValue('辦公室的安全金鑰')
    await w.find('[data-test="enroll-pk-start"]').trigger('click')
    await flushPromises()
    expect(pkOptionsMock).toHaveBeenCalledWith('enroll-jwt')
    expect(createMock).not.toHaveBeenCalled()
    expect(pkFinishMock).not.toHaveBeenCalled()
    const note = w.find('[data-test="pk-wrong-origin"]')
    expect(note.exists()).toBe(true)
    expect(note.text()).toContain(zh('passkey.login.wrongUrlTitle'))
    expect(note.text()).toContain(window.location.origin)
    expect(w.find('[data-test="pk-go-official"]').text()).toContain(zh('passkey.login.wrongUrlGo', { host: 'custodexa.example.com' }))
    expect(w.find('[data-test="enroll-pk-start"]').exists()).toBe(false)
    expect(w.find('[data-test="enroll-pk-error"]').exists()).toBe(false)

    const assign = vi.fn()
    const original = window.location.assign
    window.location.assign = assign
    try {
      await w.find('[data-test="pk-go-official"]').trigger('click')
      expect(assign).toHaveBeenCalledWith('https://custodexa.example.com/login')
    } finally {
      window.location.assign = original
    }

    await w.find('[data-test="enroll-choose-other"]').trigger('click')
    await w.find('[data-test="enroll-opt-totp"]').trigger('click')
    await flushPromises()
    expect(enrollSetupMock).toHaveBeenCalledWith('enroll-jwt')
    expect(w.text()).toContain('JBSWY3DPEHPK3PXP')
    expect(createMock).not.toHaveBeenCalled()
  })

  it('來源只差在明寫協定的預設埠：視為同一個來源，照常呼叫瀏覽器', async () => {
    // 目前網址換成不帶埠的 https 位址，伺服器回明寫 443 的同一個位址
    const originalHref = window.location.href
    window.happyDOM.setURL('https://custodexa.example.com/login')
    onTestFinished(() => window.happyDOM.setURL(originalHref))
    expect(window.location.origin).toBe('https://custodexa.example.com')
    pkOptionsMock.mockResolvedValue({ publicKey: {}, origin: 'https://custodexa.example.com:443' })
    createMock.mockResolvedValue({ id: 'cred' })
    pkFinishMock.mockResolvedValue({ token: 'final', user: { username: 'chen.wei' } })
    const w = mountStep()
    await flushPromises()
    await w.find('[data-test="enroll-opt-passkey"]').trigger('click')
    await w.find('input[data-test="enroll-pk-name"]').setValue('辦公室的安全金鑰')
    await w.find('[data-test="enroll-pk-start"]').trigger('click')
    await flushPromises()
    expect(createMock).toHaveBeenCalled()
    expect(w.find('[data-test="pk-wrong-origin"]').exists()).toBe(false)
    expect(w.emitted('success')).toHaveLength(1)
  })

  it('補綁驗證器 App（C-7）：補綁憑證直接進入設定，說明為什麼，沒有選擇與「改選其他方式」', async () => {
    enrollConfirmMock.mockResolvedValue({ token: 'final', user: { username: 'admin' } })
    const w = mountStep({ token: 'bind-jwt', methods: ['totp'], mode: 'bind' })
    await flushPromises()
    expect(enrollSetupMock).toHaveBeenCalledWith('bind-jwt')
    expect(w.find('[data-test="enroll-totp-alert"]').text()).toContain(zh('passkey.enroll.bindTitle'))
    expect(w.find('[data-test="enroll-choose-other"]').exists()).toBe(false)
    await w.find('.mfa-input input').setValue('123456')
    await w.find('.mfa-verify-btn').trigger('click')
    await flushPromises()
    expect(enrollConfirmMock).toHaveBeenCalledWith('123456', 'bind-jwt')
    expect(w.emitted('success')[0][0]).toEqual({ token: 'final', user: { username: 'admin' } })
  })

  // 受約束的管理者（只能設定驗證器 App）由 enrollment_totp_required 標示
  it('管理者只能設定驗證器 App（C-6）：enrollment_totp_required 為真時顯示為什麼，直接進入設定', async () => {
    const w = mountStep({ methods: ['totp'], totpRequired: true })
    await flushPromises()
    expect(w.find('.enroll-opt').exists()).toBe(false)
    const alert = w.find('[data-test="enroll-totp-alert"]').text()
    expect(alert).toContain(zh('passkey.enroll.adminTitle'))
    expect(alert).toContain(zh('passkey.enroll.adminDesc'))
    expect(alert).not.toContain(zh('login.enrollAlertTitle'))
    expect(enrollSetupMock).toHaveBeenCalled()
  })
})

// 使用安全金鑰的引導句：跳出的視窗不是預期的那一個時，使用者在畫面上找得到怎麼辦
describe('LoginEnrollStep 使用安全金鑰的引導', () => {
  const hint = (w) => w.find('[data-test="pk-security-key-hint"]')

  beforeEach(() => {
    vi.clearAllMocks()
    supported = true
    enrollSetupMock.mockResolvedValue({ secret: 'JBSWY3DPEHPK3PXP', otpauth_url: 'otpauth://totp/x' })
  })

  it('選了 passkey：按下前就看得到，等待中排在既有說明之後', async () => {
    let resolve
    pkOptionsMock.mockResolvedValue({ publicKey: {}, origin: window.location.origin })
    createMock.mockReturnValue(new Promise((r) => { resolve = r }))
    const w = mountStep()
    await flushPromises()
    expect(hint(w).exists()).toBe(false)
    await w.find('[data-test="enroll-opt-passkey"]').trigger('click')
    expect(hint(w).text()).toBe(zh('passkey.securityKeyHint'))
    expect(hint(w).classes()).toContain('pk-sub')

    await w.find('input[data-test="enroll-pk-name"]').setValue('辦公室的安全金鑰')
    await w.find('[data-test="enroll-pk-start"]').trigger('click')
    await flushPromises()
    const prev = hint(w).element.previousElementSibling
    expect(prev.textContent.trim()).toBe(zh('passkey.enroll.waitingHint'))
    resolve({ id: 'c' })
    pkFinishMock.mockResolvedValue({ token: 't', user: { username: 'u' } })
    await flushPromises()
  })

  it('瀏覽器不支援 passkey：直接進入驗證器 App 設定，不出現', async () => {
    supported = false
    const w = mountStep()
    await flushPromises()
    expect(hint(w).exists()).toBe(false)
  })

  it('選了驗證器 App 或補綁驗證器 App：不出現', async () => {
    const w = mountStep()
    await flushPromises()
    await w.find('[data-test="enroll-opt-totp"]').trigger('click')
    await flushPromises()
    expect(hint(w).exists()).toBe(false)
    const bind = mountStep({ mode: 'bind' })
    await flushPromises()
    expect(hint(bind).exists()).toBe(false)
  })

  it('自其他網址進站：換成正式網址的指引，不出現', async () => {
    pkOptionsMock.mockResolvedValue({ publicKey: {}, origin: 'https://custodexa.example.com' })
    const w = mountStep()
    await flushPromises()
    await w.find('[data-test="enroll-opt-passkey"]').trigger('click')
    await w.find('input[data-test="enroll-pk-name"]').setValue('辦公室的安全金鑰')
    await w.find('[data-test="enroll-pk-start"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-test="pk-wrong-origin"]').exists()).toBe(true)
    expect(hint(w).exists()).toBe(false)
  })
})
