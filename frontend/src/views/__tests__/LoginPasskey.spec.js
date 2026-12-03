import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus, { ElMessage } from 'element-plus'
import Login from '../Login.vue'
import { getAccessToken, resetSessionForTests } from '@/utils/session'

// 登入頁串接 passkey 的路徑：第二步的方式由登入回應決定、以 passkey 通過後補綁驗證器 App、
// 以 passkey 完成強制註冊後的歡迎訊息。各步驟內部狀態見 components/login/__tests__。
enableAutoUnmount(afterEach)

const pushMock = vi.fn()
const loginMock = vi.fn()
const enrollSetupMock = vi.fn()
const enrollConfirmMock = vi.fn()
const pkOptionsMock = vi.fn()
const pkVerifyMock = vi.fn()
const enrollPkOptionsMock = vi.fn()
const enrollPkFinishMock = vi.fn()
const assertionMock = vi.fn()
const createMock = vi.fn()

vi.mock('vue-router', () => ({ useRouter: () => ({ push: pushMock }) }))
vi.mock('@/api/auth', () => ({
  login: (...a) => loginMock(...a),
  verifyMFA: vi.fn(),
  changePassword: vi.fn(),
  mfaEnrollSetup: (...a) => enrollSetupMock(...a),
  mfaEnrollConfirm: (...a) => enrollConfirmMock(...a),
}))
vi.mock('@/api/passkeys', () => ({
  mfaPasskeyOptions: (...a) => pkOptionsMock(...a),
  mfaPasskeyVerify: (...a) => pkVerifyMock(...a),
  enrollPasskeyOptions: (...a) => enrollPkOptionsMock(...a),
  enrollPasskeyFinish: (...a) => enrollPkFinishMock(...a),
}))
vi.mock('@/api/oidc', () => ({
  getAuthMethods: vi.fn().mockResolvedValue({ local: true, oidc: [] }),
  buildOIDCBeginURL: () => '/x',
  exchangeSSOTicket: vi.fn(),
}))
vi.mock('@/api/loginBanner', () => ({ getLoginBanner: vi.fn().mockResolvedValue({ enabled: false }) }))
vi.mock('qrcode', () => ({ default: { toCanvas: vi.fn().mockResolvedValue(undefined) } }))
vi.mock('@/utils/webauthn', async (importOriginal) => {
  const real = await importOriginal()
  return {
    ...real,
    isWebAuthnSupported: () => true,
    getPasskeyAssertion: (...a) => assertionMock(...a),
    createPasskey: (...a) => createMock(...a),
  }
})

const signIn = async (response) => {
  loginMock.mockResolvedValue(response)
  const wrapper = mount(Login, { global: { plugins: [ElementPlus] } })
  const inputs = wrapper.findAll('input')
  await inputs[0].setValue('chen.wei')
  await inputs[1].setValue('pass-123456')
  await wrapper.find('.login-btn').trigger('click')
  await flushPromises()
  return wrapper
}

describe('Login 與 passkey 的串接', () => {
  beforeEach(() => {
    localStorage.clear()
    resetSessionForTests()
    vi.clearAllMocks()
    pkOptionsMock.mockResolvedValue({ publicKey: {}, origin: window.location.origin })
    enrollPkOptionsMock.mockResolvedValue({ publicKey: {}, origin: window.location.origin })
    enrollSetupMock.mockResolvedValue({ secret: 'S3CRET', otpauth_url: 'otpauth://totp/x' })
  })

  it('第二步的方式來自 mfa_methods：只有 passkey 時出現主按鈕、沒有驗證碼欄', async () => {
    const w = await signIn({ mfa_required: true, pending_token: 'p1', mfa_methods: ['passkey'] })
    expect(w.find('[data-test="pk-use"]').exists()).toBe(true)
    expect(w.find('.mfa-input').exists()).toBe(false)
    expect(pkOptionsMock).toHaveBeenCalledWith('p1')
  })

  it('沒有可用方式：mfa_methods 為空陣列時顯示原因，不發正式登入', async () => {
    const w = await signIn({ mfa_required: true, pending_token: 'p1', mfa_methods: [], mfa_unavailable_reason: 'passkey_registered_elsewhere' })
    expect(w.find('[data-test="pk-blocked"]').exists()).toBe(true)
    expect(getAccessToken()).toBe('')
  })

  it('以 passkey 通過、帳號須保留驗證器 App（C-7）：持補綁憑證進入驗證器 App 設定，完成後才登入', async () => {
    assertionMock.mockResolvedValue({ id: 'c' })
    pkVerifyMock.mockResolvedValue({ mfa_totp_bind_required: true, totp_bind_token: 'bind-jwt' })
    enrollConfirmMock.mockResolvedValue({ token: 'final', user: { username: 'admin', display_name: 'Admin' } })
    const w = await signIn({ mfa_required: true, pending_token: 'p1', mfa_methods: ['passkey'] })
    await w.find('[data-test="pk-use"]').trigger('click')
    await flushPromises()
    expect(getAccessToken()).toBe('')
    expect(enrollSetupMock).toHaveBeenCalledWith('bind-jwt')
    expect(w.text()).toContain('passkey 驗證成功，還差一步：加上驗證器 App')
    await w.find('.mfa-input input').setValue('123456')
    await w.find('.mfa-verify-btn').trigger('click')
    await flushPromises()
    expect(enrollConfirmMock).toHaveBeenCalledWith('123456', 'bind-jwt')
    expect(getAccessToken()).toBe('final')
    expect(pushMock).toHaveBeenCalledWith('/dashboard')
  })

  it('passkey 驗證被鎖定：退回帳密步驟並在卡片內顯示鎖定訊息', async () => {
    assertionMock.mockResolvedValue({ id: 'c' })
    pkVerifyMock.mockRejectedValue({ response: { status: 423, data: { code: 'AUTH_ACCOUNT_LOCKED' } } })
    const w = await signIn({ mfa_required: true, pending_token: 'p1', mfa_methods: ['passkey'] })
    await w.find('[data-test="pk-use"]').trigger('click')
    await flushPromises()
    expect(w.find('.locked-alert').exists()).toBe(true)
    expect(w.find('[data-test="second-step"]').exists()).toBe(false)
  })

  it('強制註冊以 passkey 完成（C-5）：直接進入，歡迎訊息前註明登錄了哪一把', async () => {
    const success = vi.spyOn(ElMessage, 'success')
    createMock.mockResolvedValue({ id: 'cred' })
    enrollPkFinishMock.mockResolvedValue({ token: 'final', user: { username: 'chen.wei', display_name: '陳偉' } })
    const w = await signIn({ mfa_enrollment_required: true, enrollment_token: 'enroll-jwt', enrollment_methods: ['totp', 'passkey'] })
    expect(enrollSetupMock).not.toHaveBeenCalled()
    await w.find('[data-test="enroll-opt-passkey"]').trigger('click')
    await w.find('input[data-test="enroll-pk-name"]').setValue('辦公室的安全金鑰')
    await w.find('[data-test="enroll-pk-start"]').trigger('click')
    await flushPromises()
    expect(getAccessToken()).toBe('final')
    expect(success).toHaveBeenCalledWith('已登錄 passkey「辦公室的安全金鑰」。歡迎回來，陳偉！')
    expect(pushMock).toHaveBeenCalledWith('/dashboard')
  })

  // 登入回應的兩個新訊號由登入頁傳到兩個步驟元件
  it('mfa_methods 只有驗證碼並帶 passkey_registered_elsewhere：第二步只剩驗證碼並說明（A-8 右）', async () => {
    const w = await signIn({ mfa_required: true, pending_token: 'p1', mfa_methods: ['totp'], mfa_unavailable_reason: 'passkey_registered_elsewhere' })
    expect(w.find('[data-test="pk-other-domain-note"]').exists()).toBe(true)
    expect(w.find('.mfa-input').exists()).toBe(true)
    expect(pkOptionsMock).not.toHaveBeenCalled()
  })

  it('enrollment_totp_required：強制註冊顯示管理者只能設定驗證器 App 的說明（C-6）；沒有這個鍵維持現況提示', async () => {
    const w = await signIn({ mfa_enrollment_required: true, enrollment_token: 'enroll-jwt', enrollment_methods: ['totp'], enrollment_totp_required: true })
    expect(w.find('[data-test="enroll-totp-alert"]').text()).toContain('你的帳號需要設定驗證器 App 才能登入')
    w.unmount()
    const w2 = await signIn({ mfa_enrollment_required: true, enrollment_token: 'enroll-jwt', enrollment_methods: ['totp'] })
    expect(w2.find('[data-test="enroll-totp-alert"]').text()).not.toContain('你的帳號需要設定驗證器 App 才能登入')
  })
})
