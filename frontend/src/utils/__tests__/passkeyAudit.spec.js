// 操作日誌上兩步驟驗證相關列的摘要與詳情。
// 守的是「分不出驗證碼還是 passkey、看不出哪一把、失敗類別說錯或亂標計入鎖定」。
import { describe, it, expect, afterEach } from 'vitest'
import { setLanguage } from '@/i18n'
import { passkeyAuditInfo, passkeyAuditSummary, passkeyFailureReason } from '../passkeyAudit'

const row = (over) => ({ status: 'success', resource: 'auth', path: '', ...over })
const details = (o) => JSON.stringify(o)

afterEach(() => setLanguage('zh-TW'))

describe('passkeyAuditSummary', () => {
  it.each([
    ['登錄', row({ action: 'create', path: '/api/v1/auth/passkeys/register/finish', details: details({ mfa_factor: 'passkey', passkey_name: 'iPhone' }) }), '登錄 passkey「iPhone」'],
    ['強制註冊時以 passkey 完成（第一次登錄）', row({ action: 'login', path: '/api/v1/auth/mfa/enroll/passkey/finish', details: details({ mfa_factor: 'passkey', passkey_name: '金鑰' }) }), '登錄 passkey「金鑰」（第一次登錄）'],
    ['改名', row({ action: 'update', details: details({ mfa_factor: 'passkey', passkey_name: '新名字' }) }), 'passkey 改名為「新名字」'],
    ['刪除', row({ action: 'delete', details: details({ mfa_factor: 'passkey', passkey_name: '舊金鑰' }) }), '刪除 passkey「舊金鑰」'],
    ['刪除被拒（有名稱）', row({ action: 'delete', status: 'denied', details: details({ mfa_factor: 'passkey', passkey_name: 'YubiKey' }) }), '刪除 passkey「YubiKey」被拒：沒有完成身分確認'],
    ['刪除被拒（沒有名稱）', row({ action: 'delete', status: 'denied', details: details({ mfa_factor: 'passkey' }) }), '刪除 passkey 被拒：沒有完成身分確認'],
    ['以 passkey 登入', row({ action: 'login', details: details({ mfa_factor: 'passkey', passkey_name: '辦公室' }) }), '第二步：passkey「辦公室」'],
    ['以驗證碼登入', row({ action: 'login', details: details({ mfa_factor: 'totp' }) }), '第二步：驗證器 App 的驗證碼'],
    ['passkey 驗證失敗（簽章）', row({ action: 'login', status: 'failure', details: details({ mfa_factor: 'passkey', reason: 'signature_invalid' }) }), '第二步 passkey 驗證失敗：簽章不符'],
    ['passkey 驗證失敗（沒有原因）', row({ action: 'login', status: 'failure', details: details({ mfa_factor: 'passkey' }) }), '第二步 passkey 驗證失敗'],
    ['管理端停用：兩種都移除', row({ action: 'update', path: '/api/v1/users/16/mfa/disable', resource_id: 16, details: details({ passkeys_removed: 4, totp_cleared: true }) }), '停用 使用者 16 的兩步驟驗證：移除驗證器 App 與 4 把 passkey'],
    ['管理端停用：只有驗證器 App', row({ action: 'update', path: '/api/v1/users/16/mfa/disable', resource_id: 16, details: details({ passkeys_removed: 0, totp_cleared: true }) }), '停用 使用者 16 的兩步驟驗證：移除驗證器 App'],
    ['管理端停用：只有 passkey', row({ action: 'update', path: '/api/v1/users/16/mfa/disable', resource_id: 16, details: details({ passkeys_removed: 2, totp_cleared: false }) }), '停用 使用者 16 的兩步驟驗證：移除 2 把 passkey'],
  ])('%s', (_, log, expected) => {
    expect(passkeyAuditSummary(log)).toBe(expected)
  })

  it('不相關的列、details 不是 JSON、登錄失敗：沒有摘要', () => {
    expect(passkeyAuditSummary(row({ action: 'update', resource: 'asset', details: details({ changes: [] }) }))).toBe('')
    expect(passkeyAuditSummary(row({ action: 'login', details: 'not json' }))).toBe('')
    expect(passkeyAuditSummary(row({ action: 'login', details: '' }))).toBe('')
    expect(passkeyAuditSummary(row({ action: 'create', status: 'failure', details: details({ mfa_factor: 'passkey' }) }))).toBe('')
    // 管理端停用失敗列沒有移除任何東西
    expect(passkeyAuditSummary(row({ action: 'update', status: 'failure', path: '/api/v1/users/16/mfa/disable', details: details({ passkeys_removed: 0 }) }))).toBe('')
  })

  it('英文介面', () => {
    setLanguage('en-US')
    expect(passkeyAuditSummary(row({ action: 'login', details: details({ mfa_factor: 'passkey', passkey_name: 'Office key' }) }))).toBe('Second step: passkey "Office key"')
  })
})

describe('passkeyFailureReason：類別與是否計入鎖定（與 design 決策 3 的計數規則一致）', () => {
  it.each([
    ['signature_invalid', '簽章不符', true],
    ['credential_not_found', '這把 passkey 不屬於這個帳號', true],
    ['credential_not_owned', '這把 passkey 不屬於這個帳號', true],
    ['counter_regressed', '金鑰的使用次數倒退（可能被複製）', true],
    ['challenge_mismatch', '這次驗證已逾時或已使用過', false],
  ])('%s → %s（計入鎖定 %s）', (reason, text, countsLock) => {
    expect(passkeyFailureReason(reason)).toEqual({ text, countsLock })
  })

  it('認不得的原因原樣顯示、不標計入鎖定；沒有原因回 null', () => {
    expect(passkeyFailureReason('something_new')).toEqual({ text: 'something_new', countsLock: false })
    expect(passkeyFailureReason('')).toBeNull()
  })
})

describe('passkeyAuditInfo 第一步', () => {
  const login = (extra) => passkeyAuditInfo(row({ action: 'login', details: details({ mfa_factor: 'totp', ...extra }) }))
  it('本地密碼、目錄帳號、經身分提供者（帶名稱與不帶名稱）', () => {
    expect(login({}).firstStep).toBe('本地密碼')
    expect(login({ auth_method: 'local_password' }).firstStep).toBe('本地密碼')
    expect(login({ auth_method: 'ldap' }).firstStep).toBe('目錄帳號密碼')
    expect(login({ auth_method: 'oidc', provider_name: 'Entra ID' }).firstStep).toBe('Entra ID')
    expect(login({ auth_method: 'oidc' }).firstStep).toBe('身分提供者')
  })
})

// 稽核明細補上的鍵（confirmed_with、old_name、passkey_name、target_username、沒有可用方式的 reason）
// 有這些鍵時用完整句型；沒有時（舊紀錄）維持上面的簡化句
describe('完整句型（明細帶新增的鍵）', () => {
  const REG = '/api/v1/auth/passkeys/register/finish'
  it.each([
    ['登錄：以驗證碼確認', row({ action: 'create', path: REG, details: details({ mfa_factor: 'passkey', passkey_name: '出差用的第二把 GoTrust 金鑰', confirmed_with: 'totp' }) }), '登錄 passkey「出差用的第二把 GoTrust 金鑰」（以驗證碼確認）'],
    ['登錄：以 passkey 確認', row({ action: 'create', path: REG, details: details({ mfa_factor: 'passkey', passkey_name: 'iPhone', confirmed_with: 'passkey' }) }), '登錄 passkey「iPhone」（以 passkey 確認）'],
    ['登錄：免確認（第一次登錄）', row({ action: 'create', path: REG, details: details({ mfa_factor: 'passkey', passkey_name: 'iPhone', confirmed_with: 'none' }) }), '登錄 passkey「iPhone」（第一次登錄）'],
    ['登錄：認不得的確認方式退回簡化句', row({ action: 'create', path: REG, details: details({ mfa_factor: 'passkey', passkey_name: 'iPhone', confirmed_with: 'other' }) }), '登錄 passkey「iPhone」'],
    ['改名：有舊名稱', row({ action: 'update', details: details({ mfa_factor: 'passkey', passkey_name: '我的 iPhone 15', old_name: 'iPhone' }) }), 'passkey 改名：「iPhone」改為「我的 iPhone 15」'],
    ['刪除成功帶 confirmed_with：句子與畫稿相同，不加確認方式', row({ action: 'delete', details: details({ mfa_factor: 'passkey', passkey_name: '舊金鑰', confirmed_with: 'totp' }) }), '刪除 passkey「舊金鑰」'],
    ['刪除被拒帶名稱', row({ action: 'delete', status: 'denied', details: details({ mfa_factor: 'passkey', passkey_name: 'YubiKey 5C NFC' }) }), '刪除 passkey「YubiKey 5C NFC」被拒：沒有完成身分確認'],
    ['管理端停用：帶帳號名', row({ action: 'update', path: '/api/v1/users/16/mfa/disable', resource_id: 16, details: details({ passkeys_removed: 4, totp_cleared: false, target_username: 'chen.wei' }) }), '停用 chen.wei 的兩步驟驗證：移除 4 把 passkey'],
    ['沒有可用的驗證方式（帶 mfa_factor）', row({ action: 'login', status: 'failure', details: details({ mfa_factor: 'passkey', reason: 'passkey_registered_elsewhere' }) }), '第二步 passkey 驗證失敗：沒有可用的驗證方式'],
    ['沒有可用的驗證方式（不帶 mfa_factor）', row({ action: 'login', status: 'failure', details: details({ reason: 'base_url_not_https' }) }), '第二步 passkey 驗證失敗：沒有可用的驗證方式'],
  ])('%s', (_, log, expected) => {
    expect(passkeyAuditSummary(log)).toBe(expected)
  })

  it.each(['base_url_not_configured', 'base_url_invalid', 'base_url_not_https', 'base_url_ip_address', 'passkey_registered_elsewhere'])(
    '%s → 沒有可用的驗證方式，不計入鎖定',
    (reason) => {
      expect(passkeyFailureReason(reason)).toEqual({ text: '沒有可用的驗證方式', countsLock: false })
    }
  )

  it('沒有可用方式的列在詳情有原因類別；成功登入列帶同名 reason 不當成失敗', () => {
    const info = passkeyAuditInfo(row({ action: 'login', status: 'failure', details: details({ reason: 'base_url_invalid' }) }))
    expect(info.reason).toEqual({ text: '沒有可用的驗證方式', countsLock: false })
    expect(info.factor).toBe('')
    // 不是兩步驟驗證的列（沒有 mfa_factor、不是 login 失敗）仍然沒有摘要
    expect(passkeyAuditSummary(row({ action: 'update', status: 'failure', details: details({ reason: 'base_url_invalid' }) }))).toBe('')
  })

  it('英文與日文', () => {
    setLanguage('en-US')
    expect(passkeyAuditSummary(row({ action: 'update', details: details({ mfa_factor: 'passkey', passkey_name: 'New', old_name: 'Old' }) }))).toBe('Renamed passkey "Old" to "New"')
    expect(passkeyAuditSummary(row({ action: 'create', details: details({ mfa_factor: 'passkey', passkey_name: 'Key', confirmed_with: 'totp' }) }))).toBe('Registered passkey "Key" (confirmed with code)')
    setLanguage('ja-JP')
    expect(passkeyAuditSummary(row({ action: 'create', details: details({ mfa_factor: 'passkey', passkey_name: 'Key', confirmed_with: 'passkey' }) }))).toBe('パスキー「Key」を登録（パスキーで確認）')
  })
})

// 登入第一步成功、但帳號沒有可用的第二步方式（沒有發出會話）的列：明細帶 reason、沒有 mfa_factor
describe('第一步通過但沒有可用的第二步方式', () => {
  const REASONS = ['base_url_not_configured', 'base_url_invalid', 'base_url_not_https', 'base_url_ip_address', 'passkey_registered_elsewhere']
  const firstStep = (extra) => row({ action: 'login', path: '/api/v1/auth/login', details: details(extra) })

  it.each(REASONS)('%s：摘要寫第一步通過但沒有第二步方式；原因類別是沒有可用的驗證方式、不計入鎖定', (reason) => {
    const log = firstStep({ reason })
    expect(passkeyAuditSummary(log)).toBe('第一步通過，但沒有可用的第二步方式')
    const info = passkeyAuditInfo(log)
    expect(info.factor).toBe('')
    expect(info.reason).toEqual({ text: '沒有可用的驗證方式', countsLock: false })
  })

  it('三種第一步（本地、目錄、外部登入）都認得', () => {
    for (const extra of [{ auth_method: 'local_password' }, { auth_method: 'ldap' }, { auth_method: 'oidc', provider_name: 'Entra ID' }]) {
      expect(passkeyAuditSummary(firstStep({ ...extra, reason: 'base_url_not_https' }))).toBe('第一步通過，但沒有可用的第二步方式')
    }
  })

  it('沒有 reason 的第一步成功列、reason 不是這五個值、或不是登入列：維持沒有摘要', () => {
    expect(passkeyAuditSummary(firstStep({}))).toBe('')
    expect(passkeyAuditSummary(firstStep({ auth_method: 'ldap' }))).toBe('')
    expect(passkeyAuditInfo(firstStep({ auth_method: 'ldap' }))).toBeNull()
    expect(passkeyAuditSummary(firstStep({ reason: 'something_else' }))).toBe('')
    expect(passkeyAuditSummary(row({ action: 'update', details: details({ reason: 'base_url_invalid' }) }))).toBe('')
  })

  it('帶 mfa_factor 的成功登入列照舊是第二步的句子', () => {
    expect(passkeyAuditSummary(firstStep({ mfa_factor: 'totp', reason: 'base_url_invalid' }))).toBe('第二步：驗證器 App 的驗證碼')
  })

  it('英文與日文', () => {
    setLanguage('en-US')
    expect(passkeyAuditSummary(firstStep({ reason: 'base_url_invalid' }))).toBe('First step passed, but no second-step method is available')
    setLanguage('ja-JP')
    expect(passkeyAuditSummary(firstStep({ reason: 'base_url_invalid' }))).toBe('第一段階は成功しましたが、二段階目に使える方法がありません')
  })
})
