// 個人資料頁 passkey 元件共用的小工具：時間格式、名稱比對、錯誤碼取用。

const pad = (n) => String(n).padStart(2, '0')

/** 清單上的時間：`YYYY/MM/DD HH:mm`（與使用者清單同格式，省略秒與時區） */
export function formatPasskeyTime(value) {
  if (!value) return ''
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return ''
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/** 名稱比對與伺服器相同：去掉前後空白、不分大小寫 */
export const normalizeName = (name) => String(name || '').trim().toLowerCase()

/** 同帳號內是否已有同名（排除 exceptId 那一把，改名時用） */
export function isNameTaken(passkeys, name, exceptId = null) {
  const n = normalizeName(name)
  if (!n) return false
  return (passkeys || []).some((p) => p.id !== exceptId && normalizeName(p.name) === n)
}

export const errorCode = (error) => error?.response?.data?.code || ''
export const errorStatus = (error) => error?.response?.status

/** 確認或驗證不成立：對使用者一律同一句（原因只在稽核） */
export const VERIFY_FAILED_CODES = new Set([
  'RULE_PASSKEY_VERIFY_FAILED',
  'RULE_PASSKEY_CONFIRMATION_MISMATCH',
  'RULE_PASSKEY_CONFIRMATION_REQUIRED',
  'VALIDATION_PASSKEY_RESPONSE',
  'RULE_PASSKEY_REGISTRATION_FAILED',
])

/** 驗證碼不正確或剛用過：顯示在驗證碼欄下方 */
export const CODE_ERROR_CODES = new Set(['RULE_MFA_INVALID_CODE', 'RULE_MFA_REPLAY', 'RULE_MFA_CURRENT_CODE_REQUIRED'])
