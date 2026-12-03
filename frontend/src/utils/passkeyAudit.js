/**
 * 操作日誌上與兩步驟驗證相關的列：列表「摘要」欄的一句話，以及詳情的
 * 第二步方式、passkey 名稱、第一步與失敗原因類別。
 *
 * 依據只有審計列本身：`details` 的鍵（mfa_factor、passkey_name、reason；登錄列的
 * confirmed_with、改名列的 old_name；管理端停用另有 passkeys_removed、totp_cleared、
 * target_username）、action、status、path 與 resource_id。較早的紀錄沒有後加的鍵，這時不推測，
 * 句子只寫拿得到的部分（例如改名只寫新名稱、停用寫使用者編號）。
 */
import { t, te } from '@/i18n'

const P = 'passkey.audit.'

const parseDetails = (details) => {
  if (!details) return null
  if (typeof details === 'object') return details
  try {
    const v = JSON.parse(details)
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null
  } catch {
    return null
  }
}

const isSuccess = (log) => log?.status === 'success'
const pathEndsWith = (log, suffix) => String(log?.path || '').replace(/\/+$/, '').endsWith(suffix)
const isAdminDisable = (log) => /\/users\/\d+\/mfa\/disable$/.test(String(log?.path || '').replace(/\/+$/, ''))
const isFirstRegistration = (log) => pathEndsWith(log, '/mfa/enroll/passkey/finish')

// 失敗原因的類別：後端的 reason 鍵對到一般人看得懂的五類之一，並註明是否計入鎖定次數
const REASON_CATEGORY = {
  signature_invalid: { key: 'signature', countsLock: true },
  credential_not_found: { key: 'notOwned', countsLock: true },
  credential_not_owned: { key: 'notOwned', countsLock: true },
  counter_regressed: { key: 'counter', countsLock: true },
  challenge_mismatch: { key: 'expired', countsLock: false },
}
// 沒有可用的驗證方式：值沿用登入回應 mfa_unavailable_reason 的值，一律歸「沒有可用的驗證方式」
const NO_USABLE_REASONS = new Set([
  'base_url_not_configured',
  'base_url_invalid',
  'base_url_not_https',
  'base_url_ip_address',
  'passkey_registered_elsewhere',
])
for (const r of NO_USABLE_REASONS) REASON_CATEGORY[r] = { key: 'noUsable', countsLock: false }

// 登錄列的確認方式：none＝帳號當時沒有任何第二因子、免確認（含強制註冊），即畫稿的「第一次登錄」
const REGISTER_KEY = { totp: 'registerTotp', passkey: 'registerPasskey', none: 'registerFirst' }

/** 失敗原因類別；認不得的 reason 原樣顯示、不註明鎖定。沒有 reason 回 null。 */
export function passkeyFailureReason(reason) {
  if (!reason) return null
  const cat = REASON_CATEGORY[reason]
  if (cat && te(`${P}reason.${cat.key}`)) return { text: t(`${P}reason.${cat.key}`), countsLock: cat.countsLock }
  return { text: String(reason), countsLock: false }
}

/**
 * 解析一列審計紀錄；不是兩步驟驗證相關的列回 null。
 * @returns {null | {
 *   summary: string,
 *   factor: '' | 'totp' | 'passkey',
 *   passkeyName: string,
 *   firstStep: string,
 *   reason: null | {text: string, countsLock: boolean},
 *   detailReason?: string,
 * }}
 * `detailReason`：詳情「原因」區塊的文字；沒有時用 summary。
 */
export function passkeyAuditInfo(log) {
  const d = parseDetails(log?.details)
  if (!d) return null

  // 管理端停用（POST /users/:id/mfa/disable）：一併移除的驗證器 App 與 passkey
  if (isAdminDisable(log) && ('passkeys_removed' in d || 'totp_cleared' in d)) {
    if (!isSuccess(log)) return null
    const username = typeof d.target_username === 'string' ? d.target_username : ''
    const user = username || (log?.resource_id ? t('common.userRef', { id: log.resource_id }) : '')
    const n = Number(d.passkeys_removed) || 0
    const totp = d.totp_cleared === true
    let key = 'adminDisableNone'
    if (totp && n > 0) key = 'adminDisableBoth'
    else if (totp) key = 'adminDisableTotp'
    else if (n > 0) key = 'adminDisablePasskeys'
    return { summary: t(`${P}${key}`, { user, n }), factor: '', passkeyName: '', firstStep: '', reason: null }
  }

  const factor = d.mfa_factor === 'totp' || d.mfa_factor === 'passkey' ? d.mfa_factor : ''
  // 沒有可用的驗證方式而未發出會話的列，不一定帶 mfa_factor
  const noUsable = log?.action === 'login' && !isSuccess(log) && NO_USABLE_REASONS.has(d.reason)

  // 第一步成功、但帳號沒有可用的第二步方式（沒有發出會話）：明細帶 reason、沒有 mfa_factor。
  // 詳情的原因寫類別（沒有可用的驗證方式、不計入鎖定）
  if (!factor && log?.action === 'login' && isSuccess(log) && NO_USABLE_REASONS.has(d.reason)) {
    const reason = passkeyFailureReason(d.reason)
    return {
      summary: t(`${P}firstStepNoMethod`),
      factor: '',
      passkeyName: '',
      firstStep: firstStepText(d),
      reason,
      detailReason: reason.text,
    }
  }

  if (!factor && !noUsable) return null
  const name = typeof d.passkey_name === 'string' ? d.passkey_name : ''
  const ok = isSuccess(log)
  const info = { summary: '', factor, passkeyName: name, firstStep: '', reason: null }

  switch (log?.action) {
    case 'login':
      if (ok) {
        info.firstStep = firstStepText(d)
        if (factor === 'passkey' && isFirstRegistration(log)) info.summary = t(`${P}registerFirst`, { name })
        else if (factor === 'passkey') info.summary = t(`${P}loginPasskey`, { name })
        else info.summary = t(`${P}loginTotp`)
      } else if (factor === 'passkey' || noUsable) {
        info.reason = passkeyFailureReason(d.reason)
        info.summary = info.reason
          ? t(`${P}loginFail`, { reason: info.reason.text })
          : t(`${P}loginFailNoReason`)
      }
      break
    case 'create':
      if (ok && factor === 'passkey') {
        const key = REGISTER_KEY[d.confirmed_with]
        info.summary = key ? t(`${P}${key}`, { name }) : t(`${P}register`, { name })
      }
      break
    case 'update':
      if (ok && factor === 'passkey' && name) {
        const old = typeof d.old_name === 'string' ? d.old_name : ''
        info.summary = old ? t(`${P}renamedFrom`, { old, name }) : t(`${P}renamed`, { name })
      }
      break
    case 'delete':
      if (ok && factor === 'passkey') info.summary = t(`${P}deleted`, { name })
      else if (log?.status === 'denied' && factor === 'passkey') {
        info.summary = name ? t(`${P}deleteDenied`, { name }) : t(`${P}deleteDeniedNoName`)
      }
      break
    default:
      break
  }
  return info
}

/** 列表「摘要」欄：兩步驟驗證相關的列回一句話，其餘回空字串。 */
export function passkeyAuditSummary(log) {
  return passkeyAuditInfo(log)?.summary || ''
}

// 第一步：本地密碼、目錄帳號密碼，或經哪一個身分提供者
function firstStepText(d) {
  const method = d.auth_method || ''
  if (!method || method === 'local_password') return t(`${P}firstStepLocal`)
  if (method === 'ldap') return t(`${P}firstStepLdap`)
  return d.provider_name || t(`${P}firstStepIdp`)
}
