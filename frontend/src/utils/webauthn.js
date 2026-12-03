/**
 * 呼叫瀏覽器憑證介面（passkey）的小工具。
 *
 * 伺服器交來的選項是 JSON（二進位欄位為 base64url 字串），瀏覽器要的是 ArrayBuffer；
 * 瀏覽器交回的憑證反過來要轉成 JSON 送回伺服器。新版瀏覽器有原生的轉換介面
 * （`PublicKeyCredential.parseCreationOptionsFromJSON`／`parseRequestOptionsFromJSON`／
 * `credential.toJSON()`），有就用；沒有就走本檔自己的轉換，兩條路的輸出形狀相同。
 *
 * 失敗一律分類成少數幾種結果（cancelled、already_registered、unsupported、failed），
 * 畫面只依分類顯示文字，不把瀏覽器的原始錯誤字串給使用者看。
 * 憑證內容（簽章、公鑰、識別碼）不寫進任何 log。
 */

/** 失敗分類 */
export const WEBAUTHN_RESULT = Object.freeze({
  CANCELLED: 'cancelled',
  ALREADY_REGISTERED: 'already_registered',
  UNSUPPORTED: 'unsupported',
  FAILED: 'failed',
})

/** 帶分類的錯誤；`kind` 為 WEBAUTHN_RESULT 之一 */
export class WebAuthnError extends Error {
  constructor(kind, name = '') {
    super(`webauthn ${kind}`)
    this.kind = kind
    this.domName = name
  }
}

// —— base64url ——

export function base64urlToBuffer(value) {
  if (typeof value !== 'string') throw new TypeError('base64url 值必須是字串')
  const b64 = value.replace(/-/g, '+').replace(/_/g, '/')
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4)
  const bin = atob(padded)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
  return bytes.buffer
}

export function bufferToBase64url(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf)
  let bin = ''
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

// —— 能力判定 ——

const pkc = () => (typeof window !== 'undefined' ? window.PublicKeyCredential : undefined)

/**
 * 瀏覽器是否能用 passkey：有 PublicKeyCredential 與 navigator.credentials 的 create／get，
 * 且頁面是安全來源（http 開啟的頁面瀏覽器不提供這個功能）。
 */
export function isWebAuthnSupported() {
  if (typeof window === 'undefined') return false
  if (window.isSecureContext === false) return false
  if (typeof pkc() !== 'function') return false
  const creds = typeof navigator !== 'undefined' ? navigator.credentials : undefined
  return !!creds && typeof creds.create === 'function' && typeof creds.get === 'function'
}

/**
 * 把來源字串正規化成 URL 標準的 origin 序列化（協定與主機小寫、去掉協定的預設埠、去掉路徑）。
 * 只處理 http／https；無法解析或不是這兩種協定時回 null。
 */
function normalizeOrigin(value) {
  try {
    const url = new URL(String(value))
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
    return url.origin
  } catch {
    return null
  }
}

/**
 * 伺服器回報的唯一允許來源與目前網址不同（例如由內部別名或 IP 進站）。
 * 兩邊都以標準的來源語義比較：協定的預設埠寫不寫都相同（https 的 443、http 的 80），
 * 非預設埠、協定或主機不同即為不同來源。
 * 伺服器沒有給來源時不判定為不同（由伺服器在驗證時把關）；任一邊無法解析時退回去掉尾斜線後比字串。
 */
export function isOriginMismatch(origin, current = typeof window !== 'undefined' ? window.location.origin : '') {
  if (typeof origin !== 'string' || origin === '') return false
  const a = normalizeOrigin(origin)
  const b = normalizeOrigin(current)
  if (a && b) return a !== b
  return origin.replace(/\/+$/, '') !== String(current).replace(/\/+$/, '')
}

/** 由來源取主機名稱（畫面上的「前往 {host}」用）；解析失敗回原字串 */
export function originHost(origin) {
  try {
    return new URL(origin).host
  } catch {
    return origin || ''
  }
}

// —— 選項：JSON → 瀏覽器物件 ——

const toBufferList = (list) =>
  Array.isArray(list) ? list.map((c) => ({ ...c, id: base64urlToBuffer(c.id) })) : list

/** 自己的轉換：建立（登錄）選項 */
export function manualCreationOptions(json) {
  const out = { ...json, challenge: base64urlToBuffer(json.challenge) }
  if (json.user) out.user = { ...json.user, id: base64urlToBuffer(json.user.id) }
  if (json.excludeCredentials) out.excludeCredentials = toBufferList(json.excludeCredentials)
  return out
}

/** 自己的轉換：取得（驗證）選項 */
export function manualRequestOptions(json) {
  const out = { ...json, challenge: base64urlToBuffer(json.challenge) }
  if (json.allowCredentials) out.allowCredentials = toBufferList(json.allowCredentials)
  return out
}

/** 建立選項：有原生 parseCreationOptionsFromJSON 就用，否則走自己的轉換 */
export function parseCreationOptions(json) {
  const P = pkc()
  if (P && typeof P.parseCreationOptionsFromJSON === 'function') {
    return P.parseCreationOptionsFromJSON(json)
  }
  return manualCreationOptions(json)
}

/** 取得選項：有原生 parseRequestOptionsFromJSON 就用，否則走自己的轉換 */
export function parseRequestOptions(json) {
  const P = pkc()
  if (P && typeof P.parseRequestOptionsFromJSON === 'function') {
    return P.parseRequestOptionsFromJSON(json)
  }
  return manualRequestOptions(json)
}

// —— 憑證：瀏覽器物件 → JSON ——

const b64 = (v) => (v ? bufferToBase64url(v) : undefined)

/** 自己的轉換：與原生 toJSON() 相同的形狀（RegistrationResponseJSON／AuthenticationResponseJSON） */
export function manualCredentialToJSON(cred) {
  const r = cred.response || {}
  const response = { clientDataJSON: b64(r.clientDataJSON) }
  if (r.attestationObject) {
    response.attestationObject = b64(r.attestationObject)
    if (typeof r.getTransports === 'function') response.transports = r.getTransports()
  } else {
    response.authenticatorData = b64(r.authenticatorData)
    response.signature = b64(r.signature)
    if (r.userHandle) response.userHandle = b64(r.userHandle)
  }
  const out = {
    id: cred.id,
    rawId: b64(cred.rawId),
    type: cred.type || 'public-key',
    response,
    clientExtensionResults:
      typeof cred.getClientExtensionResults === 'function' ? cred.getClientExtensionResults() : {},
  }
  if (cred.authenticatorAttachment) out.authenticatorAttachment = cred.authenticatorAttachment
  return out
}

/** 憑證轉 JSON：有原生 toJSON 就用，否則走自己的轉換 */
export function credentialToJSON(cred) {
  if (cred && typeof cred.toJSON === 'function') return cred.toJSON()
  return manualCredentialToJSON(cred)
}

// —— 呼叫瀏覽器 ——

/** 瀏覽器例外 → 分類。InvalidStateError 只在登錄時代表「這把已登錄過」 */
export function classifyWebAuthnError(err, { creating = false } = {}) {
  const name = err?.name || ''
  if (name === 'NotAllowedError' || name === 'AbortError') return WEBAUTHN_RESULT.CANCELLED
  if (name === 'InvalidStateError' && creating) return WEBAUTHN_RESULT.ALREADY_REGISTERED
  if (name === 'NotSupportedError') return WEBAUTHN_RESULT.UNSUPPORTED
  return WEBAUTHN_RESULT.FAILED
}

const unwrapPublicKey = (opts) => (opts && opts.publicKey ? opts.publicKey : opts)

/**
 * 登錄一把 passkey。`options` 為伺服器回應（`{ publicKey, origin }`）或其中的 publicKey。
 * 成功回 JSON 形狀的憑證；失敗丟 WebAuthnError。
 */
export async function createPasskey(options) {
  if (!isWebAuthnSupported()) throw new WebAuthnError(WEBAUTHN_RESULT.UNSUPPORTED)
  let cred
  try {
    cred = await navigator.credentials.create({ publicKey: parseCreationOptions(unwrapPublicKey(options)) })
  } catch (err) {
    throw new WebAuthnError(classifyWebAuthnError(err, { creating: true }), err?.name)
  }
  if (!cred) throw new WebAuthnError(WEBAUTHN_RESULT.CANCELLED)
  return credentialToJSON(cred)
}

/**
 * 以 passkey 驗證（登入第二步或確認）。成功回 JSON 形狀的憑證；失敗丟 WebAuthnError。
 */
export async function getPasskeyAssertion(options) {
  if (!isWebAuthnSupported()) throw new WebAuthnError(WEBAUTHN_RESULT.UNSUPPORTED)
  let cred
  try {
    cred = await navigator.credentials.get({ publicKey: parseRequestOptions(unwrapPublicKey(options)) })
  } catch (err) {
    throw new WebAuthnError(classifyWebAuthnError(err), err?.name)
  }
  if (!cred) throw new WebAuthnError(WEBAUTHN_RESULT.CANCELLED)
  return credentialToJSON(cred)
}
