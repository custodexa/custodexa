import request from './request'

// passkey 相關端點。錯誤一律由呼叫端就近顯示（skipErrorToast），因為畫面要依錯誤碼
// 換成畫稿的固定文字，不能讓全域提示先跳出伺服器的原句。
// 憑證（credential、passkey_assertion）只經手轉送，不寫 log。

const bearer = (token) => ({ headers: { Authorization: `Bearer ${token}` } })

// —— 登入第二步（以待驗證憑證為憑） ——

/** 取 passkey 驗證選項：回 { publicKey, origin } */
export function mfaPasskeyOptions(pendingToken) {
  return request({
    url: '/auth/mfa/passkey/options',
    method: 'post',
    data: { pending_token: pendingToken },
    skipErrorToast: true,
  })
}

/** 以 passkey 簽章完成第二步：回登入回應（同 /auth/mfa/verify） */
export function mfaPasskeyVerify(pendingToken, credential) {
  return request({
    url: '/auth/mfa/passkey/verify',
    method: 'post',
    data: { pending_token: pendingToken, credential },
    skipErrorToast: true,
  })
}

// —— 強制註冊（以第一次註冊的憑證為憑） ——

export function enrollPasskeyOptions(enrollmentToken) {
  return request({
    url: '/auth/mfa/enroll/passkey/options',
    method: 'post',
    skipErrorToast: true,
    ...bearer(enrollmentToken),
  })
}

export function enrollPasskeyFinish(enrollmentToken, name, credential) {
  return request({
    url: '/auth/mfa/enroll/passkey/finish',
    method: 'post',
    data: { name, credential },
    skipErrorToast: true,
    ...bearer(enrollmentToken),
  })
}

// —— 自助管理（正式會話） ——

/** 清單：{ data:[{id,name,created_at,last_used_at,usable_now}], total, limit, available, unavailable_reason } */
export function listPasskeys() {
  return request({ url: '/auth/passkeys', method: 'get' })
}

/** 登錄選項；帳號已有第二因子時帶確認（code 或 passkey_assertion） */
export function passkeyRegisterOptions(confirmation = {}) {
  return request({
    url: '/auth/passkeys/register/options',
    method: 'post',
    data: confirmation,
    skipErrorToast: true,
  })
}

export function passkeyRegisterFinish(name, credential) {
  return request({
    url: '/auth/passkeys/register/finish',
    method: 'post',
    data: { name, credential },
    skipErrorToast: true,
  })
}

/** 以既有 passkey 確認的挑戰值：purpose 為 register、totp、delete（delete 帶 passkey_id） */
export function passkeyConfirmOptions(purpose, passkeyId) {
  return request({
    url: '/auth/passkeys/confirm/options',
    method: 'post',
    data: passkeyId ? { purpose, passkey_id: passkeyId } : { purpose },
    skipErrorToast: true,
  })
}

export function renamePasskey(id, name) {
  return request({
    url: `/auth/passkeys/${id}`,
    method: 'patch',
    data: { name },
    skipErrorToast: true,
  })
}

/** 刪除；確認（code 或 passkey_assertion）隨本請求送出 */
export function deletePasskey(id, confirmation = {}) {
  return request({
    url: `/auth/passkeys/${id}`,
    method: 'delete',
    data: confirmation,
    skipErrorToast: true,
  })
}
