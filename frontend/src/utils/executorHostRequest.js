// 主機部署的請求本文與送出被拒的對照。單台對話框與批次精靈共用，兩邊送出的欄位規則因此一致。
// 契約不收多餘欄位：某個動作或金鑰來源用不到的欄位一律不帶，而不是帶空值。
import { t, te } from '@/i18n'
import { MAX_JOB_ASSETS } from '@/constants/executorHostJobs'
import { reasonView } from '@/utils/executorHostText'

export const usesSharedKey = (form) =>
  form.action === 'attach' || (form.action === 'provision' && ['shared', 'generate_shared'].includes(form.keySource))

/**
 * 送出前要不要先確認總台數。
 * 選了共用金鑰、而預檢回的總台數是 null，表示這批全部是接著做還沒確認的建立：沿用已登錄的金鑰，
 * 沒有台數可確認，也不能寫成 0 台。預檢還沒回來時一律當成要確認。
 */
export const needsTotalConfirm = (form, precheck, changed) =>
  usesSharedKey(form) && (!!changed || precheck?.shared_key_total !== null)

/** 去重並維持原順序 */
export const uniqueIds = (ids) => [...new Set(ids)]

/**
 * @param {object} form
 *   { action, assetIds, loginAccountId, keySource, sharedCredentialId, accountName, ownership,
 *     adopt, sourceMode, sourceUnknownMode, runInventory, confirmedRemove }
 *   confirmedRemove：操作者確認移除時那次預檢回的 remove，原樣帶回；預檢不帶
 * @param {number|null} [confirmedTotal] 只在送出時給；取自預檢或伺服器最近一次回的總台數
 */
export function buildHostJobBody(form, confirmedTotal = null) {
  const body = { action: form.action, asset_ids: uniqueIds(form.assetIds) }
  if (form.action === 'attach') {
    body.shared_credential_id = form.sharedCredentialId
    body.run_login_check = form.runLoginCheck !== false
    if (confirmedTotal !== null) body.confirmed_total = confirmedTotal
    return body
  }
  const single = body.asset_ids.length === 1
  if (single && form.loginAccountId && form.action !== 'verify') body.login_account_id = form.loginAccountId
  if (form.action === 'provision') {
    body.key_source = form.keySource
    if (form.keySource === 'shared') body.shared_credential_id = form.sharedCredentialId
    else body.account_name = form.accountName
    if (form.keySource === 'generate_shared' && form.ownership) body.shared_credential_ownership = { ...form.ownership }
  }
  if (['provision', 'redeploy'].includes(form.action)) {
    body.source_mode = form.sourceMode
    if (single && form.adopt) body.adopt = true
  }
  if (form.action === 'redeploy' && form.sourceMode === 'keep') body.source_unknown_mode = form.sourceUnknownMode || 'skip'
  if (['provision', 'verify'].includes(form.action)) body.run_inventory = form.runInventory !== false
  if (form.action === 'remove' && form.confirmedRemove) {
    body.confirmed_remove = confirmedRemoveBody([form.confirmedRemove])
  }
  if (confirmedTotal !== null && usesSharedKey(form)) body.confirmed_total = confirmedTotal
  return body
}

/**
 * 送出或預檢被拒的分類。
 * placement：account＝帳號名稱欄下、key＝金鑰欄下、total＝總台數確認、source＝來源限定、top＝頂端。
 * 沒有收到回應時不能說「沒有送出」：伺服器可能已經開出工作。預檢不寫入，沒有這個問題。
 * @returns {{ placement: string, title: string, body: string, count: number|null, code: string, denied: boolean }}
 */
export function hostJobError(err, { precheck = false } = {}) {
  const response = err?.response
  const { code = '', params } = response?.data || {}
  const p = params || {}
  const at = (placement, title, body = '', extra = {}) => ({ placement, title, body, count: null, code, denied: false, ...extra })
  if (!response) {
    return precheck
      ? at('top', '', t('executorHost.checkNoResponse'))
      : at('top', t('executorHost.requestFailedTitle'), t('executorHost.requestFailed'))
  }
  if (code === 'RULE_EXECUTOR_SHARED_HOST_COUNT' && Number.isInteger(p.count)) {
    return at('total', t('executorHost.total.changedTitle'), '', { count: p.count })
  }
  if (code === 'VALIDATION_EXECUTOR_HOST_JOB_FIELD' && p.field === 'account_name') {
    return at('account', t('executorHost.account.rule'))
  }
  if (code === 'VALIDATION_EXECUTOR_HOST_JOB_SIZE') {
    return at('top', p.count
      ? t('executorHost.wizard.tooMany', { max: p.max || MAX_JOB_ASSETS, n: p.count })
      : t('executorHost.wizard.noneSelected'))
  }
  if (code === 'RULE_EXECUTOR_HOST_SOURCE_LIST_EMPTY') return at('source', '', apiMessage(code, p))
  if (['NOTFOUND_CREDENTIAL', 'RULE_CREDENTIAL_PURPOSE_MISMATCH'].includes(code)) return at('key', '', apiMessage(code, p))
  if (response.status === 403) return at('top', '', t('executorHost.noPermissionBatch'), { denied: true })
  if (code === 'NOTFOUND_BATCH_ITEMS_UNAVAILABLE') {
    return at('top', '', t('executorHost.noPermission'), { denied: true, count: Number.isInteger(p.count) ? p.count : null })
  }
  return at('top', '', apiMessage(code, p))
}

function apiMessage(code, params) {
  const key = `apiError.${code}`
  return code && te(key) ? t(key, params) : t('executorHost.requestRejected')
}

/**
 * 確認過要移除的內容。台數相加，確認值每一份各帶一個；確認值代表確認當時的部署紀錄，內容不解析。
 * @param {Array<{ created: number, adopted: number, confirmation: string }>} parts 預檢的一份，或重試選到的每一組
 */
export const confirmedRemoveBody = (parts) => ({
  created: parts.reduce((n, p) => n + p.created, 0),
  adopted: parts.reduce((n, p) => n + p.adopted, 0),
  confirmations: parts.map((p) => p.confirmation),
})

export const REMOVE_CHANGED = 'RULE_EXECUTOR_HOST_REMOVE_COUNT'

/** 要移除的內容變了：說明裡的台數用畫面上目前列出的那一份，不留送出被拒當時的 */
export const removeChangedText = ({ created, adopted }) => apiMessage(REMOVE_CHANGED, { created, adopted })

/** 單台送出而那一台被略過：等同沒有送出，回原因；真的開始了回 null */
export function skippedResult(res) {
  const job = res?.data
  if (!job?.item_count || job.counts?.skipped !== job.item_count) return null
  const code = job.skip_reasons?.[0]?.reason_code || ''
  return { code, ...reasonView(code) }
}
