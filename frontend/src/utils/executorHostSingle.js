// 資產抽屜裡單台主機動作的文字與判斷：進行中、停下、完成三種框各寫什麼，以及重試要送什麼。
// 是否退回、是否就緒、結果是否確定都取自伺服器欄位。
import { cancelledScan } from '@/utils/executorHostItem'
import { t, te } from '@/i18n'
import { provisionRequest } from '@/utils/executorHostForm'
import { itemReasonView, joinSentences, reasonView, removedAdoptedText, ruleNotRestored, rulesAlreadyOnHost, stepLabel } from '@/utils/executorHostText'

const S = 'executorHost.single'
const ACCOUNT_EXISTS = 'EXECUTOR_HOST_ACCOUNT_EXISTS'
const LOGIN_FAILED = 'EXECUTOR_HOST_LOGIN_CHECK_FAILED'
const ADOPTED_MISMATCH = 'EXECUTOR_HOST_ADOPTED_UID_MISMATCH'
const REMOVE_MISMATCH = ['EXECUTOR_HOST_REMOVE_MARKER_MISMATCH', 'EXECUTOR_HOST_REMOVE_UID_MISMATCH']

/** 主機上的結果不確定：不能寫成失敗，也不能寫成成功 */
export const isUncertain = (item) => item.outcome_unknown === true || item.status === 'interrupted'

/** 只有測試登入沒通過、主機上都做好的：由區塊的測試登入框說明，不另外出現停下的框 */
export const shownByLoginCheck = (item, deployment) =>
  item?.status === 'failed' && item.reason_code === LOGIN_FAILED && deployment?.status !== 'pending'

/** 主機上都做好了，但測試登入沒做成（例如帳號忙碌）：沒有測試結果可看，由停下的框說明 */
const loginCheckNotRun = (item) =>
  item?.status === 'failed' && item.failed_step === 'login_check' && item.reason_code !== LOGIN_FAILED

/** 接管後核對不符：主機沒有改動，部署狀態一列放在停下的框上面 */
export const isAdoptedMismatch = (item) => item?.status === 'failed' && item.reason_code === ADOPTED_MISMATCH

/** 主機上還沒做完、或結果不確定時，先處理停下的框，不顯示上一次的測試登入 */
export const hidesLoginCheck = (item, deployment) =>
  deployment?.status === 'pending' || isAdoptedMismatch(item) || loginCheckNotRun(item) || (!!item && (isUncertain(item) || wroteToHost(item)))

// 停在哪個寫入動作；原因碼沒有對應的寫入動作時用步驟名稱
const stageKey = (item) => `${S}.stage.${item.reason_code}`
const wroteToHost = (item) => !!item.reason_code && te(stageKey(item))
const stageName = (item) =>
  (wroteToHost(item) ? t(stageKey(item)) : t(`${S}.stageFallback`, { step: stepLabel(item.failed_step, item.action) }))

const NOT_DONE = { provision: 'notCreated', redeploy: 'notDeployed', remove: 'notRemoved', verify: 'notVerified' }

/**
 * 停下的框。
 * @returns {{ title: string, lines: string[], impact: boolean, action: ''|'retry'|'takeOver'|'takeOverAgain', primary: boolean }}
 */
export function stoppedView(item, deployment) {
  const account = item.executor_username || ''
  const reason = itemReasonView(item)
  const view = (title, lines, over = {}) => ({
    title, lines: lines.filter(Boolean), impact: item.not_ready === true, action: '', primary: false, ...over,
  })
  // 結果確定、排除原因後就能重試的才把重試當成主要動作
  const retry = item.reverted || !item.retry_category
    ? {}
    : { action: 'retry', primary: item.retry_category === 'ready' && !isUncertain(item) }

  if (item.reason_code === ACCOUNT_EXISTS && item.action === 'provision') {
    return view(t(`${S}.existsTitle`, { account }), [t(`${S}.existsBody`), t(`${S}.existsNext`)], { action: 'takeOver' })
  }
  if (item.reason_code === ADOPTED_MISMATCH) {
    return view(t(`${S}.adoptedMismatchTitle`, { account }), [t(`${S}.adoptedMismatchBody`), t(`${S}.adoptedMismatchNext`)], { action: 'takeOverAgain' })
  }
  if (REMOVE_MISMATCH.includes(item.reason_code)) {
    return view(t(`${S}.mismatchTitle`, { account }), [t(`${S}.mismatchBody`), t(`${S}.mismatchNext`)])
  }
  if (isUncertain(item)) {
    // 有對應說明的原因多寫一句是怎麼停下的；沒有的用通用說明
    // 送出之後什麼都沒收到時寫明這件事，可能的原因在下方的提示框
    if ((item.flags || []).includes('script_head_lost')) return view(t(`${S}.unknownTitle`), [t(`${S}.noReportBody`)], retry)
    const known = reason.known
    const detail = known ? joinSentences([reason.detail]) : t(`${S}.unknownBody`)
    return view(t(`${S}.unknownTitle`), [known && item.status !== 'interrupted' && reason.title, detail], retry)
  }

  const detail = stoppedDetail(item, reason)
  if (item.reverted) return view(t(`${S}.notCreated`, { reason: reason.title }), [detail, t(`${S}.revertedNote`)])
  if (item.failed_step === 'inventory') return view(reason.title, [detail], retry)
  // 帳號已在主機上建好，只是還沒確認登得進去：不寫「還沒建好」，也不斷言改密與盤點會失敗
  if (loginCheckNotRun(item)) return view(t(`${S}.notVerified`, { reason: reason.title }), [detail], { ...retry, impact: false })
  if (item.action === 'provision') return view(t(`${S}.notReadyTitle`, { step: stageName(item) }), [detail], retry)
  if (item.action === 'redeploy' && wroteToHost(item)) {
    const unsure = deployment?.source_state === 'uncertain'
    return view(t(`${S}.notDeployedYet`, { step: stageName(item) }), [
      detail,
      unsure && item.source_mode === 'apply' && t(`${S}.sourceMaybeChanged`),
      item.source_mode === 'apply' && t(`${S}.retryKeepsOptions`),
    ], retry)
  }
  if (item.action === 'remove' && item.failed_step === 'clear') {
    return view(t(`${S}.notRemovedYet`, { step: stageName(item) }), [detail], retry)
  }
  return view(t(`${S}.${NOT_DONE[item.action] || 'notVerified'}`, { reason: reason.title }), [detail], retry)
}

function stoppedDetail(item, reason) {
  if (item.current_default_username) {
    return t('executorHost.item.defaultChanged', { old: item.login_account?.username || '—', now: item.current_default_username })
  }
  // 規則檔沒能還原時由下方的提示框說明，不寫「已還原」
  if (ruleNotRestored(item)) return item.action === 'provision' ? t(`${S}.ruleNotRestoredBody`) : ''
  if (item.reason_code === 'EXECUTOR_HOST_RULE_WRITE_FAILED' && item.action === 'provision') return t(`${S}.ruleWriteBody`)
  if (rulesAlreadyOnHost(item.reason_code, item.action)) return ''
  return reason.detail
}

/**
 * 完成的框。
 * @param {{ item: object, job: object }} result 結束後讀到的項目與工作
 * @param {{ source?: string }} before 動作之前的金鑰來源（移除後就讀不到了）
 * @returns {{ tone: 'success'|'info', title: string, detail: string, created: boolean, inventory: boolean }}
 */
export function resultView({ item, job }, before = {}) {
  const account = item.executor_username || ''
  const view = (title, detail = '', over = {}) => ({ tone: 'success', title, detail, created: false, inventory: false, ...over })
  if (item.status === 'cancelled') {
    if (!item.reason_code || item.reason_code === 'EXECUTOR_HOST_CANCELLED_BY_USER') {
      return view(t('executorHost.progress.cancelled'), '', { tone: 'info' })
    }
    const r = reasonView(item.reason_code)
    return view(r.title, r.detail, { tone: 'info' })
  }
  if (item.status === 'skipped') {
    const r = reasonView(item.reason_code)
    return view(t('executorHost.item.skipped', { reason: r.title }), r.detail, { tone: 'info' })
  }
  const scan = cancelledScan(item, job)
  const inventory = !scan && ['provision', 'verify'].includes(job.action) && job.run_inventory !== false
  const suffix = inventory ? '' : 'NoInventory'
  if (job.action === 'redeploy') return view(t(`${S}.redeployed`, { account }))
  if (job.action === 'verify') return view(t(`${S}.verified${suffix}`, { account }), scan, { inventory })
  if (job.action === 'remove') return removedView(item, account, before, view)
  const login = item.login_account?.username
  const untouched = [login && t(`${S}.createdLogin`, { login }), scan].filter(Boolean).join(' ')
  if (job.adopt) return view(t(`${S}.adopted${suffix}`, { account }), untouched, { inventory })
  return view(t(`${S}.created${suffix}`, { account }), untouched, { inventory, created: true })
}

// 刪了整個帳號或只拿掉平台加上的部分，以主機這次回報的為準；沒有回報時不說帳號還在或已刪除
function removedView(item, account, before, view) {
  if (item.host_origin !== 'created' && item.host_origin !== 'adopted') {
    return view(t(`${S}.removedUnknown`), t(`${S}.removedUnknownDetail`))
  }
  if (item.host_origin === 'adopted') return view(removedAdoptedText(item, account), t(`${S}.removedAdoptedDetail`))
  const kept = (item.flags || []).includes('rule_file_kept')
  let detail
  if (before.source === 'generate') detail = t(`${S}.${kept ? 'removedKeptDetail' : 'removedDetail'}`)
  else if (before.source === 'shared' && !kept) detail = t(`${S}.removedSharedDetail`)
  else {
    detail = joinSentences([
      t(`${S}.${kept ? 'removedHostKeptDetail' : 'removedHostDetail'}`),
      before.source === 'shared' && t(`${S}.sharedKeyStays`),
    ])
  }
  return view(t(`${S}.removed`, { account }), detail)
}

/** 專用帳號的金鑰來源，收斂成主機動作在意的三種 */
export function keyKind(executor) {
  const cred = executor?.credential || {}
  if (executor?.source === 'shared' || cred.shared_credential || cred.credential_out_of_scope) return 'shared'
  return executor?.source === 'generate' ? 'generate' : 'own'
}

/**
 * 「重試這一台」要送的請求（buildHostJobBody 的輸入）。
 *
 * 部署紀錄還沒確認過的送建立，接著做；確認過的送重新部署。
 * 接著做時伺服器沿用已登錄的金鑰，不看請求帶的來源，因此一律帶 generate 與已登錄的帳號名：
 * 看不到那把共用金鑰的人也能重試，也不必再確認總台數。
 * 來源限定與是否盤點沿用這次的；登入帳號只有當初指定的才帶，取自預設的讓伺服器取當下的預設。
 * 建立不收「維持」：上次選維持的，改帶上次替不知道目前設定的主機選的處理，伺服器從工作頁重試時採用的也是它。
 * 沒有可用的值時回 null，由呼叫端讓人選。
 */
export function retryRequest(item, executor) {
  const base = {
    assetIds: [item.asset.id],
    loginAccountId: item.login_account?.origin === 'specified' ? item.login_account.id : null,
    sourceMode: item.source_mode,
    sourceUnknownMode: item.source_unknown_mode,
    adopt: item.adopt === true,
    runInventory: item.run_inventory !== false,
  }
  if (item.action === 'verify') return { ...base, action: 'verify' }
  if (executor.deployment?.status !== 'pending') return { ...base, action: 'redeploy' }
  const sourceMode = item.source_mode === 'keep' ? item.source_unknown_mode : item.source_mode
  if (!['apply', 'none'].includes(sourceMode)) return null
  return { ...base, sourceMode, action: 'provision', keySource: 'generate', accountName: executor.username }
}

/**
 * 上一次建立的設定，帶進建立對話框當預設值。登錄已經退回，金鑰的選擇只能由工作摘要取得；
 * 讀不到摘要或看不到共用金鑰時，只帶項目上知道的部分，其餘用平常的預設。
 */
export function provisionPrefill(item, job) {
  const known = {
    loginAccountId: item.login_account?.origin === 'specified' ? item.login_account.id : null,
    form: { restrict: item.source_mode === 'apply', runInventory: item.run_inventory !== false },
  }
  if (job?.key_source === 'generate') Object.assign(known.form, { keySource: 'generate', accountName: job.account_name })
  // 上一次產生的那把共用金鑰已經在憑證庫，沿用它，不再產生一把
  else if (job?.shared_credential) {
    Object.assign(known.form, {
      keySource: 'shared',
      sharedCredentialId: job.shared_credential.id,
      sharedCredential: { ...job.shared_credential, username: job.account_name },
    })
  }
  return known
}

/**
 * 接管同名帳號：沿用上一次建立的選項，另帶接管。共用金鑰看不到時回 null，不猜。
 */
export function takeOverRequest(item, job) {
  const { loginAccountId, form } = provisionPrefill(item, job)
  if (!form.keySource) return null
  return { ...provisionRequest(form), assetIds: [item.asset.id], loginAccountId, sourceMode: item.source_mode, adopt: true }
}
