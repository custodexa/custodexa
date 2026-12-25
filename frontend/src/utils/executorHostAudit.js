// 操作日誌上主機部署相關的列：列表「摘要」一句話，以及詳情的「名稱：值」。
// 依據只有稽核列本身的 details；拿不到的部分不推測、不補寫。
// 稽核狀態 unknown 表示主機上的結果不確定，不寫成失敗，也不寫成完成。
import { t } from '@/i18n'
import { HOST_JOB_ACTIONS } from '@/constants/executorHostJobs'
import { reasonView, stepLabel } from '@/utils/executorHostText'
import { SOURCE_ADDRESSES_POLICY_KEY } from '@/utils/sourceAddressPreview'

const A = 'executorHost.audit'
const START = 'executor_host_start'
const DONE = 'executor_host_done'
const JOB_OPS = {
  executor_host_job_submit: 'submit',
  executor_host_job_cancel: 'cancel',
}

function parse(details) {
  if (!details) return null
  try {
    const v = typeof details === 'string' ? JSON.parse(details) : details
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null
  } catch {
    return null
  }
}

const actionText = (action) => (HOST_JOB_ACTIONS.includes(action) ? t(`executorHost.action.${action}`) : action)
const KEY = { generate: 'keyGenerate', generate_shared: 'keySharedNew', shared: 'keyShared' }
const keyText = (source) => (KEY[source] ? t(`${A}.${KEY[source]}`) : '')
const assetText = (log, d) => d.asset_name || t(`${A}.assetId`, { id: log.asset_id || log.resource_id })
// 明細只帶共用憑證的編號，不帶名稱
const keyField = (source, credentialId) => {
  const key = source === 'generate' ? t('executorHost.wizard.sum.keyGenerate') : keyText(source)
  return key && credentialId ? t(`${A}.keyWithRef`, { key, id: credentialId }) : key
}
const yesNo = (v) => t(`${A}.${v ? 'yes' : 'no'}`)

/** 不是主機部署的列回 null；kind 為 submit｜retry｜cancel｜start｜end */
export function hostAuditInfo(log) {
  const d = parse(log?.details)
  if (!d) return null
  if (d.operation === START || d.operation === DONE) {
    return { kind: d.operation === START ? 'start' : 'end', d, host: d.host_action || {}, jobId: d.executor_host_job_id }
  }
  const op = JOB_OPS[d.operation]
  if (!op) return null
  return { kind: op === 'submit' && d.retry_of_job_id ? 'retry' : op, d, host: {}, jobId: d.job_id }
}

/** 由工作在背景寫入的列沒有客戶端位址 */
export const isHostBackgroundRow = (log) => ['start', 'end'].includes(hostAuditInfo(log)?.kind)

export function hostAuditSummary(log) {
  const info = hostAuditInfo(log)
  if (!info) return ''
  const { kind, d, host, jobId: id } = info
  const asset = assetText(log, d)
  if (kind === 'cancel') return t(`${A}.cancel`, { id, n: d.cancelled_count })
  if (kind === 'retry') return t(`${A}.retry`, { id: d.retry_of_job_id, n: d.item_count, new: id })
  if (kind === 'submit') {
    if (d.item_count === 1 && d.asset_name) return t(`${A}.submitOne`, { id, action: actionText(d.action), asset })
    const key = d.action === 'provision' ? keyText(d.key_source) : ''
    return t(`${A}.${key ? 'submit' : 'submitPlain'}`, { id, action: actionText(d.action), n: d.item_count, key })
  }
  if (kind === 'start') {
    const named = ['provision', 'redeploy', 'remove'].includes(host.action) && host.login_username && d.account_username
    return t(`${A}.start.${named ? host.action : 'plain'}`, { id, asset, login: host.login_username, account: d.account_username })
  }
  if (log.status === 'success') return t(`${A}.end.done`, { id, asset })
  const reason = host.reason_code ? reasonView(host.reason_code) : null
  if (log.status !== 'failure') {
    const note = t(`${A}.end.unknownReason`)
    let why = note
    // 原因本身已寫明結果不確定時不再補一次
    if (reason?.known) why = reason.title.includes(note) ? reason.title : t(`${A}.end.unknownWith`, { reason: reason.title, note })
    return t(`${A}.end.unknown`, { id, asset, reason: why })
  }
  return t(`${A}.end.stopped`, { id, asset, step: stepLabel(host.step, host.action), reason: reason?.title || t(`${A}.resultFailed`) })
}

/** 安全政策的來源位址清單改變時只寫前後項數；不是這種列回 null */
export function sourceListChange(log) {
  const d = parse(log?.details)
  if (d?.changes?.[0]?.field !== SOURCE_ADDRESSES_POLICY_KEY) return null
  const items = (n) => (Number.isInteger(n) ? t(`${A}.items`, { n }) : '—')
  return {
    field: SOURCE_ADDRESSES_POLICY_KEY,
    label: t(`policyLabel.${SOURCE_ADDRESSES_POLICY_KEY}`),
    old: items(d.old_count),
    new: items(d.new_count),
  }
}

function sourceText(restricted, count) {
  return restricted ? t('executorHost.deployment.source.restricted', { n: count }) : t('executorHost.deployment.source.unrestricted')
}

/** 詳情的欄位，依畫面次序；沒有值的欄位不列 */
export function hostAuditFields(log) {
  const info = hostAuditInfo(log)
  if (!info) return []
  const { kind, d, host, jobId: id } = info
  const rows = []
  const add = (key, value) => {
    if (value !== undefined && value !== null && value !== '') rows.push({ key, label: t(`${A}.field.${key}`), value: String(value) })
  }
  if (kind === 'cancel') {
    add('job', `#${id}`)
    add('action', actionText(d.action))
    add('asset', d.asset_name)
    add('cancelled', d.cancelled_count)
    return rows
  }
  if (kind === 'submit' || kind === 'retry') {
    add('job', `#${id}`)
    if (kind === 'retry') add('retryOf', `#${d.retry_of_job_id}`)
    add('action', actionText(d.action))
    add('count', d.item_count)
    if (d.action === 'provision') {
      add('key', keyField(d.key_source, d.shared_credential_id))
      add('confirmed', d.confirmed_total)
      add('accountName', d.account_name)
      if (d.adopt) add('adopt', yesNo(true))
    }
    if (['apply', 'none', 'keep'].includes(d.source_mode)) {
      add('source', d.source_mode === 'keep' ? t(`${A}.sourceKeep`) : sourceText(d.source_mode === 'apply', d.source_count))
    }
    if (d.action !== 'remove') {
      add('after', t(`${A}.${d.run_inventory && d.action !== 'redeploy' ? 'afterInventory' : 'afterCheck'}`))
    }
    return rows
  }
  add('job', `#${id} ${actionText(host.action)}`)
  add('asset', assetText(log, d))
  add('login', host.login_username)
  add('account', d.account_username)
  if (host.action === 'provision') add('key', keyField(d.source, d.credential_scope === 'shared' ? d.credential_id : 0))
  if (typeof host.source_restricted === 'boolean') add('source', sourceText(host.source_restricted, host.source_count))
  if (host.action !== 'remove') add('adopt', yesNo(host.adopt))
  if (kind === 'end') {
    if (log.status === 'success') add('result', t(`${A}.resultDone`))
    else {
      if (log.status !== 'failure') add('result', t(`${A}.end.unknownReason`))
      if (host.step) add('stoppedAt', stepLabel(host.step, host.action))
      if (host.reason_code) add('reason', reasonView(host.reason_code).title)
    }
  }
  return rows
}
