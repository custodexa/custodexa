// 操作日誌上主機部署相關的列：列表「摘要」一句話，以及詳情的「名稱：值」。
// 依據只有稽核列本身的欄位；拿不到的部分不推測、不補寫。
// 稽核狀態 unknown 表示主機上的結果不確定，不寫成失敗，也不寫成完成。
import { t, te } from '@/i18n'
import { formatDateTime } from '@/utils/format'
import { HOST_JOB_ACTIONS, isTokenStop, isTokenReason } from '@/constants/executorHostJobs'
import { joinSentences, reasonView, stepLabel } from '@/utils/executorHostText'
import { SOURCE_ADDRESSES_POLICY_KEY } from '@/utils/sourceAddressPreview'

const A = 'executorHost.audit'
const START = 'executor_host_start'
const DONE = 'executor_host_done'
const JOB_OPS = {
  executor_host_job_submit: 'submit',
  executor_host_job_cancel: 'cancel',
  executor_host_job_debug_export: 'debugExport',
}

// 偵錯查詢的狀態；紀錄不含查到的內容
const PROBE_STATES = ['done', 'incomplete', 'skipped']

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

export function hostAddress({ host, port }) {
  return host?.includes(':') && !host.startsWith('[') ? `[${host}]:${port}` : `${host}:${port}`
}

const isFailure = (d) => d?.operation === 'executor_host_job_stop' && d.reason_code === 'EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES'
export const isHostFailureStop = (log) => isFailure(parse(log?.details))

function triggerLabel(path, inline = false) {
  const key = 'systemAlerts.detail.firstTrust' + (inline ? 'InlineTriggers.' : 'Triggers.') + path
  return te(key) ? t(key) : path || '—'
}

function trustSummary(log, d, asset) {
  const params = {
    job_id: d.executor_host_job_id, asset_name: asset, address: hostAddress(d),
    trigger: triggerLabel(d.path),
    user: d.address_token_owner, address_token_name: d.address_token_name,
    time: d.address_set_at ? formatDateTime(d.address_set_at) : '—',
  }
  if (log.action === 'host_key_reused') return t(params.job_id ? `${A}.reused` : `${A}.reusedSingle`, params)
  const key = !params.job_id ? 'trustSingle' : d.after_submit ? 'trustLate' : 'trustJob'
  const title = t(`${A}.${key}`, params)
  if (!d.address_token_id) return title
  return title + t(`${A}.${String(d.address_token_id) === String(log.api_token_id) ? 'sameToken' : 'otherToken'}`, params)
}

/** 不是主機部署的列回 null；kind 為 submit｜retry｜cancel｜debugExport｜start｜end｜trust｜stop */
export function hostAuditInfo(log) {
  const d = parse(log?.details)
  if (!d) return null
  // 結束列的 success 表示已記錄結果，測試是否取消要看 result。
  if (log.action === 'executor_login_check_done' && (isTokenReason(d.result) || d.result === 'EXECUTOR_HOST_AUTHORIZATION_REVOKED'))
    return { kind: 'loginCancelled', d, jobId: d.executor_host_job_id }
  if (d.operation === 'executor_set' && ['attach', 'import'].includes(d.executor_source))
    return { kind: 'attachment', d, jobId: d.executor_host_job_id }
  if (['host_key_first_trust', 'host_key_reused'].includes(log.action) && d.host && d.port) return { kind: 'trust', d, jobId: d.executor_host_job_id }
  if (log.api_token_id && ['auth_rejected', 'auth_rejected_aggregate'].includes(d.event) && d.reason === 'source_not_allowed') {
    return { kind: 'blocked', d }
  }
  if (log.action === 'inventory_scan_done' && d.status === 'cancelled' && isTokenReason(d.failure_reason)) {
    return { kind: 'inventory', d }
  }
  if (isFailure(d) || (d.operation === 'executor_host_job_stop' && isTokenStop(d.reason_code))) return { kind: 'stop', d, jobId: d.job_id }
  if (d.operation === START || d.operation === DONE) {
    return { kind: d.operation === START ? 'start' : 'end', d, host: d.host_action || {}, jobId: d.executor_host_job_id }
  }
  const op = JOB_OPS[d.operation]
  if (!op) return null
  return { kind: op === 'submit' && d.retry_of_job_id ? 'retry' : op, d, host: {}, jobId: d.job_id }
}

/** 由工作在背景寫入的列沒有客戶端位址 */
export function isHostBackgroundRow(log) {
  const info = hostAuditInfo(log)
  return ['start', 'end', 'stop'].includes(info?.kind) || (info?.kind === 'trust' && !!info.jobId)
}

export function hostClientIP(log, detail = false) {
  if (log?.action === 'host_key_mismatch') return log.client_ip || '—'
  const info = hostAuditInfo(log)
  if (info?.kind === 'attachment' && info.d.executor_source === 'attach') return t(`${A}.ipBackground`)
  if (info?.kind === 'trust') {
    // 計劃也能手動執行，connection_ref 無法判別排程。
    return info.jobId ? t(`${A}.ipBackground`) : log.client_ip || '—'
  }
  if (['start', 'end', 'stop'].includes(info?.kind)) return detail ? t(`${A}.ipBackground`) : '—'
  return log?.client_ip
}

export const isHostDebugExport = (log) => hostAuditInfo(log)?.kind === 'debugExport'

// 請求紀錄沒有交易明細。失敗可能發生在取消已提交之後，實際台數由更新紀錄呈現。
export const isHostCancelRequest = (log) => log?.resource === 'executor_host_job' && log.action === 'cancel'

export function isHostTokenStop(log) {
  const info = hostAuditInfo(log)
  return info?.kind === 'stop' && isTokenStop(info.d.reason_code)
}

function notConnected(host) {
  return host.not_connected && (
    ['failed', 'skipped', 'interrupted'].includes(host.item_status) ||
    (host.item_status === 'cancelled' && isTokenReason(host.reason_code))
  )
}

function blockedSource(log, d) {
  const params = { user: log.username, ip: log.client_ip || d.client_ip }
  const aggregate = d.event === 'auth_rejected_aggregate'
    ? t('executorHost.token.aggregate', { count: d.count, first: formatDateTime(d.first_at), last: formatDateTime(d.last_at) }, d.count)
    : ''
  return { params, aggregate }
}

export function hostAuditSummary(log) {
  if (log?.action === 'host_key_mismatch') {
    const d = parse(log.details)
    if (d?.outcome !== 'refused' || d.credentials !== 'not_sent' || !d.path) return ''
    return t(`${A}.mismatch`, { trigger: triggerLabel(d.path, true), asset_name: assetText(log, d) })
  }
  if (isHostCancelRequest(log)) {
    return t(log.status === 'success' ? 'executorHost.audit.cancelRequest' : 'executorHost.audit.cancelRequestFailed', { id: log.resource_id })
  }
  const info = hostAuditInfo(log)
  if (!info) return ''
  const { kind, d, host, jobId: id } = info
  const asset = assetText(log, d)
  if (kind === 'attachment')
    return t(d.executor_source === 'import' ? 'executorHost.attach.auditImport' : 'executorHost.attach.auditJob', {
      job: id,
      account: d.account_username,
      id: '#' + d.credential_id,
    })
  if (kind === 'blocked') {
    const { params, aggregate } = blockedSource(log, d)
    return joinSentences([t('executorHost.token.blocked', params), aggregate])
  }
  if (kind === 'loginCancelled') return reasonView(d.result).title
  if (kind === 'inventory') return t('hostInventory.failure.' + d.failure_reason)
  if (kind === 'trust') return trustSummary(log, d, asset)
  if (kind === 'stop') {
    // 與後端 hostAuthFailureLimit 相同；稽核列只帶原因碼。
    const title = isTokenStop(d.reason_code)
      ? t('executorHost.token.auditStop', { job_id: id, count: d.cancelled_count, reason: t('executorHost.token.reason.' + d.reason_code) }, d.cancelled_count)
      : t(`${A}.failureStop`, { job_id: id, n: 5, count: d.cancelled_count }, d.cancelled_count)
    return d.running_count ? title + t(`${A}.stillRunning`, { running: d.running_count }, d.running_count) : title
  }
  if (kind === 'cancel') return t(`${A}.cancel`, { id, n: d.cancelled_count }, d.cancelled_count)
  if (kind === 'debugExport') return t(`${A}.debugExport`, { id, n: d.exported_count }, d.exported_count)
  if (kind === 'retry') return t(`${A}.retry`, { id: d.retry_of_job_id, n: d.item_count, new: id }, d.item_count)
  if (kind === 'submit') {
    if (d.action === 'attach' && Number.isInteger(d.confirmed_total))
      return t('executorHost.attach.auditSubmit', {
        job: id,
        n: d.item_count,
        m: d.queued,
        k: d.skipped,
        id: '#' + d.shared_credential_id,
        total: d.confirmed_total,
      }, d.item_count)
    if (d.item_count === 1 && d.asset_name) return t(`${A}.submitOne`, { id, action: actionText(d.action), asset })
    const key = d.action === 'provision' ? keyText(d.key_source) : ''
    return t(`${A}.${key ? 'submit' : 'submitPlain'}`, { id, action: actionText(d.action), n: d.item_count, key }, d.item_count)
  }
  if (kind === 'start') {
    const named = ['provision', 'redeploy', 'remove'].includes(host.action) && host.login_username && d.account_username
    return t(`${A}.start.${named ? host.action : 'plain'}`, { id, asset, login: host.login_username, account: d.account_username })
  }
  if (log.status === 'success') return t(`${A}.end.done`, { id, asset })
  const reason = host.reason_code ? reasonView(host.reason_code) : null
  if (notConnected(host)) {
    return t(`${A}.notConnected`, { job_id: id, asset_name: asset, status: t('executorHost.itemStatus.' + host.item_status), reason: isTokenReason(host.reason_code) ? t('executorHost.token.reason.' + host.reason_code) : reason?.title || '—' })
  }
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
  const items = (n) => (Number.isInteger(n) ? t(`${A}.items`, { n }, n) : '—')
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
  if (kind === 'attachment') {
    add(
      'method',
      t(d.executor_source === 'import' ? 'executorHost.attach.importMethod' : 'executorHost.attach.jobMethod', {
        job: id,
      })
    )
    add('accountName', d.account_username)
    add('credential', '#' + d.credential_id)
    if (d.executor_source === 'attach') add('attachConfirmed', d.host_count)
    if (d.import_count) add('importBatch', t('executorHost.attach.importCount', { n: d.import_count }, d.import_count))
    return rows
  }
  if (kind === 'blocked') {
    const { params, aggregate } = blockedSource(log, d)
    add('result', t('executorHost.token.blockedResult'))
    add('reason', t('executorHost.token.blockedReason', params))
    add('aggregate', aggregate)
    add('advice', t('executorHost.token.advice', params))
    return rows
  }
  if (kind === 'loginCancelled') {
    if (id) add('job', '#' + id)
    add('result', reasonView(d.result).title)
    return rows
  }
  if (kind === 'inventory') {
    add('result', t('hostInventory.failure.' + d.failure_reason))
    return rows
  }
  if (kind === 'trust') {
    if (id) add('job', '#' + id)
    add('asset', assetText(log, d))
    add('address', hostAddress(d))
    add('algorithm', d.algorithm)
    add('fingerprint', d.fingerprint)
    add('trigger', triggerLabel(id ? (log.api_token_id ? 'host_job' : 'user_job') : d.path))
    if (d.address_token_id) {
      const same = String(d.address_token_id) === String(log.api_token_id)
      add('setter', t(same ? `${A}.setter` : `${A}.setterOther`, {
        user: d.address_token_owner, token_name: d.address_token_name, time: d.address_set_at ? formatDateTime(d.address_set_at) : '—',
      }))
    }
    return rows
  }
  if (kind === 'stop') {
    add('job', '#' + id)
    add('action', actionText(d.action))
    const tokenStop = isTokenStop(d.reason_code)
    add('reason', tokenStop ? t('executorHost.token.reason.' + d.reason_code) : t(`${A}.failureStopAction`))
    add('cancelled', tokenStop ? t(`${A}.cancelledBeforeStart`, { count: d.cancelled_count }) : d.cancelled_count)
    if (d.running_count) add('running', t(`${A}.runningCount`, { running: d.running_count }))
    if (tokenStop) add('next', t('executorHost.token.stopNext'))
    return rows
  }
  if (kind === 'cancel') {
    add('job', `#${id}`)
    add('action', actionText(d.action))
    add('asset', d.asset_name)
    add('cancelled', d.cancelled_count)
    return rows
  }
  if (kind === 'debugExport') {
    add('job', `#${id}`)
    add('action', actionText(d.action))
    add('count', d.exported_count)
    return rows
  }
  if (kind === 'submit' || kind === 'retry') {
    add('job', `#${id}`)
    if (kind === 'retry') add('retryOf', `#${d.retry_of_job_id}`)
    add('action', actionText(d.action))
    add('count', d.item_count)
    if (d.action === 'attach') {
      add('accountName', d.account_name)
      add('queued', d.queued)
      add('skipped', d.skipped)
      if (d.shared_credential_id) add('credential', '#' + d.shared_credential_id)
      add('attachConfirmed', d.confirmed_total)
      if (typeof d.run_login_check === 'boolean')
        add('contact', t(d.run_login_check ? 'executorHost.attach.auditYes' : 'executorHost.attach.auditNo'))
      return rows
    }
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
  add('job', host.action ? `#${id} ${actionText(host.action)}` : `#${id}`)
  add('asset', assetText(log, d))
  add('login', host.login_username)
  add('account', d.account_username)
  if (host.action === 'provision') add('key', keyField(d.source, d.credential_scope === 'shared' ? d.credential_id : 0))
  if (typeof host.source_restricted === 'boolean') add('source', sourceText(host.source_restricted, host.source_count))
  if (host.action !== 'remove' && typeof host.adopt === 'boolean') add('adopt', yesNo(host.adopt))
  if (kind === 'end') {
    if (notConnected(host)) {
      if (host.reason_code === 'EXECUTOR_HOST_TOKEN_SCOPE_LOST') {
        add('result', t('executorHost.token.scopeResult'))
        add('reason', t('executorHost.token.scopeReason'))
        add('possible', t('executorHost.token.scopePossible', { user: log.username }))
        add('next', t('executorHost.token.scopeAfter'))
        return rows
      }
      add('result', t('executorHost.itemStatus.' + host.item_status))
      if (host.reason_code) add('reason', reasonView(host.reason_code).title)
      return rows
    }
    if (log.status === 'success') add('result', t(`${A}.resultDone`))
    else {
      if (log.status !== 'failure') add('result', t(`${A}.end.unknownReason`))
      if (host.step) add('stoppedAt', stepLabel(host.step, host.action))
      if (host.reason_code) add('reason', reasonView(host.reason_code).title)
      if (PROBE_STATES.includes(host.probe)) add('probe', t(`${A}.probe.${host.probe}`))
    }
  }
  return rows
}
