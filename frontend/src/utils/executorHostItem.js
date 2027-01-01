// 一台主機的結果換成要顯示的標題與說明。逐台表與單台區塊共用。
// 台數、分類、是否可重試、是否尚未就緒都取自伺服器欄位，這裡只決定用哪幾句。
import { attachExplanation } from './executorHostAttach'
import { t, te } from '@/i18n'
import { itemReasonView, joinSentences, loginCheckText, reasonView, removedAdoptedText, ruleNotRestored, rulesAlreadyOnHost } from '@/utils/executorHostText'

import { isTokenReason } from '@/constants/executorHostJobs'

export function cancelledScan(item, job) {
  const code = item.inventory_cancelled?.reason_code
  if (!['provision', 'verify', 'attach'].includes(job?.action) || !isTokenReason(code)) return ''
  return t('executorHost.token.noScan', { reason: t(`executorHost.token.reason.${code}`) })
}

const T = 'executorHost.item'

function doneText(action, runInventory) {
  const suffix = runInventory === false && ['provision', 'verify'].includes(action) ? 'NoInventory' : ''
  const key = `${T}.done.${action}${suffix}`
  return te(key) ? t(key) : t(`${T}.done.unknown`)
}

function successText(item, job, scan) {
  if (job?.action === 'attach') {
    const key = !job.run_login_check ? 'attachOnly' : scan ? 'attachNoInventory' : 'attach'
    return t(`${T}.done.${key}`)
  }
  if (job?.action === 'remove') return removedText(item)
  return doneText(job?.action, scan ? false : job?.run_inventory)
}

// 刪了整個帳號或只拿掉平台加上的部分，以主機這次回報的為準；沒有回報時不說帳號已刪除
function removedText(item) {
  if (item.host_origin === 'created') return t(`${T}.done.remove`)
  const account = item.executor_username
  if (item.host_origin === 'adopted' && account) return removedAdoptedText(item, account)
  return t('executorHost.single.removedUnknown')
}

/**
 * @param {object} item 伺服器回的項目
 * @param {{ action: string, run_inventory?: boolean, source_mode?: string }} job
 * @returns {{ title: string, lines: string[], tone: ''|'warning'|'muted', notAdvised: boolean }}
 *   notAdvised：伺服器把它分在「先確認再重試」的類別
 */
export function itemExplain(item, job) {
  const plain = (title, lines = [], tone = '') => ({ title, lines: lines.filter(Boolean), tone, notAdvised: false })
  if (job?.action === 'attach' && item) {
    const specific = attachExplanation(item, job, plain)
    if (specific) return specific
  }
  switch (item?.status) {
    case 'queued':
      return plain(t(`${T}.queued`), [], 'muted')
    case 'running':
      return plain('')
    case 'succeeded': {
      const scan = cancelledScan(item, job)
      const result = successText(item, job, scan)
      const at = Date.parse(job?.token_stop?.at)
      const before = Date.parse(item.started_at) <= at && (!item.ended_at || Date.parse(item.ended_at) > at)
      return plain(before ? t('executorHost.token.before', { result }) : result, [scan])
    }
    case 'skipped': {
      const r = reasonView(item.reason_code)
      return plain(t(`${T}.skipped`, { reason: r.title }), [joinSentences([t(`${T}.skippedNote`), r.detail])])
    }
    case 'cancelled':
      return cancelled(item, plain, job)
    case 'interrupted':
      if (job?.action === 'attach' && item.inventory_cancelled)
        return plain(t('executorHost.item.done.attachNoInventory'), [cancelledScan(item, job)])
      return stopped(item, job)
    default:
      return stopped(item, job)
  }
}

function cancelled(item, plain, job) {
  if (isTokenReason(item.reason_code)) {
    const reason = reasonView(item.reason_code)
    let detail = t(job?.action === 'provision' ? 'executorHost.token.notCreated' : 'executorHost.token.unchanged')
    if (job?.retry_of_job_id && job.action !== 'verify') detail = t('executorHost.token.retry', { id: job.retry_of_job_id })
    else if (job?.retry_of_api_token && job.action !== 'verify') detail = reason.detail
    return plain(reason.title, [detail])
  }
  // 沒有原因碼、或由人取消：寫沒有連線、兩邊都維持原樣
  if (!item.reason_code || item.reason_code === 'EXECUTOR_HOST_CANCELLED_BY_USER') {
    return plain(t(`${T}.cancelled`), [t(`${T}.cancelledNote`)])
  }
  const r = reasonView(item.reason_code)
  return plain(r.title, [r.detail])
}

function stopped(item, job) {
  const r = itemReasonView(item)
  const account = item.executor_username || ''
  let title = r.title
  const lines = []
  if (item.outcome_unknown && !r.known) {
    title = t('executorHost.single.unknownTitle')
    lines.push(t('executorHost.single.unknownBody'))
  }
  const checkText = item.failed_step === 'login_check' ? loginCheckText(item.login_check?.code, account) : ''
  if (item.current_default_username) {
    lines.push(t(`${T}.defaultChanged`, { old: item.login_account?.username || '—', now: item.current_default_username }))
  } else if (checkText) {
    lines.push(checkText)
    if (item.source_restricted) lines.push(t(job?.source_mode === 'apply' ? `${T}.checkSource` : `${T}.checkSourceKeep`))
  } else if (!ruleNotRestored(item) && !rulesAlreadyOnHost(item.reason_code, item.action || job?.action)) {
    lines.push(r.detail)
  }
  if (item.reverted) lines.push(t('executorHost.job.group.revertedNote'))
  if (item.not_ready) {
    // 測試登入沒通過時，主機上的東西都在，只寫影響；其他情形先說平台上已經設定了
    if (item.failed_step !== 'login_check') lines.push(t(`${T}.notReady`))
    // 測試登入沒通過又沒有細節時，原因說明本身已經寫了影響
    if (checkText || item.failed_step !== 'login_check') lines.push(t('executorHost.single.impact'))
  }
  return {
    title,
    lines: [joinSentences(lines)],
    tone: item.not_ready || item.outcome_unknown ? 'warning' : '',
    notAdvised: item.retry_category === 'credential_check' || item.retry_category === 'host_check',
  }
}
