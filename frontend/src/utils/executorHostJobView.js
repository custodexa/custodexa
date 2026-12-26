// 進度頁的文字組裝。台數、分組與能不能重試都取自伺服器的摘要，這裡只選句子。
import { attachDone, attachReason, attachRetry } from './executorHostAttach'
import { t } from '@/i18n'
import { formatDateTime } from '@/utils/format'
import { allSucceeded, TOKEN_REASONS, isTokenStop, isTokenReason } from '@/constants/executorHostJobs'
import { joinList, joinSentences, reasonView, rulesAlreadyOnHost } from '@/utils/executorHostText'

const J = 'executorHost.job'

function keyText(job) {
  if (job.key_source === 'generate') return t('executorHost.wizard.sum.keyGenerate')
  if (job.key_source === 'generate_shared') {
    return job.shared_credential ? t(`${J}.meta.keyShared`, { name: job.shared_credential.name }) : t(`${J}.meta.keySharedNew`)
  }
  if (job.key_source !== 'shared') return ''
  return job.shared_credential && !job.shared_credential_hidden
    ? t(`${J}.meta.keyShared`, { name: job.shared_credential.name })
    : t(`${J}.meta.keyHidden`)
}

function sourceText(job) {
  if (job.source_mode === 'keep') return t(`${J}.meta.sourceKeep`)
  if (job.source_mode === 'apply') return t(`${J}.meta.sourceApply`, { n: job.source_count })
  return job.source_mode === 'none' ? t('executorHost.source.none') : ''
}

/**
 * 頁首的摘要列。沒有的項目不列，不寫成「—」。
 * @param {string} loginName 指定登入帳號時，由項目讀到的帳號名
 * @returns {{ key: string, value: string, mono?: boolean, time?: string }[]}
 */
export function jobMeta(job, loginName = '') {
  const rows = [
    { key: 'by', value: initiator(job) },
    { key: 'submitted', time: job.created_at },
  ]
  if (job.action === 'attach') {
    const credential = job.shared_credential_hidden ? null : job.shared_credential
    const label = [credential?.id && '#' + credential.id, credential?.name].filter(Boolean).join(' ')
    return [
      ...rows,
      { key: 'credential', value: label },
      { key: 'account', value: job.account_name, mono: true },
      { key: 'confirmed', value: Number.isInteger(job.confirmed_total) && String(job.confirmed_total) },
      { key: 'after', value: t(job.run_login_check ? 'executorHost.attach.after' : 'executorHost.attach.off') },
      { key: 'ended', time: job.ended_at },
    ].filter((r) => r.value || r.time)
  }
  if (job.action !== 'verify') {
    rows.push(job.login_account_origin === 'specified'
      ? { key: 'login', value: loginName, mono: true }
      : { key: 'login', value: t('executorHost.login.batch') })
  }
  rows.push({ key: 'key', value: keyText(job) })
  if (job.action === 'provision') rows.push({ key: 'account', value: job.account_name, mono: true })
  rows.push({ key: 'source', value: sourceText(job) })
  if (job.action === 'provision') {
    rows.push({ key: 'after', value: t(`executorHost.wizard.sum.${job.run_inventory ? 'afterBoth' : 'afterCheck'}`) })
  }
  if (Number.isInteger(job.confirmed_total)) rows.push({ key: 'confirmed', value: String(job.confirmed_total) })
  if (job.adopt) rows.push({ key: 'adopt', value: t('executorHost.audit.yes') })
  rows.push({ key: 'ended', time: job.ended_at })
  return rows.filter((r) => r.value || r.time)
}

/** 自動停下的兩段說明；兩個台數相等才寫「也都失敗」 */
export function autoStopText(stop) {
  const flight = stop.in_flight_count > 0
    ? t(stop.in_flight_failed === stop.in_flight_count ? `${J}.stop.flightAll` : `${J}.stop.flight`, {
      m: stop.in_flight_count, f: stop.in_flight_failed,
    })
    : ''
  const some = stop.cancelled_count > 0
  return {
    title: t(`${J}.stop.title`, { t: stop.threshold }),
    what: joinSentences([some && t(`${J}.stop.rest`, { n: stop.cancelled_count }, stop.cancelled_count), flight, t(`${J}.stop.guess`)]),
    next: joinSentences([t(`${J}.stop.why`), some && t(`${J}.stop.back`, { n: stop.cancelled_count }, stop.cancelled_count)]),
  }
}

/** 結束後的結論；全部成功才是成功色。已取消與自動停下另有說明，不用這一塊 */
export function endText(job) {
  const counts = job.counts || {}
  if (allSucceeded(job)) {
    return { tone: 'success', title: t(`${J}.end.ok`, { ok: job.item_count }, job.item_count) }
  }
  const parts = ['succeeded', 'failed', 'interrupted', 'skipped', 'cancelled']
    .filter((s) => counts[s] > 0)
    .map((s) => t(`${J}.end.part.${s}`, { n: counts[s] }))
  return { tone: 'info', title: t(`${J}.end.title`, { parts: joinList(parts) }) }
}

/** 主機名稱清單：伺服器至多給前 5 台，其餘以總台數帶過 */
export function hostNames({ count, assets }) {
  const names = joinList((assets || []).map((a) => a.name || a.host))
  const rest = count - (assets || []).length
  return rest > 0 ? t(`${J}.more`, { names, n: count, m: rest }) : names
}

export function notReadyBody(n) {
  const parts = [['host', n.host_failed], ['interrupted', n.interrupted], ['check', n.login_check_failed]]
    .filter(([, count]) => count > 0)
    .map(([key, count]) => t(`${J}.notReady.part.${key}`, { n: count }, count))
  return t(`${J}.notReady.body`, { parts: joinList(parts), n: n.count }, n.count)
}

const CHECK_FIRST = ['credential_check', 'host_check']
export const needsCheckFirst = (group) => CHECK_FIRST.includes(group.category)
const sum = (groups) => groups.reduce((n, g) => n + g.count, 0)

/** 重試按鈕旁的說明；primary 表示還有連線過而沒完成的台數 */
export function retryNote(groups) {
  const check = sum(groups.filter(needsCheckFirst))
  const notStarted = sum(groups.filter((g) => g.category === 'not_started'))
  const ready = sum(groups) - check - notStarted
  const n = ready + check
  let text = ''
  if (ready && check) text = t(`${J}.retryNote`, { n, a: ready, b: check })
  else if (ready) text = t(`${J}.retryNoteReady`, { n }, n)
  else if (check) text = t(`${J}.retryNoteCheck`, { n }, n)
  return { primary: n > 0, text: joinSentences([text, notStarted && t(`${J}.notStartedNote`, { n: notStarted }, notStarted)]) }
}

const isHostCheck = (group) => group.category === 'host_check'

/**
 * 原因分組的標題與下一步。
 * 規則檔沒能還原的那一類共用同一句標題；同時有兩種以上時附上各自的原因，免得兩列一模一樣。
 * 不認得的原因碼附上代碼，讓兩種不認得的原因分得開。
 */
export function groupView(group, groups = [], action = '') {
  const special = action === 'attach' && attachReason(group.reason_code)
  if (special) return { title: special, detail: '' }
  const reason = reasonView(group.reason_code)
  if (isHostCheck(group)) {
    const several = groups.filter(isHostCheck).length > 1
    return {
      title: joinList([t(`${J}.group.hostCheckTitle`), several && reason.title]),
      detail: t(`${J}.group.hostCheckBody`),
    }
  }
  return {
    title: reasonTitle(group.reason_code),
    detail: rulesAlreadyOnHost(group.reason_code, action) ? '' : reason.detail,
  }
}

/** 單獨出現（沒有說明句）時的原因名稱 */
export function reasonTitle(code) {
  const { title, known } = reasonView(code)
  return known ? title : joinList([title, code])
}

/** 重試對話框裡一組的名稱 */
export const retryGroupTitle = (group, groups, action = '') =>
  isTokenReason(group.reason_code)
    ? t(`executorHost.token.notStarted.${group.reason_code}`)
    : group.reason_code === 'EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES'
      ? t('executorHost.retry.autoStopped')
      : groupView(group, groups, action).title

/**
 * 重試對話框下方的說明：沿用什麼、幾台會寫入主機、幾台只重做測試登入、幾台只清除平台設定。
 * 台數由所選各組的欄位相加；strong 標出會寫入主機的句子。
 * 移除另給主機上會執行的台數（要操作者確認的那個數字），兩處寫的才會一致。
 */
export function retrySummary(job, selected, removeCount = null) {
  const R = 'executorHost.retry'
  const total = (field) => selected.reduce((n, g) => n + (g[field] || 0), 0)
  if (job.action === 'attach') return attachRetry(job, total)
  const apply = job.source_mode === 'apply'
  const usesShared = ['shared', 'generate_shared'].includes(job.key_source)
  const write = removeCount ?? total('host_write_count')
  const rewrite = total('login_rejected_rewrite_count')
  const checkOnly = total('check_only_count')
  const clearOnly = total('clear_only_count')
  const fresh = selected.filter((g) => g.host_write_count > 0).every((g) => g.category === 'not_started')

  let intro = 'intro'
  if (usesShared) intro += job.shared_credential && !job.shared_credential_hidden ? 'Key' : 'KeyHidden'
  if (apply) intro += 'Apply'

  const lines = [{ text: t(`${R}.${intro}`, { key: job.shared_credential?.name || '' }), strong: false }]
  if (job.api_token) lines.push({ text: t('executorHost.token.byYou'), strong: false })
  if (write > rewrite) {
    lines.push({ text: t(`${R}.${fresh ? 'fresh' : 'write'}.${job.action}`, { n: write - rewrite }, write - rewrite), strong: true })
  }
  if (rewrite) lines.push({ text: t(`${R}.rewrite`, { n: rewrite }, rewrite), strong: true })
  if (write && apply) lines.push({ text: t(`${R}.useCurrentList`), strong: false })
  if (checkOnly) lines.push({ text: t(`${R}.checkOnly`, { n: checkOnly }, checkOnly), strong: false })
  if (clearOnly) lines.push({ text: t(`${R}.clearOnly`, { n: clearOnly }, clearOnly), strong: false })
  return lines
}

export function tokenName(token) {
  return token?.name?.trim() || (token?.id ? '#' + token.id : '—')
}

export function initiator(job) {
  return job?.api_token
    ? t('executorHost.token.via', { user: job.initiated_by_name, name: tokenName(job.api_token) })
    : job?.initiated_by_name
}

const impact = { provision: 'provision', redeploy: 'provision', verify: 'verify', remove: 'remove' }
export function tokenStopText(job) {
  const stop = job.token_stop
  if (!isTokenStop(stop?.reason_code)) return null
  const key = TOKEN_REASONS[stop.reason_code]
  const { running, succeeded, interrupted } = job.counts || {}
  const params = {
    name: tokenName(job.api_token), time: formatDateTime(stop.at), running: stop.in_flight_count,
    failed: stop.in_flight_failed, interrupted, cancelled: stop.cancelled_count, done: succeeded,
  }
  const attach = job.action === 'attach'
  if (attach && job.attach_counts) params.done = attachDone(job.attach_counts)
  const text = (k, quantity) => t(`executorHost.token.${k}`, params, quantity)
  const lines = []
  if (params.running) {
    if (running) lines.push(text('running', params.running))
    else if (interrupted) {
      lines.push(text('interrupted'))
      if (params.failed) lines.push(text('flightFailed'))
    } else lines.push(text(params.failed ? 'someFailed' : 'allOk', params.running))
  }
  if (params.cancelled) lines.push(text('remaining', params.cancelled))
  if (attach && params.done) lines.push(text(job.run_login_check ? 'impact.attachCheck' : 'impact.attach', params.done))
  if (attach ? job.run_login_check : job.run_inventory && ['provision', 'verify'].includes(job.action))
    lines.push(text('inventory'))
  if (succeeded && impact[job.action]) lines.push(text('impact.' + impact[job.action], params.done))
  if (key !== 'revoked') lines.push(text('extra.' + key))
  lines.push(text('next'))
  return { title: text('titles.' + key), lines }
}
