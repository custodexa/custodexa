import { t, te } from '@/i18n'
import { joinSentences, reasonView } from './executorHostText'

const tr = (key, quantity, params = {}) => t('executorHost.attach.' + key, params, quantity)
export const attachPassed = (c) =>
  (c.inventory_started || 0) + (c.inventory_not_accepted || 0) + (c.inventory_cancelled || 0)
export const attachDone = (c) => attachPassed(c) + (c.login_failed || 0) + (c.untested || 0)

export function attachReason(code) {
  if (code === 'EXECUTOR_HOST_LOGIN_CHECK_FAILED') return tr('login_failed')
  if (code === 'EXECUTOR_HOST_INTERRUPTED') return tr('interrupted')
  return ''
}

export function attachRetry(job, total) {
  const key = !job.shared_credential_hidden && job.shared_credential?.name
  const lines = [{ text: tr(key ? 'reuse' : 'hidden', undefined, { key }) }]
  if (job.api_token) lines.push({ text: t('executorHost.token.byYou') })
  const first = total('attach_count')
  if (first)
    lines.push({
      text: tr(
        !job.run_login_check ? 'retryOnly' : first === total('count') ? 'retryAttachAll' : 'retryAttachSome',
        first,
        {
          n: first,
        }
      ),
    })
  const check = total('check_only_count')
  if (check) lines.push({ text: t('executorHost.retry.checkOnly', { n: check }, check) })
  for (const [field, k] of [
    ['inventory_only_count', 'retryScan'],
    ['already_accepted_count', 'retryDone'],
  ]) {
    const n = total(field)
    if (n) lines.push({ text: tr(k, n, { n }) })
  }
  return lines
}

export function attachStop(job) {
  const { cancelled_count: n, in_flight_count: k, in_flight_passed: passed } = job.auto_stop
  let flight = 'flight'
  if (job.status === 'completed') flight = passed == null ? 'flightDone' : passed === 0 ? 'nonePassed' : 'somePassed'
  const id = job.shared_credential?.id
  return {
    title: tr('stop', undefined, { n }),
    what: id && !job.shared_credential_hidden ? tr('stopBody', undefined, { id: '#' + id }) : t('executorHost.job.stop.why'),
    next: k ? tr(flight, k, { k, m: passed }) : '',
  }
}

export function attachEnd(job) {
  const c = job.attach_counts
  const n = job.item_count
  const a = attachDone(c)
  const m = n - (c.precheck_skipped || 0)
  const p = attachPassed(c)
  const success =
    a === n && (!job.run_login_check || c.inventory_started === a) && !job.counts?.failed && !job.counts?.interrupted
  if (!job.run_login_check && success && !job.out_of_scope_asset_count && job.account_name)
    return { title: tr('complete', n, { n, account: job.account_name }), hint: tr('completeHint'), tone: 'success' }
  return {
    title: job.run_login_check
      ? tr('end', undefined, { n, m, a, p })
      : c.attach_failed
        ? tr('onlyFailed', undefined, { n, a, failed: c.attach_failed })
        : tr('counts', undefined, { n, m, k: n - m }),
    hint: job.run_login_check && (p || c.login_failed) ? tr('endHint') : '',
    tone: success ? 'success' : 'info',
  }
}

export function attachExplanation(item, job, plain) {
  const result = item.attach_result
  const code = item.reason_code
  const registered =
    item.steps?.some((s) => s.step === 'register' && s.result === 'ok') ||
    ['untested', 'login_failed', 'inventory_not_accepted', 'inventory_started', 'inventory_cancelled'].includes(result)
  if (item.status === 'cancelled') {
    const reason =
      !code || code === 'EXECUTOR_HOST_CANCELLED_BY_USER' ? t('executorHost.item.cancelled') : reasonView(code).title
    return plain(reason, [tr(registered ? 'cancelOld' : 'cancelNew')])
  }
  if (item.status === 'skipped' && code === 'EXECUTOR_HOST_SKIP_EXECUTOR_EXISTS')
    return plain(tr('existsTitle'), [tr(result === 'runtime_skipped' ? 'during' : 'before')])
  if (
    item.status === 'interrupted' &&
    (result === 'inventory_started' || (item.inventory_scan_id && !item.inventory_cancelled))
  )
    return plain(tr('interruptedTitle'), [tr('interruptedHint')])
  if (result === 'inventory_not_accepted') {
    const r = reasonView('EXECUTOR_HOST_INVENTORY_NOT_ACCEPTED')
    return plain(r.title, [r.detail])
  }
  if (item.status === 'interrupted' && !item.inventory_cancelled)
    return plain(tr('interrupted'), [tr(registered ? 'attached' : 'notAttached')])
  if (item.status === 'failed' && registered && item.login_check?.code) {
    const account = item.executor_username || job.account_name || '—'
    const reason = job.attach_credential?.deploy_block_reason
    if (item.login_check.code === 'RULE_EXECUTOR_CHECK_LOGIN_FAILED') {
      const hint = reason
        ? joinSentences([tr('attachedNote'), t('assets.bulk.executor.' + reason + 'Prepare', { account })])
        : tr('rejectedNote')
      return {
        ...plain(tr('rejected', undefined, { account }), [hint], 'warning'),
        notAdvised: item.retry_category === 'credential_check',
      }
    }
    const key = 'apiError.' + item.login_check.code
    return plain(tr('login_failed'), [te(key) ? t(key, { account }) : item.login_check.code], 'warning')
  }
  if (item.status === 'failed' && registered) return plain(tr('untested'), [reasonView(code).detail], 'warning')
  if (item.status === 'failed') return plain(reasonView(code).title, [tr('notAttached')], 'warning')
}

export function failureNotes(job) {
  const account = job.account_name || '—'
  const counts = job.attach_login_failures || {}
  const deployable = job.attach_credential?.deployable
  const notes = []
  for (const [code, n] of Object.entries(counts)) {
    if (!n) continue
    if (code === 'RULE_EXECUTOR_CHECK_LOGIN_FAILED')
      notes.push(tr(deployable ? 'keyRefused' : 'refused', undefined, { account, n }))
    else if (code === 'RULE_EXECUTOR_CHECK_CONNECTION_FAILED') notes.push(tr('unreachable', undefined, { n }))
    else if (code === 'RULE_EXECUTOR_CHECK_ESCALATION_DENIED') notes.push(tr('noSudo', n, { n }))
    else
      notes.push(
        t('assets.bulk.executor.quantity', n) +
          ' · ' +
          (te('apiError.' + code) ? t('apiError.' + code, { account }) : code)
      )
  }
  if (deployable && notes.length) notes.push(tr('deployEffect'))
  return joinSentences(notes)
}
