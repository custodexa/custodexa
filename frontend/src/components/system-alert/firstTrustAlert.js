import { t, te } from '@/i18n'
import { actionLabel } from '@/utils/executorHostText'
import { formatDateTime } from '@/utils/format'

export const FIRST_TRUST_TYPE = 'api_token_host_key_first_trust'
const summaries = {
  token_call: 'Summary',
  address_setter: 'AddressSummary',
  token_job: 'JobSummary',
  token_job_late: 'LateSummary',
  user_job: 'JobSummaryByUser',
  user_job_many: 'JobSummaryByUserMany',
  user_job_late: 'LateSummaryByUser',
}

// Date.parse 會把 2 月 30 日進位到 3 月。日誌篩選只能使用有效的送出時間。
export function trustLogLink(start, now = new Date()) {
  if (typeof start !== 'string' || !/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(start)) return null
  const day = start.slice(0, 10)
  if (!Number.isFinite(Date.parse(start)) || new Date(day).toISOString().slice(0, 10) !== day) return null
  return { path: '/audit-logs', query: { tab: 'logs', action: 'host_key_first_trust', start_time: start, end_time: now.toISOString() } }
}

export function firstTrustAlert(d, canJob, canAsset, canAudit) {
  if (d?.alert_type !== FIRST_TRUST_TYPE) return null
  const p = d.params || {}
  if (typeof p.scenario !== 'string' || !Object.hasOwn(summaries, p.scenario)) return null
  const job = p.scenario.includes('job')
  const late = p.scenario.endsWith('_late')
  const user = p.scenario.startsWith('user_')
  const trigger = job ? (user ? 'user_job' : 'host_job') : p.path
  const prefix = 'systemAlerts.detail.firstTrust'
  const triggerKey = prefix + 'Triggers.' + trigger
  const inlineKey = prefix + 'InlineTriggers.' + trigger
  const triggerLabel = te(triggerKey) ? t(triggerKey) : trigger || '—'
  const values = {
    ...p, actor: d.actor || '—', asset_name: p.asset_name || '—', action: actionLabel(p.action),
    trigger: te(inlineKey) ? t(inlineKey) : triggerLabel,
    address_set_at: p.address_set_at ? formatDateTime(p.address_set_at) : '—',
  }
  const text = (key, quantity) => t(prefix + key, values, quantity)
  const rows = []
  const add = (key, content) => {
    const [value, note] = String(content || '—').split('\n')
    rows.push({ label: t('systemAlerts.detail.' + key), value, note })
  }
  add('actorLabel', values.actor)
  if (p.scenario.startsWith('token_')) add('attachToken', p.token_name)
  if (job) {
    add('firstTrustJob', text('JobValue', Number(p.item_count)))
    if (late) {
      add('firstTrustKind', text(canJob ? 'KindValue' : 'KindNoAccess'))
      add('firstTrustLateAsset', values.asset_name)
    } else {
      add('firstTrustNoRecord', t(prefix + 'NoRecordValue', { count: p.asset_count }))
      if (Number(p.address_asset_count) > 0) {
        const value = text(Number(p.address_token_count) === 1 ? 'AddressByTokenValueOne' : 'AddressByTokenValue')
        add('firstTrustAddressByToken', canJob ? value : value.split('\n')[0])
      }
    }
  } else add('attachAsset', values.asset_name)
  if ((!job || late) && p.address_token_name) {
    const other = late && !user && p.token_id !== p.address_token_id
    const setter = text(user ? 'AddressSetterByUser' : other ? 'AddressSetterOther' : 'AddressSetterValue')
    const same = p.token_id && p.token_id === p.address_token_id
    add('firstTrustAddressSetter', same ? setter.split('\n')[0] : setter)
  }
  add('firstTrustTrigger', triggerLabel)
  const id = String(d.target_id)
  let link = null
  if (/^[1-9]\d*$/.test(id)) {
    if (job && canJob && d.target_kind === 'executor_host_job' && id === String(p.job_id)) link = { path: '/executor-host-jobs/' + id, hash: '#first-trust' }
    if (!job && canAsset && d.target_kind === 'asset') link = { path: '/assets', query: { edit: id, focus: 'host-key' } }
  }
  const noAccess = job && !canJob
  const showLogs = noAccess && canAudit && !!trustLogLink(p.job_submitted_at)
  const accessKey = user && canAudit ? 'NoJobAccessByUser' : showLogs ? 'NoJobAccess' : 'NoDestinations'
  const warning = late ? 'WarnBodyLate' : 'WarnBodyJob'
  return {
    summary: text(summaries[p.scenario] + (late && noAccess ? 'NoAccess' : ''), Number(p.item_count)), rows,
    noAccess, showLogs, accessNote: noAccess ? text(accessKey) : '',
    logsText: text(user ? 'ViewLogsByUser' : 'ViewLogs'),
    warnTitle: text(job ? 'WarnTitleJob' : 'WarnTitle'),
    warnBody: text(!job ? 'WarnBody' : warning + (noAccess ? 'NoAccess' : '')),
    link, linkText: text(job ? 'ViewJob' : 'ViewHostKey'),
  }
}
