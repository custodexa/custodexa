import { t } from '@/i18n'
import { canEnter, ENTRY_RULES } from '@/router/entryRules'
import { actionLabel } from '@/utils/executorHostText'

export const SECRET_TYPE = 'api_token_executor_own_secret'
const labels = {
  inline: '',
  convert: 'Convert',
  shared_credential: 'Shared',
  host_job: 'SharedJob',
  import: 'SharedImport',
}
const text = (key, quantity, args = {}) => t('systemAlerts.detail.' + key, args, quantity)

export function executorLink(d, scenario) {
  const id = String(d.target_id || '')
  if (scenario === 'import') {
    return d.request_id && canEnter(ENTRY_RULES['/audit-logs'])
      ? {
          to: { path: '/audit-logs', query: { tab: 'logs', request_id: d.request_id } },
          text: text('attachViewImportAudit'),
        }
      : null
  }
  if (!/^[1-9]\d*$/.test(id)) return null
  if (scenario === 'host_job') {
    return d.target_kind === 'executor_host_job' &&
      id === d.params.job_id &&
      canEnter(ENTRY_RULES['/executor-host-jobs'])
      ? { to: '/executor-host-jobs/' + id, text: text('attachViewJob', undefined, { job_id: id }) }
      : null
  }
  return d.target_kind === 'asset' && canEnter(ENTRY_RULES['/assets'])
    ? { to: { path: '/assets', query: { edit: id, focus: 'executor' } }, text: text('viewExecutor') }
    : null
}

export function executorSecretAlert(d) {
  if (d?.alert_type !== SECRET_TYPE) return null
  const p = d.params || {}
  const scenario = p.scenario
  const batch = scenario === 'import'
  const job = scenario === 'host_job'
  if (!Object.hasOwn(labels, scenario) || (!batch && !['private_key', 'password'].includes(p.secret_type))) return null
  const kind = p.secret_type === 'private_key' ? 'Key' : 'Password'
  const title = batch ? 'Import' : scenario === 'inline' ? kind : 'Convert' + kind
  const body = {
    inline: kind === 'Key' ? '' : kind,
    convert: 'Convert' + kind,
    import: 'Import',
    shared_credential: kind === 'Key' ? 'SharedKey' : 'SharedSinglePassword',
    host_job: kind === 'Key' ? 'SharedJobKey' : 'SharedPassword',
  }[scenario]
  const params = {
    ...p,
    actor: d.actor || p.actor || '',
    action: job ? actionLabel(p.action) : '',
    secret_type: batch ? '' : text('inlineSecretTypes.' + p.secret_type),
  }
  const rows = []
  const add = (key, value) => rows.push({ label: text(key), value })
  add('actorLabel', params.actor)
  add('attachToken', p.token_name)
  if (job) add('firstTrustJob', '#' + p.job_id + ' ' + params.action)
  if (job || batch)
    add(job ? 'inlineSecretJobAssets' : 'inlineSecretImportAssets', text('count', undefined, { count: p.asset_count }))
  else add('attachAsset', p.asset_name)
  if (batch) add('inlineSecretImportCredentials', text('attachCredentialCountValue', undefined, { count: p.credential_count }))
  else {
    if (p.source === 'shared_credential') add('inlineSecretCredential', p.credential_name)
    add('inlineSecretType', params.secret_type)
  }
  if (['inline', 'convert', 'shared_credential'].includes(p.source))
    add('inlineSecretSource', text('inlineSecretSources.' + p.source, undefined, params))
  if (!job && ['set', 'replace', 'import'].includes(p.change))
    add('inlineSecretChange', text('inlineSecretChanges.' + p.change))
  return {
    rows,
    link: executorLink(d, scenario),
    summary: text('inlineSecretSummary' + labels[scenario], Number(p.asset_count), params),
    warnTitle: text('inlineSecretWarnTitle' + title),
    warnBody: text('inlineSecretWarnBody' + body),
  }
}
