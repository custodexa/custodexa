import { t } from '@/i18n'
import { HOST_JOB_ACTIONS, supportsHostJob } from '@/constants/executorHostJobs'

const M = 'executorHost.batch.menu'

// 有沒有專用帳號之外，還有各動作自己的前提；都取自讀取專用帳號的回應
function configuredReason(action, executor) {
  if (action === 'provision') return `${M}.has`
  const deployment = executor.deployment?.status || 'none'
  if (action === 'remove' && deployment === 'none') return 'executorHost.deployment.origin.none'
  if (action !== 'redeploy') return ''
  if (deployment === 'pending') return 'executorHost.deployment.state.pending'
  if (executor.secret_type !== 'ssh_key') return 'executorHost.deployment.blockedPassword'
  return executor.has_public_key ? '' : 'executorHost.deployment.blockedNoKey'
}

/** 列尾選單的四個動作；reason 非空即停用。不知道狀態時四個都停用，不猜；不支援的主機不查詢，只寫不支援。 */
export function hostMenuItems(asset, status, executor) {
  return HOST_JOB_ACTIONS.filter((action) => action !== 'attach').map((action) => {
    let key = ''
    if (!supportsHostJob(asset)) key = `${M}.unsupported`
    else if (status !== 'ready') key = status === 'loading' ? `${M}.loading` : `${M}.loadFailed`
    else if (executor?.latest_host_item && ['queued', 'running'].includes(executor.latest_host_item.status)) key = 'executorHost.entry.activeJob'
    else if (executor?.configured) key = configuredReason(action, executor)
    else if (action !== 'provision') key = `${M}.hasNot`
    return { action, reason: key ? t(key) : '' }
  })
}
