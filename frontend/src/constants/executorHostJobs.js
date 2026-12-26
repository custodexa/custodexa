import { isWindowsFamily } from '@/constants/assetExecutor'

// 專用帳號主機部署的列舉與上限。值與後端一致，完備性由單元測試對照後端常數。
// 原因碼不在這裡列舉：分組、台數與能不能重試都由伺服器回，前端只查說明文字。

export const HOST_JOB_ACTIONS = ['provision', 'redeploy', 'remove', 'verify', 'attach']
export const HOST_ITEM_STATUSES = ['queued', 'running', 'succeeded', 'failed', 'skipped', 'cancelled', 'interrupted']
export const HOST_KEY_SOURCES = ['generate', 'generate_shared', 'shared']
export const HOST_FLAGS = [
  'external_name_service', 'rule_file_kept', 'rule_restore_failed',
  'sudoers_file_mode', 'shadow_entry_left', 'script_head_lost',
]
export const RETRY_CATEGORIES = ['ready', 'credential_check', 'host_check', 'not_started']

// 一次送出的台數上限
export const MAX_JOB_ASSETS = 500
export const DEFAULT_ACCOUNT_NAME = 'custodexa-exec'
const ACCOUNT_NAME_RE = /^[a-z_][a-z0-9_-]{0,31}$/
export const isValidAccountName = (name) => ACCOUNT_NAME_RE.test(name)

// 每種動作在畫面上的步驟。伺服器另有 record（寫回平台紀錄）一步，畫面併入「在主機上」那一段
const ACTION_STEPS = {
  provision: ['register', 'connect', 'host', 'login_check', 'inventory'],
  redeploy: ['connect', 'host', 'login_check'],
  remove: ['connect', 'host', 'clear'],
  attach: ['register', 'login_check', 'inventory'],
  verify: ['login_check', 'inventory'],
}
export function hostJobSteps(action, runInventory = true) {
  if (action === 'attach' && runInventory === false) return ['register']
  const steps = ACTION_STEPS[action] || []
  return runInventory === false ? steps.filter((s) => s !== 'inventory') : steps
}

export const isHostJobActive = (job) => job?.status === 'running'

const ITEM_STATUS_TYPES = {
  queued: 'info', running: 'primary', succeeded: 'success', failed: 'danger',
  skipped: 'info', cancelled: 'info', interrupted: 'warning',
}
export function itemStatusView(status) {
  const type = ITEM_STATUS_TYPES[status]
  return type ? { key: status, type } : { key: 'unknown', type: 'info' }
}

// 全部成功：範圍外的台數看不到結果，有的話一律不算
export const allSucceeded = (job) =>
  job.item_count > 0 && !job.out_of_scope_asset_count && job.counts?.succeeded === job.item_count

/**
 * 工作狀態標籤。全部成功才算「已完成」用成功色；結束而有失敗、中斷或略過的寫「已結束」用中性色，
 * 免得把沒做完的工作讀成成功。有看不到的台數時不知道它們的結果，同樣不寫「已完成」。
 */
export const TOKEN_REASONS = {
  EXECUTOR_HOST_TOKEN_REVOKED: 'revoked',
  EXECUTOR_HOST_TOKEN_EXPIRED: 'expired',
  EXECUTOR_HOST_TOKEN_OWNER_DISABLED: 'ownerDisabled',
  EXECUTOR_HOST_TOKEN_RESTORED: 'restored',
  EXECUTOR_HOST_TOKEN_SCOPE_LOST: 'scopeLost',
}
export const isTokenReason = code => Object.hasOwn(TOKEN_REASONS, code)
export const isTokenStop = code => isTokenReason(code) && TOKEN_REASONS[code] !== 'scopeLost'

export function jobStatusView(job) {
  if (isTokenStop(job?.stop_reason)) return { key: 'tokenStopped', type: 'warning' }
  const status = job?.status
  if (status === 'running') return { key: 'running', type: 'primary' }
  if (job?.stop_reason) return { key: 'stopped', type: 'warning' }
  if (status === 'cancelled') return { key: 'cancelled', type: 'info' }
  if (status !== 'completed') return { key: 'unknown', type: 'info' }
  return allSucceeded(job) ? { key: 'completed', type: 'success' } : { key: 'ended', type: 'info' }
}

// 單台的項目是否還沒結束（排隊或執行中）
export const isItemActive = (item) => item?.status === 'queued' || item?.status === 'running'

// 平台能登入主機部署的資產：SSH，且不是 Windows
export const supportsHostJob = (asset) => asset?.protocol === 'ssh' && !isWindowsFamily(asset)
