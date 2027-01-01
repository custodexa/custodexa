// 主機部署元件測試的共用準備：三語的部署文案，以及契約形狀的假資料。
import { vi } from 'vitest'
import i18n from '@/i18n'
import zhTW from '@/i18n/locales/zh-TW.json'
import enUS from '@/i18n/locales/en-US.json'
import jaJP from '@/i18n/locales/ja-JP.json'

const only = ({ executorHost }) => ({ executorHost })
export const LOCALES = { 'zh-TW': only(zhTW), 'en-US': only(enUS), 'ja-JP': only(jaJP) }

export const setLocale = (lang) => {
  i18n.global.locale.value = lang
}

/** 用共用外框的對話框報讀的名稱：照 aria-labelledby 找到的文字；指向不存在的元素時為 undefined */
export const dialogName = () => {
  const dialog = document.body.querySelector('.host-job-dialog').closest('[role="dialog"]')
  return document.getElementById(dialog.getAttribute('aria-labelledby'))?.textContent.trim()
}

class ObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
  takeRecords() { return [] }
}
export function stubObservers() {
  vi.stubGlobal('MutationObserver', ObserverStub)
  vi.stubGlobal('ResizeObserver', ObserverStub)
}

export const httpError = (status, code, params, extra = {}) =>
  Object.assign(new Error(code || String(status)), { response: { status, data: { error: 'server text', code, params, ...extra } } })

/** 可由測試決定何時回應的請求 */
export function deferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

export const assetRef = (id = 11, over = {}) => ({
  id, name: `app-${id}`, host: `app-${id}.dc1.example.internal`, deleted: false, ...over,
})

const okStep = (step) => ({ step, result: 'ok', reason_code: '', at: '2026-12-21T09:52:10+08:00' })

export const makeItem = (over = {}) => ({
  id: 88121,
  job_id: 1293,
  asset: assetRef(),
  status: 'succeeded',
  login_account: { id: 190, username: 'sysops', origin: 'default' },
  login_account_available: true,
  current_default_username: '',
  executor_username: 'custodexa-exec',
  current_step: '',
  failed_step: '',
  reason_code: '',
  flags: [],
  steps: ['register', 'connect', 'host', 'record', 'login_check', 'inventory'].map(okStep),
  reverted: false,
  outcome_unknown: false,
  not_ready: false,
  login_check: null,
  source_restricted: false,
  source_count: 0,
  inventory_scan_id: null,
  diagnostic: '',
  diagnostic_expired: false,
  retry_category: '',
  started_at: '2026-12-21T09:52:10+08:00',
  ended_at: '2026-12-21T09:52:31+08:00',
  ...over,
})

export const makeFailedItem = (over = {}) => makeItem({
  status: 'failed',
  failed_step: 'host',
  reason_code: 'EXECUTOR_HOST_RULE_WRITE_FAILED',
  steps: [okStep('register'), okStep('connect'), { ...okStep('host'), result: 'failed' }],
  not_ready: true,
  retry_category: 'ready',
  ...over,
})

/** 登入主機之後、取得 root 之前就失敗的偵錯資訊：金鑰登入、規則只允許 su */
export const makeDebugInfo = (over = {}) => ({
  format: 1,
  platform_version: '1.31.0',
  action: 'provision',
  stopped_at: 'connect',
  reason: 'EXECUTOR_HOST_ESCALATION_DENIED',
  root_via: 'sudo',
  secret: 'key',
  sudo_exit_code: 1,
  sudo_message: 'password_required',
  sudo_message_excerpt: '',
  sudo_validate_exit_code: 0,
  password_prompts: 0,
  root_ready: false,
  script_sent: false,
  probe: 'done',
  probe_skipped: '',
  elapsed_ms: { connect: 412, escalate: 96, probe: 388 },
  system: { login_uid_is_root: 'no', sudo_path: 'standard', sudo_version: '1.9.13p3', os: 'debian 12', kernel: 'Linux 6.1.0-28-amd64' },
  rules: { sh: 'no', su: 'yes', noexec: 'no' },
  ...over,
})

export const makeRootFailedItem = (over = {}, debug = {}) => makeFailedItem({
  id: 48280,
  failed_step: 'connect',
  reason_code: 'EXECUTOR_HOST_ESCALATION_DENIED',
  steps: [{ ...okStep('register'), result: 'reverted' }, { ...okStep('connect'), result: 'failed' }],
  reverted: true,
  not_ready: false,
  cause: 'su_only',
  debug_info: makeDebugInfo(debug),
  debug_info_expired: false,
  ...over,
})

/** 工作摘要的匯出資訊：23 台沒有完成，其中 20 台有偵錯資訊 */
export const makeDebugExport = (over = {}) => ({
  exportable_count: 20,
  by_reason: [
    { reason_code: 'EXECUTOR_HOST_ESCALATION_DENIED', count: 14 },
    { reason_code: 'EXECUTOR_HOST_ESCALATION_UNAVAILABLE', count: 4 },
    { reason_code: 'EXECUTOR_HOST_ROOT_NOT_READY', count: 2 },
  ],
  excerpt_count: 2,
  without_count: 3,
  unavailable_reason: '',
  ...over,
})

export const makeCounts = (over = {}) => ({
  queued: 0, running: 0, succeeded: 0, failed: 0, skipped: 0, cancelled: 0, interrupted: 0, ...over,
})

export const makeJob = (over = {}) => ({
  id: 1293,
  action: 'provision',
  status: 'completed',
  stop_reason: '',
  item_count: 500,
  out_of_scope_asset_count: 0,
  counts: makeCounts({ succeeded: 461, failed: 37, interrupted: 2 }),
  single_asset: null,
  retry_of_job_id: null,
  initiated_by: 3,
  initiated_by_name: 'alice.admin',
  created_at: '2026-12-21T09:40:00+08:00',
  ended_at: '2026-12-21T11:02:00+08:00',
  key_source: 'generate',
  account_name: 'custodexa-exec',
  shared_credential: null,
  shared_credential_hidden: false,
  confirmed_total: null,
  adopt: false,
  login_account_origin: 'default',
  source_mode: 'none',
  source_unknown_mode: '',
  source_count: 0,
  run_inventory: true,
  cancelled_by_name: '',
  cancelled_at: null,
  can_cancel: false,
  can_retry: true,
  reasons: [],
  auto_stop: null,
  notices: {
    rule_restore_failed: { count: 0, assets: [] },
    rule_file_kept: { count: 0, assets: [] },
    not_ready: { count: 0, host_failed: 0, interrupted: 0, login_check_failed: 0 },
  },
  retry_groups: [],
  ...over,
})

export const retryGroup = (category, reasonCode, count, over = {}) => ({
  category,
  reason_code: reasonCode,
  count,
  default_selected: category === 'ready',
  host_write_count: count,
  login_rejected_rewrite_count: 0,
  check_only_count: 0,
  clear_only_count: 0,
  not_ready_count: 0,
  remove: null,
  ...over,
})
