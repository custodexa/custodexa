// 專用帳號主機部署的文字組裝：原因、提示、步驟條與來源限定。
// 只把伺服器回的欄位換成當前語言的句子，不自己推斷分類或台數。
import { currentLocale, t, te } from '@/i18n'
import { hostJobSteps } from '@/constants/executorHostJobs'
import { loginCheckResultView } from '@/constants/assetExecutor'
import { splitLead } from '@/utils/splitLead'

const ROOT = 'executorHost'
// 與後端代碼文法一致；不符的值不送進 i18n 路徑
const CODE_RE = /^[A-Z][A-Z0-9_]{0,63}$/
const NAME_RE = /^[a-z][a-z0-9_]{0,63}$/

/**
 * 原因碼換成標題與說明。不認得的代碼給保底標題與可操作的下一步，代碼附在說明裡，
 * 不顯示空白，也不把代碼當成唯一內容。
 * @returns {{ title: string, detail: string, known: boolean }}
 */
export function reasonView(code, params = {}) {
  if (code && CODE_RE.test(code) && te(`${ROOT}.reason.${code}.title`)) {
    return {
      title: t(`${ROOT}.reason.${code}.title`, params),
      detail: t(`${ROOT}.reason.${code}.detail`, params),
      known: true,
    }
  }
  return {
    title: t(`${ROOT}.reasonFallback.title`),
    detail: code ? t(`${ROOT}.reasonFallback.detail`, { code }) : t(`${ROOT}.reasonFallback.detailNoCode`),
    known: false,
  }
}

const DENIED = 'EXECUTOR_HOST_ESCALATION_DENIED'

/**
 * 一台的原因。伺服器附了更細的依據時，說明換成對應的那一句，標題一律是「登得進去，但不能取得 root」；
 * 沒有附或不認得時用原因碼的說明。
 */
export function itemReasonView(item) {
  const cause = item?.cause
  const key = `${ROOT}.cause.${cause}`
  if (!cause || !NAME_RE.test(cause) || !te(key)) return reasonView(item?.reason_code)
  return { title: t(`${ROOT}.reason.${DENIED}.title`), detail: t(key), known: true }
}

/** 規則檔沒能還原：原因說明裡「已還原」那一句不成立，由提示框說明 */
export const ruleNotRestored = (item) => (item?.flags || []).includes('rule_restore_failed')

/**
 * 接管的帳號移除之後的說明。規則檔的內容不符時主機會留著它，附 rule_file_kept 旗標；
 * 這時不能說 sudo 規則已經拿掉。
 */
export const removedAdoptedText = (item, account) => {
  const kept = (item?.flags || []).includes('rule_file_kept')
  return t(`${ROOT}.single.${kept ? 'removedAdoptedKept' : 'removedAdopted'}`, { account })
}

/** 重新部署時主機上早就有規則：「規則還沒有寫入、沒有多出權限」只適用第一次建立，不寫那一句 */
export const rulesAlreadyOnHost = (code, action) => code === 'EXECUTOR_HOST_KEY_WRITE_FAILED' && action === 'redeploy'

// 警示色的提示：要先到主機處理。其餘為一般資訊色
const WARNING_FLAGS = ['rule_restore_failed', 'script_head_lost']

/** 主機回報的提示；不認得的旗標略過（它只是附註，結果與原因仍會顯示） */
export function flagViews(flags, params = {}) {
  return (flags || [])
    .filter((f) => NAME_RE.test(f) && te(`${ROOT}.flag.${f}.title`))
    .map((f) => ({
      key: f,
      tone: WARNING_FLAGS.includes(f) ? 'warning' : 'info',
      title: t(`${ROOT}.flag.${f}.title`),
      detail: t(`${ROOT}.flag.${f}.detail`, params),
    }))
}

const normalizeStep = (step) => (step === 'record' ? 'host' : step || '')

export function stepLabel(step, action) {
  if (step === 'register' && action === 'attach') return t('executorHost.attach.register')
  const s = normalizeStep(step)
  if (s === 'host') {
    const a = ['provision', 'redeploy', 'remove'].includes(action) ? action : 'provision'
    return t(`${ROOT}.step.host.${a}`)
  }
  const key = `${ROOT}.step.${s}`
  return NAME_RE.test(s) && te(key) ? t(key) : t(`${ROOT}.step.fallback`)
}

/**
 * 步驟條。狀態：done、active、failed、interrupted、unknown（主機上的結果不確定）、
 * reverted（平台登錄已退回）、pending。
 *
 * 結果不確定時停下的那一步一律是 unknown，不會是 failed 或 done。
 * 重試開出的項目不會列出先前已完成的步驟：停下（或進行中）那一步之前的都視為已完成。
 */
export function stepTrack(item, action, runInventory = true) {
  const steps = hostJobSteps(action, runInventory)
  const results = {}
  for (const row of item?.steps || []) {
    const s = normalizeStep(row.step)
    // host 與 record 併成一段：有一個沒過就算沒過
    if (results[s] !== 'failed') results[s] = row.result
  }
  const stopped = normalizeStep(item?.status === 'running' ? item.current_step : item?.failed_step)
  let stopIndex = steps.indexOf(stopped)
  if (stopIndex < 0 && item?.outcome_unknown) {
    stopIndex = steps.findIndex((s) => results[s] !== 'ok')
  }

  return steps.map((step, i) => {
    let state = 'pending'
    if (item?.status === 'succeeded') state = step === 'inventory' && item.inventory_cancelled ? 'pending' : 'done'
    else if (stopIndex >= 0) {
      if (i < stopIndex) state = 'done'
      else if (i === stopIndex) state = stopState(item)
    } else if (results[step] === 'ok') state = 'done'
    else if (results[step] === 'failed') state = 'failed'
    if (step === 'register' && (item?.reverted || results.register === 'reverted')) state = 'reverted'
    return { key: step, state, label: trackLabel(step, action, state) }
  })
}

function stopState(item) {
  if (item.status === 'running') return 'active'
  if (item.outcome_unknown) return 'unknown'
  return item.status === 'interrupted' ? 'interrupted' : 'failed'
}

function trackLabel(step, action, state) {
  if (state === 'reverted') return t(`${ROOT}.step.registerReverted`)
  const label = stepLabel(step, action)
  return state === 'unknown' ? t(`${ROOT}.step.unknown`, { step: label }) : label
}

/**
 * 部署後的測試登入沒通過時的原因句，沿用單台測試登入的說明。只取第一句：
 * 後面的下一步是寫給自己在主機上準備帳號的人，平台部署的主機不適用。查無時回空字串。
 */
export function loginCheckText(code, account) {
  // 平台只部署金鑰型帳號
  const view = loginCheckResultView(code, { secret_type: 'ssh_key', has_public_key: true })
  return view ? splitLead(t(`assetExecutor.loginCheck.result.${view.key}.body`, { account })).head : ''
}

/** 句子相接：中文與日文不留空白，英文留一個 */
export const joinSentences = (parts) => parts.filter(Boolean).join(currentLocale() === 'en-US' ? ' ' : '')

/** 以語言習慣的頓號或逗號連接 */
export const joinList = (parts) => parts.filter(Boolean).join(t(`${ROOT}.job.filterJoin`))

export const actionLabel = (action) =>
  NAME_RE.test(action || '') && te(`${ROOT}.action.${action}`) ? t(`${ROOT}.action.${action}`) : t(`${ROOT}.action.unknown`)
