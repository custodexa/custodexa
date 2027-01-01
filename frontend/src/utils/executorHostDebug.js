// 主機操作的偵錯資訊：畫面上的摘要列，以及單台複製的純文字。
// 只換算伺服器回的固定值；不認得的值原樣寫出，沒有取得的寫「無法判斷」或「沒有查」，不寫成沒有。
import { currentLocale, t, te } from '@/i18n'

const D = 'executorHost.debug'
const NAME_RE = /^[a-z][a-z0-9_]{0,63}$/
const UNKNOWN = 'unknown'

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v)

/** 舊版後端與 API token 的回應沒有這一欄，一律當成沒有偵錯資訊 */
export const debugInfoOf = (item) => (isObject(item?.debug_info) ? item.debug_info : null)

/** 固定值換成文字；不認得的值原樣寫出 */
const label = (group, value) =>
  NAME_RE.test(value || '') && te(`${D}.${group}.${value}`) ? t(`${D}.${group}.${value}`) : value || t(`${D}.rules.unknown`)

const isKnown = (v) => !!v && v !== UNKNOWN
const joinClauses = (parts) => parts.join({ 'zh-TW': '，', 'ja-JP': '、' }[currentLocale()] || ', ')
const joinNames = (names) => names.join(currentLocale() === 'en-US' ? ', ' : '、')
const withNote = (name, notes) => {
  if (!notes.length) return name
  // 英文的括號接在名稱後面，不是句首：開頭改小寫。同一個鍵單獨成句時仍是大寫
  return currentLocale() === 'en-US'
    ? `${name} (${joinClauses(notes.map((n) => n.charAt(0).toLowerCase() + n.slice(1)))})`
    : `${name}（${joinClauses(notes)}）`
}

/** 規則驗證已通過而仍要求密碼：免密碼規則不含這個指令，補密碼沒有用 */
const notInRules = (info) => info.sudo_message === 'password_required' && info.sudo_validate_exit_code === 0

function messageText(info) {
  if (notInRules(info)) return t(`${D}.message.not_in_rules`)
  // 沒有留下片段時，不說複製時看得到
  if (info.sudo_message === 'other' && !info.sudo_message_excerpt) return t(`${D}.message.other_no_excerpt`)
  return label('message', info.sudo_message)
}

function pathText(info) {
  return info.root_via === 'sudo' && info.secret ? label('path', `sudo_${info.secret}`) : label('path', info.root_via)
}

/** 規則沒有回來時分兩種：根本沒查，或查了沒做完 */
const rulesMissing = (info) => (info.probe === 'incomplete' && info.sudo_validate_exit_code === 0 ? 'unknown' : 'not_checked')

function rulesText(info) {
  const rules = info.rules
  if (!isObject(rules)) return t(`${D}.rules.${rulesMissing(info)}`)
  const unknown = t(`${D}.rules.unknown`)
  const named = (value) => ['sh', 'su'].filter((k) => rules[k] === value)
  const allow = named('yes')
  const deny = named('no')
  if (!allow.length && !deny.length && rules.noexec !== 'yes') return unknown
  const unsure = ['sh', 'su', 'noexec'].filter((k) => !['yes', 'no'].includes(rules[k]))
  return joinClauses([
    ...(allow.length ? [t(`${D}.rules.allow`, { names: joinNames(allow) })] : []),
    ...(deny.length ? [t(`${D}.rules.deny`, { names: joinNames(deny) })] : []),
    ...(rules.noexec === 'yes' ? [t(`${D}.rules.noexec`)] : []),
    ...unsure.map((name) => withNote(name, [unknown])),
  ])
}

// 主機回報的是 /etc/os-release 的 ID；常見的換成正式名稱，其餘原樣寫出
const OS_NAMES = {
  almalinux: 'AlmaLinux', alpine: 'Alpine Linux', amzn: 'Amazon Linux', centos: 'CentOS', debian: 'Debian',
  fedora: 'Fedora', ol: 'Oracle Linux', rhel: 'RHEL', rocky: 'Rocky Linux', sles: 'SLES', ubuntu: 'Ubuntu',
}
function osText(os) {
  const [id, ...rest] = os.split(' ')
  return [Object.hasOwn(OS_NAMES, id) ? OS_NAMES[id] : id, ...rest].join(' ')
}

function systemText(system) {
  const unknown = t(`${D}.rules.unknown`)
  if (!isObject(system)) return unknown
  const hasVersion = isKnown(system.sudo_version)
  if (!isKnown(system.os) && !hasVersion && !['missing', 'nonstandard'].includes(system.sudo_path)) return unknown
  const missing = system.sudo_path === 'missing'
  const notes = [
    ...(missing ? [t(`${D}.message.not_found`)] : []),
    ...(!missing && !hasVersion ? [unknown] : []),
    ...(system.sudo_path === 'nonstandard' ? [t(`${D}.system.nonstandard`)] : []),
  ]
  return joinClauses([
    isKnown(system.os) ? osText(system.os) : unknown,
    withNote(hasVersion ? `sudo ${system.sudo_version}` : 'sudo', notes),
  ])
}

/** 展開後的「名稱：值」。沒有查詢主機時不列規則與系統；直接以 root 登入時沒有用到 sudo */
export function debugRows(info) {
  const row = (key, value) => ({ key, label: t(`${D}.field.${key}`), value })
  const probed = info.probe === 'done' || info.probe === 'incomplete'
  const viaSudo = info.root_via !== 'root'
  return [
    row('path', pathText(info)),
    ...(viaSudo ? [row('message', messageText(info))] : []),
    ...(probed && viaSudo ? [row('rules', rulesText(info))] : []),
    ...(probed ? [row('system', systemText(info.system))] : []),
    ...(info.script_sent === true ? [] : [row('sent', t(info.script_sent === false ? `${D}.sent.no` : `${D}.rules.unknown`))]),
  ]
}

/** 查詢沒做完或沒有查的說明；原因碼已說明清楚（not_needed）時不寫 */
export function debugStateText(info) {
  if (info.probe === 'incomplete') return t(`${D}.state.incomplete`)
  const reason = info.probe_skipped || ''
  const key = `${D}.state.skipped.${reason}`
  return info.probe === 'skipped' && NAME_RE.test(reason) && te(key) ? t(key) : ''
}

export const hasHostText = (info) => !!info.sudo_message_excerpt

// 每個值只佔一行，而且看到的就是會複製的：換行、控制字元，以及看不見的格式字元
// （雙向控制、零寬字元）換成空白，不會多出看起來像欄位的一行，也不會改變顯示順序
const oneLine = (v) => String(v).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ')
const yesNo = (v) => ({ true: 'yes', false: 'no' }[v] ?? UNKNOWN)
const orUnknown = (v) => v || UNKNOWN
const exitCode = (v, missing) => (Number.isInteger(v) ? v : missing)

/**
 * 單台複製的文字。欄位名與固定值一律用英文，不隨介面語言改變；主機以項目編號稱呼。
 * @param {object} item 伺服器回的項目，須有 debug_info
 */
export function debugCopyText(item) {
  const info = item.debug_info
  const { rules, system } = info
  const elapsed = isObject(info.elapsed_ms) ? info.elapsed_ms : {}
  const probed = info.probe === 'done' || info.probe === 'incomplete'
  const lines = [
    ['item', item.id],
    ['platform_version', orUnknown(info.platform_version)],
    ['action', orUnknown(info.action)],
    ['stopped_at', orUnknown(info.stopped_at)],
    ['reason', orUnknown(info.reason)],
    ...(item.cause ? [['cause', item.cause]] : []),
    ['root_via', `${orUnknown(info.root_via)}, ${info.secret === 'key' ? 'key only' : orUnknown(info.secret)}`],
    ['sudo_exit_code', exitCode(info.sudo_exit_code, 'not received')],
    ['sudo_message', orUnknown(info.sudo_message)],
    ...(hasHostText(info) ? [['sudo_message_excerpt', info.sudo_message_excerpt]] : []),
    ['sudo_validate_exit_code', exitCode(info.sudo_validate_exit_code, 'not run or not received')],
    ['password_prompts', info.password_prompts ?? UNKNOWN],
    ['root_ready', yesNo(info.root_ready)],
    ['script_sent', yesNo(info.script_sent)],
    ['probe', info.probe === 'skipped' && info.probe_skipped ? `skipped, ${info.probe_skipped}` : orUnknown(info.probe)],
    ...(isObject(rules)
      ? [['sudo_allows_sh', orUnknown(rules.sh)], ['sudo_allows_su', orUnknown(rules.su)], ['sudo_noexec', orUnknown(rules.noexec)]]
      : [['sudo_rules', rulesMissing(info) === 'unknown' ? UNKNOWN : 'not checked']]),
    ...(isObject(system)
      ? [
        ['sudo_version', orUnknown(system.sudo_version)],
        ['sudo_path', system.sudo_path === 'nonstandard' ? 'non-standard' : orUnknown(system.sudo_path)],
        ['os', orUnknown(system.os)],
        ['kernel', orUnknown(system.kernel)],
        ['login_uid_is_root', orUnknown(system.login_uid_is_root)],
      ]
      : [['system', probed ? UNKNOWN : 'not checked']]),
    ['elapsed_ms', ['connect', 'escalate', 'probe'].filter((k) => Number.isFinite(elapsed[k])).map((k) => `${k} ${elapsed[k]}`).join(', ') || UNKNOWN],
  ]
  return [`Custodexa host action debug info, format ${oneLine(info.format ?? UNKNOWN)}`, ...lines.map(([k, v]) => `${k}: ${oneLine(v)}`)].join('\n')
}
