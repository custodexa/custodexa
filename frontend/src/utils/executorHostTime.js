// 工作清單與進度頁的時間。欄位窄，只寫到分或秒；完整時間（含時區）由呼叫端放在提示裡。

const pad = (n) => String(n).padStart(2, '0')

function parse(value) {
  if (!value) return null
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

const day = (d) => `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())}`

/** 2026/12/22 14:02；沒有值時為「—」 */
export function jobTime(value) {
  const d = parse(value)
  return d ? `${day(d)} ${pad(d.getHours())}:${pad(d.getMinutes())}` : '—'
}

/** 14:29:51；和 base 不是同一天時前面加日期，免得把隔天的時間看成當天 */
export function itemTime(value, base) {
  const d = parse(value)
  if (!d) return '—'
  const clock = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
  const b = parse(base)
  return b && day(b) !== day(d) ? `${day(d).slice(5)} ${clock}` : clock
}
