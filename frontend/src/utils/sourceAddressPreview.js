// 「平台連到主機時的來源位址」政策值的逐項檢查：只供畫面呈現，權威驗證在後端。
// 規則與後端同一口徑：逗號切分、去首尾空白、略過空項；每項是 IPv4／IPv6 位址或網段，
// 網段的主機位元要是零、前綴長度不可為 0；IPv6 形式的 IPv4 換回 IPv4；依正規化後的寫法去重；項數上限 16。

export const SOURCE_ADDRESS_MAX_ITEMS = 16
export const SOURCE_ADDRESSES_POLICY_KEY = 'executor_source_addresses'

const DEC_RE = /^(0|[1-9]\d{0,2})$/

function parseIPv4(text) {
  const parts = text.split('.')
  if (parts.length !== 4 || !parts.every((p) => DEC_RE.test(p) && Number(p) <= 255)) return null
  return parts.reduce((acc, p) => (acc << 8n) | BigInt(p), 0n)
}

function parseIPv6(text) {
  if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(':')) return null
  const halves = text.split('::')
  if (halves.length > 2) return null
  const toGroups = (half) => {
    if (half === '') return []
    const out = []
    const segs = half.split(':')
    for (let i = 0; i < segs.length; i++) {
      if (segs[i].includes('.')) {
        const v4 = i === segs.length - 1 ? parseIPv4(segs[i]) : null
        if (v4 === null) return null
        out.push(v4 >> 16n, v4 & 0xffffn)
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(segs[i])) return null
        out.push(BigInt(`0x${segs[i]}`))
      }
    }
    return out
  }
  // 內嵌的 IPv4 只能在整串的最後
  if (halves.length === 2 && halves[0].includes('.')) return null
  const head = toGroups(halves[0])
  const tail = halves.length === 2 ? toGroups(halves[1]) : []
  if (!head || !tail) return null
  const count = head.length + tail.length
  if (halves.length === 2 ? count > 7 : count !== 8) return null
  const groups = [...head, ...Array(8 - count).fill(0n), ...tail]
  return groups.reduce((acc, g) => (acc << 16n) | g, 0n)
}

function formatIPv4(value) {
  return [24n, 16n, 8n, 0n].map((s) => String((value >> s) & 0xffn)).join('.')
}

function formatIPv6(value) {
  const groups = Array.from({ length: 8 }, (_, i) => ((value >> BigInt(112 - i * 16)) & 0xffffn).toString(16))
  // 最長的一段連續零（至少兩組）壓成 ::，同長取最前面
  let best = { start: -1, len: 1 }
  for (let i = 0; i < 8; i++) {
    let j = i
    while (j < 8 && groups[j] === '0') j++
    if (j - i > best.len) best = { start: i, len: j - i }
    if (j > i) i = j
  }
  if (best.start < 0) return groups.join(':')
  return `${groups.slice(0, best.start).join(':')}::${groups.slice(best.start + best.len).join(':')}`
}

const bad = (problem, params = {}) => ({ problem, params, value: '' })

function wildcardExample(text) {
  const known = []
  for (const part of text.split('.')) {
    if (!DEC_RE.test(part) || Number(part) > 255) break
    known.push(part)
  }
  if (known.length === 0 || known.length > 3) return '10.0.0.0/24'
  return `${[...known, '0', '0', '0'].slice(0, 4).join('.')}/${known.length * 8}`
}

/** 檢查一項；problem 為空字串表示合法，value 為正規化後的寫法 */
export function checkSourceAddress(text) {
  if (text.includes('*')) return bad('wildcard', { example: wildcardExample(text) })
  const slash = text.indexOf('/')
  const addrText = slash < 0 ? text : text.slice(0, slash)
  const v4 = parseIPv4(addrText)
  let addr = v4 ?? parseIPv6(addrText)
  if (addr === null) {
    const looksLikeName = /^[a-z0-9][a-z0-9._-]*$/i.test(addrText) && /[a-z]/i.test(addrText)
    return bad(looksLikeName ? 'hostName' : 'invalid')
  }
  let is4 = v4 !== null
  const mapped = !is4 && addr >> 32n === 0xffffn
  let bits = is4 ? 32 : 128
  let prefix = bits
  if (slash >= 0) {
    const prefixText = text.slice(slash + 1)
    if (!DEC_RE.test(prefixText) || Number(prefixText) > bits) return bad('invalid')
    prefix = Number(prefixText)
    // IPv6 形式的 IPv4 網段短於 96 就涵蓋到 IPv4 以外，後端不收
    if (mapped && prefix < 96) return bad('invalid')
    if (mapped) prefix -= 96
    if (prefix === 0) return bad('prefixZero')
  } else if (mapped) {
    prefix = 32
  }
  if (mapped) {
    addr &= 0xffffffffn
    is4 = true
    bits = 32
  }
  const format = is4 ? formatIPv4 : formatIPv6
  const hostMask = (1n << BigInt(bits - prefix)) - 1n
  if ((addr & hostMask) !== 0n) {
    return bad('hostBits', { p: prefix, canonical: `${format(addr & ~hostMask)}/${prefix}` })
  }
  return { problem: '', params: {}, value: prefix === bits ? format(addr) : `${format(addr)}/${prefix}` }
}

/**
 * @param {string} raw 編輯中的原始值
 * @returns {{ items: Array<{ text: string, value: string, problem: string, params: object }>, rejected: boolean }}
 */
export function parseSourceAddresses(raw) {
  const seen = new Set()
  const items = []
  for (const part of String(raw ?? '').split(',')) {
    const text = part.trim()
    if (text === '') continue
    const result = checkSourceAddress(text)
    const identity = result.value || text
    if (seen.has(identity)) continue
    seen.add(identity)
    if (!result.problem && items.length >= SOURCE_ADDRESS_MAX_ITEMS) result.problem = 'overLimit'
    items.push({ text, ...result })
  }
  return { items, rejected: items.some((i) => i.problem !== '') }
}
