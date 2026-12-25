// 遠端檔名的顯示：替換看不見的控制字元，並依實際寬度省略中間。
// 只用於顯示；要求下載時送出的路徑一律是原本的名稱。

const CONTROL_RE = /[\p{Cc}\u061C\u200E\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069]/gu

/** 控制字元與雙向文字控制字元換成底線，避免檔名改變版面或偽裝成別的副檔名。 */
export const displayFileName = (name) => String(name ?? '').replace(CONTROL_RE, '_')

const ELLIPSIS = '…'
// 結尾保留的字數：放得下日期、版本與副檔名
const TAIL_CHARS = 18

/**
 * 放不下時省略中間，保留結尾；省略號緊接結尾，不留空隙。
 * @param {string} text
 * @param {number} width 可用寬度（px）
 * @param {(s: string) => number} measure 量測文字寬度
 */
export function fitMiddle(text, width, measure) {
  if (!(width > 0) || measure(text) <= width) return text
  const chars = Array.from(text)
  let tail = Math.min(TAIL_CHARS, chars.length - 1)
  // 欄位窄到連結尾都放不下時，結尾也跟著縮短
  while (tail > 1 && measure(ELLIPSIS + chars.slice(-tail).join('')) > width) tail -= 1
  const end = ELLIPSIS + chars.slice(-tail).join('')
  let low = 0
  let high = chars.length - tail
  while (low < high) {
    const mid = Math.ceil((low + high) / 2)
    if (measure(chars.slice(0, mid).join('') + end) <= width) low = mid
    else high = mid - 1
  }
  return chars.slice(0, low).join('') + end
}
