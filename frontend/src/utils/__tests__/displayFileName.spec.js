import { describe, it, expect } from 'vitest'
import { displayFileName, fitMiddle } from '../displayFileName'
// 畫面與下載附件的檔名用同一套規則，兩邊的測試讀同一份對照
import shared from '@/constants/__tests__/display-name-cases.json'

const measure = (s) => Array.from(s).length * 10

describe('displayFileName', () => {
  it('控制字元與雙向文字控制字元換成底線', () => {
    expect(displayFileName('a\nb\t.txt')).toBe('a_b_.txt')
    expect(displayFileName('invoice\u202Efdp.exe')).toBe('invoice_fdp.exe')
    expect(displayFileName('a\u2066b\u2069\u200F\u061C')).toBe('a_b___')
  })
  it('一般名稱不變', () => {
    expect(displayFileName('月結報表 2026-11 (最終).xlsx')).toBe('月結報表 2026-11 (最終).xlsx')
  })
  it('與下載附件的檔名規則一致：逐一案例', () => {
    expect(shared.cases.length).toBeGreaterThan(0)
    for (const { raw, shown } of shared.cases) expect(displayFileName(raw)).toBe(shown)
  })
  it('與下載附件的檔名規則一致：每一個字元換不換都相同', () => {
    const ranges = shared.replaced.map((r) => r.map((h) => parseInt(h, 16)))
    const wrong = []
    for (let c = 0; c <= 0xffff; c += 1) {
      if (c >= 0xd800 && c <= 0xdfff) continue
      const raw = String.fromCharCode(c)
      const expected = ranges.some(([from, to]) => c >= from && c <= to) ? '_' : raw
      if (displayFileName(raw) !== expected) wrong.push(c.toString(16))
    }
    expect(wrong).toEqual([])
  })
})

describe('fitMiddle', () => {
  const name = '支付閘道應用主機-組態匯出-完整版-2026-12-22-v3.xml'
  it('放得下時不動', () => {
    expect(fitMiddle('web.config', 200, measure)).toBe('web.config')
    expect(fitMiddle(name, 0, measure)).toBe(name)
  })
  it('放不下時保留結尾，用滿可用寬度，省略號緊接結尾', () => {
    const out = fitMiddle(name, 300, measure)
    expect(out.endsWith('…2026-12-22-v3.xml') || out.endsWith('…-2026-12-22-v3.xml')).toBe(true)
    expect(name.startsWith(out.split('…')[0])).toBe(true)
    expect(measure(out)).toBe(300)
  })
  it('連結尾都放不下時縮短結尾，仍保留副檔名', () => {
    const out = fitMiddle(name, 80, measure)
    expect(out.startsWith('…')).toBe(true)
    expect(out.endsWith('v3.xml')).toBe(true)
    expect(measure(out)).toBeLessThanOrEqual(80)
  })
  it('不拆開以兩個單位組成的字', () => {
    const out = fitMiddle('𠮷'.repeat(40), 200, measure)
    expect(measure(out)).toBe(200)
    expect(out).not.toMatch(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/)
  })
})
