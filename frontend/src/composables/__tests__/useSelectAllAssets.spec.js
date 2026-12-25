import { describe, it, expect, vi } from 'vitest'
import { collectAllAssets, useSelectAllAssets } from '@/composables/useSelectAllAssets'

const rows = (from, to) => Array.from({ length: to - from + 1 }, (_, i) => ({ id: from + i }))
const pager = (total) => vi.fn(async (page, size) => ({ data: rows((page - 1) * size + 1, Math.min(page * size, total)), total }))

describe('collectAllAssets', () => {
  it.each([[1, 1], [100, 1], [101, 2], [500, 5]])('%i 台讀 %i 頁，一台不漏', async (total, pages) => {
    const fetchPage = pager(total)
    const res = await collectAllAssets(fetchPage)
    expect(res.ok).toBe(true)
    expect(res.assets.map((a) => a.id)).toEqual(rows(1, total).map((r) => r.id))
    expect(fetchPage).toHaveBeenCalledTimes(pages)
  })

  it('501 台超過上限：讀第一頁就停，不回清單', async () => {
    const fetchPage = pager(501)
    expect(await collectAllAssets(fetchPage)).toEqual({ ok: false, reason: 'over', total: 501 })
    expect(fetchPage).toHaveBeenCalledTimes(1)
  })

  it('中途一頁失敗：不回不完整的清單', async () => {
    const good = pager(250)
    const fetchPage = vi.fn((page, size) => (page === 3 ? Promise.reject(new Error('x')) : good(page, size)))
    expect(await collectAllAssets(fetchPage)).toEqual({ ok: false, reason: 'failed' })
  })

  it('頁與頁之間出現重複的資產：表示清單移位，不算數', async () => {
    const fetchPage = vi.fn(async (page) => ({ data: page === 1 ? rows(1, 100) : rows(100, 119), total: 120 }))
    expect(await collectAllAssets(fetchPage)).toEqual({ ok: false, reason: 'changed' })
  })

  // 收到的筆數剛好等於第一頁說的總數：只有比對後頁的總數才看得出清單變了
  it.each([[120, 121], [120, 119]])('讀取期間總數由 %i 變成 %i：收到的筆數相符也不算數', async (first, later) => {
    const fetchPage = vi.fn(async (page) => ({ data: page === 1 ? rows(1, 100) : rows(101, first), total: page === 1 ? first : later }))
    expect(await collectAllAssets(fetchPage)).toEqual({ ok: false, reason: 'changed' })
  })

  it('回應形狀不對：當失敗，不當成 0 台', async () => {
    expect(await collectAllAssets(vi.fn().mockResolvedValue({}))).toEqual({ ok: false, reason: 'failed' })
  })
})

describe('useSelectAllAssets', () => {
  it('讀取途中清掉（換了篩選），晚到的結果不會變成選取', async () => {
    let done
    const s = useSelectAllAssets(() => new Promise((r) => { done = r }))
    const p = s.run()
    expect(s.status.value).toBe('loading')
    s.clear()
    done({ data: rows(1, 3), total: 3 })
    expect(await p).toBe(false)
    expect(s.status.value).toBe('idle')
    expect(s.assets.value).toEqual([])
  })

  it('失敗後沒有任何選取', async () => {
    const s = useSelectAllAssets(vi.fn().mockRejectedValue(new Error('x')))
    expect(await s.run()).toBe(false)
    expect(s.status.value).toBe('failed')
    expect(s.assets.value).toEqual([])
  })
})
