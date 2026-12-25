import { ref } from 'vue'
import { MAX_JOB_ASSETS } from '@/constants/executorHostJobs'

const PAGE_SIZE = 100

/**
 * 逐頁讀完篩選結果，以集合去重。全部讀完而且台數與總數相符才算數；
 * 中途失敗、讀取期間清單有變動或超過上限都回失敗，不回一份不完整的清單。
 *
 * @param {(page: number, pageSize: number) => Promise<{ data: Array, total: number }>} fetchPage
 * @returns {Promise<{ ok: true, assets: Array } | { ok: false, reason: 'failed'|'changed'|'over', total?: number }>}
 */
export async function collectAllAssets(fetchPage, { max = MAX_JOB_ASSETS, pageSize = PAGE_SIZE } = {}) {
  const found = new Map()
  let total = null
  try {
    for (let page = 1; total === null || (page - 1) * pageSize < total; page++) {
      const res = await fetchPage(page, pageSize)
      const rows = res?.data
      if (!Array.isArray(rows) || !Number.isInteger(res.total)) return { ok: false, reason: 'failed' }
      if (total === null) {
        total = res.total
        if (total > max) return { ok: false, reason: 'over', total }
      } else if (res.total !== total) {
        return { ok: false, reason: 'changed' }
      }
      for (const row of rows) found.set(row.id, row)
    }
  } catch {
    return { ok: false, reason: 'failed' }
  }
  // 頁與頁之間有重複，表示讀取期間有資產移位，必定也漏了別台
  if (found.size !== total) return { ok: false, reason: 'changed' }
  return { ok: true, assets: [...found.values()] }
}

/** 「選取目前篩選結果全部」的狀態。篩選改變、換頁或取消選取時呼叫 clear()。 */
export function useSelectAllAssets(fetchPage, options) {
  // idle｜loading｜selected｜failed｜changed｜over
  const status = ref('idle')
  const assets = ref([])
  let generation = 0

  async function run() {
    const current = ++generation
    status.value = 'loading'
    assets.value = []
    const result = await collectAllAssets(fetchPage, options)
    if (current !== generation) return false
    if (!result.ok) {
      status.value = result.reason
      return false
    }
    assets.value = result.assets
    status.value = 'selected'
    return true
  }

  function clear() {
    generation += 1
    status.value = 'idle'
    assets.value = []
  }

  return { status, assets, run, clear }
}
