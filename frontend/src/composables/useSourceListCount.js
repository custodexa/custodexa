import { ref } from 'vue'
import { precheckHostJob } from '@/api/executorHostJobs'
import { uniqueIds } from '@/utils/executorHostRequest'

/**
 * 安全政策目前的來源位址項數。平時取自送出前檢查；目前的選項還不能檢查時（例如還沒選金鑰）
 * 以「測試登入」問一次——它不需要選項，也不寫入。null＝還沒讀到，不當成 0。
 */
export function useSourceListCount() {
  const count = ref(null)
  const failed = ref(false)
  let seq = 0
  let asking = false

  function accept(result) {
    if (!result) return
    count.value = result.source_list_count
    failed.value = false
  }

  async function probe(assetIds) {
    if (count.value !== null || asking) return
    const current = ++seq
    asking = true
    failed.value = false
    try {
      const res = await precheckHostJob({ action: 'verify', asset_ids: uniqueIds(assetIds), run_inventory: false })
      if (current === seq) accept(res.data)
    } catch {
      if (current === seq && count.value === null) failed.value = true
    } finally {
      if (current === seq) asking = false
    }
  }

  function reset() {
    seq += 1
    asking = false
    count.value = null
    failed.value = false
  }

  return { count, failed, probe, accept, reset }
}
