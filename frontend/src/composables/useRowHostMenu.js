import { ref } from 'vue'
import { getAssetExecutor } from '@/api/assetExecutor'
import { supportsHostJob } from '@/constants/executorHostJobs'

/**
 * 資產列尾選單的專用帳號狀態：打開選單時才讀，一次只對應一列。
 * 換到別列後才回來的舊回應丟棄，免得把別台的狀態畫在這一列。
 */
export function useRowHostMenu() {
  const asset = ref(null)
  const executor = ref(null)
  // loading｜ready｜failed
  const status = ref('loading')
  let token = 0

  async function open(row) {
    const current = ++token
    asset.value = row
    executor.value = null
    status.value = 'loading'
    if (!supportsHostJob(row)) {
      status.value = 'ready'
      return
    }
    try {
      const res = await getAssetExecutor(row.id)
      if (current !== token) return
      executor.value = res || { configured: false }
      status.value = 'ready'
    } catch {
      if (current === token) status.value = 'failed'
    }
  }

  return { asset, executor, status, open }
}
