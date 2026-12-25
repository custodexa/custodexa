import { computed, onBeforeUnmount, ref } from 'vue'
import { t } from '@/i18n'
import { precheckHostJob } from '@/api/executorHostJobs'
import { hostJobError } from '@/utils/executorHostRequest'
import { reasonView } from '@/utils/executorHostText'

/**
 * 送出前檢查。選項一變就作廢手上的結果並重新檢查；先送出、晚回來的結果丟棄，
 * 因此畫面上的總台數一定對應目前的選項。
 */
export function useHostJobPrecheck() {
  const result = ref(null)
  const loading = ref(false)
  const error = ref(null)
  let seq = 0
  let timer = null

  function cancel() {
    seq += 1
    if (timer !== null) clearTimeout(timer)
    timer = null
    loading.value = false
  }

  async function run(body) {
    cancel()
    const current = seq
    result.value = null
    error.value = null
    loading.value = true
    try {
      const res = await precheckHostJob(body)
      if (current !== seq) return null
      result.value = res.data
      return res.data
    } catch (err) {
      if (current === seq) error.value = err
      return null
    } finally {
      if (current === seq) loading.value = false
    }
  }

  /** 輸入中的欄位：停手一下才送 */
  function runLater(body, delay = 400) {
    cancel()
    result.value = null
    error.value = null
    loading.value = true
    timer = setTimeout(() => {
      timer = null
      void run(body)
    }, delay)
  }

  function reset() {
    cancel()
    result.value = null
    error.value = null
  }

  // 以下只給單台用。沒有檢查完、檢查失敗、會略過或已不在範圍內時都不能送出
  const canRun = computed(() => !loading.value && result.value?.items?.[0]?.result === 'run')
  /** 不能送出的原因；null 表示沒有要說的（還在檢查，或可以送） */
  const problem = computed(() => {
    if (error.value) {
      const e = hostJobError(error.value, { precheck: true })
      return { tone: 'danger', placement: e.placement, title: e.title || t('executorHost.wizard.checkFailed'), body: e.body, recheck: true }
    }
    if (!result.value || canRun.value) return null
    const item = result.value.items?.[0]
    if (!item) return { tone: 'danger', placement: 'top', title: t('executorHost.noPermission'), body: '' }
    const r = reasonView(item.reason_code)
    return { tone: 'warning', placement: 'top', title: r.title, body: r.detail }
  })

  onBeforeUnmount(cancel)
  return { result, loading, error, canRun, problem, run, runLater, reset }
}
