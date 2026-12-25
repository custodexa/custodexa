import { ref } from 'vue'
import { createHostJob } from '@/api/executorHostJobs'
import { buildHostJobBody, hostJobError, skippedResult } from '@/utils/executorHostRequest'

/**
 * 送出工作。單台對話框與批次精靈共用。
 *
 * - 回應前再次呼叫直接忽略，不會重複送。
 * - 總台數已變：記下剛才確認的數字與伺服器回的新數字，由畫面清掉勾選、要求重新確認。
 * - 單台被略過（202 但沒有會執行的項目）視為沒有送出。
 *
 * submit() 回 { ok: true, job }、{ ok: false } 或 null（忽略）。
 */
export function useHostJobSubmit() {
  const submitting = ref(false)
  // { placement, title, body, count, skipped? }
  const error = ref(null)
  // { from, total }：剛才確認的台數與伺服器重算的台數
  const changed = ref(null)

  function clear() {
    error.value = null
    changed.value = null
  }

  async function submit(form, confirmedTotal = null) {
    if (submitting.value) return null
    submitting.value = true
    error.value = null
    try {
      const res = await createHostJob(buildHostJobBody(form, confirmedTotal))
      const skipped = form.assetIds.length === 1 ? skippedResult(res) : null
      if (skipped) {
        error.value = { placement: 'top', title: skipped.title, body: skipped.detail, count: null, skipped: skipped.code || true }
        return { ok: false }
      }
      changed.value = null
      return { ok: true, job: res.data }
    } catch (err) {
      const e = hostJobError(err)
      if (e.placement === 'total') changed.value = { from: confirmedTotal, total: e.count }
      else error.value = e
      return { ok: false }
    } finally {
      submitting.value = false
    }
  }

  return { submitting, error, changed, submit, clear }
}
