import { computed, ref, watch } from 'vue'
import { getAssetExecutor } from '@/api/assetExecutor'
import { cancelHostJob, getHostJob, listHostJobItems } from '@/api/executorHostJobs'
import { isHostJobActive, isItemActive } from '@/constants/executorHostJobs'
import { useJobPoller } from '@/composables/useJobPoller'
import { keyKind } from '@/utils/executorHostSingle'

/**
 * 資產抽屜裡這一台的主機動作：跟著進度、結束時讀回結果。
 *
 * 失敗與中斷由讀取專用帳號的回應帶回；成功、取消與略過之後那個欄位就是空的，
 * 所以記下正在看的工作，結束時再讀一次那個工作的項目。
 *
 * @param {object} o
 * @param {() => number|string} o.assetId
 * @param {(executor: object) => void} o.onExecutor 輪詢讀到新的專用帳號狀態
 * @param {(item: object|null) => void} o.onSettled 這一台結束了；item 為 null 表示讀不到結果
 * @param {() => void} [o.onGone] 沒有權限或已不在範圍內，不再讀取
 */
export function useAssetHostJob({ assetId, onExecutor, onSettled, onGone = () => {} }) {
  const item = ref(null)
  // 排隊中才讀工作摘要：用來判斷能不能在這裡取消
  const job = ref(null)
  // { item, job, before }：這次看著它結束的結果；before 為動作之前的金鑰來源
  const result = ref(null)
  const unread = ref(0)
  // 讀不到結果時，那個工作是不是確實結束了；摘要也讀不到就不說它結束
  const unreadEnded = ref(false)
  let watchingId = 0
  let before = {}
  // 執行中看到的最後一個項目：摘要讀不到時，動作與選項取自這裡
  let seen = null
  let following = false
  let token = 0

  const { error, loadedAt, loading, restart, stop } = useJobPoller({
    load: () => getAssetExecutor(assetId()),
    apply: (res) => {
      onExecutor(res)
      accept(res)
    },
    isActive: (res) => {
      following = isItemActive(res?.latest_host_item)
      return following
    },
  })

  function follow() {
    following = true
    return restart()
  }

  /** 每次讀到專用帳號的狀態都交進來，不論由誰讀的 */
  function accept(res) {
    const next = res?.latest_host_item || null
    item.value = next
    if (res?.configured) before = { source: keyKind(res) }
    if (isItemActive(next)) {
      if (watchingId !== next.job_id) {
        // 換了工作：前一個還沒讀回來的結果不再套用
        token += 1
        result.value = null
      }
      watchingId = next.job_id
      seen = next
      if (next.status === 'queued') void loadJob(next.job_id)
      if (!following) void follow()
      return
    }
    if (!watchingId) return
    const ended = watchingId
    watchingId = 0
    if (next?.job_id === ended) onSettled(next)
    else void settle(ended)
  }

  async function loadJob(id) {
    if (job.value?.id === id) return
    const current = token
    try {
      const { data } = await getHostJob(id)
      if (current === token) job.value = data
    } catch {
      // 讀不到摘要時不提供取消，進度照常顯示
    }
  }

  async function settle(id) {
    const current = token
    const snapshot = before
    const last = seen?.job_id === id ? seen : null
    const [summary, list] = await Promise.allSettled([
      getHostJob(id),
      listHostJobItems(id, { page: 1, page_size: 1, asset_id: Number(assetId()) }),
    ])
    if (current !== token) return
    const mine = list.value?.data?.[0] || null
    const about = summary.value?.data || last
    if (mine && about) {
      result.value = { item: mine, job: about, before: snapshot }
      onSettled(mine)
      return
    }
    unread.value = id
    unreadEnded.value = !!summary.value && !isHostJobActive(summary.value.data)
    onSettled(null)
  }

  /** 剛從這一台送出：可能在第一次讀取之前就做完，所以先記下工作編號與確認時讀到的狀態 */
  function submitted(created, confirmed = null) {
    token += 1
    if (confirmed) before = confirmed
    clearResult()
    watchingId = created.id
    return follow()
  }

  function clearResult() {
    result.value = null
    unread.value = 0
  }

  /** 換資產或抽屜重新開啟 */
  function reset() {
    token += 1
    stop()
    following = false
    watchingId = 0
    before = {}
    seen = null
    item.value = null
    job.value = null
    clearResult()
  }

  const active = computed(() => isItemActive(item.value))
  // 取消以整個工作為單位：多台的工作不在這裡取消，免得連別台一起取消
  const isSingle = computed(() => job.value?.id === item.value?.job_id
    && job.value?.item_count === 1 && !job.value?.out_of_scope_asset_count)
  // 摘要還沒讀到、或讀不到時兩者都是否：不猜是不是多台的工作
  const isBatch = computed(() => job.value?.id === item.value?.job_id && !isSingle.value)
  const canCancel = computed(() => item.value?.status === 'queued' && isSingle.value && job.value?.can_cancel === true)

  /** @returns {Promise<'cancelled'|'tooLate'|''>} 空字串＝等待期間已關閉或換了工作，不必再說；其他錯誤往外拋 */
  async function cancel() {
    const id = item.value.job_id
    const current = token
    let outcome = 'cancelled'
    try {
      const { data } = await cancelHostJob(id)
      if (!data.cancelled_count) outcome = 'tooLate'
    } catch (err) {
      if (current !== token) return ''
      if (err?.response?.data?.code !== 'RULE_EXECUTOR_HOST_JOB_NOTHING_QUEUED') throw err
      outcome = 'tooLate'
    }
    if (current !== token) return ''
    void follow()
    return outcome
  }

  // 沒有權限或已不在範圍內：輪詢已經停下
  const gone = computed(() => [403, 404].includes(error.value?.response?.status))
  watch(gone, (now) => {
    if (now) onGone()
  })
  const refresh = () => restart({ keepError: true })

  return {
    item, job, result, unread, unreadEnded, active, isBatch, canCancel, stale: error, loadedAt, loading,
    accept, submitted, clearResult, reset, cancel, refresh,
  }
}
