import { onBeforeUnmount, onMounted, ref } from 'vue'

// 連續讀取失敗時的間隔（毫秒），最後一格為上限
const BACKOFF_MS = [3000, 6000, 12000, 30000]
// 重試也不會改變結果的狀態：沒有權限、不存在或請求本身不合法
const FINAL_STATUSES = [400, 403, 404]

/**
 * 進度輪詢。
 *
 * - 這一次讀完才排下一次，不會重疊。
 * - restart() 開始新的一輪（切換工作、換頁、換篩選）：先前送出、之後才回的結果一律丟棄。
 * - 失敗保留已套用的內容，間隔逐次拉長，成功後恢復。
 * - 分頁在背景時不排下一次，回到前景立即讀一次；元件卸載後不留計時器，晚到的回應不套用。
 *
 * @param {object} o
 * @param {(isCurrent: () => boolean) => Promise<any>} o.load 讀取；參數由呼叫端閉包提供。
 *   分兩段讀的在第二段之前用 isCurrent 確認這一輪還算數
 * @param {(result: any) => void} o.apply 套用結果
 * @param {(result: any) => boolean} o.isActive 結果是否還會變動；為 false 時停止輪詢
 * @param {number} [o.interval] 正常間隔（毫秒）
 */
export function useJobPoller({ load, apply, isActive, interval = 3000 }) {
  const loading = ref(false)
  const error = ref(null)
  const loadedAt = ref(null)
  let generation = 0
  let timer = null
  let failures = 0
  let running = false
  let wanted = false
  let disposed = false

  const hidden = () => typeof document !== 'undefined' && document.visibilityState === 'hidden'

  function clearTimer() {
    if (timer !== null) clearTimeout(timer)
    timer = null
  }

  function schedule(delay) {
    clearTimer()
    wanted = true
    if (hidden()) return
    timer = setTimeout(() => {
      timer = null
      void run()
    }, delay)
  }

  async function run() {
    const current = generation
    running = true
    loading.value = true
    try {
      const result = await load(() => current === generation)
      if (current !== generation) return
      failures = 0
      error.value = null
      loadedAt.value = new Date()
      apply(result)
      running = false
      if (isActive(result)) schedule(interval)
      else wanted = false
    } catch (err) {
      if (current !== generation) return
      running = false
      error.value = err
      if (FINAL_STATUSES.includes(err?.response?.status)) {
        wanted = false
        return
      }
      const delay = Math.max(interval, BACKOFF_MS[Math.min(failures, BACKOFF_MS.length - 1)])
      failures += 1
      schedule(delay)
    } finally {
      if (current === generation) loading.value = false
    }
  }

  /** 開始新的一輪並立即讀取；keepError 用於「現在更新」，讀到之前保留失敗提示 */
  function restart({ keepError = false } = {}) {
    // 卸載之後才回來的動作（例如取消）不再開始讀取
    if (disposed) return Promise.resolve()
    generation += 1
    clearTimer()
    failures = 0
    wanted = false
    if (!keepError) error.value = null
    return run()
  }

  function stop() {
    generation += 1
    clearTimer()
    wanted = false
    running = false
    loading.value = false
  }

  function onVisibility() {
    if (hidden()) {
      clearTimer()
      return
    }
    // 回到前景：原本就在輪詢、而且沒有讀取中的請求時立即讀一次
    if (wanted && !running && timer === null) void run()
  }

  onMounted(() => document.addEventListener('visibilitychange', onVisibility))
  onBeforeUnmount(() => {
    document.removeEventListener('visibilitychange', onVisibility)
    disposed = true
    stop()
  })

  return { loading, error, loadedAt, restart, stop }
}
