import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { defineComponent, h, ref } from 'vue'
import { useJobPoller } from '@/composables/useJobPoller'

let visibility = 'visible'
const setVisibility = (v) => {
  visibility = v
  document.dispatchEvent(new Event('visibilitychange'))
}

const deferred = () => {
  let resolve, reject
  const promise = new Promise((a, b) => { resolve = a; reject = b })
  return { promise, resolve, reject }
}
const httpError = (status) => Object.assign(new Error(String(status)), { response: { status } })
const flush = () => vi.advanceTimersByTimeAsync(0)

function setup(load, { isActive = (r) => r.active, interval = 3000 } = {}) {
  const applied = ref([])
  let poller
  const wrapper = mount(defineComponent({
    setup() {
      poller = useJobPoller({ load, apply: (r) => applied.value.push(r.id), isActive, interval })
      return () => h('div')
    },
  }))
  return { wrapper, applied, poller: () => poller }
}

beforeEach(() => {
  visibility = 'visible'
  vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visibility)
  vi.useFakeTimers()
})
afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('useJobPoller', () => {
  it('讀完才排下一次；工作結束後不再讀', async () => {
    const first = deferred()
    const load = vi.fn().mockReturnValueOnce(first.promise).mockResolvedValue({ id: 2, active: false })
    const { applied, poller } = setup(load)
    void poller().restart()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(load).toHaveBeenCalledTimes(1)
    first.resolve({ id: 1, active: true })
    await flush()
    await vi.advanceTimersByTimeAsync(2999)
    expect(load).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect(load).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(120_000)
    expect(load).toHaveBeenCalledTimes(2)
    expect(applied.value).toEqual([1, 2])
  })

  it('離開頁面後不再讀，晚到的回應也不套用', async () => {
    const late = deferred()
    const load = vi.fn().mockResolvedValueOnce({ id: 1, active: true }).mockReturnValueOnce(late.promise).mockResolvedValue({ id: 3, active: true })
    const { wrapper, applied, poller } = setup(load)
    void poller().restart()
    await flush()
    await vi.advanceTimersByTimeAsync(3000)
    expect(load).toHaveBeenCalledTimes(2)
    wrapper.unmount()
    late.resolve({ id: 2, active: true })
    await vi.advanceTimersByTimeAsync(120_000)
    expect(load).toHaveBeenCalledTimes(2)
    expect(applied.value).toEqual([1])
    expect(vi.getTimerCount()).toBe(0)
  })

  it('等待下一次的期間離開頁面，計時器一併清掉', async () => {
    const load = vi.fn().mockResolvedValue({ id: 1, active: true })
    const { wrapper, poller } = setup(load)
    void poller().restart()
    await flush()
    expect(vi.getTimerCount()).toBe(1)
    wrapper.unmount()
    expect(vi.getTimerCount()).toBe(0)
    setVisibility('hidden')
    setVisibility('visible')
    await vi.advanceTimersByTimeAsync(60_000)
    expect(load).toHaveBeenCalledTimes(1)
  })

  it('離開頁面後再要求重新讀取也不理會', async () => {
    const load = vi.fn().mockResolvedValue({ id: 1, active: true })
    const { wrapper, poller } = setup(load)
    void poller().restart()
    await flush()
    const late = poller()
    wrapper.unmount()
    void late.restart({ keepError: true })
    await vi.advanceTimersByTimeAsync(60_000)
    expect(load).toHaveBeenCalledTimes(1)
    expect(vi.getTimerCount()).toBe(0)
  })

  it('切換後，先前的回應晚到不會蓋掉新的', async () => {
    const old = deferred()
    const load = vi.fn().mockReturnValueOnce(old.promise).mockResolvedValueOnce({ id: 'new', active: false })
    const { applied, poller } = setup(load)
    void poller().restart()
    void poller().restart()
    await flush()
    expect(applied.value).toEqual(['new'])
    old.resolve({ id: 'old', active: true })
    await vi.advanceTimersByTimeAsync(60_000)
    expect(applied.value).toEqual(['new'])
    expect(load).toHaveBeenCalledTimes(2)
  })

  it('切換後，先前的失敗晚到不會變成錯誤', async () => {
    const old = deferred()
    const load = vi.fn().mockReturnValueOnce(old.promise).mockResolvedValueOnce({ id: 'new', active: false })
    const { poller } = setup(load)
    void poller().restart()
    void poller().restart()
    await flush()
    old.reject(httpError(500))
    await flush()
    expect(poller().error.value).toBe(null)
  })

  it('失敗時間隔逐次拉長到 30 秒，成功後恢復', async () => {
    const load = vi.fn()
    for (let i = 0; i < 5; i++) load.mockRejectedValueOnce(httpError(502))
    load.mockResolvedValue({ id: 1, active: true })
    const { poller } = setup(load)
    void poller().restart()
    await flush()
    const gaps = []
    for (let n = 1; n <= 5; n++) {
      let waited = 0
      while (load.mock.calls.length === n) {
        await vi.advanceTimersByTimeAsync(1000)
        waited += 1000
      }
      gaps.push(waited)
    }
    expect(gaps).toEqual([3000, 6000, 12000, 30000, 30000])
    expect(poller().error.value).toBe(null)
    await vi.advanceTimersByTimeAsync(3000)
    expect(load).toHaveBeenCalledTimes(7)
  })

  it('失敗的間隔不會比平常更短', async () => {
    const load = vi.fn().mockRejectedValue(httpError(502))
    const { poller } = setup(load, { interval: 10_000 })
    void poller().restart()
    await flush()
    await vi.advanceTimersByTimeAsync(9999)
    expect(load).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect(load).toHaveBeenCalledTimes(2)
  })

  it.each([400, 403, 404])('HTTP %i 不自動重讀', async (status) => {
    const load = vi.fn().mockRejectedValue(httpError(status))
    const { poller } = setup(load)
    void poller().restart()
    await vi.advanceTimersByTimeAsync(120_000)
    expect(load).toHaveBeenCalledTimes(1)
    expect(poller().error.value.response.status).toBe(status)
  })

  it('分頁在背景時停止，回到前景立即讀一次', async () => {
    const load = vi.fn().mockResolvedValue({ id: 1, active: true })
    const { poller } = setup(load)
    void poller().restart()
    await flush()
    setVisibility('hidden')
    await vi.advanceTimersByTimeAsync(60_000)
    expect(load).toHaveBeenCalledTimes(1)
    setVisibility('visible')
    await flush()
    expect(load).toHaveBeenCalledTimes(2)
  })

  it('讀取途中轉到背景：結果照樣套用，但不排下一次', async () => {
    const d = deferred()
    const load = vi.fn().mockReturnValueOnce(d.promise).mockResolvedValue({ id: 2, active: true })
    const { applied, poller } = setup(load)
    void poller().restart()
    setVisibility('hidden')
    d.resolve({ id: 1, active: true })
    await vi.advanceTimersByTimeAsync(60_000)
    expect(applied.value).toEqual([1])
    expect(load).toHaveBeenCalledTimes(1)
  })

  it('已結束的工作回到前景不會再讀', async () => {
    const load = vi.fn().mockResolvedValue({ id: 1, active: false })
    const { poller } = setup(load)
    void poller().restart()
    await flush()
    setVisibility('hidden')
    setVisibility('visible')
    await flush()
    expect(load).toHaveBeenCalledTimes(1)
  })
})
