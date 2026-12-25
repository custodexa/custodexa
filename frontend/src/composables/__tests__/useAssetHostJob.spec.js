import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { defineComponent, h } from 'vue'
import { getAssetExecutor } from '@/api/assetExecutor'
import { cancelHostJob, getHostJob, listHostJobItems } from '@/api/executorHostJobs'
import { useAssetHostJob } from '@/composables/useAssetHostJob'
import { assetRef, deferred, httpError, makeItem, makeJob } from '@/components/executor-host/__tests__/fixture'

vi.mock('@/api/assetExecutor', () => ({ getAssetExecutor: vi.fn() }))
vi.mock('@/api/executorHostJobs', () => ({ getHostJob: vi.fn(), listHostJobItems: vi.fn(), cancelHostJob: vi.fn() }))

const executor = (item) => ({ configured: true, deployment: { origin: 'created' }, latest_host_item: item })
const active = (id, status = 'running') => makeItem({ job_id: id, status, ended_at: null })
let wrapper
let host
let settled
function setup() {
  settled = vi.fn()
  wrapper = mount(defineComponent({
    setup() {
      host = useAssetHostJob({ assetId: () => 11, onExecutor: () => {}, onSettled: settled })
      return () => h('div')
    },
  }))
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  for (const fn of [getAssetExecutor, getHostJob, listHostJobItems, cancelHostJob]) vi.mocked(fn).mockReset()
  vi.mocked(getHostJob).mockImplementation(async (id) => ({ data: makeJob({ id, item_count: 1 }) }))
  setup()
})
afterEach(() => {
  wrapper.unmount()
  vi.useRealTimers()
})

describe('晚到的回應', () => {
  it('前一個工作的結果還沒讀到就送了下一個：舊結果不蓋上來，也不算結束', async () => {
    const old = deferred()
    vi.mocked(listHostJobItems).mockReturnValueOnce(old.promise)
    vi.mocked(getAssetExecutor).mockResolvedValueOnce(executor(null)).mockResolvedValue(executor(active(1301)))
    host.accept(executor(active(1300)))
    await flushPromises()
    expect(listHostJobItems).toHaveBeenCalledTimes(1)
    void host.submitted({ id: 1301 })
    await flushPromises()
    old.resolve({ data: [makeItem({ job_id: 1300 })], total: 1 })
    await flushPromises()
    expect(host.result.value).toBeNull()
    expect(host.unread.value).toBe(0)
    expect(settled).not.toHaveBeenCalled()
    expect(host.item.value.job_id).toBe(1301)
  })

  it('別人送的新工作接上來時也一樣', async () => {
    const old = deferred()
    vi.mocked(listHostJobItems).mockReturnValueOnce(old.promise)
    vi.mocked(getAssetExecutor).mockResolvedValueOnce(executor(null)).mockResolvedValue(executor(active(1301)))
    host.accept(executor(active(1300)))
    await flushPromises()
    host.accept(executor(active(1301)))
    await flushPromises()
    old.reject(httpError(500))
    await flushPromises()
    expect(host.unread.value).toBe(0)
    expect(settled).not.toHaveBeenCalled()
  })

  it.each([
    ['成功', (d) => d.resolve({ data: { cancelled_count: 1 } })],
    ['失敗', (d) => d.reject(httpError(500))],
  ])('關閉後取消才%s：不再讀取，也不往外拋', async (_, finish) => {
    const late = deferred()
    vi.mocked(cancelHostJob).mockReturnValue(late.promise)
    vi.mocked(getAssetExecutor).mockResolvedValue(executor(active(1300, 'queued')))
    host.accept(executor(active(1300, 'queued')))
    await flushPromises()
    const outcome = host.cancel()
    host.reset()
    const calls = vi.mocked(getAssetExecutor).mock.calls.length
    finish(late)
    await expect(outcome).resolves.toBe('')
    await vi.advanceTimersByTimeAsync(30000)
    expect(vi.mocked(getAssetExecutor).mock.calls.length).toBe(calls)
  })
})

describe('結束後讀結果', () => {
  const end = async () => {
    vi.mocked(getAssetExecutor).mockResolvedValue(executor(null))
    host.accept(executor({ ...active(1300), action: 'provision', run_inventory: false, adopt: true }))
    await flushPromises()
  }
  const mine = makeItem({ job_id: 1300, asset: assetRef(11) })

  it('用資產查這一台，不受工作有幾台影響', async () => {
    vi.mocked(listHostJobItems).mockResolvedValue({ data: [mine], total: 1 })
    await end()
    const [id, query] = vi.mocked(listHostJobItems).mock.calls[0]
    expect(id).toBe(1300)
    expect(query).toMatchObject({ asset_id: 11 })
    expect(query).not.toHaveProperty('status')
    expect(host.result.value.item.job_id).toBe(1300)
    expect(settled).toHaveBeenCalledTimes(1)
  })

  it('摘要讀不到但這一台讀到了：照樣寫結果，選項取自先前看到的', async () => {
    vi.mocked(getHostJob).mockRejectedValue(httpError(500))
    vi.mocked(listHostJobItems).mockResolvedValue({ data: [mine], total: 1 })
    await end()
    expect(host.result.value.job).toMatchObject({ action: 'provision', run_inventory: false, adopt: true })
    expect(host.unread.value).toBe(0)
  })

  it('從這裡送出的移除：動作之前的金鑰來源用確認時讀到的，不用先前的', async () => {
    vi.mocked(getAssetExecutor).mockResolvedValue({ configured: false, latest_host_item: null })
    vi.mocked(listHostJobItems).mockResolvedValue({ data: [mine], total: 1 })
    host.accept({ ...executor(null), source: 'generate' })
    void host.submitted({ id: 1300 }, { source: 'shared' })
    await flushPromises()
    expect(host.result.value.before).toEqual({ source: 'shared' })
  })

  it.each([
    ['摘要讀不到', () => vi.mocked(getHostJob).mockRejectedValue(httpError(500)), false],
    ['工作還有別台在跑', () => vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ id: 1300, status: 'running' }) }), false],
    ['工作確實結束了', () => {}, true],
  ])('這一台查不到而%s：是否結束以摘要為準', async (_, arrange, ended) => {
    arrange()
    vi.mocked(listHostJobItems).mockResolvedValue({ data: [], total: 0 })
    await end()
    expect(host.unread.value).toBe(1300)
    expect(host.unreadEnded.value).toBe(ended)
    expect(settled).toHaveBeenCalledWith(null)
  })
})
