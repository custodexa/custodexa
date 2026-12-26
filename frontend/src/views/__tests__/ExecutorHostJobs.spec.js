import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { assetRef, deferred, httpError, makeCounts, makeJob, setLocale, stubObservers } from '@/components/executor-host/__tests__/fixture'
import { listHostJobs } from '@/api/executorHostJobs'
import ExecutorHostJobs from '../ExecutorHostJobs.vue'

const push = vi.fn()
vi.mock('vue-router', () => ({ useRouter: () => ({ push }) }))
vi.mock('@/api/executorHostJobs', () => ({ listHostJobs: vi.fn() }))
enableAutoUnmount(afterEach)

const list = (rows, total = rows.length) => ({ data: rows, total, page: 1, page_size: 20 })
const running = makeJob({ id: 1297, status: 'running', item_count: 1, counts: makeCounts({ running: 1 }), single_asset: assetRef(), ended_at: null })
const open = async () => {
  const w = mount(ExecutorHostJobs, { global: { plugins: [ElementPlus, i18n], stubs: { RouterLink: RouterLinkStub } } })
  await flushPromises()
  return w
}
const has = (w, id) => w.find(`[data-test="${id}"]`).exists()
const text = (w) => w.text().replace(/\s+/g, ' ')

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  stubObservers()
  setLocale('zh-TW')
  push.mockReset()
  vi.mocked(listHostJobs).mockReset()
})
afterEach(() => vi.useRealTimers())

describe('三種狀態分開', () => {
  it('讀取中', async () => {
    vi.mocked(listHostJobs).mockReturnValue(deferred().promise)
    const w = await open()
    expect(has(w, 'state-loading')).toBe(true)
    expect(has(w, 'state-empty')).toBe(false)
  })

  it('讀取失敗：不寫沒有工作、沒有分頁；重新讀取後恢復', async () => {
    vi.mocked(listHostJobs).mockRejectedValueOnce(httpError(500, 'INTERNAL_EXECUTOR_HOST_JOB')).mockResolvedValue(list([makeJob()]))
    const w = await open()
    expect(has(w, 'state-failed')).toBe(true)
    expect(text(w)).toContain('這不代表沒有工作')
    expect(has(w, 'pager-range')).toBe(false)
    await w.get('[data-test="jobs-reload"]').trigger('click')
    await flushPromises()
    expect(has(w, 'state-failed')).toBe(false)
    expect(text(w)).toContain('#1293')
  })

  it('確認沒有工作：前往資產管理', async () => {
    vi.mocked(listHostJobs).mockResolvedValue(list([]))
    const w = await open()
    expect(text(w)).toContain('還沒有部署工作')
    await w.get('[data-test="jobs-go-assets"]').trigger('click')
    expect(push).toHaveBeenCalledWith('/assets')
  })
})

describe('列表', () => {
  it('全部成功才寫已完成；有沒完成的寫已結束；自動停下、已取消與進行中各有說法', async () => {
    vi.mocked(listHostJobs).mockResolvedValue(list([
      { ...running, api_token: { id: 61, name: 'ci-deploy' } },
      makeJob({ id: 1295, retry_of_job_id: 1293, retry_of_api_token: { id: 61, name: 'ci-deploy' }, item_count: 34, counts: makeCounts({ succeeded: 30, failed: 4 }) }),
      makeJob({ id: 1294, action: 'verify', item_count: 200, counts: makeCounts({ succeeded: 200 }) }),
      makeJob({ id: 1291, stop_reason: 'EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES', counts: makeCounts({ failed: 7, cancelled: 493 }) }),
      makeJob({ id: 1290, action: 'remove', status: 'cancelled', item_count: 12, counts: makeCounts({ succeeded: 4, cancelled: 8 }) }),
    ]))
    const w = await open()
    expect(w.findAll('[data-test="job-status"]').map((n) => n.text())).toEqual(['進行中', '已結束', '已完成', '已自動停下', '已取消'])
    expect(w.findAll('[data-test="job-counts"]')[1].text()).toBe('成功 30失敗 4')
    expect(w.get('[data-test="job-retry-of"]').text()).toBe('重試自 #1293')
    expect(w.text()).toContain('原工作經由 API token「ci-deploy」')
    expect(w.text()).toContain('alice.admin，經由 API token ci-deploy')
    expect(w.get('[data-test="host-name"]').attributes('aria-label')).toBe('app-11.dc1.example.internal')
    expect(w.get('[data-test="pager-range"]').text()).toBe('第 1–5 筆，共 5 筆')
    expect(w.findAllComponents(RouterLinkStub)[0].props('to')).toBe('/executor-host-jobs/1297')
  })

  it('有範圍外的台數：不寫已完成，並寫明另有幾台', async () => {
    vi.mocked(listHostJobs).mockResolvedValue(list([
      makeJob({ id: 1294, item_count: 1, out_of_scope_asset_count: 1, counts: makeCounts({ succeeded: 1 }) }),
      makeJob({ id: 1293, item_count: 1, counts: makeCounts({ succeeded: 1 }) }),
    ]))
    const w = await open()
    expect(w.findAll('[data-test="job-status"]').map((n) => n.text())).toEqual(['已結束', '已完成'])
    expect(w.findAll('[data-test="job-out-of-scope"]').map((n) => n.text())).toEqual(['這個工作另有 1 台不在你的管理範圍內，不列出，也不計入上方的台數。'])
  })

  it('有進行中的工作才每 10 秒更新；離開頁面後不再讀', async () => {
    vi.mocked(listHostJobs).mockResolvedValue(list([running]))
    const w = await open()
    await vi.advanceTimersByTimeAsync(9000)
    expect(listHostJobs).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1000)
    expect(listHostJobs).toHaveBeenCalledTimes(2)
    w.unmount()
    await vi.advanceTimersByTimeAsync(60000)
    expect(listHostJobs).toHaveBeenCalledTimes(2)
  })

  it('都結束了就不再更新', async () => {
    vi.mocked(listHostJobs).mockResolvedValue(list([makeJob()]))
    await open()
    await vi.advanceTimersByTimeAsync(60000)
    expect(listHostJobs).toHaveBeenCalledTimes(1)
  })

  it('自動更新失敗：保留已讀到的列並寫明時間', async () => {
    vi.mocked(listHostJobs).mockResolvedValueOnce(list([running])).mockRejectedValue(httpError(500))
    const w = await open()
    await vi.advanceTimersByTimeAsync(10000)
    expect(text(w)).toContain('#1297')
    expect(w.get('[data-test="job-stale"]').text()).toContain('進度沒有更新')
  })

  it('換頁後，先前那一頁晚到的回應不會蓋上來', async () => {
    const old = deferred()
    vi.mocked(listHostJobs)
      .mockResolvedValueOnce(list([running], 40))
      .mockReturnValueOnce(old.promise)
      .mockResolvedValueOnce(list([makeJob({ id: 1200 })], 40))
    const w = await open()
    await vi.advanceTimersByTimeAsync(10000)
    w.getComponent({ name: 'JobPager' }).vm.$emit('update:page', 2)
    await flushPromises()
    expect(vi.mocked(listHostJobs).mock.calls[2][0]).toEqual({ page: 2, page_size: 20 })
    old.resolve(list([running], 40))
    await flushPromises()
    expect(text(w)).toContain('#1200')
    expect(text(w)).not.toContain('#1297')
    expect(w.get('[data-test="pager-range"]').text()).toBe('第 21–21 筆，共 40 筆')
  })
})

it('空清單只說一次 token 工作', async () => {
  listHostJobs.mockResolvedValue(list([]))
  expect(text(await open()).split('由 API token 送出的工作也會列在這裡。')).toHaveLength(2)
})
