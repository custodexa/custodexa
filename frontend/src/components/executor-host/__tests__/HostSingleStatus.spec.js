import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { httpError, makeFailedItem, makeItem, makeJob, setLocale, stubObservers } from './fixture'
import { getAssetExecutor } from '@/api/assetExecutor'
import { cancelHostJob, getHostJob, listHostJobItems } from '@/api/executorHostJobs'
import { useAssetHostJob } from '@/composables/useAssetHostJob'
import HostSingleStatus from '../HostSingleStatus.vue'

vi.mock('@/api/assetExecutor', () => ({ getAssetExecutor: vi.fn() }))
vi.mock('@/api/executorHostJobs', () => ({ getHostJob: vi.fn(), listHostJobItems: vi.fn(), cancelHostJob: vi.fn() }))
enableAutoUnmount(afterEach)

const running = (over = {}) => makeItem({ action: 'provision', run_inventory: true, status: 'running', current_step: 'connect', steps: [], ...over })
const failed = (over = {}) => makeFailedItem({ action: 'provision', source_mode: 'none', run_inventory: true, ...over })
const show = (props) => mount(HostSingleStatus, { props, global: { plugins: [ElementPlus, i18n] } })
const at = (w, id) => w.find(`[data-test="${id}"]`)

beforeEach(() => {
  stubObservers()
  setLocale('zh-TW')
})

describe('停下的框', () => {
  it('結果不確定：不寫成失敗也不寫成成功；重試不是主要動作', () => {
    for (const item of [failed({ outcome_unknown: true, reason_code: 'EXECUTOR_HOST_TIMEOUT' }), failed({ status: 'interrupted', reason_code: 'EXECUTOR_HOST_INTERRUPTED' })]) {
      const w = show({ item, deployment: { status: 'pending' } })
      expect(at(w, 'single-title').text()).toBe('中斷：主機上的結果不確定')
      expect(w.text()).not.toMatch(/失敗(?!。)|已建立|沒有建立/)
      expect(at(w, 'single-retry').classes()).not.toContain('el-button--primary')
      w.unmount()
    }
  })

  it('寫入主機後失敗：寫停在哪、影響與重試', () => {
    const w = show({ item: failed(), deployment: { status: 'pending' } })
    expect(at(w, 'single-title').text()).toBe('主機上還沒建好：停在寫入 sudo 規則')
    expect(at(w, 'single-impact').text()).toContain('改密與盤點會失敗')
    expect(at(w, 'single-retry').classes()).toContain('el-button--primary')
  })

  it('寫規則時失敗：已還原與沒能還原寫法不同；重新部署不套用第一次建立才成立的說明', () => {
    const rule = (over) => show({ item: failed({ reason_code: 'EXECUTOR_HOST_RULE_WRITE_FAILED', ...over }), deployment: { status: 'pending' } })
    expect(rule().text()).toContain('重試會再連上主機接著做')
    const broken = rule({ flags: ['rule_restore_failed'], retry_category: 'host_check' })
    expect(broken.text()).toContain('帳號已經建好，寫入 sudo 規則時失敗。')
    expect(broken.text()).not.toMatch(/已還原|接著做/)
    expect(broken.find('[data-test="host-flag-rule_restore_failed"]').exists()).toBe(true)
    expect(at(broken, 'single-retry').classes()).not.toContain('el-button--primary')
    const again = show({
      item: failed({ action: 'redeploy', source_mode: 'apply', not_ready: false, reason_code: 'EXECUTOR_HOST_KEY_WRITE_FAILED' }),
      deployment: { status: 'deployed', source_state: 'uncertain' },
    })
    expect(again.text()).toContain('也可能已經換成新的')
    expect(again.text()).not.toContain('沒有多出任何權限')
  })

  it('送出後什麼都沒收到：寫明主機沒有回報，可能的原因另起一框', () => {
    const w = show({
      item: failed({ status: 'interrupted', outcome_unknown: true, reason_code: 'EXECUTOR_HOST_OUTPUT_MALFORMED', flags: ['script_head_lost'] }),
      deployment: { status: 'pending' },
    })
    expect(w.text()).toContain('主機沒有回報任何結果')
    expect(w.find('[data-test="host-flag-script_head_lost"]').exists()).toBe(true)
  })

  it('已退回：說主機上沒有改動，不給重試', () => {
    const w = show({ item: failed({ reverted: true, not_ready: false, failed_step: 'connect', reason_code: 'EXECUTOR_HOST_ROOT_UNAVAILABLE' }), deployment: { status: 'none' } })
    expect(at(w, 'single-title').text()).toContain('沒有建立：')
    expect(w.text()).toContain('主機上沒有任何改動')
    expect(at(w, 'single-retry').exists()).toBe(false)
  })

  it('不認得的原因碼：有保底說明，代碼不是唯一內容', () => {
    const w = show({ item: failed({ reverted: true, reason_code: 'EXECUTOR_HOST_FUTURE' }), deployment: { status: 'none' } })
    expect(w.text()).toContain('EXECUTOR_HOST_FUTURE')
    expect(at(w, 'single-title').text()).not.toContain('EXECUTOR_HOST_FUTURE')
    expect(at(w, 'single-title').text().length).toBeGreaterThan(6)
  })

  it('主機回報的訊息只當純文字', () => {
    const w = show({ item: failed({ diagnostic: '<img src=x onerror=alert(1)><b>x</b>' }), deployment: { status: 'pending' } })
    expect(w.find('img').exists()).toBe(false)
    expect(w.text()).toContain('<b>x</b>')
  })

  it('同名帳號與接管後不符：各給自己的下一步，送出的事件不同', async () => {
    const a = show({ item: failed({ reverted: true, reason_code: 'EXECUTOR_HOST_ACCOUNT_EXISTS' }), deployment: { status: 'none' } })
    await at(a, 'single-take-over').trigger('click')
    expect(a.emitted('take-over')).toHaveLength(1)
    const b = show({ item: failed({ action: 'redeploy', reason_code: 'EXECUTOR_HOST_ADOPTED_UID_MISMATCH' }), deployment: { status: 'deployed', origin: 'adopted' } })
    await at(b, 'single-take-over').trigger('click')
    expect(b.emitted('readopt')).toHaveLength(1)
    const c = show({ item: failed({ action: 'remove', reason_code: 'EXECUTOR_HOST_REMOVE_UID_MISMATCH' }), deployment: { status: 'deployed' } })
    expect(at(c, 'single-retry').exists() || at(c, 'single-take-over').exists()).toBe(false)
  })

  it('只有測試登入沒過：交給測試登入框說明', () => {
    const w = show({ item: failed({ failed_step: 'login_check', reason_code: 'EXECUTOR_HOST_LOGIN_CHECK_FAILED' }), deployment: { status: 'deployed' } })
    expect(at(w, 'single-stopped').exists()).toBe(false)
  })

  it('主機已建好、測試登入沒做成：寫原因並可重試，不寫還沒建好，也不斷言改密會失敗', () => {
    const w = show({
      item: failed({ failed_step: 'login_check', reason_code: 'EXECUTOR_HOST_ACCOUNT_BUSY', login_check: null, not_ready: true }),
      deployment: { status: 'deployed' },
    })
    expect(at(w, 'single-stopped').exists()).toBe(true)
    expect(at(w, 'single-title').text()).toMatch(/^沒有完成：這個帳號正在進行其他操作/)
    expect(w.text()).toContain('等幾分鐘再重試')
    expect(at(w, 'single-retry').exists()).toBe(true)
    expect(at(w, 'single-impact').exists()).toBe(false)
  })
})

describe('進行中與完成', () => {
  it('能取消才給取消；自動更新失敗時寫明是什麼時候讀到的', async () => {
    const w = show({ item: running({ status: 'queued', current_step: '' }), canCancel: true, stale: new Error('x'), loadedAt: new Date(2026, 11, 22, 14, 2) })
    expect(at(w, 'single-stale').text()).toContain('2026/12/22 14:02')
    await at(w, 'single-cancel').trigger('click')
    expect(w.emitted('cancel')).toHaveLength(1)
    await w.setProps({ canCancel: false, isBatch: true })
    expect(at(w, 'single-cancel').exists()).toBe(false)
    expect(w.text()).toContain('請到工作進度頁')
  })

  it('移除完成：刪了什麼以主機這次回報的為準，沒有回報就不說帳號還在', () => {
    // before.adopted：先前讀到的來源，可能已經不是實際移除的那一個
    const removed = (origin, adopted) => {
      const w = show({ result: { item: makeItem({ host_origin: origin }), job: makeJob({ action: 'remove' }), before: { adopted, source: 'generate' } } })
      return at(w, 'single-done').text()
    }
    expect(removed('created', true)).toContain('帳號、它的家目錄與 sudo 規則檔已從主機刪除')
    expect(removed('created', true)).not.toContain('還在')
    expect(removed('adopted', false)).toContain('帳號本身、它的家目錄與其他金鑰都還在')
    expect(removed('adopted', false)).not.toContain('已從主機刪除')
    for (const origin of ['', undefined, 'brand_new']) {
      const text = removed(origin, true)
      expect(text).toContain('已在主機上完成移除，並清除了平台上的設定。')
      expect(text).toContain('帳號與家目錄是否仍在，請到主機確認。')
      expect(text).not.toMatch(/都還在|已從主機刪除/)
    }
  })

  it('接管的帳號移除後規則檔留在主機上：不說已拿掉 sudo 規則，帳號仍在的說明照寫', () => {
    const removed = (flags) => at(show({
      result: { item: makeItem({ executor_username: 'svc-exec', host_origin: 'adopted', flags }), job: makeJob({ action: 'remove' }), before: { source: 'generate' } },
    }), 'single-done').text()
    const kept = removed(['rule_file_kept'])
    expect(kept).toContain('已清除 svc-exec 的平台設定，並拿掉可辨識的平台公鑰。sudo 規則檔因內容不符，仍留在主機上，請主機管理者確認。')
    expect(kept).not.toContain('拿掉平台加上的 sudo 規則')
    expect(kept).toContain('帳號本身、它的家目錄與其他金鑰都還在')
    expect(removed([])).toContain('已從主機上的 svc-exec 拿掉平台加上的 sudo 規則與公鑰')
  })

  it('完成：建立、沒有盤點、移除各寫各的；讀不到結果就說讀不到', async () => {
    const done = (item, job, before = {}) => ({ result: { item: makeItem(item), job: makeJob(job), before } })
    const w = show(done({}, { item_count: 1 }))
    expect(at(w, 'single-done').text()).toContain('已開始盤點')
    expect(at(w, 'single-done').text()).toContain('平台沒有更動用來建立的 sysops')
    await w.setProps(done({}, { run_inventory: false }))
    expect(at(w, 'single-done').text()).not.toContain('盤點')
    await w.setProps(done({ host_origin: 'created' }, { action: 'remove' }, { source: 'shared' }))
    expect(at(w, 'single-done').text()).toContain('共用的金鑰留在憑證庫')
    await w.setProps({ result: null, unread: 1300 })
    expect(at(w, 'single-unread').text()).toContain('讀不到這台的結果')
    await w.setProps({ unreadEnded: false })
    expect(at(w, 'single-unread').text()).toContain('讀不到這台的狀態')
    expect(at(w, 'single-unread').text()).not.toContain('已經結束')
    expect(at(w, 'single-unread').text()).toContain('#1300')
  })
})

describe('useAssetHostJob', () => {
  let host
  let api
  let settled
  const exec = (item, over = {}) => ({ configured: true, source: 'generate', deployment: { status: 'deployed', origin: 'created' }, latest_host_item: item, ...over })
  function start() {
    settled = vi.fn()
    host = mount(defineComponent({
      setup() {
        api = useAssetHostJob({ assetId: () => 11, onExecutor: () => {}, onSettled: settled })
        return () => h('div')
      },
    }))
  }
  const tick = async (ms) => {
    await vi.advanceTimersByTimeAsync(ms)
    await flushPromises()
  }

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    vi.mocked(getAssetExecutor).mockReset()
    vi.mocked(getHostJob).mockReset().mockResolvedValue({ data: makeJob({ id: 1300, item_count: 1, can_cancel: true }) })
    vi.mocked(listHostJobItems).mockReset().mockResolvedValue({ data: [makeItem({ job_id: 1300 })], total: 1 })
    vi.mocked(cancelHostJob).mockReset()
    start()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('重新整理後照伺服器狀態跟著跑；結束後讀回結果並停止輪詢', async () => {
    vi.mocked(getAssetExecutor).mockResolvedValue(exec(running({ job_id: 1300 })))
    api.accept(exec(running({ job_id: 1300 })))
    await flushPromises()
    expect(api.active.value).toBe(true)
    await tick(3000)
    const seen = vi.mocked(getAssetExecutor).mock.calls.length
    expect(seen).toBeGreaterThanOrEqual(2)
    vi.mocked(getAssetExecutor).mockResolvedValue(exec(null))
    await tick(3000)
    expect(settled).toHaveBeenCalledTimes(1)
    expect(api.result.value.item.job_id).toBe(1300)
    const after = vi.mocked(getAssetExecutor).mock.calls.length
    await tick(30000)
    expect(getAssetExecutor).toHaveBeenCalledTimes(after)
  })

  it('離開後不再讀取', async () => {
    vi.mocked(getAssetExecutor).mockResolvedValue(exec(running({ job_id: 1300 })))
    api.accept(exec(running({ job_id: 1300 })))
    await flushPromises()
    host.unmount()
    const n = vi.mocked(getAssetExecutor).mock.calls.length
    await tick(60000)
    expect(getAssetExecutor).toHaveBeenCalledTimes(n)
  })

  it('結束了但讀不到結果：不當成成功', async () => {
    vi.mocked(listHostJobItems).mockRejectedValue(new Error('x'))
    vi.mocked(getAssetExecutor).mockResolvedValue(exec(null))
    await api.submitted({ id: 1300 })
    await flushPromises()
    expect(api.result.value).toBeNull()
    expect(api.unread.value).toBe(1300)
    expect(settled).toHaveBeenCalledWith(null)
  })

  it('換資產之後才回來的舊結果不蓋上去', async () => {
    let finish
    vi.mocked(listHostJobItems).mockReturnValue(new Promise((r) => { finish = r }))
    vi.mocked(getAssetExecutor).mockResolvedValue(exec(null))
    await api.submitted({ id: 1300 })
    await flushPromises()
    api.reset()
    finish({ data: [makeItem({ job_id: 1300 })], total: 1 })
    await flushPromises()
    expect(api.result.value).toBeNull()
    expect(settled).not.toHaveBeenCalled()
  })

  it('多台的工作不在這裡取消；單台取消時已開始執行就說太晚', async () => {
    const queued = running({ job_id: 1300, status: 'queued', current_step: '' })
    vi.mocked(getAssetExecutor).mockResolvedValue(exec(queued))
    api.accept(exec(queued))
    await flushPromises()
    expect(api.canCancel.value).toBe(true)
    vi.mocked(cancelHostJob).mockRejectedValue(httpError(409, 'RULE_EXECUTOR_HOST_JOB_NOTHING_QUEUED'))
    expect(await api.cancel()).toBe('tooLate')
    api.reset()
    vi.mocked(getHostJob).mockResolvedValue({ data: makeJob({ id: 1300, item_count: 20, can_cancel: true }) })
    api.accept(exec(queued))
    await flushPromises()
    expect(api.canCancel.value).toBe(false)
  })
})
