// 圖形連線下載的佇列與狀態：不掛元件，直接驅動 composable。
//
// 守住兩件事：沒有完成的檔案不得顯示成已送出；前一個有結果之前不送下一個表單。
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'

vi.mock('@/api/sessionDownloads', () => ({
  getSessionDownloads: vi.fn(),
  requestSessionDownload: vi.fn(),
  cancelSessionDownload: vi.fn(),
  submitDownloadForm: vi.fn(),
}))

import {
  cancelSessionDownload,
  getSessionDownloads,
  requestSessionDownload,
  submitDownloadForm,
} from '@/api/sessionDownloads'
import { useSessionDownloads } from '../useSessionDownloads'

const flush = async () => { for (let i = 0; i < 12; i += 1) await Promise.resolve() }
const tick = async (ms = 1000) => { await vi.advanceTimersByTimeAsync(ms); await flush() }
const deferred = () => {
  let resolve
  let reject
  const promise = new Promise((a, b) => { resolve = a; reject = b })
  return { promise, resolve, reject }
}
const apiError = (code) => Object.assign(new Error(code), { response: { status: 409, data: { code } } })
const networkError = () => new Error('timeout')

// 伺服器替身：保存各次傳輸的狀態，進度端點照它回
function fakeServer() {
  const server = { via: 'rdp-shared', shared_drive: 'available', file_account: '', downloads: [], seq: 0, posts: [] }
  requestSessionDownload.mockImplementation(async (_id, path) => {
    server.seq += 1
    server.posts.push(path)
    server.downloads.push({
      transfer: server.seq, path, name: path.split('/').at(-1), state: 'waiting',
      size: 1000, sent: 0, released: false, completed: false, grew: false, reason: '',
    })
    return { transfer: server.seq, ticket: `ticket-${server.seq}`, expires_in: 60, name: 'x', size: 1000 }
  })
  getSessionDownloads.mockImplementation(async () => ({
    via: server.via, shared_drive: server.shared_drive, file_account: server.file_account,
    downloads: server.downloads.map((d) => ({ ...d })),
  }))
  cancelSessionDownload.mockImplementation(async (_id, transfer) => {
    const d = server.downloads.find((x) => x.transfer === transfer)
    if (d.state !== 'ended') Object.assign(d, { state: 'ended', reason: 'cancelled' })
    return { ...d }
  })
  server.set = (transfer, patch) => Object.assign(server.downloads.find((d) => d.transfer === transfer), patch)
  return server
}

const file = (name, folder = '') => ({ path: folder ? `${folder}/${name}` : name, name, folder, size: 1000 })

describe('useSessionDownloads', () => {
  let server
  let q
  let onPolicyDenied

  const begin = async (id = '8421') => {
    onPolicyDenied = vi.fn()
    q = useSessionDownloads({ onPolicyDenied })
    await q.start({ id, frame: 'frame-1' })
    await flush()
  }
  const statuses = () => q.rows.value.map((r) => r.status)

  beforeEach(() => {
    vi.useFakeTimers()
    vi.clearAllMocks()
    server = fakeServer()
  })

  afterEach(() => {
    q?.stop()
    vi.useRealTimers()
  })

  describe('狀態查詢', () => {
    it('連線後固定查一次；沒有下載時不再定時查', async () => {
      await begin()
      expect(q.status.value).toBe('ready')
      expect(getSessionDownloads).toHaveBeenCalledTimes(1)
      await tick(60000)
      expect(getSessionDownloads).toHaveBeenCalledTimes(1)
    })

    it('RDP 的四種 Shared 狀態與 VNC 的帳號照伺服器回報', async () => {
      for (const value of ['available', 'low_space', 'unavailable', 'not_configured']) {
        server.shared_drive = value
        await begin()
        expect(q.sharedDrive.value).toBe(value)
        q.stop()
      }
      Object.assign(server, { via: 'vnc-sftp', shared_drive: '', file_account: 'opsuser' })
      await begin()
      expect([q.via.value, q.sharedDrive.value, q.fileAccount.value]).toEqual(['vnc-sftp', '', 'opsuser'])
    })

    it('第一次查詢中為 loading，失敗為 error 並自動再查，恢復後為 ready', async () => {
      const first = deferred()
      getSessionDownloads.mockReturnValueOnce(first.promise)
      q = useSessionDownloads()
      q.start({ id: '8421', frame: 'f' })
      expect(q.status.value).toBe('loading')
      first.reject(networkError())
      await flush()
      expect(q.status.value).toBe('error')
      await tick(5000)
      expect(q.status.value).toBe('ready')
    })

    it('沒有拿到連線編號時是取不到狀態，不送出沒有編號的請求', async () => {
      await begin('')
      expect(q.status.value).toBe('error')
      expect(getSessionDownloads).not.toHaveBeenCalled()
    })

    it('回應格式不對不當成取得成功', async () => {
      getSessionDownloads.mockResolvedValue({})
      await begin()
      expect(q.status.value).toBe('error')
    })

    it('斷線後才回來的查詢不改動狀態', async () => {
      const late = deferred()
      getSessionDownloads.mockReturnValueOnce(late.promise)
      q = useSessionDownloads()
      q.start({ id: '8421', frame: 'f' })
      q.stop()
      late.resolve({ via: 'rdp-shared', shared_drive: 'low_space', downloads: [] })
      await flush()
      expect(q.status.value).toBe('idle')
      expect(q.sharedDrive.value).toBe('')
    })
  })

  describe('佇列', () => {
    it('一次一個：前一個有結果之前不送下一個表單，五個小檔依序收到', async () => {
      await begin()
      for (let i = 1; i <= 5; i += 1) q.enqueue(file(`f${i}.txt`))
      await flush()
      for (let i = 1; i <= 5; i += 1) {
        expect(submitDownloadForm).toHaveBeenCalledTimes(i)
        expect(requestSessionDownload).toHaveBeenCalledTimes(i)
        await tick(3000)
        expect(submitDownloadForm, '前一個還沒有結果').toHaveBeenCalledTimes(i)
        server.set(i, { state: 'sending', released: true, sent: 500 })
        await tick()
        expect(submitDownloadForm, '傳送中也還沒有結果').toHaveBeenCalledTimes(i)
        server.set(i, { state: 'ended', completed: true, sent: 1000 })
        await tick()
      }
      expect(statuses()).toEqual(Array(5).fill('sent'))
      expect(submitDownloadForm.mock.calls.map(([x]) => x)).toEqual(
        [1, 2, 3, 4, 5].map((n) => ({ sessionId: '8421', transfer: n, ticket: `ticket-${n}`, frameName: 'frame-1' }))
      )
      const queries = getSessionDownloads.mock.calls.length
      await tick(10000)
      expect(getSessionDownloads, '全部結束後停止查詢').toHaveBeenCalledTimes(queries)
    })

    it('票證不留在列的資料裡', async () => {
      await begin()
      q.enqueue(file('a.log'))
      await flush()
      expect(JSON.stringify(q.rows.value)).not.toContain('ticket')
    })

    it('檢查期間仍是排隊中，拿到票證才改成等待瀏覽器', async () => {
      const post = deferred()
      requestSessionDownload.mockReturnValueOnce(post.promise)
      await begin()
      q.enqueue(file('a.log'))
      await flush()
      expect(statuses()).toEqual(['queued'])
      server.seq = 1
      post.resolve({ transfer: 1, ticket: 't', size: 5 })
      await flush()
      expect(statuses()).toEqual(['waiting'])
      expect(q.rows.value[0].size).toBe(5)
    })

    it('進行中的口徑：排隊、等待瀏覽器與傳送中都算，結束的不算', async () => {
      await begin()
      q.enqueue(file('a.log'))
      await flush()
      expect(q.unfinishedCount.value, '單獨一個等待瀏覽器').toBe(1)
      q.enqueue(file('b.log'))
      q.enqueue(file('c.log'))
      await flush()
      expect(q.unfinishedCount.value).toBe(3)
      server.set(1, { state: 'ended', released: true, completed: true, sent: 1000 })
      await tick()
      expect(statuses()).toEqual(['sent', 'waiting', 'queued'])
      expect(q.unfinishedCount.value).toBe(2)
    })

    it('要求被拒時列出原因，佇列繼續往下', async () => {
      await begin()
      requestSessionDownload.mockRejectedValueOnce(apiError('RULE_SESSION_FILE_BUSY'))
      q.enqueue(file('a.log'))
      q.enqueue(file('b.log'))
      await flush()
      expect(statuses()).toEqual(['notStarted', 'waiting'])
      expect(q.rows.value[0].reason).toBe('file_busy')
      expect(onPolicyDenied).not.toHaveBeenCalled()
    })

    it('政策拒絕時通知呼叫端', async () => {
      await begin()
      requestSessionDownload.mockRejectedValueOnce(apiError('RULE_TRANSFER_DENIED'))
      q.enqueue(file('a.log'))
      await flush()
      expect(q.rows.value[0].reason).toBe('global_policy')
      expect(onPolicyDenied).toHaveBeenCalledTimes(1)
    })

    it('政策關閉時，排隊中的立即顯示原因、不再送出；進行中的不受影響', async () => {
      await begin()
      for (const name of ['a.log', 'b.log', 'c.log']) q.enqueue(file(name))
      await flush()
      q.denyQueued()
      expect(q.rows.value.map((r) => [r.status, r.reason])).toEqual([['waiting', ''], ['notStarted', 'global_policy'], ['notStarted', 'global_policy']])
      expect(q.unfinishedCount.value).toBe(1)
      server.set(1, { state: 'ended', released: true, completed: true, sent: 1000 })
      await tick(1000)
      expect(statuses()[0]).toBe('sent')
      expect(requestSessionDownload).toHaveBeenCalledTimes(1)
    })

    it('政策關閉時正在要求的那一個由伺服器決定', async () => {
      await begin()
      const pending = deferred()
      requestSessionDownload.mockReturnValueOnce(pending.promise)
      q.enqueue(file('a.log'))
      await flush()
      q.denyQueued()
      expect(statuses()).toEqual(['queued'])
    })

    it('兌換時被拒（結束、沒有放行）是沒有開始，不影響下一個', async () => {
      await begin()
      q.enqueue(file('a.log'))
      q.enqueue(file('b.log'))
      await flush()
      server.set(1, { state: 'ended', reason: 'ticket_expired' })
      await tick()
      expect(q.rows.value[0]).toMatchObject({ status: 'notStarted', reason: 'ticket_expired' })
      expect(statuses()[1]).toBe('waiting')
    })

    it('重試用原本的完整路徑，排進同一個佇列並取得新的序號', async () => {
      await begin()
      q.enqueue(file('web.config', '設定備份'))
      await flush()
      server.set(1, { state: 'ended', released: true, sent: 0, reason: 'read_error' })
      await tick()
      expect(statuses()).toEqual(['notCompleted'])
      q.enqueue(file('b.log'))
      await flush()
      q.retry(q.rows.value[0].id)
      await flush()
      expect(statuses(), '重試不插隊').toEqual(['queued', 'waiting'])
      server.set(2, { state: 'ended', released: true, completed: true, sent: 1000 })
      await tick()
      expect(server.posts).toEqual(['設定備份/web.config', 'b.log', '設定備份/web.config'])
      expect(submitDownloadForm.mock.calls.at(-1)[0].transfer).toBe(3)
    })

    it('清除紀錄只清已結束的列', async () => {
      await begin()
      q.enqueue(file('a.log'))
      q.enqueue(file('b.log'))
      await flush()
      server.set(1, { state: 'ended', reason: 'client_aborted' })
      await tick()
      q.clearFinished()
      expect(q.rows.value.map((r) => r.name)).toEqual(['b.log'])
    })
  })

  describe('進度取不到', () => {
    it('保留最後的進度、佇列不前進、仍可取消；恢復後接續', async () => {
      await begin()
      q.enqueue(file('a.log'))
      q.enqueue(file('b.log'))
      await flush()
      server.set(1, { state: 'sending', released: true, sent: 700 })
      await tick()
      const known = q.updatedAt.value
      const ok = getSessionDownloads.getMockImplementation()
      getSessionDownloads.mockRejectedValue(networkError())
      // 伺服器其實已經結束，但畫面還不知道
      server.set(1, { state: 'ended', completed: true, sent: 1000 })
      await tick(5000)
      expect(q.stale.value).toBe(true)
      expect(q.updatedAt.value, '標示的是最後一次取得的時間').toBe(known)
      expect(q.rows.value[0]).toMatchObject({ status: 'sending', sent: 700 })
      expect(submitDownloadForm).toHaveBeenCalledTimes(1)
      expect(requestSessionDownload).toHaveBeenCalledTimes(1)
      getSessionDownloads.mockImplementation(ok)
      await tick()
      expect(q.stale.value).toBe(false)
      expect(statuses()).toEqual(['sent', 'waiting'])
    })

    it('取消照常可用', async () => {
      await begin()
      q.enqueue(file('a.log'))
      await flush()
      server.set(1, { state: 'sending', released: true, sent: 700 })
      await tick()
      getSessionDownloads.mockRejectedValue(networkError())
      await tick()
      q.cancel(q.rows.value[0].id)
      await flush()
      expect(cancelSessionDownload).toHaveBeenCalledWith('8421', 1)
      expect(statuses()).toEqual(['canceled'])
    })

    it('進行中的那一次從回應裡消失時不當成完成', async () => {
      await begin()
      q.enqueue(file('a.log'))
      await flush()
      server.set(1, { state: 'sending', released: true, sent: 10 })
      await tick()
      server.downloads = []
      await tick()
      expect(statuses()).toEqual(['notCompleted'])
    })
  })

  describe('取消', () => {
    it('排隊中的直接移除，不送請求', async () => {
      await begin()
      q.enqueue(file('a.log'))
      q.enqueue(file('b.log'))
      await flush()
      q.cancel(q.rows.value[1].id)
      await flush()
      expect(q.rows.value.map((r) => r.name)).toEqual(['a.log'])
      expect(cancelSessionDownload).not.toHaveBeenCalled()
    })

    it('檢查期間按取消：票證晚到時立刻取消那一次，不送表單，佇列接著走', async () => {
      const post = deferred()
      await begin()
      const normal = requestSessionDownload.getMockImplementation()
      requestSessionDownload.mockImplementationOnce(async (...args) => {
        const res = await normal(...args)
        await post.promise
        return res
      })
      q.enqueue(file('a.log'))
      q.enqueue(file('b.log'))
      await flush()
      q.cancel(q.rows.value[0].id)
      await flush()
      expect(q.rows.value.map((r) => r.name)).toEqual(['b.log'])
      expect(requestSessionDownload, '還沒確認前一個結束').toHaveBeenCalledTimes(1)
      post.resolve()
      await flush()
      expect(cancelSessionDownload).toHaveBeenCalledWith('8421', 1)
      expect(submitDownloadForm.mock.calls.map(([x]) => x.transfer)).toEqual([2])
    })

    it('等待瀏覽器時取消的直接移除', async () => {
      await begin()
      q.enqueue(file('a.log'))
      await flush()
      q.cancel(q.rows.value[0].id)
      await flush()
      expect(q.rows.value).toEqual([])
      expect(cancelSessionDownload).toHaveBeenCalledTimes(1)
    })

    // 瀏覽器已經來取檔案，只是內容還沒送出：可能已留下下載項目，所以結果要留著
    it('準備中取消的留一列已取消，可以用原本的路徑重試', async () => {
      await begin()
      q.enqueue(file('a.log', 'logs'))
      await flush()
      server.set(1, { state: 'preparing' })
      await tick()
      const { id } = q.rows.value[0]
      q.cancel(id)
      await flush()
      expect(cancelSessionDownload).toHaveBeenCalledWith('8421', 1)
      expect(statuses()).toEqual(['canceled'])
      q.retry(id)
      await flush()
      expect(server.posts).toEqual(['logs/a.log', 'logs/a.log'])
      expect(statuses()).toEqual(['waiting'])
    })

    it('傳送中取消的留一列已取消，可以重試', async () => {
      await begin()
      q.enqueue(file('a.log'))
      await flush()
      server.set(1, { state: 'sending', released: true, sent: 10 })
      await tick()
      q.cancel(q.rows.value[0].id)
      await flush()
      expect(statuses()).toEqual(['canceled'])
      expect(q.unfinishedCount.value).toBe(0)
    })

    it('取消與送完同時發生時顯示已送出', async () => {
      await begin()
      q.enqueue(file('a.log'))
      await flush()
      server.set(1, { state: 'sending', released: true, sent: 10 })
      await tick()
      server.set(1, { state: 'ended', completed: true, sent: 1000 })
      q.cancel(q.rows.value[0].id)
      await flush()
      expect(statuses()).toEqual(['sent'])
    })

    it('取消的請求失敗時保留該列，之後自動再送', async () => {
      await begin()
      q.enqueue(file('a.log'))
      await flush()
      server.set(1, { state: 'sending', released: true, sent: 10 })
      await tick()
      cancelSessionDownload.mockRejectedValueOnce(networkError())
      q.cancel(q.rows.value[0].id)
      await flush()
      expect(statuses()).toEqual(['sending'])
      await tick()
      expect(cancelSessionDownload).toHaveBeenCalledTimes(2)
      expect(statuses()).toEqual(['canceled'])
    })
  })

  describe('不確定伺服器有沒有進行中的傳輸', () => {
    it('要求沒有回應：取消不認得的傳輸後才往下走，該檔案可以重試', async () => {
      await begin()
      const normal = requestSessionDownload.getMockImplementation()
      requestSessionDownload.mockImplementationOnce(async (...args) => {
        await normal(...args)
        throw networkError()
      })
      q.enqueue(file('a.log'))
      q.enqueue(file('b.log'))
      await flush()
      expect(cancelSessionDownload).toHaveBeenCalledWith('8421', 1)
      expect(requestSessionDownload).toHaveBeenCalledTimes(1)
      await tick()
      expect(q.rows.value[0]).toMatchObject({ status: 'notStarted', reason: 'server_error' })
      expect(submitDownloadForm.mock.calls.map(([x]) => x.transfer)).toEqual([2])
    })

    it('這次連線已拿不到檔案：重新查狀態，由狀態說明原因', async () => {
      await begin()
      getSessionDownloads.mockResolvedValue({ via: 'rdp-shared', shared_drive: 'unavailable', downloads: [] })
      requestSessionDownload.mockRejectedValueOnce(apiError('RULE_SESSION_FILE_UNAVAILABLE'))
      q.enqueue(file('a.log'))
      await flush()
      expect(q.sharedDrive.value).toBe('unavailable')
      expect(q.rows.value[0]).toMatchObject({ status: 'notStarted', reason: 'server_error' })
    })

    it('要求沒有回應且進度也查不到：佇列停住', async () => {
      await begin()
      requestSessionDownload.mockRejectedValueOnce(networkError())
      getSessionDownloads.mockRejectedValue(networkError())
      q.enqueue(file('a.log'))
      q.enqueue(file('b.log'))
      await tick(10000)
      expect(q.stale.value).toBe(true)
      expect(requestSessionDownload).toHaveBeenCalledTimes(1)
      expect(statuses()).toEqual(['queued', 'queued'])
    })

    it('伺服器說已有一個進行中：確認它結束後自動重新要求一次，再被擋就列為失敗', async () => {
      await begin()
      requestSessionDownload.mockRejectedValueOnce(apiError('RULE_SESSION_DOWNLOAD_ACTIVE'))
      q.enqueue(file('a.log'))
      await flush()
      expect(statuses()).toEqual(['waiting'])
      server.set(1, { state: 'ended', released: true, completed: true, sent: 1000 })
      await tick()

      requestSessionDownload.mockRejectedValueOnce(apiError('RULE_SESSION_DOWNLOAD_ACTIVE'))
      requestSessionDownload.mockRejectedValueOnce(apiError('RULE_SESSION_DOWNLOAD_ACTIVE'))
      const before = requestSessionDownload.mock.calls.length
      q.enqueue(file('b.log'))
      await tick(10000)
      expect(requestSessionDownload).toHaveBeenCalledTimes(before + 2)
      expect(q.rows.value[1]).toMatchObject({ status: 'notStarted', reason: 'server_error' })
    })
  })

  it('斷線後清空列表並停止查詢，晚到的票證不送表單', async () => {
    const post = deferred()
    requestSessionDownload.mockReturnValueOnce(post.promise)
    await begin()
    q.enqueue(file('a.log'))
    await flush()
    q.stop()
    post.resolve({ transfer: 1, ticket: 't', size: 5 })
    const queries = getSessionDownloads.mock.calls.length
    await tick(10000)
    expect(q.rows.value).toEqual([])
    expect(submitDownloadForm).not.toHaveBeenCalled()
    expect(getSessionDownloads).toHaveBeenCalledTimes(queries)
  })
})
