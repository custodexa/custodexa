import { describe, it, expect, afterEach } from 'vitest'
import { fileAuditDetail, fileAuditSummary, phaseTag, startedStatusText } from '../fileAudit'
import { setLanguage } from '@/i18n'

const MB = 1024 * 1024
const row = (action, status, path, details, extra = {}) => ({
  action,
  resource: 'file',
  status,
  path,
  details: details ? JSON.stringify({ session_id: 8421, asset_name: 'win-app-06', ...details }) : '',
  ...extra,
})
const dl = (phase, details = {}, status = 'success') =>
  row('file_download', status, '/logs/app-error.log', { via: 'rdp-shared', phase, stream: 'download:8', ...details })
const up = (phase, details = {}, status = 'success') =>
  row('file_upload', status, 'config-patch.zip', { via: 'guac-drive', phase, stream: '9:9', ...details })

afterEach(() => setLanguage('zh-TW'))

describe('摘要', () => {
  const LINE = 'win-app-06，連線 #8421 的第 8 次傳輸'

  it('下載的四種結果各寫檔名與結果，第二行是資產、連線與第幾次傳輸', () => {
    expect(fileAuditSummary(dl('started', { size: 58.4 * MB }))).toEqual({ main: 'app-error.log', sub: LINE })
    expect(fileAuditSummary(dl('completed', { size: 58.4 * MB }))).toEqual({ main: 'app-error.log，58.4 MB', sub: LINE })
    expect(fileAuditSummary(dl('incomplete', { size: 41 * MB, file_size: 58.4 * MB, reason: 'cancelled' }, 'failure'))).toEqual({
      main: 'app-error.log，已送出 41.0 MB，使用者取消',
      sub: LINE,
    })
    expect(fileAuditSummary(dl('unknown', { reason: 'interrupted' }, 'unknown'))).toEqual({
      main: 'app-error.log，重新啟動後查無結果，已送出多少不確定',
      sub: LINE,
    })
  })

  it('路徑欄放不下時檔名取自完整路徑：不把縮短後的片段當成檔名，兩個檔案的紀錄分得開', () => {
    const deep = `/${'很深的資料夾/'.repeat(90)}`
    const long = (name, action = 'file_download', status = 'success', over = {}) =>
      row(action, status, `${deep.slice(0, 480)}…/殘缺`, { via: 'rdp-shared', phase: 'completed', stream: 'download:8', size: MB, full_path: deep + name, ...over })
    expect(fileAuditSummary(long('甲.csv')).main).toBe('甲.csv，1.0 MB')
    expect(fileAuditSummary(long('乙.csv')).main).toBe('乙.csv，1.0 MB')
    expect(fileAuditSummary(long('甲.csv', 'file_download', 'denied', { phase: undefined, reason: 'global_policy' })).main).toBe('甲.csv，安全政策不允許')
    expect(fileAuditSummary(long('資料夾', 'file_list')).main).toBe(`${deep}資料夾`)
    expect(fileAuditDetail(long('a\u202Efdp.exe')).fullPath).toBe(`${deep}a_fdp.exe`)
    expect(fileAuditDetail(dl('completed', { size: MB })).fullPath).toBe('')
  })

  it('上傳也取完整路徑；較早的上傳紀錄被截斷而沒有完整路徑時，照原樣顯示，不取最後一段', () => {
    const old = (path) => ({ ...up('completed', { size: MB }), path })
    const folders = '/很深的資料夾'.repeat(40)
    const cut = Array.from(folders).slice(0, 188).join('')
    expect(new TextEncoder().encode(cut).length).toBeGreaterThanOrEqual(509)
    expect(new TextEncoder().encode(cut).length).toBeLessThanOrEqual(512)
    expect(fileAuditSummary(old(cut)).main).toBe(`${cut}，1.0 MB`)
    const marked = '/a/b/殘…[trunc len=900 sha256=EXAMPLE]'
    expect(fileAuditSummary(old(marked)).main).toBe(`${marked}，1.0 MB`)
    expect(fileAuditSummary(old('/a/b/設定.zip')).main).toBe('設定.zip，1.0 MB')
    expect(fileAuditSummary({ ...up('completed', { size: MB, full_path: `${folders}/設定.zip` }), path: '/很深…/設定.zip' }).main).toBe('設定.zip，1.0 MB')
  })

  it('下載未完成的每一種原因各有自己的文字', () => {
    const REASONS = {
      cancelled: '使用者取消',
      client_aborted: '瀏覽器停止接收',
      source_changed: '檔案在下載時有變動或正在被寫入',
      read_error: '讀取檔案失敗',
      stalled: '30 秒讀不到檔案內容',
      connection_closed: '連線中斷或已結束',
    }
    for (const [reason, text] of Object.entries(REASONS)) {
      const log = dl('incomplete', { size: 0, file_size: 10, reason }, 'failure')
      expect(fileAuditSummary(log).main).toBe(`app-error.log，已送出 0 B，${text}`)
      expect(fileAuditDetail(log).reason).toBe(text)
    }
  })

  it.each([
    ['global_policy', '安全政策不允許'],
    ['user_inactive', '帳號已停用'],
    ['account_locked', '帳號已鎖定'],
    ['source_not_allowed', '來源位址不在允許範圍'],
  ])('下載被拒（%s）：登記前與最後核對時同一句，原因分得開', (reason, text) => {
    const before = row('file_download', 'denied', '/匯出結果.csv', { via: 'rdp-shared', reason })
    expect(fileAuditSummary(before)).toEqual({ main: `匯出結果.csv，${text}`, sub: 'win-app-06，連線 #8421' })
    const last = dl('denied', { size: 0, reason }, 'denied')
    expect(fileAuditSummary(last)).toEqual({ main: `app-error.log，${text}`, sub: LINE })
  })

  it('其他被拒原因：摘要與詳情都是文字，不出現代碼', () => {
    const REASONS = {
      server_error: '伺服器暫時無法處理',
      channel_unsupported: '這個通道不支援檔案傳輸',
      ticket_missing: '沒有帶下載憑證',
      ticket_invalid: '下載憑證不存在或已用過',
      ticket_expired: '下載憑證已過期',
      ticket_purpose_mismatch: '下載憑證不屬於這次下載',
      ticket_browser_mismatch: '不是要求下載的瀏覽器',
    }
    for (const [reason, text] of Object.entries(REASONS)) {
      const log = row('file_download', 'denied', '/a.log', { via: 'rdp-shared', reason })
      expect(fileAuditSummary(log).main).toBe(`a.log，${text}`)
      expect(fileAuditDetail(log).reason).toBe(text)
    }
  })

  it('上傳：完成帶大小，開始只有檔名；被空間或目錄擋下的不寫成政策', () => {
    const n9 = 'win-app-06，連線 #8421 的第 9 次傳輸'
    expect(fileAuditSummary(up('completed', { size: 2.1 * MB }))).toEqual({ main: 'config-patch.zip，2.1 MB', sub: n9 })
    expect(fileAuditSummary(up('started', { size: 0 }))).toEqual({ main: 'config-patch.zip', sub: n9 })
    const denied = (reason) => row('file_upload', 'denied', '/config-patch-2.zip', { via: 'guac-drive', size: 0, reason })
    expect(fileAuditSummary(denied('shared_low_space')).main).toBe('config-patch-2.zip，伺服器空間不足')
    expect(fileAuditSummary(denied('shared_unavailable')).main).toBe('config-patch-2.zip，伺服器的檔案傳輸目錄無法使用')
    expect(fileAuditSummary(denied('global_policy')).main).toBe('config-patch-2.zip，安全政策不允許')
  })

  it('瀏覽資料夾寫完整路徑；根目錄是 /', () => {
    const list = (path) => fileAuditSummary(row('file_list', 'success', path, { via: 'rdp-shared' }))
    expect(list('/設定備份')).toEqual({ main: '/設定備份', sub: 'win-app-06，連線 #8421' })
    expect(list('/').main).toBe('/')
  })

  it('舊紀錄沒有資產名稱：第二行不寫，已有的檔名與大小照樣寫', () => {
    const old = { action: 'file_upload', resource: 'file', status: 'success', path: 'a.txt', details: '{"session_id":192,"size":30,"via":"guac-drive","phase":"completed","stream":"9:1"}' }
    expect(fileAuditSummary(old)).toEqual({ main: 'a.txt，30 B', sub: '' })
    expect(fileAuditDetail(old)).toMatchObject({ asset: '', sessionId: 192, size: '30 B', transfer: '連線 #192 的第 1 次傳輸。' })
  })

  it('其他通道的檔名取自請求內容；端點路徑不會被當成檔名', () => {
    const PATH = '/api/v1/assets/:id/files/download'
    const other = (body, status = 'success', action = 'file_download') =>
      fileAuditSummary({ action, resource: 'file', status, path: PATH, details: '', request_body: JSON.stringify(body) })
    expect(other({ remote_path: '/home/dev/report.csv', size: 9 })).toEqual({ main: 'report.csv，9 B', sub: '' })
    expect(other({ remote_path: '/home/dev/report.csv', reason: 'global_policy' }, 'denied').main).toBe('report.csv，安全政策不允許')
    expect(other({ direction: 'upload', pod: 'p', path: '/tmp/a.tar', size: 2048 }, 'success', 'file_upload').main).toBe('a.tar，2.0 KB')
    expect(other({ filename: 'result.csv', size: 5, session_id: 3 }).main).toBe('result.csv，5 B')
    expect(other({ reason: 'source_not_allowed' }, 'denied')).toBeNull()
    expect(fileAuditSummary({ action: 'file_download', status: 'success', path: PATH, details: '', request_body: '{壞掉' })).toBeNull()
  })

  it('檔名裡看不見的控制字元換成底線', () => {
    const log = row('file_download', 'success', '/報表\u202Efdp.exe', { via: 'rdp-shared', phase: 'completed', size: 1 })
    expect(fileAuditSummary(log).main).toBe('報表_fdp.exe，1 B')
  })

  it('連線建立：沒有 Shared 的兩種原因文字不同；已提供與沒有這個欄位的不寫', () => {
    const conn = (details) => ({ action: 'create', resource: 'session', status: 'success', path: '/ws', details: JSON.stringify(details) })
    expect(fileAuditSummary(conn({ shared_drive: 'low_space' }))).toEqual({ main: 'Shared 沒有提供，伺服器空間不足', sub: '' })
    expect(fileAuditSummary(conn({ shared_drive: 'unavailable' })).main).toBe('Shared 沒有提供，伺服器的檔案傳輸目錄無法使用')
    expect(fileAuditSummary(conn({ shared_drive: 'available' }))).toBeNull()
    expect(fileAuditSummary(conn({ session_id: 1 }))).toBeNull()
    expect(fileAuditDetail(conn({ shared_drive: 'available' })).sharedDrive).toBe('已提供')
    expect(fileAuditDetail(conn({ shared_drive: 'low_space' })).sharedDrive).toBe('沒有提供，伺服器空間不足')
    expect(fileAuditDetail(conn({ shared_drive: 'unavailable' })).sharedDrive).toBe('沒有提供，伺服器的檔案傳輸目錄無法使用')
    expect(fileAuditDetail(conn({ session_id: 1 }))).toBeNull()
  })

  it('不相關的列回 null', () => {
    const log = { action: 'login', resource: 'auth', status: 'success', path: '/x', details: '{"size":1}' }
    expect(fileAuditSummary(log)).toBeNull()
    expect(fileAuditDetail(log)).toBeNull()
    expect(fileAuditDetail(null)).toBeNull()
  })
})

describe('操作名稱與狀態', () => {
  it('下載四種階段；最後核對被拒與登記前被拒的不加階段', () => {
    expect(['started', 'completed', 'incomplete', 'unknown'].map((p) => phaseTag(dl(p)))).toEqual([
      '準備下載', '下載完成', '下載未完成', '下載結果不確定',
    ])
    expect(phaseTag(dl('denied', {}, 'denied'))).toBe('')
    expect(phaseTag(row('file_download', 'denied', '/a', { via: 'rdp-shared', reason: 'global_policy' }))).toBe('')
  })

  it('準備下載顯示「已登記」，不是成功；上傳開始維持「已開始」', () => {
    expect(startedStatusText(dl('started'))).toBe('已登記')
    expect(startedStatusText(up('started'))).toBe('已開始')
    expect(startedStatusText(dl('completed'))).toBe('')
  })
})

describe('詳情', () => {
  const GAP = '已登記的下載會有一筆結果。登記前被拒的要求只記拒絕，不會有「準備下載」；服務異常終止時，這種拒絕可能沒有紀錄。'

  it('完成：大小、傳輸識別成對；下載期間變大的另加一句', () => {
    const d = fileAuditDetail(dl('completed', { size: 58.4 * MB }))
    expect(d).toMatchObject({
      asset: 'win-app-06',
      sessionId: 8421,
      sent: '',
      size: '58.4 MB',
      transfer: '連線 #8421 的第 8 次傳輸。同一次下載的「準備下載」與結果，識別相同。',
      reason: '',
      note: '',
    })
    expect(d.downloadHint).toMatch(/平台不會知道。$/)
    const grew = fileAuditDetail(dl('completed', { size: 1, grew: true, real_path: '/data/web/logs/access.log' }))
    expect(grew.downloadHint).toContain('平台不會知道。檔案在下載期間變大，已依開始時的大小送出。')
    expect(grew.realPath).toBe('/data/web/logs/access.log')
  })

  it('未完成：已送出與大小分開，不把已送出的當成檔案大小', () => {
    expect(fileAuditDetail(dl('incomplete', { size: 41 * MB, file_size: 58.4 * MB, reason: 'cancelled' }, 'failure'))).toMatchObject({
      sent: '41.0 MB', size: '58.4 MB', reason: '使用者取消',
    })
  })

  it('結果不確定：已送出寫「不確定」，不寫大小', () => {
    expect(fileAuditDetail(dl('unknown', { reason: 'interrupted' }, 'unknown'))).toMatchObject({
      sent: '不確定', size: '', reason: '重新啟動後查無結果',
    })
  })

  it('「準備下載」與登記前被拒的都有異常終止的說明，其他的沒有', () => {
    expect(fileAuditDetail(dl('started')).downloadHint).toContain(GAP)
    const before = fileAuditDetail(row('file_download', 'denied', '/a', { via: 'vnc-sftp', reason: 'global_policy' }))
    expect(before.note).toBe(GAP)
    expect(before.downloadHint).toBe('')
    expect(before.reason).toBe('安全政策不允許')
    const last = fileAuditDetail(dl('denied', { size: 0, reason: 'user_inactive' }, 'denied'))
    expect(last).toMatchObject({ note: '', size: '', downloadHint: '登記之後、送出之前的最後核對沒有通過，內容沒有送出。', reason: '帳號已停用' })
    // 其他通道沒有登記這一步
    const sftp = { action: 'file_download', status: 'denied', path: '/api/v1/assets/:id/files/download', request_body: '{"remote_path":"/a","reason":"global_policy"}' }
    expect(fileAuditDetail(sftp).note).toBe('')
  })

  it('上傳：傳輸識別不加「準備下載」那一句；開始的紀錄不把 0 當成大小', () => {
    expect(fileAuditDetail(up('completed', { size: 30 }))).toMatchObject({ size: '30 B', transfer: '連線 #8421 的第 9 次傳輸。', downloadHint: '' })
    expect(fileAuditDetail(up('started', { size: 0 })).size).toBe('')
    expect(fileAuditDetail(up('incomplete', { size: 30 }, 'failure')).size).toBe('30 B')
  })

  it('上傳被空間擋下：原因與說明都寫空間，並寫明與安全政策無關', () => {
    const d = fileAuditDetail(row('file_upload', 'denied', '/a.zip', { via: 'guac-drive', size: 0, reason: 'shared_low_space' }))
    expect(d.reason).toBe('伺服器空間不足')
    expect(d.note).toBe('檔案沒有上傳。伺服器當時正在限制上傳，以保留 Shared 所在磁碟的空間，與安全政策無關。')
    expect(d.size).toBe('')
  })

  it('英文句子之間有空格', () => {
    setLanguage('en-US')
    expect(fileAuditDetail(dl('completed', { size: 1 })).transfer).toBe(
      'Transfer 8 of connection #8421. The Preparing download record and the result of the same download have the same ID.',
    )
  })
})
