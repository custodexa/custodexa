import { describe, it, expect } from 'vitest'
import { fileToolState, uploadDenialOf } from '../fileToolState'

const POLICY = ['transferCapability.deniedReason']
const LOW = ['graphicsFiles.noSharedLowSpace', 'graphicsFiles.noSharedLowSpaceAction']
const GONE = ['graphicsFiles.noSharedUnavailable', 'graphicsFiles.noSharedUnavailableAction']

const state = (over = {}) => fileToolState({
  protocol: 'rdp', status: 'ready', via: 'rdp-shared', sharedDrive: 'available', sftpEnabled: false,
  hasRemoteFs: false, canUpload: true, canDownload: true, hasTransfers: false, ...over,
})

describe('RDP 的 Shared 狀態', () => {
  it('可用：兩個都可按，沒有訊息', () => {
    expect(state()).toEqual({ upload: { visible: true, reason: [] }, download: { visible: true, reason: [] }, notice: '' })
  })
  it('空間不足與目錄無法使用：兩個都停用，各自的原因與作法，剛連上時有訊息', () => {
    const low = state({ sharedDrive: 'low_space' })
    expect([low.upload.reason, low.download.reason, low.notice]).toEqual([LOW, LOW, LOW[0]])
    const gone = state({ sharedDrive: 'unavailable' })
    expect([gone.upload.reason, gone.download.reason, gone.notice]).toEqual([GONE, GONE, GONE[0]])
  })
  it('沒有設定共用目錄：只有下載停用，沒有訊息', () => {
    const s = state({ sharedDrive: 'not_configured', via: '' })
    expect([s.upload.reason, s.download.reason, s.notice]).toEqual([[], ['graphicsFiles.notConfigured'], ''])
  })
  it('第一次查詢中：兩個都停用並說明', () => {
    const s = state({ status: 'loading', sharedDrive: '', via: '' })
    expect([s.upload.reason, s.download.reason]).toEqual([['graphicsFiles.statusLoading'], ['graphicsFiles.statusLoading']])
  })
  it('查詢失敗：兩個都可按，不說成沒有啟用', () => {
    const s = state({ status: 'error', sharedDrive: '', via: '' })
    expect([s.upload.reason, s.download.reason, s.notice]).toEqual([[], [], ''])
  })
})

describe('政策', () => {
  it('只有一個方向關閉時，那個按鈕寫政策的原因，另一個寫自己的', () => {
    const noUpload = state({ canUpload: false, sharedDrive: 'low_space' })
    expect([noUpload.upload.reason, noUpload.download.reason, noUpload.notice]).toEqual([POLICY, LOW, LOW[0]])
    const noDownload = state({ canDownload: false, sharedDrive: 'unavailable' })
    expect([noDownload.upload.reason, noDownload.download.reason, noDownload.notice]).toEqual([GONE, POLICY, GONE[0]])
  })
  it('兩個方向都關閉時不提空間或目錄', () => {
    const s = state({ canUpload: false, canDownload: false, sharedDrive: 'low_space' })
    expect([s.upload.reason, s.download.reason, s.notice]).toEqual([POLICY, POLICY, ''])
  })
  it('下載關閉但還有傳輸紀錄時保持可按，清除後停用', () => {
    expect(state({ canDownload: false, hasTransfers: true }).download.reason).toEqual([])
    expect(state({ canDownload: false, hasTransfers: false }).download.reason).toEqual(POLICY)
  })
  it('權限可能不是最新的：下載停用時先說明這一點；可按時不加', () => {
    const stale = (over) => state({ capabilitiesStale: true, ...over }).download.reason
    expect(stale({ canDownload: false })).toEqual(['graphicsFiles.capabilitiesStale', ...POLICY])
    expect(stale({ canDownload: false, hasTransfers: true })).toEqual([])
    expect(stale()).toEqual([])
  })
  it('上傳也一樣；連線時就關閉、最近一次查到已開放的，仍只寫政策', () => {
    const stale = (over) => state({ capabilitiesStale: true, ...over }).upload.reason
    expect(stale({ canUpload: false, canUploadNow: false })).toEqual(['graphicsFiles.capabilitiesStale', ...POLICY])
    expect(stale({ canUpload: false, canUploadNow: true })).toEqual(POLICY)
    expect(stale({ canUploadNow: true })).toEqual([])
  })
})

describe('VNC', () => {
  const vnc = (over) => state({ protocol: 'vnc', via: 'vnc-sftp', sharedDrive: '', sftpEnabled: true, hasRemoteFs: true, ...over })
  it('啟用檔案傳輸時兩個都有；上傳看遠端檔案系統是否掛載', () => {
    expect([vnc().upload.visible, vnc().download.visible]).toEqual([true, true])
    expect(vnc({ hasRemoteFs: false }).upload.visible).toBe(false)
  })
  it('沒有啟用時不顯示下載，以伺服器的回報為準', () => {
    expect(vnc({ via: '' }).download.visible).toBe(false)
    expect(vnc({ status: 'loading', via: '', sftpEnabled: false }).download.visible).toBe(false)
    expect(vnc({ status: 'loading', via: '' }).download).toEqual({ visible: true, reason: ['graphicsFiles.statusLoading'] })
  })
  it('上傳不受檔案傳輸狀態的查詢影響', () => {
    expect(vnc({ status: 'loading', via: '' }).upload.reason).toEqual([])
  })
})

describe('上傳被擋的原因碼', () => {
  it('三種原因各有自己的句子，只有空間與目錄的停留到使用者關閉', () => {
    expect(uploadDenialOf({ code: 771, message: 'global_policy' })).toEqual({ key: 'transferCapability.streamDenied', persistent: false })
    expect(uploadDenialOf({ code: 513, message: 'shared_low_space' })).toEqual({ key: 'graphicsFiles.uploadLowSpace', persistent: true })
    expect(uploadDenialOf({ code: 513, message: 'shared_unavailable' })).toEqual({ key: 'graphicsFiles.noSharedUnavailable', persistent: true })
  })
  it.each([[{ code: 771, message: 'FAIL (CANNOT OPEN)' }], [{ code: 771 }], [undefined], [{ message: 'constructor' }]])('%o 不當成被平台擋下', (status) => {
    expect(uploadDenialOf(status)).toBeNull()
  })
})
