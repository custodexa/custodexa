// 狀態與原因對照：每一種狀態與每一種原因各一例，含有沒有重試。
import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ROW, failureOf, isUnfinished, percentOf, reasonFromCode, rowAction, rowStateOf } from '../downloadStates'

const entry = (patch) => ({ transfer: 7, state: 'ended', size: 1000, sent: 0, released: false, completed: false, grew: false, reason: '', ...patch })
const row = (patch) => ({ size: 1000, sent: 0, ...rowStateOf(entry(patch)) })

describe('伺服器狀態轉成畫面狀態', () => {
  it.each([
    ['等待瀏覽器', { state: 'waiting' }, ROW.WAITING],
    ['準備中同等待瀏覽器', { state: 'preparing' }, ROW.WAITING],
    ['傳送中', { state: 'sending', released: true, sent: 700 }, ROW.SENDING],
    ['送完', { released: true, completed: true, sent: 1000 }, ROW.SENT],
    ['空檔送完', { size: 0, released: true, completed: true }, ROW.SENT],
    ['沒有放行', { reason: 'ticket_expired' }, ROW.NOT_STARTED],
    ['放行後沒送完', { released: true, sent: 700, reason: 'source_changed' }, ROW.NOT_COMPLETED],
    ['放行後送出 0', { released: true, sent: 0, reason: 'read_error' }, ROW.NOT_COMPLETED],
    ['放行前取消', { reason: 'cancelled' }, ROW.CANCELED],
    ['放行後取消', { released: true, sent: 5, reason: 'cancelled' }, ROW.CANCELED],
  ])('%s', (_name, patch, status) => {
    expect(row(patch).status).toBe(status)
  })

  it('只有明說完成才是已送出：送出的量等於大小、沒有原因時都不算', () => {
    expect(row({ released: true, sent: 1000 }).status).toBe(ROW.NOT_COMPLETED)
    expect(row({ released: true, sent: 1000, completed: undefined }).status).toBe(ROW.NOT_COMPLETED)
    expect(row({ released: true, sent: 1000, completed: 'true' }).status).toBe(ROW.NOT_COMPLETED)
  })

  it('下載期間變大的標記隨列帶著', () => {
    expect(row({ released: true, completed: true, sent: 1000, grew: true }).grew).toBe(true)
  })
})

describe('原因的說法與動作', () => {
  it.each([
    ['file_busy', 'graphicsFiles.fileBusy', false, 'retry'],
    ['file_changed', 'graphicsFiles.fileChanged', false, 'refresh'],
    ['client_aborted', 'graphicsFiles.browserDeclined', false, 'retry'],
    ['ticket_expired', 'graphicsFiles.browserDeclined', false, 'retry'],
    ['target_unreachable', 'graphicsFiles.targetUnreachable', true, 'retry'],
    ['host_key_mismatch', 'graphicsFiles.hostKeyMismatch', true, null],
    ['asset_changed', 'graphicsFiles.assetChanged', true, null],
    ['global_policy', 'graphicsFiles.policyDenied', false, null],
    ['user_inactive', 'graphicsFiles.userInactive', true, null],
    ['account_locked', 'apiError.AUTH_ACCOUNT_LOCKED', true, null],
    ['source_not_allowed', 'fileManager.sourceDeniedDesc', true, null],
    ['server_error', 'graphicsFiles.serverError', false, 'retry'],
    ['日後新增而畫面不認得', 'graphicsFiles.serverError', false, 'retry'],
  ])('沒有開始：%s', (reason, key, prefixed, action) => {
    const r = row({ reason })
    expect(failureOf(r)).toEqual({ key, prefixed, action })
    expect(rowAction(r)).toBe(action)
  })

  it.each([
    ['source_changed', 'graphicsFiles.sourceChanged'],
    ['read_error', 'graphicsFiles.readError'],
    ['stalled', 'graphicsFiles.readError'],
    ['client_aborted', 'graphicsFiles.clientAborted'],
    ['connection_closed', 'graphicsFiles.readError'],
    ['日後新增而畫面不認得', 'graphicsFiles.readError'],
  ])('沒有完成：%s', (reason, key) => {
    const r = row({ released: true, reason })
    expect(failureOf(r)).toEqual({ key, prefixed: false, action: 'retry' })
    expect(rowAction(r)).toBe('retry')
  })

  it('同一個原因在放行前後說法不同', () => {
    expect(failureOf(row({ reason: 'client_aborted' })).key)
      .not.toBe(failureOf(row({ released: true, reason: 'client_aborted' })).key)
  })

  it('進行中的可以取消，已取消的可以重試，已送出的沒有動作', () => {
    for (const status of [ROW.QUEUED, ROW.WAITING, ROW.SENDING]) {
      expect(rowAction({ status })).toBe('cancel')
      expect(isUnfinished({ status })).toBe(true)
    }
    expect(rowAction({ status: ROW.CANCELED })).toBe('retry')
    expect(rowAction({ status: ROW.SENT })).toBe(null)
    expect(isUnfinished({ status: ROW.SENT })).toBe(false)
  })
})

describe('要求被拒的錯誤碼', () => {
  it.each([
    ['RULE_SESSION_FILE_BUSY', 'file_busy'],
    ['RULE_SESSION_FILE_CHANGED', 'file_changed'],
    ['NOTFOUND_SESSION_FILE', 'file_changed'],
    ['VALIDATION_SESSION_FILE_PATH', 'file_changed'],
    ['RULE_SESSION_FILE_TARGET_UNREACHABLE', 'target_unreachable'],
    ['RULE_SSH_HOST_KEY_MISMATCH_REFUSED', 'host_key_mismatch'],
    ['RULE_SESSION_FILE_ASSET_CHANGED', 'asset_changed'],
    ['RULE_TRANSFER_DENIED', 'global_policy'],
    ['AUTH_USER_INACTIVE', 'user_inactive'],
    ['AUTH_ACCOUNT_LOCKED', 'account_locked'],
    ['AUTH_SOURCE_NOT_ALLOWED', 'source_not_allowed'],
    ['INTERNAL_SESSION_DOWNLOAD', 'server_error'],
    ['RULE_SESSION_DOWNLOAD_LIMIT', 'server_error'],
    ['INTERNAL_SESSION_FILE_TIMEOUT', 'server_error'],
  ])('%s', (code, reason) => {
    expect(reasonFromCode(code)).toBe(reason)
  })
})

it('百分比無條件捨去，還沒送完不顯示 100%', () => {
  expect(percentOf({ size: 1000, sent: 709 })).toBe(70)
  expect(percentOf({ size: 1000, sent: 1000 })).toBe(99)
  expect(percentOf({ size: 0, sent: 0 })).toBe(0)
})

it('三語的狀態文字都不宣稱已存檔', () => {
  const load = (l) => JSON.parse(readFileSync(join(process.cwd(), 'src/i18n/locales', `${l}.json`), 'utf8')).graphicsFiles
  const claims = { 'zh-TW': /下載完成|下載成功|^已存檔/, 'en-US': /download(ed)? (complete|success)|^saved/i, 'ja-JP': /ダウンロード(が)?完了|^保存しました/ }
  for (const [locale, claim] of Object.entries(claims)) {
    const texts = load(locale)
    for (const key of ['queued', 'waiting', 'sending', 'sent', 'sentGrew']) expect(texts[key], `${locale} ${key}`).not.toMatch(claim)
  }
})
