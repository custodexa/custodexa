import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const request = vi.fn()
vi.mock('../request', () => ({ default: (...a) => request(...a) }))

import {
  cancelSessionDownload, getSessionDownloads, listSessionFiles, requestSessionDownload, submitDownloadForm,
} from '../sessionDownloads'

const TICKET = 'one-time-ticket-value'

describe('以表單送出票證', () => {
  let sent
  let submit
  beforeEach(() => {
    sent = null
    submit = vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(function record() {
      sent = {
        html: this.outerHTML, method: this.method, action: this.getAttribute('action'), target: this.target, enctype: this.enctype,
        fields: [...this.elements].map((el) => [el.type, el.name, el.value]), attached: this.isConnected,
      }
    })
  })
  afterEach(() => submit.mockRestore())

  it('票證只在本文，網址、目標與方法都不帶；送往隱藏的 iframe', () => {
    submitDownloadForm({ sessionId: '8421', transfer: 7, ticket: TICKET, frameName: 'dl-frame' })
    expect(sent).toMatchObject({
      method: 'post',
      action: '/api/v1/sessions/8421/downloads/7',
      target: 'dl-frame',
      enctype: 'application/x-www-form-urlencoded',
      fields: [['hidden', 'ticket', TICKET]],
      attached: true,
    })
    expect(sent.action).not.toContain(TICKET)
    expect(window.location.href).not.toContain(TICKET)
  })

  it('送出後表單不留在頁面上，送出時出錯也一樣', () => {
    submitDownloadForm({ sessionId: '1', transfer: 1, ticket: TICKET, frameName: 'f' })
    expect(document.documentElement.outerHTML).not.toContain(TICKET)
    submit.mockImplementation(() => { throw new Error('blocked') })
    expect(() => submitDownloadForm({ sessionId: '1', transfer: 2, ticket: TICKET, frameName: 'f' })).toThrow('blocked')
    expect(document.documentElement.outerHTML).not.toContain(TICKET)
  })
})

describe('請求的路徑與內容', () => {
  beforeEach(() => request.mockReset())

  it.each([
    ['清單', () => listSessionFiles('9', '設定備份/舊'), { url: '/sessions/9/files', method: 'get', params: { path: '設定備份/舊' } }],
    ['要求下載', () => requestSessionDownload('9', 'a.txt'), { url: '/sessions/9/downloads', method: 'post', data: { path: 'a.txt' } }],
    ['進度', () => getSessionDownloads('9'), { url: '/sessions/9/downloads', method: 'get' }],
    ['取消', () => cancelSessionDownload('9', 3), { url: '/sessions/9/downloads/3', method: 'delete' }],
  ])('%s：錯誤由面板顯示，不走全站提示', (_name, call, expected) => {
    call()
    expect(request).toHaveBeenCalledWith(expect.objectContaining({ ...expected, skipErrorToast: true }))
  })
})
