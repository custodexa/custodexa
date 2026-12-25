import request from './request'

// 圖形連線（RDP／VNC）的檔案清單與下載。
//
// 錯誤一律由呼叫端依 code 顯示在面板裡，不走全站 toast。等待上限比伺服器的處理期限長：
// 清單與要求下載要等伺服器檢查檔案（可能還要連到目標主機），查進度與取消很快就有回應。
const CHECK_TIMEOUT_MS = 30000
const STATUS_TIMEOUT_MS = 10000

/**
 * 列出這次連線可以下載的檔案。
 * @param {string} sessionId 連線編號
 * @param {string} path 相對路徑，空字串為根目錄
 */
export function listSessionFiles(sessionId, path) {
  return request({
    url: `/sessions/${sessionId}/files`,
    method: 'get',
    params: { path },
    timeout: CHECK_TIMEOUT_MS,
    skipErrorToast: true,
  })
}

/** 要求下載一個檔案，回傳這次傳輸的序號與一次性票證。 */
export function requestSessionDownload(sessionId, path) {
  return request({
    url: `/sessions/${sessionId}/downloads`,
    method: 'post',
    data: { path },
    timeout: CHECK_TIMEOUT_MS,
    skipErrorToast: true,
  })
}

/** 這次連線的檔案傳輸狀態與下載進度。 */
export function getSessionDownloads(sessionId) {
  return request({
    url: `/sessions/${sessionId}/downloads`,
    method: 'get',
    timeout: STATUS_TIMEOUT_MS,
    skipErrorToast: true,
  })
}

/** 取消一次傳輸，回傳取消當下的狀態。 */
export function cancelSessionDownload(sessionId, transfer) {
  return request({
    url: `/sessions/${sessionId}/downloads/${transfer}`,
    method: 'delete',
    timeout: STATUS_TIMEOUT_MS,
    skipErrorToast: true,
  })
}

/**
 * 以表單把票證送往隱藏的 iframe，由瀏覽器自己接收並存檔。
 *
 * 票證只放在本文：網址會進瀏覽紀錄與代理的存取紀錄。內容由瀏覽器邊收邊存，
 * 不經過頁面的 JavaScript，大檔案不會占用分頁記憶體。
 */
export function submitDownloadForm({ sessionId, transfer, ticket, frameName }) {
  const form = document.createElement('form')
  form.method = 'post'
  form.action = `/api/v1/sessions/${sessionId}/downloads/${transfer}`
  form.enctype = 'application/x-www-form-urlencoded'
  form.target = frameName
  form.style.display = 'none'
  const input = document.createElement('input')
  input.type = 'hidden'
  input.name = 'ticket'
  input.value = ticket
  form.appendChild(input)
  document.body.appendChild(form)
  try {
    form.submit()
  } finally {
    form.remove()
  }
}
