// 圖形連線工具列上「上傳檔案」「下載檔案」的顯示、停用原因與連線時的訊息（純函式）。
//
// Shared 能不能用以伺服器回報的狀態為準，不看圖形閘道有沒有宣告磁碟：
// 閘道有時不宣告，而 Shared 本身正常。

const G = 'graphicsFiles.'
const POLICY = ['transferCapability.deniedReason']
// 最近一次權限查詢失敗：先說這是上次的結果，再說上次的原因
const STALE_POLICY = [`${G}capabilitiesStale`, ...POLICY]

const NO_SHARED = {
  low_space: [`${G}noSharedLowSpace`, `${G}noSharedLowSpaceAction`],
  unavailable: [`${G}noSharedUnavailable`, `${G}noSharedUnavailableAction`],
}

/**
 * @returns {{upload: {visible: boolean, reason: string[]}, download: {visible: boolean, reason: string[]}, notice: string}}
 *   reason 為停用說明的文字鍵，空陣列代表可以按；notice 為剛連上時右上角訊息的文字鍵
 */
export function fileToolState({
  protocol, status, via, sharedDrive, sftpEnabled, hasRemoteFs, canUpload, canUploadNow, canDownload, hasTransfers,
  capabilitiesStale,
}) {
  const rdp = protocol === 'rdp'
  const noShared = (rdp && status === 'ready' && NO_SHARED[sharedDrive]) || null
  const loading = status === 'loading' ? [`${G}statusLoading`] : null

  let upload = []
  // 連線時就關閉、現在已開放的，要重新連線才能上傳，和權限是不是最新的無關
  if (!canUpload) upload = capabilitiesStale && !canUploadNow ? STALE_POLICY : POLICY
  else if (noShared) upload = noShared
  else if (rdp && loading) upload = loading

  let download = []
  if (!canDownload) {
    // 還有紀錄時保持可按：最後一筆結束後，使用者要看得到結果。
    // 停用時打不開面板，權限可能不是最新的這件事只能寫在這裡
    if (!hasTransfers) download = capabilitiesStale ? STALE_POLICY : POLICY
  } else if (noShared) download = noShared
  else if (loading) download = loading
  else if (rdp && status === 'ready' && sharedDrive === 'not_configured') download = [`${G}notConfigured`]

  return {
    upload: { visible: rdp || hasRemoteFs, reason: upload },
    download: {
      // VNC 只在資產啟用檔案傳輸時顯示；狀態還沒取得時以資產的設定判斷
      visible: rdp || (status === 'ready' ? via === 'vnc-sftp' : sftpEnabled === true),
      reason: download,
    },
    // 兩個方向都被政策關閉時不提空間：空間恢復了也不能傳檔
    notice: noShared && (canUpload || canDownload) ? noShared[0] : '',
  }
}

// 上傳被平台擋下時，確認訊息帶的原因碼。圖形閘道自己寫檔失敗也用同一個狀態碼，
// 所以只認這幾個值，其他一律是一般的上傳失敗，不推測原因
const UPLOAD_DENIALS = {
  global_policy: { key: 'transferCapability.streamDenied', persistent: false },
  shared_low_space: { key: `${G}uploadLowSpace`, persistent: true },
  shared_unavailable: { key: `${G}noSharedUnavailable`, persistent: true },
}

export const uploadDenialOf = (status) =>
  (Object.hasOwn(UPLOAD_DENIALS, status?.message ?? '') ? UPLOAD_DENIALS[status.message] : null)
