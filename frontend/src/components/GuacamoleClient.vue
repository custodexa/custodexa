<template>
  <div class="guacamole-client">
    <div
      ref="toolbar"
      class="client-toolbar"
    >
      <el-button
        v-if="!connected"
        type="primary"
        :loading="connecting"
        size="small"
        @click="connect"
      >
        {{ $t('guacClient.connectTo', { name: assetLabel }) }}
      </el-button>
      <el-button
        v-else
        type="danger"
        size="small"
        @click="requestDisconnect"
      >
        {{ $t('guacClient.disconnect') }}
      </el-button>
      <el-button
        v-if="connected"
        size="small"
        :title="$t('guacClient.ctrlAltDelTooltip')"
        @click="sendCtrlAltDel"
      >
        Ctrl+Alt+Del
      </el-button>
      <!-- 剪貼簿與上傳鈕依有效能力呈現不可用＋原因（data-transfer-control 6.3）。
           **這是介面呈現，不是強制點**：剪貼簿由 guacd 連線參數強制、檔案由
           tunnel 攔截強制，前端把鈕變灰只是省一次白工 -->
      <FileToolButton
        v-if="connected"
        :reason="canClipboardSend ? '' : $t('transferCapability.clipboardSendDenied')"
        :tip="$t('guacClient.pasteTooltip')"
        :label="$t('guacClient.paste')"
        data-test="paste-button"
        @press="pasteToRemote"
      />
      <FileToolButton
        v-if="connected"
        :reason="canClipboardRecv ? '' : $t('transferCapability.clipboardRecvDenied')"
        :tip="$t('guacClient.copyRemoteTooltip')"
        :label="$t('guacClient.copyRemote')"
        data-test="copy-remote-button"
        @press="copyRemoteToLocal"
      />
      <FileToolButton
        v-if="connected && fileTools.upload.visible"
        :reason="reasonText(fileTools.upload.reason)"
        :tip="$t('guacClient.uploadTooltip')"
        :label="$t('guacClient.upload')"
        data-test="upload-button"
        @press="triggerFilePicker"
      />
      <FileToolButton
        v-if="connected && fileTools.download.visible"
        ref="downloadButton"
        :reason="reasonText(fileTools.download.reason)"
        :tip="$t('graphicsFiles.buttonTip')"
        :label="$t('graphicsFiles.title')"
        :count="unfinishedCount"
        :expanded="filePanelOpen"
        data-test="download-button"
        @press="toggleFilePanel"
      />
      <input
        ref="fileInputRef"
        type="file"
        style="display: none"
        @change="uploadFileToRemote"
      >
      <el-tag
        :type="statusType"
        size="small"
      >
        {{ statusText }}
      </el-tag>
      <span
        v-if="connected"
        class="info-text"
      >{{ assetLabel }}</span>
    </div>

    <div
      v-if="showPolicyNotice"
      :key="observedClipboard"
      class="policy-notice"
      role="status"
      aria-live="polite"
    >
      <Info
        class="policy-notice-icon"
        :size="16"
        aria-hidden="true"
      />
      <div class="policy-notice-content">
        <strong>{{ $t('guacClient.policyNoticeTitle') }}</strong>
        <p>{{ $t('guacClient.policyNoticeDescription') }}</p>
        <p class="policy-notice-hint">
          {{ $t('guacClient.policyNoticeReconnectHint') }}
        </p>
      </div>
      <button
        class="policy-notice-dismiss"
        type="button"
        @click="dismissPolicyNotice"
        @keydown.enter.prevent="dismissPolicyNotice"
        @keyup.space.prevent="dismissPolicyNotice"
      >
        {{ $t('guacClient.policyNoticeDismiss') }}
      </button>
    </div>

    <!-- 調試信息：僅開發模式顯示，正式環境保持乾淨介面 -->
    <div
      v-if="isDev"
      class="debug-info"
    >
      <div class="debug-line">
        {{ $t('guacClient.debugFrontendVersion') }}: v6.1-Unified ({{ buildTime }})
      </div>
      <div class="debug-line">
        {{ $t('common.protocol') }}: {{ props.protocol.toUpperCase() }}
      </div>
      <div class="debug-line">
        {{ $t('guacClient.debugClientState') }}: {{ debugClientState }}
      </div>
      <div class="debug-line">
        {{ $t('guacClient.debugLastMessage') }}: {{ debugLastMessage }}
      </div>
      <div class="debug-line">
        {{ $t('guacClient.debugResolution') }}: {{ displayWidth }}x{{ displayHeight }}
      </div>
    </div>

    <!-- 面板與訊息蓋在畫面上，不改變容器大小，遠端解析度因此不變 -->
    <div class="display-area">
      <!-- 每個圖形頁籤顯示同一份清單，只放在目前看得到的那一個。
           要排在遠端畫面之前：焦點進到畫面後，Tab 會送往遠端，排在後面就走不到關閉鈕 -->
      <RemoteTextNotices
        v-if="active"
        @emptied="focusDisplay"
      />

      <div
        ref="displayContainer"
        class="display-container"
        tabindex="0"
        @pointerdown="focusDisplay"
      />

      <SessionFilePanel
        v-if="connected && filePanelOpen"
        :session-id="sessionId"
        :protocol="protocol"
        :status="fileStatus"
        :file-account="fileAccount"
        :rows="transferRows"
        :stale="progressStale"
        :updated-at="progressUpdatedAt"
        :can-download="canFileDownload"
        :capabilities-stale="capabilitiesStale && fileCapabilities !== null"
        @close="closeFilePanel"
        @download="downloads.enqueue"
        @cancel="downloads.cancel"
        @retry="retryDownload"
        @clear="downloads.clearFinished"
        @reload-status="downloads.loadStatus"
        @policy-denied="onDownloadPolicyDenied"
      />

      <!-- 剛連上時的訊息：數秒後消失，不接收滑鼠，也不移動焦點 -->
      <div
        v-if="connected && fileNotice"
        class="file-notice"
        role="status"
        data-test="file-notice"
      >
        <TriangleAlert
          :size="16"
          aria-hidden="true"
        />
        <span>{{ $t(fileNotice) }}</span>
      </div>
    </div>

    <!-- 下載以表單送往這個 iframe：面板關閉後仍要存在，瀏覽器也不會離開這一頁 -->
    <iframe
      :name="downloadFrame"
      class="download-frame"
      aria-hidden="true"
      tabindex="-1"
    />
    <div
      class="download-announcer"
      aria-live="polite"
      data-test="download-announcer"
    >
      <!-- 換掉整個節點：連續兩次的文字相同時，讀屏仍會收到變更 -->
      <span
        v-if="announcement"
        :key="announcementSeq"
      >{{ announcement }}</span>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, onBeforeUnmount, computed, nextTick, useId, watch } from 'vue'
import { createConnectTokenWithConsent } from '@/api/connect'
import { useTransferCapabilities, TRANSFER_ACTIONS } from '@/composables/useTransferCapabilities'
import { ElMessage } from 'element-plus'
import { Info, TriangleAlert } from 'lucide-vue-next'
import { t } from '@/i18n'
import { resolveApiError } from '@/api/error'
import FileToolButton from '@/components/FileToolButton.vue'
import RemoteTextNotices from '@/components/RemoteTextNotices.vue'
import SessionFilePanel from '@/components/SessionFilePanel.vue'
import { openClipboard, syncOnReturn } from '@/composables/sharedClipboard'
import { useSessionDownloads } from '@/composables/useSessionDownloads'
import { showClipboardMessage } from '@/utils/clipboardMessage'
import { confirmDestructive } from '@/utils/confirm'
import { displayFileName } from '@/utils/displayFileName'
import { downloadText } from '@/utils/downloadText'
import { fileToolState, uploadDenialOf } from '@/utils/fileToolState'
import { createRemoteKeyboard } from '@/utils/remoteKeyboard'

// Guacamole 通過 index.html 中的 script 標籤載入為全局對象
const Guacamole = window.Guacamole

// 本元件限圖形協議（RDP/VNC）：SSH 走 SshTerminal.vue 原生直連。
// 連線收口：只收資產參照，憑證由後端注入，前端零接觸明文
// downloads-change：還沒有結果的下載數，關閉頁籤前的詢問要用
const emit = defineEmits(['status-change', 'downloads-change'])

const props = defineProps({
  assetId: {
    type: [Number, String],
    required: true
  },
  protocol: {
    type: String,
    default: 'rdp',
    validator: (value) => ['rdp', 'vnc'].includes(value)
  },
  assetName: {
    type: String,
    default: ''
  },
  // 頁籤上顯示的名稱，提示用它指出是哪一條連線；沒有頁籤時用資產名稱
  tabName: {
    type: String,
    default: ''
  },
  // 所選資產帳號：只進 connect-token 簽發 body
  accountId: {
    type: [Number, String],
    default: null
  },
  // 這個頁籤是不是目前顯示的：不是的時候按鍵不送往遠端
  active: {
    type: Boolean,
    default: true
  },
  // 資產有沒有啟用 SFTP 檔案傳輸（VNC）；連線後以伺服器的回報為準
  sftpEnabled: {
    type: Boolean,
    default: false
  }
})

const toolbar = ref(null)
const displayContainer = ref(null)
const connected = ref(false)
const connecting = ref(false)
const isDev = import.meta.env.DEV

// 使用者按下連線但容器尚未完成 layout：等 ResizeObserver 回報非零尺寸再連
const pendingConnect = ref(false)

// 這條連線在共用剪貼簿的登記；連上之前就到的遠端文字先留著，連上後再交出去
let clipboard = null
let earlyRemoteText = null
// RDP 上傳檔案的隱藏 file input
const fileInputRef = ref(null)

// Debug 狀態 - 簡化版
const debugClientState = ref(t('guacClient.debugUninitialized'))
const debugLastMessage = ref(t('guacClient.debugWaitingConnect'))
const buildTime = ref(new Date().toLocaleString('zh-TW', { hour12: false }))
const displayWidth = ref(1024)
const displayHeight = ref(768)

let guacClient = null
let remoteKeyboard = null
let mouse = null
// 遠端檔案系統物件（由 onfilesystem 提供）——RDP=重導磁碟、VNC=SFTP 側車
// （vnc-file-transfer），上傳檔案走它的 createOutputStream
let remoteFs = null
// 檔案系統掛載才顯示上傳入口（未啟用 SFTP 的 VNC 不出現，RDP 磁碟就緒前也不出現）
const hasRemoteFs = ref(false)
let resizeObserver = null
// 容器尺寸的單一量測來源（整數 px、向下取整）：連線時送出的尺寸、resize 送出的
// 尺寸與 fitDisplay 的縮放都以它為準，避免兩組量測（含／不含捲軸、小數 px）
// 互相矛盾而讓縮放後的畫面大於容器
let measuredSize = { width: 0, height: 0 }
// 最後一次實際套用（送往伺服器）的尺寸；量測結果與它相同即不重送、不重算、不重繪
let appliedSize = { width: 0, height: 0 }

const statusType = computed(() => {
  if (connected.value) return 'success'
  if (connecting.value) return 'warning'
  return 'info'
})

const statusText = computed(() => {
  if (connected.value) return t('guacClient.statusConnected')
  if (connecting.value) return t('guacClient.statusConnecting')
  return t('guacClient.statusDisconnected')
})

// 資料傳輸有效能力（data-transfer-control 6.2／6.3）：**呈現用，非強制點**。
// 剪貼簿的實際強制在 guacd 連線參數（disable-copy／disable-paste），檔案上傳的
// 實際強制在 tunnel 攔截；此處只決定鈕亮不亮與滑過去看到什麼原因。
// 剪貼簿以伺服器告知的、這條連線實際採用的設定為準，沒有告知時才用建線前查到的值
const { load: readCapabilities } = useTransferCapabilities()
const connectionCapabilities = ref(null)
const announcedClipboard = ref(null)
const clipboardCapabilities = computed(() => announcedClipboard.value ?? connectionCapabilities.value)
const fileCapabilities = ref(null)
const capabilitiesStale = ref(false)
let connectionEpoch = 0
let fileReadSequence = 0
// 已採用的能力值與已有結論的查詢，各取最新的序號：較早送出、較晚回來的不得蓋過
let committedFileRead = 0
let settledFileRead = 0
const canClipboardSend = computed(() => clipboardCapabilities.value?.clipboard_send !== false)
const canClipboardRecv = computed(() => clipboardCapabilities.value?.clipboard_recv !== false)
// Upload also has a handshake parameter. Relaxation cannot enable it when it was
// disabled at the pre-connect baseline.
const canFileUploadNow = computed(() => fileCapabilities.value?.file_upload !== false)
const canFileUpload = computed(() => connectionCapabilities.value?.file_upload !== false && canFileUploadNow.value)
// 下載不經圖形閘道，沒有連線參數；每一次下載都由伺服器依當時的政策判定，所以只看即時的能力
const canFileDownload = computed(() => fileCapabilities.value?.file_download !== false)
const canFileDelete = computed(() => fileCapabilities.value?.file_delete !== false)

async function loadCapabilities(epoch) {
  const sequence = ++fileReadSequence
  const result = await readCapabilities(props.assetId)
  if (epoch !== connectionEpoch) return null
  if (!result || !TRANSFER_ACTIONS.every(key => typeof result[key] === 'boolean')) {
    if (sequence > settledFileRead) {
      settledFileRead = sequence
      capabilitiesStale.value = true
    }
    return null
  }
  const snapshot = Object.fromEntries(TRANSFER_ACTIONS.map(key => [key, result[key]]))
  if (sequence > settledFileRead) {
    settledFileRead = sequence
    capabilitiesStale.value = false
  }
  if (sequence > committedFileRead) {
    committedFileRead = sequence
    fileCapabilities.value = Object.fromEntries(['file_upload', 'file_download', 'file_delete'].map(key => [key, snapshot[key]]))
  }
  return snapshot
}

const observedClipboard = ref(null)
const dismissedClipboard = ref(null)
const clipboardTuple = caps => `${caps.clipboard_send}:${caps.clipboard_recv}`
const showPolicyNotice = computed(() => connected.value && clipboardCapabilities.value !== null &&
  observedClipboard.value !== null && observedClipboard.value !== clipboardTuple(clipboardCapabilities.value) &&
  observedClipboard.value !== dismissedClipboard.value)
let policyTimer = null
let focusPolicyTimer = null
let policyInFlight = null
let lastPolicyStarted = -Infinity
const POLICY_INTERVAL_MS = 30000
const POLICY_FOCUS_INTERVAL_MS = 5000

function dismissPolicyNotice() {
  dismissedClipboard.value = observedClipboard.value
}

function stopPolicyObservation() {
  connectionEpoch++
  clearInterval(policyTimer)
  clearTimeout(focusPolicyTimer)
  policyTimer = null
  focusPolicyTimer = null
  policyInFlight = null
  lastPolicyStarted = -Infinity
  observedClipboard.value = null
  dismissedClipboard.value = null
  window.removeEventListener('focus', checkPolicyOnFocus)
  document.removeEventListener('visibilitychange', checkPolicyWhenVisible)
}

function observePolicy() {
  if (!connected.value) return
  if (policyInFlight) return policyInFlight
  const epoch = connectionEpoch
  lastPolicyStarted = Date.now()
  clearTimeout(focusPolicyTimer)
  focusPolicyTimer = null
  const request = loadCapabilities(epoch).then(snapshot => {
    if (!snapshot || epoch !== connectionEpoch || !connected.value) return
    observedClipboard.value = clipboardTuple(snapshot)
    if (clipboardCapabilities.value && observedClipboard.value === clipboardTuple(clipboardCapabilities.value)) {
      dismissedClipboard.value = null
    }
  }).finally(() => {
    if (policyInFlight === request) policyInFlight = null
  })
  policyInFlight = request
  return request
}

function checkPolicyOnFocus() {
  if (!connected.value || policyInFlight) return
  const remaining = POLICY_FOCUS_INTERVAL_MS - (Date.now() - lastPolicyStarted)
  if (remaining <= 0) {
    observePolicy()
  } else if (focusPolicyTimer === null) {
    focusPolicyTimer = setTimeout(observePolicy, remaining)
  }
}

function checkPolicyWhenVisible() {
  if (document.visibilityState === 'visible') checkPolicyOnFocus()
}

function startPolicyObservation() {
  if (policyTimer !== null) return
  window.addEventListener('focus', checkPolicyOnFocus)
  document.addEventListener('visibilitychange', checkPolicyWhenVisible)
  policyTimer = setInterval(observePolicy, POLICY_INTERVAL_MS)
  observePolicy()
}

// ---- 檔案下載 ----

const downloads = useSessionDownloads({ onPolicyDenied: onDownloadPolicyDenied })
const {
  status: fileStatus, via: fileVia, sharedDrive, fileAccount,
  rows: transferRows, stale: progressStale, updatedAt: progressUpdatedAt, unfinishedCount,
} = downloads
const sessionId = ref('')
const downloadFrame = `session-download-${useId()}`
const downloadButton = ref(null)
const filePanelOpen = ref(false)

const fileTools = computed(() => fileToolState({
  protocol: props.protocol,
  status: fileStatus.value,
  via: fileVia.value,
  sharedDrive: sharedDrive.value,
  sftpEnabled: props.sftpEnabled,
  hasRemoteFs: hasRemoteFs.value,
  canUpload: canFileUpload.value,
  canUploadNow: canFileUploadNow.value,
  canDownload: canFileDownload.value,
  hasTransfers: transferRows.value.length > 0,
  capabilitiesStale: capabilitiesStale.value,
}))
// 停用說明最多兩句：發生什麼事、要做什麼。英文句子之間要空格
const reasonText = (keys) => keys.map((key) => t(key)).reduce((all, line) => all + (all.endsWith('.') ? ' ' : '') + line, '')

// 伺服器以政策擋下：立即更新畫面，之後仍由定期查詢更新。
// 這是目前最新的結果，在這之前送出的查詢晚回來時不採用
function onDownloadPolicyDenied() {
  settledFileRead = committedFileRead = ++fileReadSequence
  capabilitiesStale.value = false
  fileCapabilities.value = { ...fileCapabilities.value, file_download: false }
}

function toggleFilePanel() {
  if (filePanelOpen.value) {
    closeFilePanel()
    return
  }
  filePanelOpen.value = true
  void loadCapabilities(connectionEpoch)
}

watch(canFileDownload, (allowed) => { if (!allowed) downloads.denyQueued() })
// 政策可能已重新開放而畫面還沒查到，所以仍向伺服器要求；前面還有別的下載時不先排隊等著被拒
function retryDownload(id) {
  downloads.retry(id)
  if (!canFileDownload.value) downloads.denyQueued()
}

// 遠端畫面的滑鼠處理會取消預設動作，瀏覽器因此不移動焦點。不自己移的話，焦點還停在
// 工具列按鈕上（關閉面板或對話框後就是這樣），點了畫面打字仍送不到遠端
function focusDisplay() {
  displayContainer.value?.focus({ preventScroll: true })
}

function closeFilePanel() {
  filePanelOpen.value = false
  void nextTick(() => downloadButton.value?.focus())
}

// 沒有 Shared 時兩個按鈕都不能用，面板沒有內容可看
watch(() => fileTools.value.notice, (notice) => { if (notice) filePanelOpen.value = false })

const FILE_NOTICE_MS = 6000
const fileNotice = ref('')
let fileNoticeTimer = null

function startFileSession(tunnel) {
  sessionId.value = String(tunnel.uuid ?? '')
  void downloads.start({ id: sessionId.value, frame: downloadFrame })
  // 只在這次連線第一次取得狀態時提醒
  const unwatch = watch(fileStatus, (status) => {
    if (status === 'loading' || status === 'error') return
    unwatch()
    if (status !== 'ready' || !fileTools.value.notice) return
    fileNotice.value = fileTools.value.notice
    fileNoticeTimer = setTimeout(() => { fileNotice.value = '' }, FILE_NOTICE_MS)
  })
}

function endFileSession() {
  downloads.stop()
  for (const abort of [...activeUploads]) abort()
  clearTimeout(fileNoticeTimer)
  fileNotice.value = ''
  filePanelOpen.value = false
  sessionId.value = ''
  // 常駐的報讀區不留上一次連線的檔名與結果
  announcement.value = ''
  announcedStatus = new Map()
}

watch(unfinishedCount, (count) => emit('downloads-change', count), { flush: 'sync' })

// 讀屏播報：每一列的狀態改變時一次，進度更新不播報。
// 重試會換新的排隊次序，所以立刻又得到同一個結果時也算一次
const announcement = ref('')
const announcementSeq = ref(0)
let announcedStatus = new Map()
const announceKey = (row) => `${row.order}:${row.status}`
watch(transferRows, (rows) => {
  const changed = rows.filter((row) => announcedStatus.get(row.id) !== announceKey(row))
  announcedStatus = new Map(rows.map((row) => [row.id, announceKey(row)]))
  if (changed.length) {
    announcementSeq.value += 1
    announcement.value = changed.map((row) => `${displayFileName(row.name)} ${downloadText(row)}`).join('\n')
  }
})

function requestDisconnect() {
  if (!unfinishedCount.value) {
    disconnect()
    return
  }
  confirmDestructive(
    t('graphicsFiles.disconnectBody', { n: unfinishedCount.value }),
    t('graphicsFiles.disconnectTitle'),
    { confirmButtonText: t('guacClient.disconnect'), cancelButtonText: t('graphicsFiles.stay') }
  )
    .then(disconnect)
    .catch(() => { /* 繼續使用：連線與下載都不變 */ })
}

// 資產顯示名（無名稱時回退到「資產 {id}」）；連線鈕與資訊列共用
const assetLabel = computed(
  () => props.assetName || t('guacClient.assetFallback', { id: props.assetId })
)

onMounted(() => {
  console.log('[GuacamoleClient] Component mounted - RDP/VNC 圖形協議組件')
  setupResizeObserver()
  // 開籤即連（與 SSH 行為一致，2026-06-12 走查體驗債）：
  // 尺寸未就緒時 connect 內部會掛起待 ResizeObserver 接手
  connect()
})

onBeforeUnmount(() => {
  clearTimeout(resizeTimer)
  if (resizeObserver) {
    resizeObserver.disconnect()
    resizeObserver = null
  }
  cleanup()
})

function setupResizeObserver() {
  if (!displayContainer.value) return

  resizeObserver = new ResizeObserver((entries) => {
    for (const entry of entries) {
      const width = Math.floor(entry.contentRect.width)
      const height = Math.floor(entry.contentRect.height)
      if (width <= 0 || height <= 0) continue
      measuredSize = { width, height }

      // 連線前按下連線鈕但尺寸未就緒：此刻補發起連線
      if (pendingConnect.value) {
        pendingConnect.value = false
        void doConnect(width, height)
        continue
      }

      if (connected.value && guacClient) {
        scheduleResize(width, height)
      }
    }
  })

  resizeObserver.observe(displayContainer.value)
}

// resize 防抖：拖動視窗期間避免向 guacd 連發 size 指令
let resizeTimer = null
const RESIZE_DEBOUNCE_MS = 200

function scheduleResize(width, height) {
  clearTimeout(resizeTimer)
  resizeTimer = setTimeout(() => handleResize(width, height), RESIZE_DEBOUNCE_MS)
}

// 全圖形協議（RDP/VNC）皆同步尺寸：RDP 走 display-update 由伺服器重設解析度，
// VNC 伺服器框緩衝固定，由 fitDisplay 縮放填滿容器
function handleResize(width, height) {
  if (!connected.value || !guacClient || width <= 0 || height <= 0) return
  // 尺寸未變不重套：重送尺寸、重算縮放或重繪都可能再觸發一次版面變化，形成回饋迴圈
  if (width === appliedSize.width && height === appliedSize.height) return
  appliedSize = { width, height }

  console.log(`[GuacamoleClient] Resizing ${props.protocol} to ${width}x${height}`)
  debugLastMessage.value = t('guacClient.debugResizing', { width, height })
  displayWidth.value = width
  displayHeight.value = height

  try {
    guacClient.sendSize(width, height)
  } catch (err) {
    console.error('[GuacamoleClient] Resize error:', err)
  }
  fitDisplay()
  // 放大後的新區域由伺服器回應 display-update 時重繪，此路徑不合成任何輸入
}

// RDP 連線首幀黑屏：連線建立後合成一次 mousemove 推伺服器重繪目前框。
// 只用於首幀；resize 路徑不呼叫，也不合成任何按鍵（反覆送修飾鍵可能在遠端觸發
// 相黏鍵等系統行為）。
function triggerRdpRepaint() {
  if (props.protocol !== 'rdp' || !guacClient) return
  const client = guacClient
  setTimeout(() => {
    if (client !== guacClient) return
    try {
      const el = client.getDisplay().getElement()
      el.dispatchEvent(new MouseEvent('mousemove', {
        bubbles: true, cancelable: true, view: window, clientX: 10, clientY: 10
      }))
    } catch (err) {
      console.warn('[GuacamoleClient] RDP 重繪 nudge 失敗:', err)
    }
  }, 350)
}

// 送出 Ctrl+Alt+Del 到遠端（RDP native-parity：Windows 登入/解鎖剛需，原 UI 缺此入口）
function sendCtrlAltDel() {
  if (!connected.value || !guacClient) return
  const KEYSYM_CTRL = 0xffe3
  const KEYSYM_ALT = 0xffe9
  const KEYSYM_DEL = 0xffff
  // 依序按下，反序放開
  guacClient.sendKeyEvent(1, KEYSYM_CTRL)
  guacClient.sendKeyEvent(1, KEYSYM_ALT)
  guacClient.sendKeyEvent(1, KEYSYM_DEL)
  guacClient.sendKeyEvent(0, KEYSYM_DEL)
  guacClient.sendKeyEvent(0, KEYSYM_ALT)
  guacClient.sendKeyEvent(0, KEYSYM_CTRL)
}

// 將遠端畫面等比縮放至容器：伺服器無法配合解析度時（VNC 固定框緩衝、
// RDP 不支援 display-update 的舊伺服器）仍可填滿可視區域
function fitDisplay() {
  if (!guacClient || !displayContainer.value) return

  const display = guacClient.getDisplay()
  const remoteWidth = display.getWidth()
  const remoteHeight = display.getHeight()
  if (remoteWidth === 0 || remoteHeight === 0) return

  // 與送往伺服器的尺寸同一組量測；不另讀 clientWidth（那組數值與 ResizeObserver
  // 的取整結果不一致時，縮放後的畫面會比容器大而被裁切）
  const { width: containerWidth, height: containerHeight } = measuredSize
  if (containerWidth === 0 || containerHeight === 0) return

  // 向下取到 1e-4，確保縮放後外框不大於容器
  const scale = Math.floor(Math.min(containerWidth / remoteWidth, containerHeight / remoteHeight) * 1e4) / 1e4
  display.scale(scale)
}

// guacd error instruction 的 status code → apierror 碼。
// guacamole-common-js 的 client error handler 只把 args[0] 當訊息、args[1] 當狀態碼，
// 兩種逾時因此必須用不同狀態碼才分得開（後端 proxy/tunnel.go 拆碼的理由）。
// 值刻意映射到既有 apiError 碼而非另立 UI 鍵：那兩條譯文已與後端 registry 的
// ZhFallback 逐字釘住（TestCodeTranslationsComplete），複製一份等於製造漂移面。
const GUAC_STATUS_CODES = {
  // CLIENT_TIMEOUT（0x0308）：閒置逾時
  776: 'RULE_SESSION_IDLE_TIMEOUT',
  // SESSION_CLOSED（0x020B）：達會話時間上限，伺服端主動結束
  523: 'RULE_SESSION_MAX_DURATION',
}

// guacErrorMessage 三層降級：碼查譯 → 後端 args[0] 的 zh fallback → 通用語
function guacErrorMessage(error) {
  return resolveApiError(
    { error: error?.message, code: GUAC_STATUS_CODES[Number(error?.code)] },
    undefined,
    t('common.unknownError')
  )
}

function connect() {
  connecting.value = true
  buildTime.value = new Date().toLocaleString('zh-TW', { hour12: false })

  // 不使用寫死的 fallback 解析度：容器尚未完成 layout（尺寸為零）時
  // 延後到 ResizeObserver 回報首個非零尺寸再連線
  // 取整口徑與 ResizeObserver 相同（向下取整）；容器無 padding／border、
  // 不出捲軸，外框即內容區
  const rect = displayContainer.value?.getBoundingClientRect()
  const containerWidth = Math.floor(rect?.width || 0)
  const containerHeight = Math.floor(rect?.height || 0)
  if (containerWidth === 0 || containerHeight === 0) {
    console.log('[GuacamoleClient] 容器尺寸未就緒，等待 layout 完成後連線')
    pendingConnect.value = true
    return
  }

  void doConnect(containerWidth, containerHeight)
}

async function doConnect(containerWidth, containerHeight) {
  stopPolicyObservation()
  const epoch = connectionEpoch
  connectionCapabilities.value = null
  announcedClipboard.value = null
  fileCapabilities.value = null
  capabilitiesStale.value = false
  try {
    connecting.value = true
    // This is a pre-connect policy reading, not the server's handshake snapshot.
    // Keep an independent baseline; subsequent reads only update file presentation
    // and the policy notice. A failed first read leaves the baseline unknown.
    const baseline = await loadCapabilities(epoch)
    if (epoch !== connectionEpoch) return
    connectionCapabilities.value = baseline
    console.log('[GuacamoleClient] 開始連線...', `${containerWidth}x${containerHeight}`)
    displayWidth.value = containerWidth
    displayHeight.value = containerHeight
    // 連線 URL 帶的尺寸即首次套用的尺寸：之後量到相同值不重送
    measuredSize = { width: containerWidth, height: containerHeight }
    appliedSize = { width: containerWidth, height: containerHeight }

    // 兩段式連線：先換一次性 token，URL 不帶 JWT；
    // warn 檔命中傳輸風險時內含同意對話框（428→立據→重試），拒絕即中止
    let connectToken
    try {
      const resp = await createConnectTokenWithConsent(props.assetId, props.accountId)
      if (epoch !== connectionEpoch) return
      connectToken = resp.connect_token
    } catch (err) {
      if (epoch !== connectionEpoch) return
      console.error('[GuacamoleClient] 取得連線 token 失敗:', err)
      stopPolicyObservation()
      connecting.value = false
      emit('status-change', 'closed')
      return
    }

    // 連線收口：只送一次性 token 與實測尺寸，目標主機與憑證由後端解析注入
    const params = new URLSearchParams({
      connect_token: connectToken,
      width: containerWidth.toString(),
      height: containerHeight.toString()
    })

    // 使用相對路徑，讓 Vite proxy 處理
    // 將參數直接附加到 URL（可用版本的方式）
    const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const wsHost = window.location.host
    const wsUrl = `${wsProtocol}//${wsHost}/api/v1/connect?${params.toString()}`

    // 不記錄 wsUrl：其 query 含一次性 connect_token，印到 console 或狀態列等同
    // 憑證外洩、破壞連線收口（前端零接觸明文憑證紅線）
    debugLastMessage.value = t('guacClient.debugEstablishing')

    // 官方標準模式：創建 tunnel → 創建 client → 添加 display
    const tunnel = new Guacamole.WebSocketTunnel(wsUrl)
    guacClient = new Guacamole.Client(tunnel)
    receiveClipboardSettings(tunnel, epoch)

    // 將 display 添加到容器
    displayContainer.value.innerHTML = ''
    displayContainer.value.appendChild(guacClient.getDisplay().getElement())

    // 遠端畫面尺寸變化（首幀、伺服器端重設解析度）時重新適配縮放
    guacClient.getDisplay().onresize = fitDisplay

    // 遠端 → 本機剪貼簿
    guacClient.onclipboard = handleRemoteClipboard

    // 遠端檔案系統掛載（RDP 重導磁碟／VNC SFTP 側車）——捕獲 filesystem 物件供上傳
    guacClient.onfilesystem = (object, name) => {
      if (epoch !== connectionEpoch) return
      remoteFs = object
      hasRemoteFs.value = true
      console.log('[GuacamoleClient] 遠端檔案系統已掛載:', name)
    }

    console.log('[GuacamoleClient v6.1] Guacamole Client 已創建，遵循官方標準')

    // 設定狀態處理器（不干擾指令處理鏈）
    guacClient.onstatechange = function(state) {
      if (epoch !== connectionEpoch) return
      console.log('[GuacamoleClient v6.1] Client state:', state)

      const stateNames = {
        0: 'IDLE',
        1: 'CONNECTING',
        2: 'WAITING',
        3: 'CONNECTED',
        4: 'DISCONNECTING',
        5: 'DISCONNECTED'
      }
      debugClientState.value = stateNames[state] || `UNKNOWN(${state})`
      debugLastMessage.value = t('guacClient.debugStateChange', { state: debugClientState.value })

      if (state === Guacamole.Client.State.CONNECTED) {
        connecting.value = false
        connected.value = true
        emit('status-change', 'connected')
        ElMessage.success(t('guacClient.connectedMsg'))
        setupInput()
        startFileSession(tunnel)

        joinClipboard()
        startPolicyObservation()
        console.log('[GuacamoleClient v6.1] 連線成功')

        // RDP 連線首幀黑屏：nudge 重繪一次（只在此處呼叫）
        triggerRdpRepaint()
        // 連線握手期間容器尺寸若已改變（例如收合側欄），補送一次；相同則由守衛略過
        scheduleResize(measuredSize.width, measuredSize.height)
      } else if (state === Guacamole.Client.State.CONNECTING) {
        console.log('[GuacamoleClient v6.1] 正在連線...')
        debugLastMessage.value = t('guacClient.debugConnecting')
      } else if (state === Guacamole.Client.State.DISCONNECTED) {
        stopPolicyObservation()
        endFileSession()
        leaveClipboard()
        connected.value = false
        connecting.value = false
        emit('status-change', 'closed')
        console.log('[GuacamoleClient v6.1] 已斷線')
        debugLastMessage.value = t('guacClient.debugDisconnected')
      }
    }

    // 錯誤處理
    guacClient.onerror = function(error) {
      if (epoch !== connectionEpoch) return
      stopPolicyObservation()
      endFileSession()
      leaveClipboard()
      console.error('[GuacamoleClient v6.1] Client error:', error)
      const message = guacErrorMessage(error)
      debugLastMessage.value = t('guacClient.debugError', { message })
      ElMessage.error(t('guacClient.connectError', { message }))
      connecting.value = false
      connected.value = false
      emit('status-change', 'closed')
    }

    // 開始連線 - 使用可用版本的方式
    // URL 已包含所有參數，connect() 不傳參數
    console.log('[GuacamoleClient v6.1] 調用 Client.connect()')
    guacClient.connect()

  } catch (err) {
    if (epoch !== connectionEpoch) return
    stopPolicyObservation()
    console.error('[GuacamoleClient v6.1] 連線失敗:', err)
    ElMessage.error(t('guacClient.connectFailed', { message: err.message }))
    connecting.value = false
    connected.value = false
    emit('status-change', 'closed')
  }
}

// 伺服器在任何圖形指令之前，告知這條連線實際採用的剪貼簿設定。
// 程式庫建立 Client 時才裝上自己的處理函式，所以要在那之後包裝；其他指令原樣交回
const CLIPBOARD_SETTINGS_OPCODE = 'custodexa-clipboard'

function receiveClipboardSettings(tunnel, epoch) {
  const forward = tunnel.oninstruction
  tunnel.oninstruction = (opcode, args) => {
    if (opcode !== CLIPBOARD_SETTINGS_OPCODE) {
      forward?.(opcode, args)
      return
    }
    if (epoch !== connectionEpoch || ![0, 1].every((i) => args[i] === '0' || args[i] === '1')) return
    announcedClipboard.value = { clipboard_send: args[0] === '1', clipboard_recv: args[1] === '1' }
  }
}

function joinClipboard() {
  const early = earlyRemoteText
  leaveClipboard()
  const client = guacClient
  clipboard = openClipboard({
    canSend: canClipboardSend.value,
    canReceive: canClipboardRecv.value,
    name: clipboardName.value,
    display: () => displayContainer.value,
    toolbar: () => toolbar.value,
    ownsKey: (event) => remoteKeyboard?.ownsKeydown(event) === true,
    send: (text) => {
      const writer = new Guacamole.StringWriter(client.createClipboardStream('text/plain'))
      writer.sendText(text)
      writer.sendEnd()
    },
  })
  if (early !== null) clipboard.receive(early)
}

function leaveClipboard() {
  clipboard?.close()
  clipboard = null
  earlyRemoteText = null
}

const clipboardName = computed(() => props.tabName || assetLabel.value)
watch(clipboardName, (name) => clipboard?.rename(name))

// 遠端 → 本機：收齊文字後交給共用剪貼簿，由它決定放進本機或提示
function handleRemoteClipboard(stream, mimetype) {
  if (mimetype !== 'text/plain') return

  const reader = new Guacamole.StringReader(stream)
  let text = ''
  reader.ontext = (chunk) => {
    text += chunk
  }
  reader.onend = () => {
    if (clipboard) clipboard.receive(text)
    else if (connecting.value) earlyRemoteText = text
  }
}

const RETRIEVE_MESSAGES = {
  placed: 'copiedRemoteToLocal',
  empty: 'remoteClipboardEmpty',
  failed: 'writeLocalFailed',
  insecure: 'remoteCopyNeedsHttps',
}

// 遠端 → 本機（使用者手勢觸發，繞過瀏覽器對非手勢 writeText 的封鎖）
async function copyRemoteToLocal() {
  const message = RETRIEVE_MESSAGES[await clipboard?.retrieve()]
  if (message) showClipboardMessage(message)
}

const PASTE_MESSAGES = {
  sent: 'pastedToRemote',
  noText: 'localClipboardNoText',
  unread: 'readClipboardFailed',
  insecure: 'clipboardUnavailable',
}

// 本機 → 遠端（按「貼上到遠端」）。只有真的送出內容才補送 Ctrl+V：
// 沒有送出時補送，遠端會貼出它自己剪貼簿裡的舊內容
async function pasteToRemote() {
  const client = guacClient
  const result = await clipboard?.paste()
  const message = PASTE_MESSAGES[result]
  if (message) showClipboardMessage(message)
  if (result !== 'sent') return
  // 延遲讓遠端剪貼簿先到位
  setTimeout(() => {
    if (!connected.value || client !== guacClient) return
    const KEYSYM_CTRL = 0xffe3
    const KEYSYM_V = 0x76
    client.sendKeyEvent(1, KEYSYM_CTRL)
    client.sendKeyEvent(1, KEYSYM_V)
    client.sendKeyEvent(0, KEYSYM_V)
    client.sendKeyEvent(0, KEYSYM_CTRL)
  }, 200)
}

// 上傳本機檔案到遠端：RDP 以 file 串流寫到 Shared，VNC 經 SFTP 側車
function triggerFilePicker() {
  // Refresh only file presentation; clipboard observation has its own schedule.
  void loadCapabilities(connectionEpoch)
  fileInputRef.value?.click()
}

// 送出後這麼久沒有等到確認，就當作上傳失敗。只看單次等待，不限制整個檔案的時間
const UPLOAD_ACK_TIMEOUT_MS = 60000
// 進行中的上傳；連線結束時逐一收尾並提示
const activeUploads = new Set()

function uploadFileToRemote(event) {
  const file = event.target.files?.[0]
  event.target.value = '' // 重置以便重複上傳同一檔
  if (!file) return
  if (!connected.value || !guacClient) {
    ElMessage.warning(t('guacClient.notConnectedUpload'))
    return
  }
  const isRdp = props.protocol === 'rdp'
  if (!isRdp && !remoteFs) {
    ElMessage.warning(t('guacClient.remoteDiskNotMounted'))
    return
  }
  try {
    // RDP 不等閘道宣告磁碟：閘道有時不宣告，而 Shared 本身正常。檔案都寫到根目錄
    const mimetype = file.type || 'application/octet-stream'
    const stream = isRdp
      ? guacClient.createFileStream(mimetype, file.name)
      : remoteFs.createOutputStream(mimetype, '/' + file.name)
    // 程式庫每收到一個成功的確認就讀下一塊；上一塊還在讀時又收到，讀檔會丟出例外，整條連線
    // 跟著關閉。所以收到「串流開始」的確認才交給程式庫，之後每送出一塊只轉交一個確認
    let settled = false
    let started = false
    let awaitingAck = false
    let ackTimer = null
    const gate = {
      onack: null,
      sendBlob(data) {
        if (settled) return
        awaitingAck = true
        expectAck()
        stream.sendBlob(data)
      },
      sendEnd: () => stream.sendEnd()
    }
    const writer = new Guacamole.BlobWriter(gate)
    const progress = ElMessage.info(t('guacClient.uploading', { name: file.name }))
    const settle = () => {
      settled = true
      clearTimeout(ackTimer)
      activeUploads.delete(abort)
    }
    // 失敗時不送結束指令：檔案沒有寫完，送了會被當成已完整送達。同一次上傳可能收到不只一個
    // 錯誤確認，只提示一次
    const fail = (message, options) => {
      settle()
      progress.close()
      if (options) ElMessage({ type: 'error', message, ...options })
      else ElMessage.error(message)
    }
    const failedMessage = () => t('guacClient.uploadFailed', { name: file.name })
    // 連線在上傳途中結束，不會再有確認
    const abort = () => fail(t('guacClient.uploadErrorGeneric', { message: t('guacClient.statusDisconnected') }))
    const expectAck = () => {
      clearTimeout(ackTimer)
      ackTimer = setTimeout(() => fail(failedMessage()), UPLOAD_ACK_TIMEOUT_MS)
    }
    activeUploads.add(abort)
    expectAck()
    stream.onack = (status) => {
      if (settled) return
      if (status.isError()) {
        // 被平台擋下時，確認訊息的文字是原因碼（政策、空間、目錄）。閘道自己寫檔失敗
        // 也會用同一個狀態碼，不帶原因碼，一律說「上傳失敗」
        const denial = uploadDenialOf(status)
        const message = denial ? t(denial.key, { name: file.name }) : failedMessage()
        if (!denial?.persistent) return fail(message)
        // 停留到使用者關閉，所以放在工具列下方，不蓋住按鈕
        const offset = (displayContainer.value?.getBoundingClientRect().top || 0) + 12
        return fail(message, { duration: 0, showClose: true, offset, customClass: 'upload-denied-message' })
      }
      if (!started) {
        started = true
        clearTimeout(ackTimer)
        writer.sendBlob(file)
      } else if (awaitingAck) {
        awaitingAck = false
        clearTimeout(ackTimer)
        gate.onack(status)
      }
    }
    // BlobWriter.onprogress 簽名為 (blob, offset)，非 (length)——用 offset 算百分比
    writer.onprogress = (_blob, offset) => {
      if (file.size > 0) debugLastMessage.value = t('guacClient.debugUploading', { name: file.name, pct: Math.round((offset / file.size) * 100) })
    }
    writer.oncomplete = () => {
      settle()
      // 關鍵：BlobWriter.sendBlob 不會結束串流——必須手動 sendEnd 關閉 Windows 端
      // 檔案 handle，否則真 Windows 卡在未關閉的重導磁碟 handle 上、整個畫面凍結。
      stream.sendEnd()
      ElMessage({
        type: 'success',
        message: t('guacClient.uploadDone', { name: file.name }),
        duration: 7000
      })
    }
    // 只在讀取本機檔案失敗時觸發
    writer.onerror = () => {
      if (settled) return
      stream.sendEnd()
      fail(failedMessage())
    }
  } catch (err) {
    ElMessage.error(t('guacClient.uploadErrorGeneric', { message: err?.message || t('common.unknownError') }))
  }
}

function setupInput() {
  console.log('[GuacamoleClient v6.1] Setting up input handlers')

  mouse = new Guacamole.Mouse(guacClient.getDisplay().getElement())

  // 連線鼠標事件：座標除以縮放比例，對應回遠端原始解析度
  mouse.onmousedown =
  mouse.onmouseup =
  mouse.onmousemove = function(mouseState) {
    const scale = guacClient.getDisplay().getScale()
    if (scale > 0 && scale !== 1) {
      mouseState.x /= scale
      mouseState.y /= scale
    }
    guacClient.sendMouseState(mouseState)
  }

  // 鍵盤：面板、對話框與說明列上的按鍵留在頁面，不送往遠端
  remoteKeyboard?.dispose()
  remoteKeyboard = createRemoteKeyboard(Guacamole.Keyboard, {
    isActive: () => props.active && connected.value,
    sendKey: (pressed, keysym) => guacClient?.sendKeyEvent(pressed, keysym),
  })

  console.log('[GuacamoleClient v6.1] Input handlers set up')
}

// 切到別的頁籤：放開還按著的鍵，否則遠端會一直當它按著
watch(() => props.active, (active) => { if (!active) remoteKeyboard?.release() })

function disconnect() {
  console.log('[GuacamoleClient v6.1] Disconnecting...')
  cleanup()
}

function cleanup() {
  console.log('[GuacamoleClient v6.1] Cleaning up...')
  const wasActive = connected.value || connecting.value
  stopPolicyObservation()
  endFileSession()
  pendingConnect.value = false

  leaveClipboard()

  // 清理鍵盤
  remoteKeyboard?.dispose()
  remoteKeyboard = null

  // 清理滑鼠
  if (mouse) {
    mouse.onmousedown = null
    mouse.onmouseup = null
    mouse.onmousemove = null
    mouse = null
  }

  // 斷開並清理 client
  if (guacClient) {
    guacClient.disconnect()
    guacClient = null
  }
  remoteFs = null
  hasRemoteFs.value = false

  // 清空容器
  if (displayContainer.value) {
    displayContainer.value.innerHTML = ''
  }

  // 重置所有狀態變數
  connected.value = false
  connecting.value = false
  // The disposed client's callbacks are ignored, so publish closure here.
  if (wasActive) emit('status-change', 'closed')
  debugClientState.value = t('guacClient.debugUninitialized')
  debugLastMessage.value = t('guacClient.debugWaitingConnect')
}

// 測試掛點：剪貼簿同步邏輯依賴瀏覽器權限，無法在自動化 E2E 驗證，
// 以元件測試直接驅動（見 __tests__/GuacamoleClient.spec.js）
defineExpose({
  handleRemoteClipboard,
  syncClipboardOnFocus: syncOnReturn,
  // guacd error instruction 的查譯：真連線才觸發 onerror，以純函式暴露供單測
  guacErrorMessage,
  // 傳輸能力呈現狀態外露供 6.3 守衛測試（禁止時鈕不可用、允許時可用）
  canClipboardSend,
  canClipboardRecv,
  canFileUpload,
  canFileDownload,
  canFileDelete,
  __test__setConnectedClient(client) {
    guacClient = client
    connected.value = true
    joinClipboard()
  },
  // 尺寸同步與縮放：真 ResizeObserver／guacd 在單測環境不可得，直接驅動
  handleResize,
  fitDisplay
})
</script>

<style>
.upload-denied-message { box-sizing: border-box; max-width: 620px; }
.upload-denied-message .el-message__content { line-height: 1.6; }

/* 較長的訊息最多兩行，不蓋住工具列 */
.clipboard-message {
  box-sizing: border-box;
  max-width: min(920px, calc(100% - 260px));
  padding-top: 8px;
  padding-bottom: 8px;
}
.clipboard-message .el-message__content { line-height: 1.6; }
</style>

<style scoped>
.guacamole-client {
  display: flex;
  flex-direction: column;
  height: 100%;
  background: transparent; /* Allows Guacamole's z-index: -1 canvas to display correctly */
}

/* 精簡工具列高度——對齊 SSH 終端的低調 chrome，不壓縮遠端桌面可視區 */
.client-toolbar {
  padding: 3px 8px;
  background: #3d3d3d;
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  border-bottom: 1px solid #4d4d4d;
}
/* 間距一律由 gap 決定：檔案按鈕外面多一層，吃不到按鈕相鄰時的左邊距 */
.client-toolbar .el-button + .el-button { margin-left: 0; }

.info-text {
  color: #999;
  font-size: 12px;
  margin-left: auto;
}

.policy-notice {
  display: flex;
  align-items: flex-start;
  flex-shrink: 0;
  gap: 10px;
  padding: 8px 12px;
  border-bottom: 1px solid var(--ot-border);
  background: var(--ot-bg-elevated);
  color: var(--ot-text-primary);
  font-size: 12px;
  line-height: 1.7;
}

.policy-notice-icon {
  flex-shrink: 0;
  margin-top: 3px;
  color: var(--ot-primary);
}

.policy-notice-content {
  flex: 1;
  min-width: 0;
  overflow-wrap: anywhere;
}

.policy-notice-content strong { color: var(--ot-primary); }
.policy-notice-content p { margin: 0; }
.policy-notice-hint { color: var(--ot-text-secondary); }

.policy-notice-dismiss {
  flex-shrink: 0;
  border: 1px solid var(--ot-border);
  border-radius: 3px;
  padding: 1px 8px;
  background: transparent;
  color: var(--ot-text-secondary);
  font: inherit;
  cursor: pointer;
}

.policy-notice-dismiss:hover { color: var(--ot-text-primary); }
.policy-notice-dismiss:focus-visible { outline: 2px solid var(--ot-primary); outline-offset: 2px; }

.display-area {
  position: relative;
  display: flex;
  flex: 1;
  min-height: 0;
}

.file-notice {
  position: absolute;
  top: 14px;
  right: 16px;
  z-index: 6;
  display: flex;
  gap: 9px;
  max-width: 360px;
  padding: 9px 14px;
  border: 1px solid var(--ot-primary);
  border-radius: 8px;
  background: var(--ot-bg-elevated);
  box-shadow: 0 6px 18px rgba(0, 0, 0, 0.45);
  color: var(--ot-text-primary);
  font-size: 13px;
  line-height: 1.55;
  pointer-events: none;
}
.file-notice svg { flex-shrink: 0; margin-top: 2px; color: var(--ot-warning); }

.download-frame { display: none; }
.download-announcer {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
}

/* overflow: hidden——遠端游標圖像移到邊緣時會溢出畫面元素；若容器可捲動，
   溢出會長出捲軸、縮小可用寬高、觸發 resize 與重新縮放，形成反覆縮放的迴圈。
   縮放已保證畫面不大於容器，這裡不需要捲動 */
.display-container {
  flex: 1;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  background: transparent; /* 修復：讓 Guacamole Canvas 正確顯示 */
  position: relative;
}

.display-container:focus {
  outline: 2px solid var(--ot-primary);
  outline-offset: -2px;
}

/* 不修改 Guacamole 官方設計，保持 z-index: -1 和 position: relative 的原始行為 */

/* 調試信息面板（僅 dev 顯示）：壓到單行高度，不在 dev 也吃掉桌面空間 */
.debug-info {
  padding: 2px 8px;
  background: #3d3d3d;
  border-bottom: 1px solid #4d4d4d;
  font-family: 'Courier New', monospace;
  font-size: 10px;
  display: flex;
  flex-wrap: wrap;
  gap: 0 12px;
}

.debug-line {
  margin: 0;
  color: #888;
}

.debug-line:first-child {
  color: var(--ot-primary);
  font-weight: bold;
}
</style>
