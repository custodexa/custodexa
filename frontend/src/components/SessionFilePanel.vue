<template>
  <aside
    ref="panelRef"
    class="file-panel"
    role="region"
    :aria-label="$t('graphicsFiles.title')"
    tabindex="-1"
    data-local-keys
    @mouseover="showTip"
    @mouseout="hideTip"
    @focus.capture="showTip"
    @blur.capture="hideTip"
    @keydown.esc="closeByKey"
  >
    <header class="fp-head">
      <h2>{{ $t('graphicsFiles.title') }}</h2>
      <button
        type="button"
        class="fp-close"
        :aria-label="$t('common.close')"
        @click="$emit('close')"
      >
        <X
          :size="16"
          aria-hidden="true"
        />
      </button>
    </header>

    <div class="fp-body">
      <p
        v-if="capabilitiesStale"
        class="fp-stale"
        data-test="capabilities-stale"
      >
        {{ $t('graphicsFiles.capabilitiesStale') }}
      </p>

      <div
        v-if="!canDownload"
        class="fp-policy"
        role="alert"
        data-test="policy-closed"
      >
        <TriangleAlert
          class="fp-policy-icon"
          :size="16"
          aria-hidden="true"
        />
        <div>
          <strong>{{ $t('graphicsFiles.policyClosedTitle') }}</strong>
          <p>{{ $t('graphicsFiles.policyClosedBody') }}</p>
        </div>
      </div>

      <template v-else>
        <div
          v-if="status === 'ready'"
          class="fp-guide"
          data-test="guide"
        >
          <template v-if="isVnc">
            {{ $t('graphicsFiles.guideVnc', { username: fileAccount }) }}
          </template>
          <template v-else>
            {{ $t('graphicsFiles.guideRdp') }}
            <button
              type="button"
              class="fp-link fp-expand"
              :aria-expanded="spaceHelpOpen"
              :aria-controls="`${uid}-space`"
              @click="spaceHelpOpen = !spaceHelpOpen"
            >
              <component
                :is="spaceHelpOpen ? ChevronDown : ChevronRight"
                :size="12"
                aria-hidden="true"
              />
              {{ $t('graphicsFiles.spaceTitle') }}
            </button>
            <div
              v-show="spaceHelpOpen"
              :id="`${uid}-space`"
            >
              {{ $t('graphicsFiles.spaceBody') }}
            </div>
          </template>
        </div>

        <div class="fp-nav">
          <nav class="fp-crumbs">
            <template
              v-for="(crumb, i) in crumbs"
              :key="crumb.path"
            >
              <span
                v-if="i"
                class="fp-slash"
                aria-hidden="true"
              > / </span>
              <b
                v-if="i === crumbs.length - 1"
                ref="currentCrumb"
                tabindex="-1"
                aria-current="location"
              >{{ crumb.name }}</b>
              <button
                v-else
                type="button"
                class="fp-link"
                @click="navigate(crumb.path)"
              >
                {{ crumb.name }}
              </button>
            </template>
          </nav>
          <el-button
            size="small"
            data-test="refresh"
            @click="refresh"
          >
            {{ $t('common.refresh') }}
          </el-button>
        </div>

        <div
          v-if="blank"
          class="fp-list fp-blank"
          data-test="list-blank"
          role="status"
        >
          <b v-if="blank.title">{{ blank.title }}</b>
          {{ blank.body }}
        </div>
        <ul
          v-else
          ref="listRef"
          class="fp-list"
          data-test="file-list"
        >
          <li
            v-for="item in items"
            :key="item.key"
            class="fp-item"
            :class="{ 'is-dir': item.isDir }"
          >
            <component
              :is="item.isDir ? Folder : File"
              class="fp-icon"
              :size="15"
              aria-hidden="true"
            />
            <div class="fp-info">
              <button
                v-if="item.isDir && !item.invalid"
                type="button"
                class="fp-link fp-name"
                :aria-label="item.name"
                :data-tip="item.short === item.name ? null : item.name"
                @click="navigate(item.path)"
              >
                {{ item.short }}
              </button>
              <span
                v-else
                class="fp-name"
                :tabindex="tipFor(item) ? 0 : null"
                :data-tip="tipFor(item)"
              ><span aria-hidden="true">{{ item.short }}</span><span class="fp-sr">{{ item.name }}</span></span>
              <div class="fp-meta">
                <span v-if="!item.isDir">{{ item.size }}</span>
                <span>{{ item.time }}</span>
              </div>
            </div>
            <button
              v-if="!item.isDir"
              type="button"
              class="fp-link fp-action"
              :aria-label="downloadLabel(item)"
              :aria-disabled="item.invalid ? 'true' : null"
              :data-tip="item.invalid ? $t('graphicsFiles.badName') : null"
              @click="download(item)"
            >
              {{ $t('workspace.downloadConfirm') }}
            </button>
          </li>
        </ul>
        <div
          v-if="listNotes.length"
          class="fp-guide"
          data-test="list-notes"
        >
          <div
            v-for="line in listNotes"
            :key="line"
          >
            {{ line }}
          </div>
        </div>
      </template>
    </div>

    <section
      v-if="rows.length"
      class="fp-transfers"
      :aria-label="$t('graphicsFiles.transfers')"
      data-test="transfers"
    >
      <div class="fp-transfers-head">
        <span>{{ $t('graphicsFiles.transfers') }}</span>
        <button
          v-if="hasFinished"
          type="button"
          class="fp-link"
          data-test="clear-finished"
          @click="$emit('clear')"
        >
          {{ $t('graphicsFiles.clearFinished') }}
        </button>
      </div>
      <p
        v-if="stale"
        class="fp-stale"
        data-test="progress-stale"
      >
        {{ $t('graphicsFiles.stale', { time: updatedTime }) }}
      </p>
      <ul ref="transferListRef">
        <li
          v-for="row in transferItems"
          :key="row.id"
          class="fp-transfer"
          data-test="transfer-row"
        >
          <span
            class="fp-name"
            tabindex="0"
            :data-tip="row.fullPath"
          ><span aria-hidden="true">{{ row.short }}</span><span class="fp-sr">{{ row.fullPath }}</span></span>
          <button
            v-if="row.action"
            type="button"
            class="fp-link fp-action"
            :aria-label="actionLabel(row.actionText, row.name, row.folder)"
            @click="act(row)"
          >
            {{ row.actionText }}
          </button>
          <div
            class="fp-status"
            :class="{ 'is-error': row.failed }"
          >
            {{ row.text }}
          </div>
          <div
            v-if="row.percent !== null"
            class="fp-bar"
            role="progressbar"
            aria-valuemin="0"
            aria-valuemax="100"
            :aria-valuenow="row.percent"
            :aria-valuetext="row.text"
            :aria-label="row.fullPath"
          >
            <i :style="{ width: `${row.percent}%` }" />
          </div>
        </li>
      </ul>
      <p
        v-if="hasSent"
        class="fp-saved"
        data-test="saved-hint"
      >
        {{ $t('graphicsFiles.savedHint') }}
      </p>
    </section>

    <!-- 整個面板共用一個提示：清單可達數千列，不逐列建立 -->
    <el-tooltip
      :visible="tip.el !== null"
      :virtual-ref="tip.el || undefined"
      virtual-triggering
      :content="tip.text"
      placement="bottom-start"
      popper-class="file-panel-tip"
    />
  </aside>
</template>

<script setup>
// 圖形連線的檔案面板：瀏覽遠端的檔案、要求下載、看每一個下載的結果。
// 下載的佇列與進度不在這裡，面板關閉後仍要繼續；這裡只有清單是自己的狀態。
import { computed, nextTick, onBeforeUnmount, onBeforeUpdate, onMounted, onUpdated, ref, shallowRef, watch, useId } from 'vue'
import { ChevronDown, ChevronRight, File, Folder, TriangleAlert, X } from 'lucide-vue-next'
import { listSessionFiles } from '@/api/sessionDownloads'
import { t } from '@/i18n'
import { displayFileName, fitMiddle } from '@/utils/displayFileName'
import { ROW, errorCode, isUnfinished, percentOf, rowAction } from '@/utils/downloadStates'
import { downloadText } from '@/utils/downloadText'
import { formatBytes } from '@/utils/format'

const props = defineProps({
  sessionId: { type: String, default: '' },
  protocol: { type: String, required: true },
  // 檔案傳輸狀態與傳輸列表，見 useSessionDownloads
  status: { type: String, required: true },
  fileAccount: { type: String, default: '' },
  rows: { type: Array, required: true },
  stale: { type: Boolean, default: false },
  updatedAt: { type: Number, default: null },
  canDownload: { type: Boolean, default: true },
  capabilitiesStale: { type: Boolean, default: false },
})

const emit = defineEmits([
  'close', 'download', 'cancel', 'retry', 'clear', 'reload-status', 'policy-denied',
])

const uid = useId()
const panelRef = ref(null)
const currentCrumb = ref(null)
const listRef = ref(null)
const transferListRef = ref(null)
const spaceHelpOpen = ref(false)
const isVnc = computed(() => props.protocol === 'vnc')
const rootName = computed(() => t(isVnc.value ? 'graphicsFiles.rootVnc' : 'graphicsFiles.rootRdp'))

// ---- 清單 ----

const path = ref('')
const listState = ref('loading') // loading、ready、error
const listErrorCode = ref('')
const listing = shallowRef({ entries: [], truncated: false, skipped: 0 })
let listSeq = 0

const join = (folder, name) => (folder ? `${folder}/${name}` : name)
const folderOf = (full) => full.slice(0, Math.max(0, full.lastIndexOf('/')))

async function load(target) {
  path.value = target
  if (props.status !== 'ready' || !props.canDownload) return
  const seq = ++listSeq
  listState.value = 'loading'
  try {
    const res = await listSessionFiles(props.sessionId, target)
    // 較晚的要求才算數：舊回應屬於別的資料夾
    if (seq !== listSeq) return
    if (!Array.isArray(res?.entries)) throw new Error('unexpected listing response')
    listing.value = { entries: res.entries, truncated: res.truncated === true, skipped: res.skipped || 0 }
    listState.value = 'ready'
  } catch (err) {
    if (seq !== listSeq) return
    listErrorCode.value = errorCode(err)
    listState.value = 'error'
    if (listErrorCode.value === 'RULE_TRANSFER_DENIED') emit('policy-denied')
    if (listErrorCode.value === 'RULE_SESSION_FILE_UNAVAILABLE') emit('reload-status')
  }
}

function navigate(target) {
  void load(target)
  // 被按的那一項會消失，焦點移到目前的資料夾名稱
  void nextTick(() => (currentCrumb.value?.[0] || panelRef.value)?.focus())
}

function refresh() {
  if (props.status === 'ready') void load(path.value)
  else emit('reload-status')
}

// 取得狀態之後、或政策重新開放時才讀清單
watch(() => props.status === 'ready' && props.canDownload, (ready) => {
  if (ready) void load(path.value)
  else listSeq += 1
}, { immediate: true })

const crumbs = computed(() => {
  const parts = path.value ? path.value.split('/') : []
  return [
    { name: rootName.value, path: '' },
    ...parts.map((name, i) => ({ name: displayFileName(name), path: parts.slice(0, i + 1).join('/') })),
  ]
})

const VNC_ERRORS = {
  RULE_SESSION_FILE_TARGET_UNREACHABLE: 'graphicsFiles.targetUnreachable',
  RULE_SSH_HOST_KEY_MISMATCH_REFUSED: 'graphicsFiles.hostKeyMismatch',
  RULE_SESSION_FILE_ASSET_CHANGED: 'graphicsFiles.assetChanged',
}
const ACCOUNT_ERRORS = {
  AUTH_USER_INACTIVE: 'graphicsFiles.userInactive',
  AUTH_ACCOUNT_LOCKED: 'apiError.AUTH_ACCOUNT_LOCKED',
  AUTH_SOURCE_NOT_ALLOWED: 'fileManager.sourceDeniedDesc',
}

function listError(code) {
  if (Object.hasOwn(VNC_ERRORS, code)) return { title: t('graphicsFiles.vncErrorTitle'), body: t(VNC_ERRORS[code]) }
  return { title: t('graphicsFiles.listErrorTitle'), body: t(ACCOUNT_ERRORS[code] || 'graphicsFiles.listErrorBody') }
}

const skippedLine = computed(() => t('graphicsFiles.skipped', { n: listing.value.skipped }))

// 沒有項目可列時，清單的位置改放說明；有項目時為 null
const blank = computed(() => {
  if (props.status === 'error') return { title: t('graphicsFiles.statusErrorTitle'), body: t('graphicsFiles.statusErrorBody') }
  if (props.status !== 'ready' || listState.value === 'loading') return { title: '', body: t('graphicsFiles.loading') }
  if (listState.value === 'error') return listError(listErrorCode.value)
  if (listing.value.entries.length) return null
  if (listing.value.skipped > 0) return { title: t('graphicsFiles.allSkipped'), body: skippedLine.value }
  return path.value || isVnc.value
    ? { title: '', body: t('graphicsFiles.emptyFolder') }
    : { title: t('graphicsFiles.emptyRootTitle'), body: t('graphicsFiles.emptyRootBody') }
})

const listNotes = computed(() => {
  if (blank.value) return []
  return [
    ...(listing.value.truncated ? [t('graphicsFiles.capped')] : []),
    ...(listing.value.skipped > 0 ? [skippedLine.value] : []),
  ]
})

const pad = (n) => String(n).padStart(2, '0')
function shortTime(unixSeconds) {
  const d = new Date(unixSeconds * 1000)
  if (!(unixSeconds > 0) || Number.isNaN(d.getTime())) return ''
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}
const updatedTime = computed(() => {
  if (!props.updatedAt) return ''
  const d = new Date(props.updatedAt)
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
})

// ---- 檔名依實際寬度省略中間 ----

const widths = ref({ file: 0, folder: 0, transfer: 0, transferPlain: 0 })
const canvas = document.createElement('canvas')
let font = ''

function measureText(text) {
  const context = canvas.getContext('2d')
  if (!context) return 0
  if (context.font !== font && font) context.font = font
  return context.measureText(text).width
}

const innerWidth = (el, selector) => el?.querySelector(selector)?.clientWidth || 0

function measureWidths() {
  const list = listRef.value
  const transfers = transferListRef.value
  const sample = list?.querySelector('.fp-name') || transfers?.querySelector('.fp-name')
  if (!sample) return
  font = getComputedStyle(sample).font
  // 動作文字在各語言寬度不同：有動作與沒有動作的列分開量
  const next = {
    file: innerWidth(list, '.fp-item:not(.is-dir) .fp-info') || widths.value.file,
    folder: innerWidth(list, '.fp-item.is-dir .fp-info') || widths.value.folder,
    transfer: Math.max(0, (transfers?.clientWidth || 0) - actionSpace(transfers)),
    transferPlain: transfers?.clientWidth || 0,
  }
  if (Object.keys(next).some((k) => next[k] !== widths.value[k])) widths.value = next
}

const COLUMN_GAP = 12
function actionSpace(transfers) {
  const actions = [...(transfers?.querySelectorAll('.fp-action') || [])]
  return actions.length ? Math.max(...actions.map((el) => el.offsetWidth)) + COLUMN_GAP : 0
}

const items = computed(() => listing.value.entries.map((entry, i) => {
  const name = displayFileName(entry.name)
  const isDir = entry.is_dir === true
  return {
    key: `${i}:${entry.name}`,
    raw: entry,
    path: join(path.value, entry.name),
    name,
    short: fitMiddle(name, isDir ? widths.value.folder : widths.value.file, measureText),
    isDir,
    invalid: entry.invalid_name === true,
    size: formatBytes(entry.size),
    time: shortTime(entry.mod_time),
  }
}))

// 名稱的提示：無法辨識的資料夾說明原因，其餘在省略時給全名
function tipFor(item) {
  if (item.isDir && item.invalid) return t('graphicsFiles.badName')
  return item.short === item.name ? null : item.name
}

// 停用的原因放進名稱：提示元件會接管 aria-describedby
const downloadLabel = (item) => actionLabel(t('workspace.downloadConfirm'), item.name, path.value) +
  (item.invalid ? ` ${t('graphicsFiles.badName')}` : '')

function download(item) {
  if (item.invalid) return
  emit('download', { path: item.path, name: item.raw.name, folder: path.value, size: item.raw.size })
}

// ---- 傳輸列表 ----

const ACTION_TEXT = { cancel: 'common.cancel', retry: 'graphicsFiles.retry', refresh: 'common.refresh' }
const FAILED = new Set([ROW.NOT_STARTED, ROW.NOT_COMPLETED])

const folderText = (folder) => [rootName.value, ...(folder ? folder.split('/').map(displayFileName) : [])].join(' / ')
// 動作名稱帶檔名與所在資料夾：同名檔可能在不同資料夾
const actionLabel = (action, name, folder) => `${action} ${name} (${folderText(folder)})`

const transferItems = computed(() => {
  const unfinished = props.rows.filter(isUnfinished)
  const finished = props.rows.filter((r) => !isUnfinished(r))
  // 進行中的在最上面，接著是排隊的次序；已結束的由新到舊
  const waiting = (r) => (r.status === ROW.QUEUED ? 1 : 0)
  return [
    ...unfinished.sort((a, b) => waiting(a) - waiting(b) || a.order - b.order),
    ...finished.sort((a, b) => b.order - a.order),
  ].map((row) => {
    const action = rowAction(row)
    const name = displayFileName(row.name)
    return {
      id: row.id,
      path: row.path,
      folder: row.folder,
      name,
      short: fitMiddle(name, action ? widths.value.transfer : widths.value.transferPlain, measureText),
      fullPath: `${folderText(row.folder)} / ${name}`,
      action,
      actionText: action ? t(ACTION_TEXT[action]) : '',
      text: downloadText(row),
      failed: FAILED.has(row.status),
      percent: row.status === ROW.SENDING && row.size > 0 ? percentOf(row) : null,
    }
  })
})
const hasFinished = computed(() => props.rows.some((r) => !isUnfinished(r)))
const hasSent = computed(() => props.rows.some((r) => r.status === ROW.SENT))

function act(row) {
  // 檔案已變更或移走：回到它原本的資料夾重新整理
  if (row.action === 'refresh') navigate(folderOf(row.path))
  else emit(row.action, row.id)
}

// ---- 提示與焦點 ----
// focus 與 blur 不冒泡，面板用 capture 接收裡面各元素的焦點變化。

const tip = shallowRef({ el: null, text: '' })

function showTip(event) {
  const el = event.target.closest?.('[data-tip]')
  if (el && el !== tip.value.el) tip.value = { el, text: el.dataset.tip }
}

function hideTip(event) {
  if (!tip.value.el || tip.value.el.contains(event.relatedTarget)) return
  tip.value = { el: null, text: '' }
}

function closeByKey(event) {
  event.stopPropagation()
  emit('close')
}

let resizeObserver = null

onMounted(() => {
  resizeObserver = new ResizeObserver(measureWidths)
  resizeObserver.observe(panelRef.value)
  measureWidths()
  panelRef.value.focus({ preventScroll: true })
})

// 更新前焦點在面板內、更新後落到 body，才是這次更新弄丟的。按 Tab 時提示消失引發的更新
// 會插在 blur 與 focus 之間，那時焦點本來就暫時在 body，不能拉回。
let focusedBefore = null
onBeforeUpdate(() => {
  // 元素被移除時瀏覽器會送出 blur，提示跟著收起，同一輪會再更新一次；已記下的不能被蓋掉
  if (panelRef.value?.contains(document.activeElement)) focusedBefore = document.activeElement
})

onUpdated(() => {
  measureWidths()
  if (tip.value.el && !tip.value.el.isConnected) tip.value = { el: null, text: '' }
  if (focusedBefore && document.activeElement === document.body) {
    // 只是跟著列重新排序的還給它；已移除的（例如取消後按鈕消失）留在面板
    const target = focusedBefore.isConnected ? focusedBefore : panelRef.value
    target?.focus({ preventScroll: true })
  }
  focusedBefore = null
})

onBeforeUnmount(() => {
  resizeObserver?.disconnect()
})
</script>

<style scoped>
.file-panel {
  position: absolute;
  top: 0;
  right: 0;
  bottom: 0;
  z-index: 5;
  display: flex;
  flex-direction: column;
  box-sizing: border-box;
  width: 420px;
  max-width: 100%;
  border-left: 1px solid var(--ot-border);
  background: var(--ot-bg-surface);
  box-shadow: -6px 0 18px rgba(0, 0, 0, 0.45);
  color: var(--ot-text-primary);
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
}

.file-panel:focus { outline: none; }
.file-panel :focus-visible { outline: 2px solid var(--ot-primary); outline-offset: 2px; }
.file-panel ul { margin: 0; padding: 0; list-style: none; }
.file-panel p { margin: 0; }

.fp-head {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  justify-content: space-between;
  padding: 12px 16px;
  border-bottom: 1px solid var(--ot-border-subtle);
}
.fp-head h2 { margin: 0; font-size: 15px; font-weight: 500; }

.fp-close {
  display: flex;
  padding: 2px;
  border: none;
  background: none;
  color: var(--ot-text-secondary);
  cursor: pointer;
}
.fp-close:hover { color: var(--ot-text-primary); }

.fp-body {
  display: flex;
  flex: 1 1 auto;
  flex-direction: column;
  gap: 12px;
  min-height: 0;
  padding: 12px 16px;
  overflow-y: auto;
}
.fp-body > * { flex-shrink: 0; }

.fp-policy {
  display: flex;
  gap: 10px;
  padding: 10px 14px;
  border: 1px solid var(--el-color-warning-light-5);
  border-radius: 6px;
  background: var(--el-color-warning-light-9);
  line-height: 1.7;
}
.fp-policy-icon { flex-shrink: 0; margin-top: 3px; color: #e3b341; }

.fp-guide { color: var(--ot-text-secondary); font-size: 12.5px; line-height: 1.65; }
.fp-stale { color: #e3b341; font-size: 12.5px; line-height: 1.55; }

.fp-link {
  padding: 0;
  border: none;
  background: none;
  color: var(--ot-primary);
  font: inherit;
  text-align: left;
  cursor: pointer;
}
.fp-link:hover { color: var(--ot-primary-hover); }
.fp-link[aria-disabled='true'] { color: var(--ot-text-disabled); cursor: not-allowed; }
.fp-expand { display: flex; align-items: center; gap: 4px; margin-top: 4px; }

.fp-nav { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.fp-crumbs { min-width: 0; overflow-wrap: anywhere; }
.fp-crumbs b { font-weight: 500; }
.fp-crumbs b:focus { outline: none; }
.fp-slash { color: var(--ot-text-secondary); }

/* 空間不夠時先縮清單，縮到放得下兩三項後改由整個面板捲動 */
.fp-body > .fp-list {
  flex: 0 1 auto;
  min-height: 56px;
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
  overflow-y: auto;
}
.fp-body > ul.fp-list:has(> :nth-child(3)) { min-height: 160px; }

.fp-item {
  display: grid;
  grid-template-columns: 20px minmax(0, 1fr) auto;
  align-items: center;
  gap: 8px;
  min-height: 38px;
  padding: 7px 12px;
  border-bottom: 1px solid var(--ot-border-subtle);
  /* 清單可達數千列：畫面外的列不參與版面計算 */
  content-visibility: auto;
  contain-intrinsic-height: auto 53px;
}
.fp-item:last-child { border-bottom: none; }
.fp-icon { color: var(--ot-text-secondary); }
.is-dir .fp-icon { color: var(--ot-primary); }
.fp-info { min-width: 0; }

.fp-name {
  display: block;
  width: fit-content;
  max-width: 100%;
  overflow: hidden;
  white-space: nowrap;
}
.fp-name:focus-visible { outline: 1px solid var(--ot-primary); outline-offset: 0; }
.fp-meta { display: flex; gap: 14px; color: var(--ot-text-secondary); font-size: 12px; line-height: 1.4; }

.fp-blank { padding: 22px 16px; color: var(--ot-text-secondary); line-height: 1.7; text-align: center; }
.fp-blank b { display: block; margin-bottom: 2px; color: var(--ot-text-primary); font-size: 14px; font-weight: 500; }

.fp-transfers {
  display: flex;
  flex: 0 1 auto;
  flex-direction: column;
  gap: 10px;
  max-height: 50%;
  padding: 12px 16px;
  border-top: 1px solid var(--ot-border-subtle);
  background: #0f2133;
  overflow-y: auto;
}
.fp-transfers > * { flex-shrink: 0; }
.fp-transfers ul { display: flex; flex-direction: column; gap: 10px; }
.fp-transfers-head { display: flex; justify-content: space-between; color: var(--ot-text-secondary); }

.fp-transfer {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: start;
  gap: 2px 12px;
  line-height: 1.55;
}
.fp-status { grid-column: 1 / -1; color: var(--ot-text-secondary); font-size: 12.5px; }
.fp-status.is-error { color: #ef8a7c; }
.fp-bar {
  grid-column: 1 / -1;
  height: 3px;
  margin-top: 3px;
  border-radius: 2px;
  background: var(--ot-border-subtle);
  overflow: hidden;
}
.fp-bar i { display: block; height: 100%; background: var(--ot-primary); }
.fp-saved {
  padding-top: 8px;
  border-top: 1px solid var(--ot-border-subtle);
  color: var(--ot-text-secondary);
  font-size: 12.5px;
  line-height: 1.55;
}

.fp-sr {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
</style>

<style>
.file-panel-tip { max-width: 420px; overflow-wrap: anywhere; }
</style>
