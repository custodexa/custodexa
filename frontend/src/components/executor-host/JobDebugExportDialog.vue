<!--
  JobDebugExportDialog：匯出整個工作的偵錯資訊。先列出台數與內容，確認後才下載。
  匯出中可以取消或關閉，滿時限自動停下；停下之後才到的回應不採用，也不會下載。
-->
<template>
  <HostDialogShell
    :model-value="modelValue"
    :title="t('executorHost.debugExport.title', { n: count }, count)"
    width="600px"
    @update:model-value="(v) => emit('update:modelValue', v)"
    @closing="halt"
    @closed="emit('closed')"
  >
    <template v-if="!final">
      <p>{{ t('executorHost.debugExport.body') }}</p>
      <dl
        class="codes"
        data-test="debug-export-reasons"
      >
        <div
          v-for="row in job.debug_export.by_reason"
          :key="row.reason_code"
        >
          <dt>{{ reasonTitle(row.reason_code) }}</dt>
          <dd>{{ row.count }}</dd>
        </div>
      </dl>
      <p
        v-if="without > 0"
        class="muted"
        data-test="debug-export-without"
      >
        {{ t('executorHost.debugExport.without', { n: without }, without) }}
      </p>
      <p>{{ t('executorHost.debugExport.codes') }}</p>
      <HostNotice
        v-if="excerpts > 0"
        tone="warning"
        data-test="debug-export-reminder"
      >
        <p>{{ t('executorHost.debugExport.reminder', { n: excerpts }, excerpts) }}</p>
      </HostNotice>
      <p class="muted">
        {{ t('executorHost.debugExport.audited') }}
      </p>
    </template>
    <p
      v-if="state === 'done'"
      class="status is-done"
      role="status"
      data-test="debug-export-done"
    >
      <CircleCheck
        :size="15"
        aria-hidden="true"
        class="status-icon"
      />
      <i18n-t
        keypath="executorHost.debugExport.done"
        tag="span"
        scope="global"
        class="done-text"
        :plural="result.count"
      >
        <template #n>
          {{ result.count }}
        </template>
        <template #file>
          <span class="file">{{ result.filename }}</span>
        </template>
      </i18n-t>
    </p>
    <p
      v-else-if="failure"
      class="status is-failed"
      role="alert"
      :data-test="`debug-export-${state}`"
    >
      <CircleX
        :size="15"
        aria-hidden="true"
        class="status-icon"
      />
      {{ t(`executorHost.debugExport.${state}`) }}
    </p>
    <template #actions>
      <el-button
        v-if="state === 'done' || final"
        ref="closeButton"
        type="primary"
        data-test="debug-export-close"
        @click="emit('update:modelValue', false)"
      >
        {{ t('common.close') }}
      </el-button>
      <template v-else>
        <el-button
          data-test="debug-export-cancel"
          @click="emit('update:modelValue', false)"
        >
          {{ t('common.cancel') }}
        </el-button>
        <!-- 匯出中不用原生 disabled，否則焦點會掉出對話框 -->
        <el-button
          type="primary"
          :class="{ 'is-running': running }"
          :aria-disabled="running ? 'true' : null"
          data-test="debug-export-submit"
          @click="submit"
        >
          <RefreshCw
            v-if="running"
            :size="14"
            aria-hidden="true"
            class="spin"
          />{{ running ? t('executorHost.debugExport.running') : t('executorHost.debugExport.submit', { n: count }, count) }}
        </el-button>
      </template>
    </template>
  </HostDialogShell>
</template>

<script setup>
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { CircleCheck, CircleX, RefreshCw } from 'lucide-vue-next'
import HostDialogShell from '@/components/executor-host/HostDialogShell.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import { DEBUG_EXPORT_TIMEOUT, exportHostJobDebug } from '@/api/executorHostJobs'
import { downloadBlob } from '@/utils/download'
import { exportFailure } from '@/utils/executorHostDebugExport'
import { reasonTitle } from '@/utils/executorHostJobView'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  job: { type: Object, required: true },
})
const emit = defineEmits(['update:modelValue', 'closed'])

const { t } = useI18n()
// ''｜running｜done｜failed｜error｜forbidden｜gone
const state = ref('')
const result = ref(null)
const closeButton = ref(null)
let controller = null
let timer = null

const count = computed(() => props.job.debug_export.exportable_count)
const without = computed(() => props.job.debug_export.without_count)
const excerpts = computed(() => props.job.debug_export.excerpt_count)
const running = computed(() => state.value === 'running')
// 再按也不會成功：收起台數，只留原因與關閉
const final = computed(() => ['forbidden', 'gone'].includes(state.value))
const failure = computed(() => final.value || ['failed', 'error'].includes(state.value))

/** 停止等待：之後才到的回應不採用 */
function halt() {
  clearTimeout(timer)
  controller?.abort()
  controller = null
}

async function submit() {
  if (running.value) return
  const mine = new AbortController()
  controller = mine
  state.value = 'running'
  // 自己計時：換發登入後會重送一次，請求本身的時限會重新起算
  timer = setTimeout(() => finish('failed'), DEBUG_EXPORT_TIMEOUT)
  let next
  try {
    const { blob, filename, content } = await exportHostJobDebug(props.job.id, { signal: mine.signal })
    if (controller !== mine) return
    const exported = Number.isInteger(content?.exported_count)
    if (exported) {
      downloadBlob(blob, filename)
      result.value = { filename, count: content.exported_count }
    }
    // 回應成功但不是匯出檔（例如代理換掉的頁面）：不存檔，也不說已匯出
    next = exported ? 'done' : 'error'
  } catch (err) {
    if (controller !== mine) return
    next = exportFailure(err)
  }
  finish(next)
}

function finish(next) {
  halt()
  state.value = next
  // 「匯出」換成「關閉」時，焦點跟著移過去
  void nextTick(() => closeButton.value?.$el?.focus())
}

watch(() => props.modelValue, (visible) => {
  if (visible) state.value = ''
  else halt()
})
onBeforeUnmount(halt)
</script>

<style scoped>
p {
  margin: 0;
}

.muted {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.codes {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
}

.codes > div {
  display: flex;
  gap: var(--ot-space-md);
  justify-content: space-between;
  padding: 7px 12px;
}

.codes > div + div {
  border-top: 1px solid var(--ot-border-subtle);
}

.codes dd {
  margin: 0;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.status {
  display: flex;
  gap: 6px;
  align-items: flex-start;
  font-size: var(--ot-font-size-sm);
  line-height: 1.55;
  overflow-wrap: anywhere;
}

.status-icon {
  flex: none;
  margin-top: 3px;
}

.status.is-done {
  color: var(--ot-success);
}

.status.is-failed {
  color: var(--ot-danger);
}

/* 檔名放不下時整段換到下一行，不留縮排 */
.done-text {
  display: flex;
  flex-wrap: wrap;
  gap: 0 6px;
  min-width: 0;
}

.file {
  min-width: 0;
  font-family: var(--ot-font-mono);
  color: var(--ot-text-primary);
}

.is-running,
.is-running:hover,
.is-running:focus {
  cursor: progress;
  opacity: 0.6;
}

.spin {
  margin-right: 6px;
  animation: spin 1.2s linear infinite;
}

@keyframes spin {
  to { transform: rotate(360deg); }
}

@media (prefers-reduced-motion: reduce) {
  .spin { animation: none; }
}
</style>
