<!--
  JobDebugExport：工作頁的匯出入口。不能匯出時按鈕仍在，原因一直寫在旁邊。
  不能按時不用原生 disabled：鍵盤停得到，報讀軟體讀得到旁邊的原因。
-->
<template>
  <div
    class="debug-export"
    data-test="debug-export"
  >
    <span
      v-if="reason"
      :id="reasonId"
      class="reason"
      data-test="debug-export-reason"
    >{{ reason }}</span>
    <el-button
      ref="opener"
      class="open"
      :class="{ 'is-off': !enabled }"
      :aria-disabled="enabled ? null : 'true'"
      :aria-describedby="reason ? reasonId : null"
      data-test="debug-export-open"
      @click="press"
    >
      <Download
        :size="14"
        aria-hidden="true"
        class="open-icon"
      />{{ t('executorHost.debugExport.open') }}
    </el-button>
    <JobDebugExportDialog
      v-model="dialogOpen"
      :job="job"
      @closed="opener?.$el?.focus()"
    />
  </div>
</template>

<script setup>
import { computed, ref, useId } from 'vue'
import { useI18n } from 'vue-i18n'
import { Download } from 'lucide-vue-next'
import JobDebugExportDialog from '@/components/executor-host/JobDebugExportDialog.vue'
import { isExportable, unavailableText } from '@/utils/executorHostDebugExport'

const props = defineProps({
  job: { type: Object, required: true },
})

const { t } = useI18n()
const reasonId = `debug-export-${useId()}`
const opener = ref(null)
const dialogOpen = ref(false)
const enabled = computed(() => isExportable(props.job))
const reason = computed(() => unavailableText(props.job))

function press() {
  if (enabled.value) dialogOpen.value = true
}
</script>

<style scoped>
.debug-export {
  display: inline-flex;
  gap: 10px;
  align-items: center;
  max-width: 100%;
  margin-left: auto;
}

.reason {
  min-width: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.55;
  color: var(--ot-text-secondary);
}

.open {
  flex: none;
}

.open-icon {
  margin-right: 6px;
}

.open.is-off,
.open.is-off:hover,
.open.is-off:focus {
  color: var(--ot-text-disabled);
  cursor: not-allowed;
  background: transparent;
  border-color: var(--ot-border-subtle);
}
</style>
