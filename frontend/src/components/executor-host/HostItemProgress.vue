<!--
  HostItemProgress：逐台表的「進度、停在哪一步與原因」一格。
  步驟條只給真的執行過的項目；略過與已取消沒有連線，不畫步驟條。
-->
<template>
  <div class="item-progress">
    <HostStepTrack
      v-if="showTrack"
      :item="item"
      :action="job.action"
      :run-inventory="job.run_inventory !== false"
    />
    <div
      v-if="explain.title"
      class="why-title"
      :class="explain.tone && `is-${explain.tone}`"
      data-test="host-item-title"
    >
      {{ explain.title }}
      <el-tag
        v-if="explain.notAdvised"
        size="small"
        type="warning"
        data-test="host-item-not-advised"
      >
        {{ t('executorHost.job.group.notAdvised') }}
      </el-tag>
    </div>
    <p
      v-for="(line, i) in explain.lines"
      :key="i"
      class="why-line"
      data-test="host-item-line"
    >
      {{ line }}
    </p>
    <HostFlagNotes
      :flags="item.flags"
      :account="item.executor_username"
    />
    <HostDiagnostic
      :text="item.diagnostic"
      :expired="item.diagnostic_expired"
    />
    <HostDebugInfo :item="item" />
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import HostStepTrack from '@/components/executor-host/HostStepTrack.vue'
import HostFlagNotes from '@/components/executor-host/HostFlagNotes.vue'
import HostDebugInfo from '@/components/executor-host/HostDebugInfo.vue'
import HostDiagnostic from '@/components/executor-host/HostDiagnostic.vue'
import { itemExplain } from '@/utils/executorHostItem'

const props = defineProps({
  item: { type: Object, required: true },
  job: { type: Object, required: true },
})

const { t } = useI18n()
const showTrack = computed(() => ['running', 'succeeded', 'failed', 'interrupted'].includes(props.item.status))
const explain = computed(() => itemExplain(props.item, props.job))
</script>

<style scoped>
.item-progress {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 5px;
  min-width: 0;
  line-height: 1.55;
  overflow-wrap: anywhere;
}

.why-title {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-primary);
}

.why-title.is-warning {
  color: var(--ot-warning);
}

.why-title.is-muted {
  color: var(--ot-text-secondary);
}

.why-line {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}
</style>
