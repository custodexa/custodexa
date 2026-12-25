<!-- HostStatePanel：讀取中、讀取失敗、確認沒有資料三種狀態各自的面板，取代整張表。 -->
<template>
  <div
    class="state-panel"
    :class="`is-${kind}`"
    :role="kind === 'failed' ? 'alert' : 'status'"
    :data-test="`state-${kind}`"
  >
    <EmptyState
      :icon="ICONS[kind]"
      :icon-size="26"
      :title="title"
      :hint="hint"
    >
      <template
        v-if="$slots.default"
        #action
      >
        <slot />
      </template>
    </EmptyState>
  </div>
</template>

<script setup>
import { CircleX, List, RefreshCw } from 'lucide-vue-next'
import EmptyState from '@/components/EmptyState.vue'

const ICONS = { loading: RefreshCw, failed: CircleX, empty: List }
defineProps({
  // loading｜failed｜empty
  kind: { type: String, required: true },
  title: { type: String, required: true },
  hint: { type: String, default: '' },
})
</script>

<style scoped>
.state-panel {
  background: var(--ot-bg-surface);
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-lg);
}

.state-panel.is-failed :deep(.empty-icon) {
  color: var(--ot-danger);
}
</style>
