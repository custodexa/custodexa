<!--
  HostNotice：主機部署畫面的提示框。沿用專用帳號區塊的 ExecutorNoticeBox，
  另外提供一般資訊色（tone=info）：結論、附註與「第一次連線」這類不需要警示的說明。
-->
<template>
  <ExecutorNoticeBox
    :tone="tone"
    :title="title"
    :icon="tone === 'info' ? Info : null"
    :focusable="focusable"
    class="host-notice"
    :class="{ 'is-plain': tone === 'info', 'is-quiet': tone === 'info' && quiet }"
  >
    <slot />
  </ExecutorNoticeBox>
</template>

<script setup>
import { Info } from 'lucide-vue-next'
import ExecutorNoticeBox from '@/components/asset/ExecutorNoticeBox.vue'

defineProps({
  tone: { type: String, default: 'info' },
  title: { type: String, default: '' },
  focusable: { type: Boolean, default: false },
  // 補充說明：不用主色
  quiet: { type: Boolean, default: false },
})
</script>

<style scoped>
.host-notice {
  overflow-wrap: anywhere;
}

.host-notice.is-plain {
  background-color: color-mix(in srgb, var(--ot-primary) 10%, transparent);
  border-color: color-mix(in srgb, var(--ot-primary) 45%, transparent);
}

.host-notice.is-plain :deep(.nb-icon) {
  color: var(--ot-primary);
}

.host-notice.is-quiet {
  background-color: var(--ot-bg-surface);
  border-color: var(--ot-border-subtle);
}

.host-notice.is-quiet :deep(.nb-icon) {
  color: var(--ot-text-secondary);
}

.host-notice :deep(p) {
  margin: 0;
}
</style>
