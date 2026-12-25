<!--
  HostDiagnostic：主機回報的訊息。內容來自主機，一律以純文字顯示。
  收在展開裡（inline 時直接顯示）；滿 30 天清除的寫「已清除」，當時就沒有訊息的什麼都不顯示。
-->
<template>
  <p
    v-if="expired"
    class="muted"
    data-test="host-diag-expired"
  >
    {{ t('executorHost.single.diagExpired') }}
  </p>
  <p
    v-else-if="text && inline"
    class="diag-inline"
    data-test="host-diag-text"
  >
    {{ t('executorHost.single.hostReported', { text }) }}
  </p>
  <div
    v-else-if="text"
    class="host-diag"
  >
    <el-button
      link
      type="primary"
      size="small"
      :aria-expanded="open ? 'true' : 'false'"
      data-test="host-diag-toggle"
      @click="open = !open"
    >
      {{ open ? t('executorHost.single.diagHide') : t('executorHost.single.diagShow') }}
      <component
        :is="open ? ChevronUp : ChevronDown"
        :size="12"
        aria-hidden="true"
      />
    </el-button>
    <template v-if="open">
      <p class="muted">
        {{ t('executorHost.single.diagNote') }}
      </p>
      <pre
        class="diag-text"
        data-test="host-diag-text"
      >{{ text }}</pre>
    </template>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ChevronDown, ChevronUp } from 'lucide-vue-next'

defineProps({
  text: { type: String, default: '' },
  expired: { type: Boolean, default: false },
  inline: { type: Boolean, default: false },
})

const { t } = useI18n()
const open = ref(false)
</script>

<style scoped>
.host-diag {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: var(--ot-space-xs);
  width: 100%;
}

.muted {
  margin: 0;
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.diag-inline,
.diag-text {
  box-sizing: border-box;
  width: 100%;
  margin: 0;
  padding: 6px 10px;
  overflow-wrap: anywhere;
  font-family: var(--ot-font-mono);
  font-size: var(--ot-font-size-xs);
  line-height: 1.6;
  white-space: pre-wrap;
  background: var(--ot-bg-page);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
}
</style>
