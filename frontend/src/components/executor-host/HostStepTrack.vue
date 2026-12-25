<!--
  HostStepTrack：一台主機的步驟條。單台區塊與工作頁逐台列共用。
  狀態除了顏色與圖形，另有給報讀器的文字；主機上的結果不確定時，步驟名稱後面直接寫「不確定」。
-->
<template>
  <ol
    class="step-track"
    :aria-label="t('executorHost.step.listLabel')"
    data-test="host-step-track"
  >
    <li
      v-for="step in track"
      :key="step.key"
      class="step"
      :class="`is-${step.state}`"
      :aria-current="step.state === 'active' ? 'step' : undefined"
      :data-test="`host-step-${step.key}`"
      :data-state="step.state"
    >
      <span
        class="dot"
        aria-hidden="true"
      />
      <span>{{ step.label }}</span>
      <span class="sr-only">{{ t(`executorHost.step.state.${step.state}`) }}</span>
    </li>
  </ol>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { stepTrack } from '@/utils/executorHostText'

const props = defineProps({
  item: { type: Object, required: true },
  action: { type: String, required: true },
  runInventory: { type: Boolean, default: true },
})

const { t } = useI18n()
const track = computed(() => stepTrack(props.item, props.action, props.runInventory))
</script>

<style scoped>
.step-track {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ot-space-xs) 0;
  margin: 0;
  padding: 0;
  font-size: var(--ot-font-size-xs);
  line-height: 1.5;
  list-style: none;
}

.step {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  color: var(--ot-text-secondary);
}

.step + .step::before {
  width: 14px;
  height: 1px;
  margin: 0 3px;
  background: var(--ot-border);
  content: '';
}

.dot {
  flex: none;
  width: 8px;
  height: 8px;
  border: 1px solid var(--ot-text-disabled);
  border-radius: 50%;
}

.is-done {
  color: var(--ot-success);
}

.is-done .dot {
  background: var(--ot-success);
  border-color: var(--ot-success);
}

.is-active {
  font-weight: 600;
  color: var(--ot-primary);
}

.is-active .dot {
  background: var(--ot-primary);
  border-color: var(--ot-primary);
}

.is-failed {
  font-weight: 600;
  color: var(--ot-danger);
}

.is-failed .dot {
  background: var(--ot-danger);
  border-color: var(--ot-danger);
}

.is-unknown,
.is-interrupted {
  color: var(--ot-warning);
}

.is-unknown .dot,
.is-interrupted .dot {
  background: var(--ot-warning);
  border-color: var(--ot-warning);
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
</style>
