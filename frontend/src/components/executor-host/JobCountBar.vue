<!-- JobCountBar：一個工作各狀態台數的比例條。文字台數由呼叫端寫在旁邊，這裡只是圖形。 -->
<template>
  <div
    class="count-bar"
    aria-hidden="true"
    data-test="job-count-bar"
  >
    <span
      v-for="part in parts"
      :key="part.key"
      :class="`is-${part.key}`"
      :style="{ width: part.width }"
    />
  </div>
</template>

<script setup>
import { computed } from 'vue'

const ORDER = ['succeeded', 'failed', 'interrupted', 'running', 'skipped', 'cancelled', 'queued']
const props = defineProps({
  counts: { type: Object, default: () => ({}) },
  total: { type: Number, default: 0 },
})

const parts = computed(() => ORDER
  .filter((key) => props.total > 0 && props.counts?.[key] > 0)
  .map((key) => ({ key, width: `${(props.counts[key] * 100) / props.total}%` })))
</script>

<style scoped>
.count-bar {
  display: flex;
  width: 100%;
  height: 6px;
  overflow: hidden;
  background: var(--ot-border);
  border-radius: 3px;
}

.is-succeeded {
  background: var(--ot-success);
}

.is-failed {
  background: var(--ot-danger);
}

.is-interrupted {
  background: var(--ot-warning);
}

.is-running {
  background: var(--ot-primary);
}

.is-skipped,
.is-cancelled {
  background: var(--ot-text-disabled);
}
</style>
