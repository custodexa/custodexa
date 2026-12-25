<!-- JobStatusTiles：各狀態台數，按一下就是依狀態篩選。結束後不再列排隊中與執行中。 -->
<template>
  <div
    class="tiles"
    role="group"
    :aria-label="t('executorHost.job.col.status')"
  >
    <button
      v-for="tile in tiles"
      :key="tile.key || 'all'"
      type="button"
      class="tile"
      :class="[{ 'is-on': modelValue === tile.key }, tile.n > 0 && `is-${tile.key}`]"
      :aria-pressed="modelValue === tile.key"
      :data-test="`tile-${tile.key || 'all'}`"
      @click="emit('update:modelValue', tile.key)"
    >
      <span class="num">{{ tile.n }}</span>
      <span class="label">{{ tile.label }}</span>
    </button>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { isHostJobActive } from '@/constants/executorHostJobs'

const props = defineProps({
  // 選中的狀態；空字串＝全部
  modelValue: { type: String, default: '' },
  job: { type: Object, required: true },
})
const emit = defineEmits(['update:modelValue'])
const { t } = useI18n()

const ENDED = ['succeeded', 'failed', 'interrupted', 'skipped', 'cancelled']
const tiles = computed(() => [
  { key: '', n: props.job.item_count, label: t('executorHost.job.filterAll') },
  ...(isHostJobActive(props.job) ? ['queued', 'running', ...ENDED] : ENDED)
    .map((key) => ({ key, n: props.job.counts?.[key] || 0, label: t(`executorHost.itemStatus.${key}`) })),
])
</script>

<style scoped>
.tiles {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.tile {
  display: flex;
  flex-direction: column;
  gap: 2px;
  align-items: flex-start;
  min-width: 112px;
  padding: 8px 14px;
  color: var(--ot-text-primary);
  text-align: left;
  cursor: pointer;
  background: var(--ot-bg-surface);
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-md);
}

.tile:hover {
  background: var(--ot-bg-hover);
}

.tile:focus-visible {
  outline: 2px solid var(--ot-primary);
  outline-offset: 1px;
}

.tile.is-on {
  background: var(--ot-bg-elevated);
  border-color: var(--ot-primary);
}

.num {
  font-size: var(--ot-font-size-xl);
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  line-height: 1.3;
}

.label {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.is-succeeded .num {
  color: var(--ot-success);
}

.is-failed .num {
  color: var(--ot-danger);
}

.is-interrupted .num {
  color: var(--ot-warning);
}
</style>
