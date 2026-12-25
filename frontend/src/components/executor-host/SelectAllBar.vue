<!--
  SelectAllBar：勾選本頁全部之後，可以改選「目前篩選結果全部」，只供專用帳號的批次使用。
  全部逐頁讀完才算選成；沒有選成時寫明目前仍只選本頁。
-->
<template>
  <div
    v-if="visible"
    class="bar"
    :class="{ 'is-warning': failed }"
    role="status"
    data-test="select-all-bar"
    :data-state="status"
  >
    <template v-if="status === 'selected'">
      <span>{{ t('executorHost.batch.allSelected', { total: fmt(count) }) }}</span>
      <el-button
        link
        type="primary"
        data-test="select-only-page"
        @click="emit('only-page')"
      >
        {{ t('executorHost.batch.onlyPage') }}
      </el-button>
      <span class="muted">{{ t('executorHost.batch.othersDisabled') }}</span>
    </template>
    <template v-else>
      <span v-if="!failed">{{ t('executorHost.batch.pageAll', { n: pageCount }) }}</span>
      <span v-if="status === 'loading'">{{ t('executorHost.batch.selecting', { total: fmt(total) }) }}</span>
      <span
        v-else-if="over"
        data-test="select-all-over"
      >{{ t('executorHost.batch.overLimit', { total: fmt(total) }) }}</span>
      <template v-else>
        <span v-if="failed">{{ t(`executorHost.batch.${status === 'changed' ? 'selectChanged' : 'selectFailed'}`) }}</span>
        <el-button
          link
          type="primary"
          data-test="select-all-results"
          @click="emit('select-all')"
        >
          {{ t('executorHost.batch.selectAll', { total: fmt(total) }) }}
        </el-button>
        <span class="muted">{{ t('executorHost.batch.selectAllNote') }}</span>
      </template>
    </template>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { MAX_JOB_ASSETS } from '@/constants/executorHostJobs'

const props = defineProps({
  // 取自 useSelectAllAssets
  status: { type: String, required: true },
  // 本頁是否全選、本頁勾選幾台、篩選結果共幾台、跨頁選到幾台
  pageAll: { type: Boolean, default: false },
  pageCount: { type: Number, default: 0 },
  total: { type: Number, default: 0 },
  count: { type: Number, default: 0 },
})
const emit = defineEmits(['select-all', 'only-page'])
const { t, locale } = useI18n()
const fmt = (n) => new Intl.NumberFormat(locale.value).format(n || 0)

const over = computed(() => props.status === 'over' || props.total > MAX_JOB_ASSETS)
const failed = computed(() => ['failed', 'changed'].includes(props.status))
const visible = computed(() => props.status === 'selected' || (props.pageAll && props.total > props.pageCount))
</script>

<style scoped>
.bar {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 8px;
  align-items: center;
  justify-content: center;
  padding: 6px 12px;
  background: var(--ot-bg-elevated);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
  margin-bottom: var(--ot-space-sm);
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
}

.bar.is-warning {
  color: var(--ot-warning);
}

.muted {
  color: var(--ot-text-secondary);
}
</style>
