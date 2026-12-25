<!-- JobPager：表格頁尾。左側可放說明，右側是目前範圍與分頁。 -->
<template>
  <div class="pager">
    <div class="note">
      <slot />
    </div>
    <span
      class="range"
      data-test="pager-range"
    >{{ t('executorHost.range', { from, to: from + shown - 1, total }) }}</span>
    <el-pagination
      :current-page="page"
      :page-size="pageSize"
      :total="total"
      layout="prev, pager, next"
      @update:current-page="(p) => emit('update:page', p)"
    />
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

const props = defineProps({
  page: { type: Number, required: true },
  pageSize: { type: Number, required: true },
  // 這一頁實際列出的筆數
  shown: { type: Number, required: true },
  total: { type: Number, required: true },
})
const emit = defineEmits(['update:page'])
const { t } = useI18n()
const from = computed(() => (props.page - 1) * props.pageSize + 1)
</script>

<style scoped>
.pager {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ot-space-sm) var(--ot-space-md);
  align-items: center;
  justify-content: flex-end;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.note {
  flex: 1;
  min-width: 240px;
}
</style>
