<!--
  StatusTag：工作與逐台的狀態標籤。info 代表中性（已結束、略過、已取消、排隊中），
  用次要文字色，不用帶有語意的顏色。
-->
<template>
  <el-tag
    :type="type"
    size="small"
    :class="{ 'is-neutral': type === 'info' }"
  >
    <slot />
  </el-tag>
</template>

<script setup>
defineProps({
  type: { type: String, default: 'info' },
})
</script>

<style scoped>
/* 欄位窄時換行，不截字 */
.el-tag {
  height: auto;
  min-height: 20px;
  max-width: 100%;
  line-height: 1.4;
  white-space: normal;
}

.el-tag.is-neutral {
  color: var(--ot-text-secondary);
  background: var(--ot-bg-elevated);
  border-color: var(--ot-border);
}
</style>
