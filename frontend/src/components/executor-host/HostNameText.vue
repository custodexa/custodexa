<!--
  HostNameText：放不下時的主機名。先省網域尾端，再省主機名中段；末 8 個字（節點編號與機房）一定留著。
  滑過或鍵盤移到時浮出全名。IP 位址整串顯示。
-->
<template>
  <el-tooltip
    :content="host"
    :disabled="!host"
    placement="top-start"
    :show-after="200"
  >
    <span
      class="host-name"
      tabindex="0"
      :aria-label="host"
      data-test="host-name"
    >
      <template v-if="parts">
        <span class="label"><span class="clip">{{ parts.head }}</span><span class="keep">{{ parts.tail }}</span></span>
        <span class="clip domain">{{ parts.domain }}</span>
      </template>
      <span
        v-else
        class="clip"
      >{{ host }}</span>
    </span>
  </el-tooltip>
</template>

<script setup>
import { computed } from 'vue'

const KEEP = 8
const props = defineProps({
  host: { type: String, default: '' },
})

const parts = computed(() => {
  const dot = props.host.indexOf('.')
  if (dot <= 0) return null
  const label = props.host.slice(0, dot)
  if (/^\d+$/.test(label)) return null
  const cut = Math.max(0, label.length - KEEP)
  return { head: label.slice(0, cut), tail: label.slice(cut), domain: props.host.slice(dot) }
})
</script>

<style scoped>
.host-name {
  display: flex;
  max-width: 100%;
  min-width: 0;
  font-family: var(--ot-font-mono);
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.host-name:focus-visible {
  border-radius: var(--ot-radius-sm);
  outline: 2px solid var(--ot-primary);
  outline-offset: 1px;
}

.label {
  display: inline-flex;
  flex: 0 1 auto;
  min-width: 0;
}

.clip {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.keep {
  flex: none;
  white-space: nowrap;
}

/* 網域先縮到零，主機名才開始縮 */
.domain {
  flex: 1 1000000 auto;
  min-width: 0;
}
</style>
