<!--
  HostRowMenuItems：資產列尾「更多」選單裡的四個動作。名稱與次序和批次精靈一致，
  不能用的停用並在下方寫原因。放在 el-dropdown-menu 裡，command 為 host:<動作>。
-->
<template>
  <li
    class="group"
    role="presentation"
  >
    {{ t('executorHost.batch.button') }}
  </li>
  <el-dropdown-item
    v-for="item in items"
    :key="item.action"
    :command="`host:${item.action}`"
    :disabled="!!item.reason"
    :data-test="`row-host-${item.action}`"
  >
    <span
      class="item"
      :class="{ 'is-remove': item.action === 'remove' && !item.reason }"
    >
      <span>{{ t(`executorHost.batch.menu.${item.action}`) }}</span>
      <span
        v-if="item.reason"
        class="reason"
      >{{ item.reason }}</span>
    </span>
  </el-dropdown-item>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { hostMenuItems } from '@/utils/executorHostMenu'

const props = defineProps({
  asset: { type: Object, required: true },
  // loading｜failed｜ready
  status: { type: String, required: true },
  executor: { type: Object, default: null },
})
const { t } = useI18n()
const items = computed(() => hostMenuItems(props.asset, props.status, props.executor))
</script>

<style scoped>
.group {
  padding: 8px 16px 4px;
  margin-top: 4px;
  border-top: 1px solid var(--ot-border-subtle);
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
  list-style: none;
}

.item {
  display: flex;
  flex-direction: column;
  max-width: 260px;
  line-height: 1.5;
  white-space: normal;
}

.reason {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.is-remove {
  color: var(--ot-danger);
}
</style>
