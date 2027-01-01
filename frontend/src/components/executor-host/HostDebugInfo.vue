<!--
  HostDebugInfo：登入主機之後、取得 root 之前就失敗的偵錯資訊。逐台表與單台區塊共用。
  項目編號在收合與清除之後都看得到；沒有偵錯資訊的項目什麼都不顯示。
-->
<template>
  <p
    v-if="!info && item.debug_info_expired"
    class="line muted"
    data-test="host-debug-expired"
  >
    <span>{{ t('executorHost.debug.expired') }}</span>
    <span data-test="host-debug-ref">{{ t('executorHost.debug.ref', { item: item.id }) }}</span>
  </p>
  <div
    v-else-if="info"
    class="host-debug"
    data-test="host-debug"
  >
    <div class="line">
      <el-button
        link
        type="primary"
        size="small"
        :aria-expanded="open ? 'true' : 'false'"
        data-test="host-debug-toggle"
        @click="open = !open"
      >
        {{ t(open ? 'executorHost.debug.hide' : 'executorHost.debug.show') }}
        <component
          :is="open ? ChevronUp : ChevronDown"
          :size="12"
          aria-hidden="true"
          class="chev"
        />
      </el-button>
      <span
        class="muted"
        data-test="host-debug-ref"
      >{{ t('executorHost.debug.ref', { item: item.id }) }}</span>
    </div>
    <div
      v-if="open"
      class="panel"
      data-test="host-debug-panel"
    >
      <p
        v-if="stateText"
        class="state"
        data-test="host-debug-state"
      >
        {{ stateText }}
      </p>
      <dl class="rows">
        <template
          v-for="row in rows"
          :key="row.key"
        >
          <dt>{{ row.label }}</dt>
          <dd :data-test="`host-debug-${row.key}`">
            {{ row.value }}
          </dd>
        </template>
      </dl>
      <el-button
        ref="opener"
        size="small"
        data-test="host-debug-copy"
        @click="copying = true"
      >
        <Copy
          :size="13"
          aria-hidden="true"
          class="copy-icon"
        />
        {{ t('executorHost.debug.copy.open') }}
      </el-button>
      <p class="muted">
        {{ t('executorHost.debug.note') }}
      </p>
    </div>
    <HostDebugCopyDialog
      v-model="copying"
      :item="item"
      @closed="opener?.$el?.focus()"
    />
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ChevronDown, ChevronUp, Copy } from 'lucide-vue-next'
import HostDebugCopyDialog from '@/components/executor-host/HostDebugCopyDialog.vue'
import { debugInfoOf, debugRows, debugStateText } from '@/utils/executorHostDebug'

const props = defineProps({
  item: { type: Object, required: true },
})

const { t } = useI18n()
const open = ref(false)
const copying = ref(false)
const opener = ref(null)
const info = computed(() => debugInfoOf(props.item))
const rows = computed(() => debugRows(info.value))
const stateText = computed(() => debugStateText(info.value))

// 換成另一台時收合，不把上一台的展開狀態與對話框帶過去
watch(() => props.item.id, () => {
  open.value = false
  copying.value = false
})
</script>

<style scoped>
.host-debug {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 5px;
  width: 100%;
}

.line {
  display: flex;
  flex-wrap: wrap;
  gap: 2px 14px;
  align-items: center;
}

.muted {
  margin: 0;
  font-size: var(--ot-font-size-xs);
  line-height: 1.55;
  color: var(--ot-text-secondary);
}

.chev {
  margin-left: 3px;
}

.copy-icon {
  margin-right: 6px;
}

.panel {
  box-sizing: border-box;
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-sm);
  align-items: flex-start;
  width: 100%;
  padding: 10px 12px;
  background: var(--ot-bg-page);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
}

.state {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.55;
  color: var(--ot-warning);
}

.rows {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: 3px 14px;
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.55;
}

.rows dt {
  color: var(--ot-text-secondary);
}

.rows dd {
  margin: 0;
  color: var(--ot-text-primary);
  overflow-wrap: anywhere;
}
</style>
