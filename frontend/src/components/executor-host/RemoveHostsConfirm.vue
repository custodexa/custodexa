<!--
  RemoveHostsConfirm：多台在主機上移除的後果與確認。批次精靈與重試共用，兩處的說法與要求因此一致。
  兩種來源各列後果與台數；輸入主機上會執行移除的台數才能送出，能不能送由呼叫端判斷。
-->
<template>
  <div class="remove-confirm">
    <p>{{ t('executorHost.remove.batchIntro') }}</p>
    <HostCountTable
      :head="t('executorHost.remove.batchKind')"
      :rows="rows"
      data-test="remove-kinds"
    />
    <p class="muted">
      {{ t('executorHost.remove.batchCheck') }}
    </p>
    <p
      v-if="skipped > 0"
      class="muted"
      data-test="remove-skipped"
    >
      {{ t('executorHost.wizard.sum.hostsValue', { n: count, m: skipped }) }}
    </p>
    <label
      class="type-label"
      :for="typeId"
    >{{ t('executorHost.remove.batchType', { n: count }) }}</label>
    <el-input
      :id="typeId"
      :model-value="modelValue"
      :placeholder="t('executorHost.remove.batchPlaceholder', { n: count })"
      :disabled="disabled"
      inputmode="numeric"
      autocomplete="off"
      data-test="remove-type"
      @update:model-value="(v) => emit('update:modelValue', v)"
    />
  </div>
</template>

<script setup>
import { computed, useId } from 'vue'
import { useI18n } from 'vue-i18n'
import HostCountTable from '@/components/executor-host/HostCountTable.vue'

const props = defineProps({
  // 輸入框的內容
  modelValue: { type: String, default: '' },
  // { created, adopted }：由平台建立與接管而來各幾台
  kinds: { type: Object, required: true },
  // 主機上會執行移除的台數，也就是要輸入的數字
  count: { type: Number, required: true },
  skipped: { type: Number, default: 0 },
  disabled: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue'])

const { t } = useI18n()
const typeId = useId()
const rows = computed(() => [
  { key: 'created', title: t('executorHost.remove.batchCreated'), desc: t('executorHost.remove.batchCreatedDesc'), n: props.kinds.created },
  { key: 'adopted', title: t('executorHost.remove.batchAdopted'), desc: t('executorHost.remove.batchAdoptedDesc'), n: props.kinds.adopted },
])
</script>

<style scoped>
.remove-confirm {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.remove-confirm > p {
  margin: 0;
  line-height: 1.7;
}

.remove-confirm > p.muted {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.type-label {
  margin-bottom: -8px;
  font-weight: 600;
}
</style>
