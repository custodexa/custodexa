<!--
  SharedTotalConfirm：共用金鑰的總台數確認。單台、批次與重試共用。
  總台數一律用伺服器最近一次回的數字；數字換了由呼叫端清掉勾選，這裡不保留舊的確認。
  changedFrom 有值表示送出時被擋：先說明沒有送出與兩個數字，再要求重新確認。
-->
<template>
  <div class="total-confirm">
    <HostNotice
      v-if="changedFrom !== null"
      tone="danger"
      focusable
      :title="t(retry ? 'executorHost.total.retryTitle' : 'executorHost.total.changedTitle')"
      data-test="total-changed"
    >
      <p>{{ t(retry ? 'executorHost.total.retryBody' : 'executorHost.total.changedBody', { from: changedFrom, n: total }) }}</p>
    </HostNotice>
    <HostNotice
      tone="warning"
      :title="password ? t(retry ? 'executorHost.attach.retryPassword' : 'executorHost.attach.batchPassword', { n: total, m: count }, total) : t(`executorHost.total.${scope}`, { n: total, m: count }, total)"
      data-test="total-confirm"
    >
      <p>{{ body }}</p>
      <el-checkbox
        :model-value="modelValue"
        :disabled="disabled"
        data-test="total-check"
        @update:model-value="(v) => emit('update:modelValue', v === true)"
      >
        {{ password ? t('assetExecutor.sharedConfirm.checkPassword', { count: total }, total) : t('executorHost.total.check', { n: total }, total) }}
      </el-checkbox>
    </HostNotice>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import { joinSentences } from '@/utils/executorHostText'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  total: { type: Number, required: true },
  // one＝單台、batch＝這批用既有的共用金鑰、created＝這批產生一把共用、retry＝重試
  password: Boolean,
  scope: { type: String, required: true },
  count: { type: Number, default: 0 },
  changedFrom: { type: Number, default: null },
  disabled: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue'])

const { t } = useI18n()
const retry = computed(() => props.scope === 'retry')
const body = computed(() => {
  if (props.password) return joinSentences([
    t('assetExecutor.sharedConfirm.leakPassword', { count: props.total }, props.total),
    t('assetExecutor.sharedConfirm.rotateSend', { count: props.total }, props.total),
    !retry.value && t('assetExecutor.sharedConfirm.adviceKey'),
    retry.value && t('executorHost.attach.retrySelected', { m: props.count }, props.count),
  ])
  const lines = [t('executorHost.total.leak', { n: props.total }, props.total)]
  if (props.scope === 'created') lines.push(t('executorHost.total.createdAdvice'))
  if (retry.value) lines.push(t('executorHost.total.retrySelected', { m: props.count }, props.count))
  return joinSentences(lines)
})
</script>

<style scoped>
.total-confirm {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-sm);
}

.el-checkbox,
.total-confirm :deep(.el-checkbox) {
  --el-checkbox-checked-text-color: var(--ot-text-primary);

  height: auto;
  min-height: 28px;
  white-space: normal;
}

.total-confirm :deep(.el-checkbox__label) {
  line-height: 1.5;
}
</style>
