<!-- HostAdoptConfirm：接管既有帳號的後果確認。沒有勾選不能送出；每次開啟都從未勾選開始。 -->
<template>
  <HostConfirmDialog
    :model-value="modelValue"
    :title="t('executorHost.adopt.title', { account })"
    :confirm-text="t('executorHost.adopt.submit')"
    :disabled="!ack || blocked"
    :submitting="submitting"
    :checking="checking"
    :error="error"
    data-test="adopt-dialog"
    @update:model-value="(v) => emit('update:modelValue', v)"
    @confirm="onConfirm"
    @recheck="emit('recheck')"
  >
    <p>{{ t('executorHost.adopt.p1') }}</p>
    <p
      class="key-point"
      data-test="adopt-consequence"
    >
      {{ t('executorHost.adopt.p2', { account }) }}
    </p>
    <p class="muted">
      {{ t('executorHost.adopt.p3') }}
    </p>
    <slot />
    <el-checkbox
      v-model="ack"
      :disabled="submitting"
      data-test="adopt-check"
    >
      {{ t('executorHost.adopt.check', { account }) }}
    </el-checkbox>
  </HostConfirmDialog>
</template>

<script setup>
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import HostConfirmDialog from '@/components/executor-host/HostConfirmDialog.vue'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  account: { type: String, required: true },
  submitting: { type: Boolean, default: false },
  // 還有別的條件沒滿足（例如送出前檢查沒有完成、共用金鑰的總台數沒有確認）
  blocked: { type: Boolean, default: false },
  checking: { type: Boolean, default: false },
  error: { type: Object, default: null },
})
const emit = defineEmits(['update:modelValue', 'confirm', 'recheck'])
const { t } = useI18n()
const ack = ref(false)
watch(() => props.modelValue, () => { ack.value = false })

function onConfirm() {
  if (ack.value && !props.blocked && !props.submitting) emit('confirm')
}
</script>

<style scoped>
.key-point {
  padding: 8px 12px;
  border: 1px solid var(--ot-danger);
  border-radius: var(--ot-radius-md);
}

.el-checkbox,
:deep(.el-checkbox) {
  --el-checkbox-checked-text-color: var(--ot-text-primary);

  height: auto;
  min-height: 28px;
  white-space: normal;
}

.el-checkbox :deep(.el-checkbox__label) {
  line-height: 1.5;
}
</style>
