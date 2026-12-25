<!-- HostVerifyDialog：單台「測試登入與盤點」的確認。不寫入主機，用已登錄的專用帳號登入。 -->
<template>
  <HostConfirmDialog
    :model-value="modelValue"
    :title="t('executorHost.verify.title')"
    tone="info"
    :confirm-text="t('executorHost.verify.submit')"
    confirm-type="primary"
    :disabled="blocked"
    :submitting="submitting"
    :checking="checking"
    :error="shownError"
    data-test="verify-dialog"
    @update:model-value="(v) => emit('update:modelValue', v)"
    @confirm="onConfirm"
    @recheck="check"
  >
    <p>{{ t('executorHost.verify.body', { account }) }}</p>
    <p
      v-if="firstContact"
      data-test="verify-first-contact"
    >
      {{ t('executorHost.firstContact.verify') }}
    </p>
  </HostConfirmDialog>
</template>

<script setup>
import { computed, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useHostJobPrecheck } from '@/composables/useHostJobPrecheck'
import { useHostJobSubmit } from '@/composables/useHostJobSubmit'
import { buildHostJobBody } from '@/utils/executorHostRequest'
import HostConfirmDialog from '@/components/executor-host/HostConfirmDialog.vue'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  assetId: { type: [Number, String], required: true },
  account: { type: String, default: '' },
})
const emit = defineEmits(['update:modelValue', 'submitted', 'state-changed'])
const { t } = useI18n()
const { result: precheck, loading: checking, canRun, problem, run, reset: resetPrecheck } = useHostJobPrecheck()
const { submitting, error, submit, clear } = useHostJobSubmit()

const request = () => ({ action: 'verify', assetIds: [Number(props.assetId)], runInventory: true })
const check = () => run(buildHostJobBody(request()))
const firstContact = computed(() => precheck.value?.items?.[0]?.first_contact === true)
const blocked = computed(() => !canRun.value || !!error.value?.skipped)
const shownError = computed(() => {
  if (error.value) return { title: error.value.title || t('executorHost.verify.failedTitle'), body: error.value.body }
  return problem.value
})

watch(() => props.modelValue, (open) => {
  clear()
  if (open) void check()
  else resetPrecheck()
}, { immediate: true })

async function onConfirm() {
  if (blocked.value) return
  const res = await submit(request())
  if (!res) return
  if (res.ok) {
    emit('submitted', res.job)
    emit('update:modelValue', false)
  } else if (error.value?.skipped) emit('state-changed')
}
</script>
