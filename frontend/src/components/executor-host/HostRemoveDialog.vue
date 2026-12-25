<!--
  HostRemoveDialog：單台「在主機上移除」的確認。
  平台建立的帳號會連同家目錄刪除；接管而來的只拿掉平台加上的部分，另寫明會整個刪除的例外。兩種列出的內容不同，不混寫。
  標題、帳號與後果一律取自這次開啟時的檢查，不用抽屜先前讀到的；沒有檢查完就不寫後果、也不能送。
-->
<template>
  <HostConfirmDialog
    :model-value="modelValue"
    :title="title"
    :tone="origin === 'created' ? 'danger' : 'warning'"
    :confirm-text="t(origin === 'adopted' ? 'executorHost.remove.adoptedSubmit' : 'executorHost.remove.submit')"
    :disabled="!ready || !!error?.skipped"
    :checking="checking || reading"
    :submitting="submitting"
    :error="shownError"
    data-test="remove-dialog"
    @update:model-value="(v) => emit('update:modelValue', v)"
    @confirm="onConfirm"
    @recheck="check"
  >
    <p
      v-if="checking || reading"
      role="status"
    >
      {{ t('executorHost.batch.menu.loading') }}
    </p>
    <template v-else-if="ready && origin === 'adopted'">
      <p>{{ t('executorHost.remove.adoptedIntro') }}</p>
      <strong>{{ t('executorHost.remove.taken') }}</strong>
      <ul data-test="remove-taken">
        <li>{{ t('executorHost.remove.del3') }}</li>
        <li>{{ t('executorHost.remove.take2', { account }) }}</li>
      </ul>
      <strong>{{ t('executorHost.remove.untouched') }}</strong>
      <ul data-test="remove-untouched">
        <li>{{ t('executorHost.remove.stay1', { account }) }}</li>
        <li>{{ t('executorHost.remove.stay2') }}</li>
      </ul>
      <p data-test="remove-exception">
        {{ t('executorHost.remove.adoptedException') }}
      </p>
    </template>
    <template v-else-if="ready">
      <p>{{ t(keyKind(executor) === 'shared' ? 'executorHost.remove.introShared' : 'executorHost.remove.intro', { host }) }}</p>
      <strong>{{ t('executorHost.remove.deleted') }}</strong>
      <ul data-test="remove-deleted">
        <li>{{ t('executorHost.remove.del1', { account }) }}</li>
        <li>{{ t('executorHost.remove.del2') }}</li>
        <li>{{ t('executorHost.remove.del3') }}</li>
      </ul>
      <strong>{{ t('executorHost.remove.kept') }}</strong>
      <ul data-test="remove-kept">
        <li>{{ t('executorHost.remove.keep1', { account }) }}</li>
        <li>{{ t('executorHost.remove.keep2') }}</li>
        <li>{{ loginName ? t('executorHost.remove.keep3', { login: loginName }) : t('executorHost.remove.keep3Plain') }}</li>
      </ul>
      <p class="muted">
        {{ t('executorHost.remove.check') }}
      </p>
    </template>
  </HostConfirmDialog>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { getAssetExecutor } from '@/api/assetExecutor'
import { useHostJobPrecheck } from '@/composables/useHostJobPrecheck'
import { useHostJobSubmit } from '@/composables/useHostJobSubmit'
import { buildHostJobBody, hostJobError, removeChangedText, REMOVE_CHANGED } from '@/utils/executorHostRequest'
import { keyKind } from '@/utils/executorHostSingle'
import HostConfirmDialog from '@/components/executor-host/HostConfirmDialog.vue'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  assetId: { type: [Number, String], required: true },
  host: { type: String, default: '' },
})
const emit = defineEmits(['update:modelValue', 'submitted', 'state-changed'])

const { t } = useI18n()
const { result: precheck, loading: checking, canRun, problem, run } = useHostJobPrecheck()
const { submitting, error, submit, clear } = useHostJobSubmit()

// 金鑰會不會一併刪除，檢查的回應沒有寫，由專用帳號目前的狀態判斷
const executor = ref(null)
const reading = ref(false)
const readError = ref(null)
let token = 0

const request = () => ({ action: 'remove', assetIds: [Number(props.assetId)], confirmedRemove: precheck.value?.remove })
const item = computed(() => precheck.value?.items?.[0] || null)
const account = computed(() => item.value?.executor_username || '')
const loginName = computed(() => item.value?.login_account?.username || '')
// created｜adopted｜空字串（還不知道）
const origin = computed(() => {
  const kinds = canRun.value ? precheck.value.remove : null
  if (kinds?.created) return 'created'
  return kinds?.adopted ? 'adopted' : ''
})
const ready = computed(() => !!origin.value && !!executor.value)
const title = computed(() => {
  if (!ready.value) return t('executorHost.batch.menu.remove')
  return t(origin.value === 'adopted' ? 'executorHost.remove.adoptedTitle' : 'executorHost.remove.title', { account: account.value })
})
const shownError = computed(() => {
  const e = error.value
  if (e?.skipped) return { title: t('executorHost.remove.skippedTitle', { reason: e.title }), body: e.body }
  if (problem.value) return problem.value
  if (readError.value) {
    const failed = hostJobError(readError.value, { precheck: true })
    return { title: failed.title || t('executorHost.wizard.checkFailed'), body: failed.body, recheck: true }
  }
  if (!e) return null
  const body = e.code === REMOVE_CHANGED && precheck.value?.remove ? removeChangedText(precheck.value.remove) : e.body
  return { title: e.title || t('executorHost.remove.failedTitle'), body }
})

async function readExecutor() {
  const current = ++token
  executor.value = null
  readError.value = null
  reading.value = true
  try {
    const res = await getAssetExecutor(props.assetId)
    if (current === token) executor.value = res || {}
  } catch (err) {
    if (current === token) readError.value = err
  } finally {
    if (current === token) reading.value = false
  }
}
const check = () => Promise.all([run(buildHostJobBody({ ...request(), confirmedRemove: null })), readExecutor()])

// 關閉時不清內容：淡出途中不會先換成讀取中；每次開啟都重新檢查
watch(() => props.modelValue, (open) => {
  if (!open) return
  clear()
  void check()
}, { immediate: true })

async function onConfirm() {
  if (!ready.value || error.value?.skipped) return
  const res = await submit(request())
  if (!res) return
  if (res.ok) {
    emit('submitted', res.job, { source: keyKind(executor.value) })
    emit('update:modelValue', false)
    return
  }
  const changed = error.value?.code === REMOVE_CHANGED
  if (changed || error.value?.skipped) emit('state-changed')
  // 確認的內容已經不對：換成現在的，由操作者再確認一次
  if (changed) await check()
}
</script>
