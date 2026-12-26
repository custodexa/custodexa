<!--
  HostBatchWizard：批次的三步精靈（選動作與選項、送出前檢查、確認並送出）。

  - 送去檢查與送出的是同一份去重後的資產清單。
  - 每次進第 2 步都重新檢查；回上一步改了選項，先前的台數與確認一律作廢。
  - 總台數以伺服器回的為準；送出時被告知已變，清掉勾選並換成新數字。
-->
<template>
  <HostDialogShell
    :model-value="modelValue"
    :title="title"
    width="900px"
    :submitting="submitting"
    :note="note"
    @update:model-value="(v) => emit('update:modelValue', v)"
    @closed="emit('closed')"
  >
    <p
      v-if="jobContext"
      data-test="from-job"
    >
      {{ t('executorHost.attach.fromJob', jobContext, jobContext.n) }}
    </p>
    <p v-else-if="importContext">
      {{ t('assets.bulk.executor.return') }}
    </p>
    <ol
      class="stepper"
      data-test="wizard-stepper"
    >
      <li
        v-for="s in 3"
        :key="s"
        :ref="(el) => { if (s === step) stepTitle = el }"
        tabindex="-1"
        :class="{ done: s < step, now: s === step }"
        :aria-current="s === step ? 'step' : undefined"
      >
        {{ s }}. {{ t(`executorHost.wizard.step${s}`) }}
      </li>
    </ol>

    <div
      v-show="step === 1"
      class="step"
    >
      <HostNotice
        v-if="sizeProblem"
        tone="danger"
        :title="sizeProblem"
        data-test="wizard-size"
      />
      <div class="field">
        <div class="field-label">
          {{ t('executorHost.wizard.actionLabel') }}
        </div>
        <strong v-if="importContext || jobContext">{{ actionLabel(form.action) }}</strong>
        <ChoiceCards
          v-else
          v-model="form.action"
          :cards="actionCards"
          :columns="2"
          :label="t('executorHost.wizard.actionLabel')"
        />
      </div>
      <div
        v-if="!['verify','attach'].includes(form.action)"
        class="field"
      >
        <div class="field-label">
          {{ t('executorHost.login.label') }}
        </div>
        <el-input
          :model-value="t('executorHost.login.batch')"
          :aria-label="t('executorHost.login.label')"
          disabled
        />
        <p class="muted">
          {{ t('executorHost.login.batchHint') }}
        </p>
      </div>
      <AttachOptions
        v-if="form.action === 'attach'"
        v-model:credential="form.attachment"
        v-model:check="form.runLoginCheck"
        :error="rejected?.body || rejected?.title"
      />
      <HostProvisionOptions
        v-else-if="form.action === 'provision'"
        :form="form"
        batch
        :source-list-count="sourceListCount"
        :source-unavailable="sourceFailed"
        :account-rejected="rejected?.placement === 'account'"
        :key-error="rejected?.placement === 'key' ? rejected.body : ''"
        @patch="(p) => Object.assign(form, p)"
      />
      <template v-else-if="form.action === 'redeploy'">
        <p v-if="importContext">
          {{ t('assets.bulk.executor.existing', importContext) }}
        </p>
        <p v-else-if="jobContext?.credentialId">
          {{ t('assets.bulk.executor.existing', { id: '#' + jobContext.credentialId }) }}
        </p>
        <SourceModePicker
          v-model="form.sourceMode"
          :hide-keep="!!importContext?.first || !!jobContext"
          batch
          :source-list-count="sourceListCount"
          :source-unavailable="sourceFailed"
        />
        <p
          v-if="jobContext"
          class="muted"
        >
          {{ t('executorHost.attach.selectSource') }}
        </p>
        <p
          v-else-if="importContext?.first"
          class="muted"
        >
          {{ t('assets.bulk.executor.noRecord', importContext, importContext.n) }}
        </p>
        <p
          v-else
          class="muted"
        >
          {{ t('executorHost.source.batchNote') }}
        </p>
      </template>
      <p
        v-else-if="form.action === 'remove'"
        class="muted"
        data-test="wizard-remove-note"
      >
        {{ t('executorHost.wizard.removeNote') }}
      </p>
      <template v-else>
        <el-checkbox v-model="form.runInventory">
          {{ t('executorHost.inventory.checkBatch') }}
        </el-checkbox>
        <p class="muted">
          {{ t('executorHost.wizard.verifyNote') }}
        </p>
      </template>
    </div>

    <div
      v-if="step === 2"
      class="step"
      data-test="wizard-check"
    >
      <HostNotice
        v-if="checkError"
        tone="danger"
        :title="checkError.title || t('executorHost.wizard.checkFailed')"
        data-test="wizard-check-error"
      >
        <p>{{ checkError.body }}</p>
        <el-button
          size="small"
          @click="check"
        >
          {{ t('executorHost.wizard.recheck') }}
        </el-button>
      </HostNotice>
      <p
        v-if="checking && !shown"
        class="muted"
        role="status"
      >
        {{ t('executorHost.wizard.checking', { n: assetIds.length }, assetIds.length) }}
      </p>
      <HostNotice
        v-if="shown && !checkError && importContext?.first && form.action === 'redeploy'"
        :title="t('assets.bulk.executor.unknown')"
      >
        {{ t('assets.bulk.executor.unknownNote', importContext, importContext.n) }}
      </HostNotice>
      <WizardCheckStep
        v-if="shown && !checkError"
        v-loading="checking"
        :result="shown"
        :action="form.action"
        :unknown-mode="form.sourceUnknownMode"
        :attachment="form.attachment"
        :password="form.action === 'attach' ? form.attachment?.secret_type === 'password' : form.action === 'verify' && (importContext?.password || jobContext?.password)"
        :job-context="jobContext"
        :loading="checking"
        @update:unknown-mode="onUnknownMode"
      />
    </div>

    <WizardConfirmStep
      v-if="step === 3 && shown"
      v-model:ack="ack"
      v-model:typed="typed"
      v-loading="checking"
      :import-context="importContext"
      :job-context="jobContext"
      :form="form"
      :result="shown"
      :total="total"
      :changed-from="changed ? changed.from : null"
      :error="submitError"
      :submitting="submitting"
      :checking="checking"
    />

    <template #actions>
      <el-button
        v-if="step === 1"
        data-test="wizard-cancel"
        @click="emit('update:modelValue', false)"
      >
        {{ t('common.cancel') }}
      </el-button>
      <el-button
        v-else-if="unavailable"
        data-test="wizard-back-assets"
        @click="backToAssets"
      >
        {{ t('executorHost.wizard.backToAssets') }}
      </el-button>
      <el-button
        v-else
        :disabled="submitting"
        data-test="wizard-back"
        @click="back"
      >
        {{ t(step === 3 && form.action === 'remove' ? 'executorHost.wizard.backPlain' : 'executorHost.wizard.back') }}
      </el-button>
      <el-button
        v-if="step === 1"
        type="primary"
        :disabled="!canCheck"
        data-test="wizard-to-check"
        @click="toCheck"
      >
        {{ t('executorHost.wizard.toCheck') }}
      </el-button>
      <el-button
        v-else-if="step === 2"
        type="primary"
        :disabled="!canConfirm"
        data-test="wizard-to-confirm"
        @click="toConfirm"
      >
        {{ t('executorHost.wizard.toConfirm') }}
      </el-button>
      <el-button
        v-else
        v-preview-write
        :type="form.action === 'remove' ? 'danger' : 'primary'"
        :disabled="!canSubmit"
        :loading="submitting"
        data-test="wizard-submit"
        @click="onSubmit"
      >
        {{ submitText }}
      </el-button>
    </template>
  </HostDialogShell>
</template>

<script setup>
import AttachOptions from './AttachOptions.vue'
import { can } from '@/composables/useCapabilities'
import { computed, nextTick, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import { useHostJobPrecheck } from '@/composables/useHostJobPrecheck'
import { useHostJobSubmit } from '@/composables/useHostJobSubmit'
import { useSourceListCount } from '@/composables/useSourceListCount'
import { HOST_JOB_ACTIONS, MAX_JOB_ASSETS } from '@/constants/executorHostJobs'
import { defaultProvisionForm, provisionBlocker, provisionRequest } from '@/utils/executorHostForm'
import { buildHostJobBody, hostJobError, needsTotalConfirm, removeChangedText, REMOVE_CHANGED, uniqueIds } from '@/utils/executorHostRequest'
import { actionLabel } from '@/utils/executorHostText'
import ChoiceCards from '@/components/executor-host/ChoiceCards.vue'
import HostDialogShell from '@/components/executor-host/HostDialogShell.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import HostProvisionOptions from '@/components/executor-host/HostProvisionOptions.vue'
import SourceModePicker from '@/components/executor-host/SourceModePicker.vue'
import WizardCheckStep from '@/components/executor-host/WizardCheckStep.vue'
import WizardConfirmStep from '@/components/executor-host/WizardConfirmStep.vue'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  // 勾選的資產識別；開啟時定住，之後列表變動不影響這一次
  jobContext: { type: Object, default: null },
  importContext: { type: Object, default: null },
  selectedIds: { type: Array, required: true },
})
const emit = defineEmits(['update:modelValue', 'submitted', 'refresh-assets', 'closed'])

const { t } = useI18n()
const step = ref(1)
const assetIds = ref([])
const defaults = () => ({
  ...defaultProvisionForm(),
  attachment: null,
  runLoginCheck: true,
  action: 'provision',
  sourceMode: 'keep',
  sourceUnknownMode: 'skip',
})
const form = reactive(defaults())
const ack = ref(false)
const typed = ref('')
// 重新檢查時保留上一次的畫面，只供顯示；能不能往下走一律看 precheck
const shown = ref(null)
// 檢查或送出時針對第 1 步欄位的拒絕，帶回第 1 步顯示
const rejected = ref(null)

const { result: precheck, loading: checking, error: precheckError, run, reset: resetPrecheck } = useHostJobPrecheck()
const { count: sourceListCount, failed: sourceFailed, probe, accept, reset: resetSourceCount } = useSourceListCount()
const { submitting, error, changed, submit, clear } = useHostJobSubmit()

const request = () => {
  if (form.action === 'attach')
    return {
      action: 'attach',
      sharedCredentialId: form.attachment.id,
      runLoginCheck: form.runLoginCheck,
      assetIds: assetIds.value,
    }
  if (form.action === 'provision') return { ...provisionRequest(form), assetIds: assetIds.value }
  const { action, sourceMode, sourceUnknownMode, runInventory } = form
  return { action, sourceMode, sourceUnknownMode, runInventory, assetIds: assetIds.value }
}

watch(
  () => form.action,
  (action) => {
    if (action !== 'attach') form.attachment = null
  }
)
watch(
  () => form.attachment,
  (value) => {
    if (form.action === 'attach' && !value && step.value !== 1) {
      step.value = 1
      resetPrecheck()
      clear()
      ack.value = false
    }
  }
)
watch(precheck, (r) => {
  accept(r)
  if (!r) return
  shown.value = r
  // 輸入的台數只對當時列出的內容有效：台數剛好相同也要重新輸入
  typed.value = ''
})
watch(sourceListCount, (n) => {
  if (n !== 0) return
  form.restrict = false
  if (form.sourceMode === 'apply') form.sourceMode = props.importContext?.first || props.jobContext ? '' : 'keep'
})
// 換動作時前一個動作的欄位錯誤也不再適用
watch(
  () => [form.action, form.accountName, form.attachment, form.keySource, form.sharedCredentialId],
  () => {
    rejected.value = null
  }
)

// 換步會移除剛按下的按鈕：焦點移到新步驟的標題，不掉回頁面最上層
let stepTitle = null
watch(step, async () => {
  await nextTick()
  stepTitle?.focus?.()
})

const title = computed(() => {
  if (form.action === 'attach' || props.jobContext) return t('executorHost.attach.title', { n: assetIds.value.length }, assetIds.value.length)
  if (props.importContext) return t('assets.bulk.executor.wizard', { n: assetIds.value.length }, assetIds.value.length)
  if (step.value === 3 && form.action === 'remove' && shown.value) {
    return t('executorHost.remove.batchTitle', { n: shown.value.run_count }, shown.value.run_count)
  }
  return t('executorHost.wizard.title', { n: assetIds.value.length }, assetIds.value.length)
})
const actionCards = computed(() => HOST_JOB_ACTIONS.map((key) => ({
  key, title: actionLabel(key), desc: t(`executorHost.wizard.actionDesc.${key}`),
})))

const sizeProblem = computed(() => {
  const n = assetIds.value.length
  if (n === 0) return t('executorHost.wizard.noneSelected')
  return n > MAX_JOB_ASSETS ? t('executorHost.wizard.tooMany', { max: MAX_JOB_ASSETS, n }) : ''
})
const blocker = computed(() => (form.action === 'provision' ? provisionBlocker(form) : { blocked: false, reason: '' }))
const canCheck = computed(
  () =>
    (form.action !== 'attach' || (!!form.attachment && can('credential:bind'))) &&
    !sizeProblem.value &&
    (form.action !== 'redeploy' || !!form.sourceMode) &&
    !blocker.value.blocked &&
    !rejected.value
)
const note = computed(() => {
  if (step.value === 1 && props.jobContext && form.action === 'redeploy' && !form.sourceMode)
    return t('executorHost.attach.sourceRequired')
  if (step.value === 1 && form.action === 'attach')
    return t(form.runLoginCheck ? 'executorHost.attach.note' : 'executorHost.attach.no')
  if (step.value === 1) return blocker.value.reason || t('executorHost.wizard.nextNote')
  return ''
})

const checkError = computed(() => (precheckError.value ? hostJobError(precheckError.value, { precheck: true }) : null))
const canConfirm = computed(() =>
  !!precheck.value && !checking.value && precheck.value.unavailable_count === 0 && precheck.value.run_count > 0)
const unavailable = computed(() =>
  (step.value === 2 && precheck.value?.unavailable_count > 0) || error.value?.code === 'NOTFOUND_BATCH_ITEMS_UNAVAILABLE')

const needsTotal = computed(() => needsTotalConfirm(form, precheck.value, changed.value))
const total = computed(() => (needsTotal.value ? changed.value?.total ?? precheck.value?.shared_key_total ?? null : null))
watch(total, () => { ack.value = false })

const canSubmit = computed(() => {
  if (form.action === 'attach' && (!form.attachment || !can('credential:bind'))) return false
  if (submitting.value || !canConfirm.value || unavailable.value) return false
  if (form.action === 'remove') return typed.value.trim() === String(precheck.value.run_count)
  return !needsTotal.value || (total.value !== null && ack.value)
})
const submitText = computed(() => {
  const r = shown.value
  if (!r) return ''
  if (form.action === 'attach')
    return t(r.skip_count ? 'executorHost.attach.submit' : 'executorHost.attach.submitAll', {
      n: assetIds.value.length,
      m: r.run_count,
    })
  // vue-i18n 優先以數字 n 選分支。執行台數只用於插值，單複數依選取總數。
  return form.action === 'remove'
    ? t('executorHost.remove.batchSubmit', { n: r.run_count }, r.run_count)
    : t('executorHost.wizard.submit', { total: assetIds.value.length, n: String(r.run_count) }, assetIds.value.length)
})
const submitError = computed(() => {
  const e = error.value
  if (!e) return null
  if (e.code === 'NOTFOUND_BATCH_ITEMS_UNAVAILABLE' && e.count) {
    return { title: t('executorHost.wizard.unavailableTitle', { n: e.count }, e.count), body: t('executorHost.wizard.unavailableOnSubmit', { n: e.count }, e.count) }
  }
  if (e.skipped) return { title: t('executorHost.wizard.submitFailed'), body: `${e.title} ${e.body}` }
  const body = e.code === REMOVE_CHANGED && precheck.value?.remove ? removeChangedText(precheck.value.remove) : e.body
  return { title: e.title || t('executorHost.wizard.submitFailed'), body }
})

watch(() => props.modelValue, (open) => {
  resetPrecheck()
  clear()
  if (!open) return
  assetIds.value = uniqueIds(props.selectedIds)
  Object.assign(form, defaults())
  if (props.jobContext) {
    form.action = props.jobContext.action
    if (form.action === 'redeploy') form.sourceMode = ''
  } else if (props.importContext) {
    form.action = props.importContext.action
    if (form.action === 'redeploy' && props.importContext.first) form.sourceMode = ''
  }
  step.value = 1
  ack.value = false
  typed.value = ''
  shown.value = null
  rejected.value = null
  resetSourceCount()
  if (!sizeProblem.value) void probe(assetIds.value)
}, { immediate: true })

function toCheck() {
  if (!canCheck.value) return
  shown.value = null
  step.value = 2
  void check()
}
async function check() {
  ack.value = false
  typed.value = ''
  clear()
  await run(buildHostJobBody(request()))
  const e = checkError.value
  if (step.value === 2 && e && ['account', 'key'].includes(e.placement)) {
    rejected.value = e
    step.value = 1
  }
}
/** 要移除的內容已和確認時不同：留在這一步換成現在的內容；檢查沒有完成或已經沒有可執行的，退回檢查 */
async function recheckRemoval() {
  typed.value = ''
  await run(buildHostJobBody(request()))
  if (step.value !== 3 || canConfirm.value) return
  clear()
  step.value = 2
}
function onUnknownMode(mode) {
  form.sourceUnknownMode = mode
  void check()
}
function toConfirm() {
  if (canConfirm.value) step.value = 3
}
function back() {
  clear()
  ack.value = false
  typed.value = ''
  if (step.value === 2) resetPrecheck()
  step.value -= 1
  // 送出被拒之後回到檢查：平台上的狀態可能已經變了
  if (step.value === 2) void check()
}
function backToAssets() {
  emit('refresh-assets')
  emit('update:modelValue', false)
}

async function onSubmit() {
  if (!canSubmit.value) return
  const res = await submit({ ...request(), confirmedRemove: precheck.value.remove }, total.value)
  if (!res) return
  if (res.ok) {
    emit('submitted', res.job)
    emit('update:modelValue', false)
    return
  }
  if (changed.value) ack.value = false
  if (error.value?.code === REMOVE_CHANGED) await recheckRemoval()
  if (['account', 'key'].includes(error.value?.placement)) {
    rejected.value = error.value
    step.value = 1
  }
}
</script>

<style scoped>
.el-checkbox,
:deep(.el-checkbox) {
  --el-checkbox-checked-text-color: var(--ot-text-primary);
}

.stepper {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 22px;
  padding: 0 0 12px;
  margin: 0;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-disabled);
  list-style: none;
  border-bottom: 1px solid var(--ot-border-subtle);
}

.stepper .done {
  color: var(--ot-success);
}

.stepper .now {
  font-weight: 600;
  color: var(--ot-primary);
}

.step {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.field-label {
  font-size: var(--ot-font-size-sm);
  font-weight: 600;
}

.muted {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  color: var(--ot-text-secondary);
}
</style>
