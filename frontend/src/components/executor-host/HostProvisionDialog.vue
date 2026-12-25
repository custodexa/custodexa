<!--
  HostProvisionDialog：單台「由平台在主機上建立」。
  開啟就以預設選項檢查一次，取得第一次連線、來源位址項數與共用金鑰的總台數；選項一變就重新檢查，
  舊的總台數與勾選一併作廢。被擋下時對話框不關，填的內容保留。
-->
<template>
  <HostDialogShell
    :model-value="modelValue"
    :title="t('executorHost.provision.title')"
    width="680px"
    :submitting="submitting"
    :note="blocker.reason || t('executorHost.provision.footNote')"
    @update:model-value="(v) => emit('update:modelValue', v)"
    @closed="emit('closed')"
  >
    <template #subtitle>
      <i18n-t
        keypath="executorHost.provision.host"
        scope="global"
      >
        <template #host>
          <span class="host-job-target">{{ host }}</span>
        </template>
      </i18n-t>
    </template>
    <div
      ref="topRef"
      tabindex="-1"
      class="top"
    >
      <HostNotice
        v-if="top"
        :tone="top.tone"
        :title="top.title"
        data-test="provision-top"
      >
        <p v-if="top.body">
          {{ top.body }}
        </p>
        <el-button
          v-if="top.recheck"
          size="small"
          data-test="precheck-again"
          @click="recheck"
        >
          {{ t('executorHost.wizard.recheck') }}
        </el-button>
      </HostNotice>
    </div>
    <HostNotice
      v-if="precheckItem?.first_contact"
      :title="t(login?.has_private_key ? 'executorHost.firstContact.oneKey' : 'executorHost.firstContact.one', { login: login?.username || '—' })"
      data-test="provision-first-contact"
    />
    <HostLoginAccountSelect
      v-model="login"
      :asset-id="assetId"
      :prefer-id="prefill?.loginAccountId || 0"
      :disabled="submitting"
    />
    <HostProvisionOptions
      :form="form"
      :login="login?.username || ''"
      :source-list-count="sourceListCount"
      :source-unavailable="!!precheckError || sourceFailed"
      :account-rejected="accountRejected"
      :key-error="error?.placement === 'key' ? error.body : ''"
      :disabled="submitting"
      @patch="patch"
    />
    <SharedTotalConfirm
      v-if="showConfirm"
      v-model="ack"
      :total="total"
      scope="one"
      :changed-from="changed ? changed.from : null"
      :disabled="submitting"
    />
    <p
      v-else-if="needsTotal && !blocker.blocked && total === null && !checking"
      class="unavailable"
      data-test="total-unavailable"
    >
      {{ t('executorHost.total.unavailable') }}
      <el-button
        link
        type="primary"
        size="small"
        @click="recheck"
      >
        {{ t('executorHost.wizard.recheck') }}
      </el-button>
    </p>
    <template #actions>
      <el-button
        :disabled="submitting"
        data-test="provision-cancel"
        @click="emit('update:modelValue', false)"
      >
        {{ t('common.cancel') }}
      </el-button>
      <el-button
        v-preview-write
        type="primary"
        :disabled="!canSubmit"
        :loading="submitting || checking"
        data-test="provision-submit"
        @click="onSubmit"
      >
        {{ t('executorHost.provision.submit') }}
      </el-button>
    </template>
  </HostDialogShell>
</template>

<script setup>
import { computed, nextTick, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import { useHostJobPrecheck } from '@/composables/useHostJobPrecheck'
import { useSourceListCount } from '@/composables/useSourceListCount'
import { useHostJobSubmit } from '@/composables/useHostJobSubmit'
import { defaultProvisionForm, provisionBlocker, provisionRequest } from '@/utils/executorHostForm'
import { buildHostJobBody, needsTotalConfirm } from '@/utils/executorHostRequest'
import HostDialogShell from '@/components/executor-host/HostDialogShell.vue'
import HostLoginAccountSelect from '@/components/executor-host/HostLoginAccountSelect.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import HostProvisionOptions from '@/components/executor-host/HostProvisionOptions.vue'
import SharedTotalConfirm from '@/components/executor-host/SharedTotalConfirm.vue'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  assetId: { type: [Number, String], required: true },
  host: { type: String, default: '' },
  // 帶入上一次的設定：{ form, loginAccountId }；沒有時用平常的預設
  prefill: { type: Object, default: null },
})
// submitted(job)：已開出工作；state-changed：這台的狀態已被別人改過，請上層重新讀取
const emit = defineEmits(['update:modelValue', 'submitted', 'state-changed', 'closed'])

const { t } = useI18n()
const form = reactive(defaultProvisionForm())
const login = ref(null)
const ack = ref(false)
const topRef = ref(null)

const { result: precheck, loading: checking, error: precheckError, canRun, problem, runLater, run, reset: resetPrecheck } = useHostJobPrecheck()
const { count: sourceListCount, failed: sourceFailed, probe, accept, reset: resetSourceCount } = useSourceListCount()
const { submitting, error, changed, submit, clear } = useHostJobSubmit()

const request = computed(() => ({
  ...provisionRequest(form),
  assetIds: [Number(props.assetId)],
  // 選的就是預設帳號時不指定，由伺服器取當下的預設
  loginAccountId: login.value && !login.value.is_default ? login.value.id : null,
}))
const blocker = computed(() => provisionBlocker(form))
const precheckItem = computed(() => precheck.value?.items?.[0] || null)
const needsTotal = computed(() => needsTotalConfirm(request.value, precheck.value, changed.value))
const total = computed(() => changed.value?.total ?? precheck.value?.shared_key_total ?? null)
// 新產生的共用金鑰只有這一台使用，畫面已經寫明，不另外勾選；台數和預期不同時才要確認
const mustAck = computed(() => form.keySource === 'shared' || (form.keySource === 'generate_shared' && total.value !== null && total.value !== 1))
const showConfirm = computed(() => needsTotal.value && !blocker.value.blocked && total.value !== null && (mustAck.value || !!changed.value))
const accountRejected = computed(() => error.value?.placement === 'account' || problem.value?.placement === 'account')

const canSubmit = computed(() => {
  if (submitting.value || !login.value || blocker.value.blocked || !canRun.value) return false
  if (error.value?.skipped || error.value?.placement === 'account') return false
  if (!needsTotal.value) return true
  return total.value !== null && (!showConfirm.value || ack.value)
})

const top = computed(() => {
  const e = error.value
  if (e?.skipped === 'EXECUTOR_HOST_SKIP_EXECUTOR_EXISTS') {
    return { tone: 'danger', title: t('executorHost.provision.stateChangedTitle'), body: t('executorHost.provision.stateChangedBody') }
  }
  if (e?.skipped) return { tone: 'danger', title: t('executorHost.single.notCreated', { reason: e.title }), body: e.body }
  if (e?.denied) return { tone: 'danger', title: t('executorHost.provision.noPermissionTitle'), body: t('executorHost.provision.noPermissionBody') }
  if (e && ['top', 'source'].includes(e.placement)) return { tone: 'danger', title: e.title || t('executorHost.provision.failedTitle'), body: e.body }
  const p = problem.value
  if (!p || p.placement === 'account') return null
  // 選了共用金鑰時，「重新檢查」在下方總台數的位置
  return { ...p, recheck: p.recheck && !needsTotal.value }
})

function patch(p) {
  Object.assign(form, p)
}

function recheck() {
  void run(buildHostJobBody(request.value))
}

watch(() => props.modelValue, (open) => {
  if (!open) {
    resetPrecheck()
    return
  }
  Object.assign(form, defaultProvisionForm(), props.prefill?.form)
  login.value = null
  ack.value = false
  resetSourceCount()
  clear()
}, { immediate: true })

// 選項變了：上一次的檢查、確認與錯誤都不再適用
const signature = computed(() => (props.modelValue && login.value ? JSON.stringify(buildHostJobBody(request.value)) : ''))
watch([signature, () => blocker.value.blocked], ([sig, isBlocked]) => {
  ack.value = false
  clear()
  if (!sig || isBlocked) {
    resetPrecheck()
    if (sig) probe([Number(props.assetId)])
    return
  }
  runLater(JSON.parse(sig), 250)
}, { immediate: true })

watch(precheck, accept)
// 同一組選項重新檢查後數字不同，也要重新勾選
watch(total, () => { ack.value = false })
watch(sourceListCount, (n) => {
  if (n === 0) form.restrict = false
})

async function onSubmit() {
  if (!canSubmit.value) return
  const res = await submit(request.value, needsTotal.value ? total.value : null)
  if (!res) return
  if (res.ok) {
    emit('submitted', res.job)
    emit('update:modelValue', false)
    return
  }
  if (changed.value) ack.value = false
  if (error.value?.skipped) emit('state-changed')
  if (error.value?.placement === 'top') {
    await nextTick()
    topRef.value?.focus?.()
  }
}
</script>

<style scoped>
.top {
  outline: none;
}

.top:empty {
  display: none;
}

.unavailable {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-warning);
}
</style>
