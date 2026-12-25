<!--
  HostRedeployDialog：單台重新部署；沒有部署紀錄時為「部署到主機」。
  知道目前的來源限定時預選維持；不知道就不預選，選了才能送出。
  選了接管會先關到後果確認，勾選後才送出；取消確認回到這裡，選項保留。
-->
<template>
  <HostDialogShell
    :model-value="modelValue && !adoptOpen"
    :title="t(noRecord ? 'executorHost.redeploy.titleFirst' : 'executorHost.redeploy.title')"
    :submitting="submitting"
    @update:model-value="onShell"
  >
    <template #subtitle>
      <i18n-t
        keypath="executorHost.provision.host"
        scope="global"
      >
        <template #host>
          <span class="host-job-target">{{ host }}</span>
        </template>
      </i18n-t> · {{ t('executorHost.redeploy.account', { account }) }}
    </template>
    <HostNotice
      v-if="top"
      :tone="top.tone"
      :title="top.title"
      focusable
      data-test="redeploy-top"
    >
      <p v-if="top.body">
        {{ top.body }}
      </p>
      <el-button
        v-if="top.recheck"
        size="small"
        data-test="precheck-again"
        @click="check"
      >
        {{ t('executorHost.wizard.recheck') }}
      </el-button>
    </HostNotice>
    <p class="lead">
      {{ t(noRecord ? 'executorHost.redeploy.descFirst' : 'executorHost.redeploy.desc') }}
    </p>
    <HostNotice
      v-if="precheckItem?.first_contact"
      :title="t(login?.has_private_key ? 'executorHost.firstContact.oneKey' : 'executorHost.firstContact.one', { login: login?.username || '—' })"
      data-test="redeploy-first-contact"
    />
    <HostLoginAccountSelect
      v-model="login"
      :asset-id="assetId"
      short
      :disabled="submitting"
    />
    <SourceModePicker
      v-model="sourceMode"
      :deployment="deployment"
      :source-list-count="sourceListCount"
      :source-unavailable="!!precheckError"
      :login="login?.username || ''"
      :disabled="submitting"
    />
    <div
      v-if="asksExisting"
      class="field"
    >
      <div class="field-label">
        {{ t('executorHost.redeploy.existingLabel') }}
      </div>
      <ChoiceCards
        v-model="existing"
        :cards="existingCards"
        :label="t('executorHost.redeploy.existingLabel')"
        :disabled="submitting"
      />
      <p
        v-if="noRecord"
        class="muted"
      >
        {{ t('executorHost.redeploy.existingNote') }}
      </p>
    </div>
    <template #actions>
      <el-button
        :disabled="submitting"
        @click="emit('update:modelValue', false)"
      >
        {{ t('common.cancel') }}
      </el-button>
      <el-button
        v-preview-write
        type="primary"
        :disabled="!canSubmit"
        :loading="submitting || checking"
        data-test="redeploy-submit"
        @click="onSubmit"
      >
        {{ t('executorHost.redeploy.submit') }}
      </el-button>
    </template>
  </HostDialogShell>
  <HostAdoptConfirm
    v-model="adoptOpen"
    :account="account"
    :submitting="submitting"
    @confirm="send(true)"
  />
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import { useHostJobPrecheck } from '@/composables/useHostJobPrecheck'
import { useHostJobSubmit } from '@/composables/useHostJobSubmit'
import { buildHostJobBody } from '@/utils/executorHostRequest'
import ChoiceCards from '@/components/executor-host/ChoiceCards.vue'
import HostAdoptConfirm from '@/components/executor-host/HostAdoptConfirm.vue'
import HostDialogShell from '@/components/executor-host/HostDialogShell.vue'
import HostLoginAccountSelect from '@/components/executor-host/HostLoginAccountSelect.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import SourceModePicker from '@/components/executor-host/SourceModePicker.vue'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  assetId: { type: [Number, String], required: true },
  host: { type: String, default: '' },
  account: { type: String, default: '' },
  deployment: { type: Object, default: null },
  // 主機上的帳號與接管時不同：帶出同名帳號那一題並預選接管
  readopt: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue', 'submitted', 'state-changed'])

const { t } = useI18n()
const login = ref(null)
const sourceMode = ref('')
const existing = ref('stop')
const adoptOpen = ref(false)
const sourceListCount = ref(null)

const noRecord = computed(() => !props.deployment || props.deployment.status === 'none')
const asksExisting = computed(() => noRecord.value || props.readopt)
const knownSource = computed(() => ['restricted', 'unrestricted'].includes(props.deployment?.source_state))

const { result: precheck, loading: checking, error: precheckError, canRun, problem, run, runLater, reset: resetPrecheck } = useHostJobPrecheck()
const { submitting, error, submit, clear } = useHostJobSubmit()

const request = (adopt) => ({
  action: 'redeploy',
  assetIds: [Number(props.assetId)],
  loginAccountId: login.value && !login.value.is_default ? login.value.id : null,
  sourceMode: sourceMode.value,
  sourceUnknownMode: 'skip',
  adopt,
})
const precheckItem = computed(() => precheck.value?.items?.[0] || null)
const canSubmit = computed(() =>
  !submitting.value && !!login.value && !!sourceMode.value && canRun.value && !error.value?.skipped)

const existingCards = computed(() => [
  { key: 'stop', title: t('executorHost.redeploy.stop'), desc: t('executorHost.redeploy.stopDesc') },
  { key: 'adopt', title: t('executorHost.redeploy.takeOver'), desc: t('executorHost.redeploy.takeOverDesc') },
])

const top = computed(() => {
  const e = error.value
  if (e?.skipped) return { tone: 'danger', title: t('executorHost.redeploy.skippedTitle', { reason: e.title }), body: e.body }
  if (e) return { tone: 'danger', title: e.title || t('executorHost.redeploy.failedTitle'), body: e.body }
  return problem.value
})

watch(() => props.modelValue, (open) => {
  adoptOpen.value = false
  if (!open) {
    resetPrecheck()
    return
  }
  login.value = null
  sourceMode.value = knownSource.value ? 'keep' : ''
  existing.value = props.readopt ? 'adopt' : 'stop'
  sourceListCount.value = null
  clear()
}, { immediate: true })

// 還沒選來源限定時以「不限定」檢查，只為了讀清單項數與第一次連線，不影響選擇
function checkBody() {
  const adopt = asksExisting.value && existing.value === 'adopt'
  return buildHostJobBody({ ...request(adopt), sourceMode: sourceMode.value || 'none' })
}
function check() {
  void run(checkBody())
}
watch(
  () => (props.modelValue && login.value ? JSON.stringify([login.value.id, sourceMode.value, existing.value]) : ''),
  (sig) => {
    clear()
    if (!sig) {
      resetPrecheck()
      return
    }
    runLater(checkBody(), 250)
  },
  { immediate: true },
)
watch(precheck, (r) => {
  if (r) sourceListCount.value = r.source_list_count
})

function onShell(v) {
  if (!v && !adoptOpen.value) emit('update:modelValue', false)
}

function onSubmit() {
  if (!canSubmit.value) return
  if (asksExisting.value && existing.value === 'adopt') {
    adoptOpen.value = true
    return
  }
  void send(false)
}

async function send(adopt) {
  const res = await submit(request(adopt))
  if (!res) return
  if (res.ok) {
    emit('submitted', res.job)
    emit('update:modelValue', false)
    return
  }
  // 錯誤寫在這個對話框頂端，選項保留
  adoptOpen.value = false
  if (error.value?.skipped) emit('state-changed')
}
</script>

<style scoped>
.lead,
.muted {
  margin: 0;
  line-height: 1.7;
}

.muted {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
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
</style>
