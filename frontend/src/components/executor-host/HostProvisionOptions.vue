<!--
  HostProvisionOptions：建立專用帳號的選項（金鑰來源、帳號名稱、來源限定、盤點）。
  單台對話框與批次精靈第 1 步共用。只回報異動（patch），表單由上層持有；
  能不能往下走由 provisionBlocker 判斷，上層把原因寫在按鈕旁。
-->
<template>
  <div class="opts">
    <div class="field">
      <div class="field-label">
        {{ t('executorHost.key.label') }}
      </div>
      <ChoiceCards
        :cards="keyCards"
        :model-value="form.keySource"
        :label="t('executorHost.key.label')"
        :disabled="disabled"
        :columns="batch ? 3 : 1"
        @update:model-value="(v) => emit('patch', { keySource: v })"
      >
        <template #generate_shared>
          <NewKeyOwnerField
            :disabled="disabled"
            @change="(o) => emit('patch', { ownership: o.owner, ownerStatus: o.status, ownerPath: o.path })"
          />
        </template>
        <template #shared>
          <SharedKeySelect
            :model-value="form.sharedCredential"
            :disabled="disabled"
            @update:model-value="(v) => emit('patch', { sharedCredential: v, sharedCredentialId: v?.id ?? null })"
          />
        </template>
      </ChoiceCards>
      <p
        v-if="keyError"
        class="hint is-danger"
        role="alert"
        data-test="key-error"
      >
        {{ keyError }}
      </p>
    </div>

    <div class="field">
      <label
        class="field-label"
        :for="accountId"
      >
        <span
          v-if="form.keySource !== 'shared'"
          class="req"
          aria-hidden="true"
        >*</span>{{ t('assetExecutor.dialog.usernameLabel') }}
      </label>
      <el-input
        :id="accountId"
        :model-value="form.keySource === 'shared' ? form.sharedCredential?.username || '' : form.accountName"
        :readonly="form.keySource === 'shared'"
        :disabled="disabled"
        :aria-invalid="accountBad ? 'true' : 'false'"
        :class="{ 'is-bad': accountBad }"
        class="mono"
        data-test="host-account-name"
        @update:model-value="(v) => emit('patch', { accountName: v })"
      />
      <p
        v-if="accountBad"
        class="hint is-danger"
        role="alert"
        data-test="host-account-error"
      >
        {{ t('executorHost.account.rule') }}
      </p>
      <p
        v-else
        class="hint"
        data-test="host-account-hint"
      >
        {{ accountHint }}
      </p>
    </div>

    <div class="field">
      <el-checkbox
        :model-value="form.restrict"
        :disabled="disabled || !sourceListCount"
        data-test="host-restrict"
        @update:model-value="(v) => emit('patch', { restrict: v === true })"
      >
        {{ t('executorHost.restrict.check') }}
      </el-checkbox>
      <p
        class="hint is-indent"
        data-test="host-restrict-hint"
      >
        {{ restrictHint }}
        <a
          v-if="sourceListCount === 0"
          :href="POLICY_LINK"
          target="_blank"
          rel="noopener"
          data-test="host-restrict-policy"
        >{{ t('executorHost.restrict.goPolicy') }}</a>
      </p>
      <HostNotice
        v-if="form.restrict"
        tone="warning"
        :title="t('executorHost.restrict.riskTitle')"
        data-test="host-restrict-risk"
      >
        <p>{{ batch ? t('executorHost.restrict.riskBatch') : t('executorHost.restrict.risk', { login: login || '—' }) }}</p>
      </HostNotice>
    </div>

    <div class="field">
      <el-checkbox
        :model-value="form.runInventory"
        :disabled="disabled"
        data-test="host-inventory"
        @update:model-value="(v) => emit('patch', { runInventory: v === true })"
      >
        {{ t(batch ? 'executorHost.inventory.checkBatch' : 'executorHost.inventory.check') }}
      </el-checkbox>
      <p
        v-if="batch"
        class="hint is-indent"
      >
        {{ t('executorHost.inventory.hintBatch') }}
      </p>
    </div>

    <HostPlanPreview
      :login="login"
      :account="form.keySource === 'shared' ? form.sharedCredential?.username || '' : form.accountName"
      :run-inventory="form.runInventory"
      :batch="batch"
    />
  </div>
</template>

<script setup>
import { computed, useId } from 'vue'
import { useI18n } from 'vue-i18n'
import { can } from '@/composables/useCapabilities'
import { isValidAccountName } from '@/constants/executorHostJobs'
import { joinSentences } from '@/utils/executorHostText'
import { POLICY_LINK } from '@/utils/executorHostForm'
import ChoiceCards from '@/components/executor-host/ChoiceCards.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import HostPlanPreview from '@/components/executor-host/HostPlanPreview.vue'
import NewKeyOwnerField from '@/components/executor-host/NewKeyOwnerField.vue'
import SharedKeySelect from '@/components/executor-host/SharedKeySelect.vue'

const props = defineProps({
  form: { type: Object, required: true },
  batch: { type: Boolean, default: false },
  login: { type: String, default: '' },
  // 安全政策目前的來源位址項數。null＝還沒讀到，不當成 0
  sourceListCount: { type: Number, default: null },
  sourceUnavailable: { type: Boolean, default: false },
  // 伺服器對帳號名稱的拒絕
  accountRejected: { type: Boolean, default: false },
  keyError: { type: String, default: '' },
  disabled: { type: Boolean, default: false },
})
const emit = defineEmits(['patch'])

const { t } = useI18n()
const accountId = useId()

const keyCards = computed(() => {
  const canCreate = can('credential:create')
  const canBind = can('credential:bind')
  const text = (key) => ({ title: t(`executorHost.key.${key}.title`), desc: t(`executorHost.key.${key}.desc`) })
  const noCreate = canCreate ? '' : t('assetExecutor.dialog.needCreate')
  const noBind = canBind ? '' : t('assetExecutor.dialog.needBind')
  return [
    { key: 'generate', ...text(props.batch ? 'generateBatch' : 'generate'), tag: t('assetExecutor.dialog.recommended'), disabled: !canCreate, reason: noCreate },
    { key: 'generate_shared', ...text(props.batch ? 'sharedNewBatch' : 'sharedNew'), disabled: !canCreate || !canBind, reason: noCreate || noBind },
    { key: 'shared', ...text('shared'), disabled: !canBind, reason: noBind },
  ]
})

const accountBad = computed(() =>
  props.form.keySource !== 'shared' && (props.accountRejected || !isValidAccountName(props.form.accountName)))
const accountHint = computed(() => {
  if (props.form.keySource === 'shared') {
    return props.form.sharedCredential
      ? t('executorHost.account.fromShared', { account: props.form.sharedCredential.username })
      : t('executorHost.account.pickKeyFirst')
  }
  return joinSentences([t('executorHost.account.hint'), props.batch ? t('executorHost.account.batchNote') : ''])
})
const restrictHint = computed(() => {
  if (props.sourceListCount === null) return t(props.sourceUnavailable ? 'executorHost.restrict.unknown' : 'executorHost.restrict.checking')
  if (props.sourceListCount === 0) return t('executorHost.restrict.empty')
  return t(props.batch ? 'executorHost.restrict.hintBatch' : 'executorHost.restrict.hint', { n: props.sourceListCount }, props.sourceListCount)
})
</script>

<style scoped>
.opts {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.field-label {
  font-size: var(--ot-font-size-sm);
  font-weight: 600;
}

.req {
  margin-right: 4px;
  color: var(--ot-danger);
}

.hint {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  color: var(--ot-text-secondary);
}

.hint.is-indent {
  padding-left: 22px;
}

.hint.is-danger {
  color: var(--ot-danger);
}

.hint a {
  color: var(--ot-primary);
}

.mono :deep(.el-input__inner) {
  font-family: var(--ot-font-mono);
}

.is-bad :deep(.el-input__wrapper) {
  box-shadow: 0 0 0 1px var(--ot-danger) inset;
}

.field :deep(.el-checkbox) {
  --el-checkbox-checked-text-color: var(--ot-text-primary);

  height: auto;
  min-height: 24px;
  white-space: normal;
}
</style>
