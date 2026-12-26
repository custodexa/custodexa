<!--
  WizardConfirmStep：批次精靈第 3 步。
  移除列出兩種情形各幾台並要求輸入台數；其他動作列摘要，用到共用金鑰時另要確認總台數。
-->
<template>
  <div class="confirm">
    <HostNotice
      v-if="error"
      tone="danger"
      focusable
      :title="error.title"
      data-test="wizard-error"
    >
      <p v-if="error.body">
        {{ error.body }}
      </p>
    </HostNotice>

    <template v-if="form.action === 'remove'">
      <RemoveHostsConfirm
        :model-value="typed"
        :kinds="{ created: result.remove?.created ?? 0, adopted: result.remove?.adopted ?? 0 }"
        :count="result.run_count"
        :skipped="result.skip_count"
        :disabled="submitting || checking"
        @update:model-value="(v) => emit('update:typed', v)"
      />
    </template>

    <template v-else>
      <dl
        class="summary"
        data-test="wizard-summary"
      >
        <div
          v-for="row in summary"
          :key="row.key"
          class="row"
          :data-test="`sum-${row.key}`"
        >
          <dt>{{ row.label }}</dt>
          <dd :class="{ mono: row.mono }">
            {{ row.value }}
          </dd>
        </div>
      </dl>
      <HostNotice
        v-if="form.action==='attach' && form.runLoginCheck && form.attachment?.secret_type==='password' && result.first_contact_count>0"
        tone="warning"
        data-test="attach-password"
        :title="t('executorHost.attach.warning',{n:result.first_contact_count}, result.first_contact_count)"
      >
        {{ t('executorHost.attach.warningBody',{n:result.first_contact_count}, result.first_contact_count) }}
      </HostNotice>
      <SharedTotalConfirm
        v-if="total !== null"
        :model-value="ack"
        :total="total"
        :password="form.action==='attach' && form.attachment?.secret_type==='password'"
        :scope="form.action!=='attach' && form.keySource === 'generate_shared' ? 'created' : 'batch'"
        :count="result.run_count"
        :changed-from="changedFrom"
        :disabled="submitting"
        @update:model-value="(v) => emit('update:ack', v)"
      />
      <p class="muted">
        {{ t(submitNote) }}
      </p>
    </template>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { credentialDisplayName } from '@/constants/credentials'
import { accountOf } from '@/utils/executorHostForm'
import { actionLabel } from '@/utils/executorHostText'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import RemoveHostsConfirm from '@/components/executor-host/RemoveHostsConfirm.vue'
import SharedTotalConfirm from '@/components/executor-host/SharedTotalConfirm.vue'

const props = defineProps({
  jobContext: { type: Object, default: null },
  importContext: { type: Object, default: null },
  form: { type: Object, required: true },
  result: { type: Object, required: true },
  // 用到共用金鑰時的總台數；沒有用到為 null
  total: { type: Number, default: null },
  changedFrom: { type: Number, default: null },
  ack: { type: Boolean, default: false },
  typed: { type: String, default: '' },
  error: { type: Object, default: null },
  submitting: { type: Boolean, default: false },
  // 重新檢查中：列出的內容還會變，先不收輸入
  checking: { type: Boolean, default: false },
})
const emit = defineEmits(['update:ack', 'update:typed'])

const { t } = useI18n()

const hostsText = computed(() => (props.result.skip_count
  ? t('executorHost.wizard.sum.hostsValue', { n: props.result.run_count, m: props.result.skip_count })
  : t('executorHost.wizard.sum.hostsAll', { n: props.result.run_count })))

const submitNote = computed(() => {
  if (props.form.action === 'attach')
    return props.form.runLoginCheck ? 'executorHost.attach.submitNote' : 'executorHost.attach.onlyNote'
  if (props.jobContext && props.form.action === 'redeploy') return 'executorHost.attach.deploySubmit'
  return props.importContext ? 'assets.bulk.executor.submitNote' : 'executorHost.wizard.submitNote'
})

function keyText() {
  const f = props.form
  if (f.action === 'redeploy' && props.jobContext?.credentialId)
    return t('assets.bulk.executor.existing', { id: '#' + props.jobContext.credentialId })
  if (f.action === 'redeploy') return t('executorHost.wizard.sum.keyExisting')
  if (f.keySource === 'shared') return t('executorHost.wizard.sum.keyShared', { name: f.sharedCredential ? credentialDisplayName(f.sharedCredential) : '—' })
  return f.keySource === 'generate_shared'
    ? t('executorHost.wizard.sum.keySharedNew', { n: props.result.run_count }, props.result.run_count)
    : t('executorHost.wizard.sum.keyGenerate')
}
const modeText = (mode) => {
  if (mode === 'apply') return t('executorHost.source.apply', { n: props.result.source_list_count }, props.result.source_list_count)
  return t(mode === 'keep' ? 'executorHost.job.meta.sourceKeep' : 'executorHost.source.none')
}

const summary = computed(() => {
  const f = props.form
  const fromImport = props.importContext && f.action === 'redeploy'
  const S = 'executorHost.wizard.sum'
  const rows = [
    {
      key: 'action',
      label: t(`${S}.action`),
      value:
        fromImport || (props.jobContext && f.action === 'redeploy')
          ? t('assets.bulk.executor.write')
          : actionLabel(f.action),
    },
    { key: 'hosts', label: t(`${S}.hosts`), value: hostsText.value },
  ]
  if (f.action === 'attach') {
    rows[1].value = t('executorHost.attach.counts', {
      n: props.result.selected_count,
      m: props.result.run_count,
      k: props.result.skip_count,
    })
    return [
      ...rows,
      {
        key: 'credential',
        label: t('executorHost.job.meta.credential'),
        value: '#' + f.attachment?.id + ' ' + f.attachment?.name,
      },
      { key: 'account', label: t(S + '.account'), value: f.attachment?.username },
      {
        key: 'contact',
        label: t('executorHost.audit.field.contact'),
        value: t(f.runLoginCheck ? 'executorHost.attach.yes' : 'executorHost.attach.no'),
      },
      {
        key: 'after',
        label: t(S + '.after'),
        value: t(f.runLoginCheck ? 'executorHost.attach.after' : 'executorHost.attach.afterOff'),
      },
    ]
  }
  if (f.action !== 'verify') {
    rows.push(
      { key: 'login', label: t(`${S}.login`), value: t('executorHost.login.batch') },
      { key: 'key', label: t(`${S}.key`), value: fromImport ? t('assets.bulk.executor.existing', props.importContext) : keyText() },
    )
  }
  if (f.action === 'provision') {
    if (f.keySource === 'generate_shared' && f.ownerPath) rows.push({ key: 'owner', label: t(`${S}.owner`), value: f.ownerPath })
    rows.push({ key: 'account', label: t(`${S}.account`), value: accountOf(f), mono: true })
    rows.push({ key: 'source', label: t(`${S}.source`), value: modeText(f.restrict ? 'apply' : 'none') })
  }
  if (f.action === 'redeploy') {
    const account = fromImport ? props.importContext.account : props.jobContext?.account
    if (account) rows.push({ key: 'account', label: t(`${S}.account`), value: account, mono: true })
    rows.push({ key: 'source', label: t(`${S}.source`), value: modeText(f.sourceMode) })
    const c = props.result.source?.unknown || 0
    if (f.sourceMode === 'keep' && c) {
      rows.push({
        key: 'unknown',
        label: t(`${S}.unknownSource`, { c }, c),
        value: f.sourceUnknownMode === 'skip' ? t('executorHost.wizard.unk.skip') : modeText(f.sourceUnknownMode),
      })
    }
  }
  const inventory = f.action !== 'redeploy' && f.runInventory
  rows.push({ key: 'after', label: t(`${S}.after`), value: fromImport ? t('assets.bulk.executor.test') : t(inventory ? `${S}.afterBoth` : `${S}.afterCheck`) })
  return rows
})
</script>

<style scoped>
.confirm {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.confirm > p {
  margin: 0;
  line-height: 1.7;
}

.confirm > p.muted {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.summary {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  background: var(--ot-bg-surface);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
}

.row {
  display: grid;
  grid-template-columns: 150px minmax(0, 1fr);
  gap: var(--ot-space-sm);
  padding: 10px 12px;
}

.row + .row {
  border-top: 1px solid var(--ot-border-subtle);
}

dt {
  color: var(--ot-text-secondary);
}

dd {
  margin: 0;
  overflow-wrap: anywhere;
}

.mono {
  font-family: var(--ot-font-mono);
}
</style>
