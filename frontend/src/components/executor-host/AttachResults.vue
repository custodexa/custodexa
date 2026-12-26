<template>
  <section data-test="attach-results">
    <table>
      <thead>
        <tr>
          <th>{{ tr('result', undefined, { n: job.item_count }) }}</th>
          <th>{{ tr('count') }}</th>
          <th>{{ tr('next') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="row in rows"
          :key="row.key"
          :data-test="'result-' + row.key"
        >
          <td>
            <strong>{{ tr(row.key) }}</strong>
            <p
              v-for="note in row.notes.filter(Boolean)"
              :key="note"
            >
              {{ note }}
            </p>
          </td>
          <td>{{ counts[row.key] }}</td>
          <td>
            <template v-if="row.ids?.length === counts[row.key]">
              <el-button
                v-preview-write
                :data-test="'attach-verify-' + row.key"
                @click="launch(row, 'verify')"
              >
                {{ tr('verify', undefined, { n: row.ids.length }) }}
              </el-button>
              <el-button
                v-if="credential?.deployable"
                v-preview-write
                :data-test="'attach-redeploy-' + row.key"
                @click="launch(row, 'redeploy')"
              >
                {{ tr('redeploy', undefined, { n: row.ids.length }) }}
              </el-button>
              <p v-if="credential?.secret_type === 'password' && row.key === 'login_failed'">
                {{ tr('passwordNote') }}
              </p>
            </template>
            <template v-else-if="row.next">
              {{ tr(row.next) }}
            </template>
          </td>
        </tr>
      </tbody>
    </table>
    <HostBatchWizard
      v-if="context"
      v-model="open"
      :job-context="context"
      :selected-ids="context.ids"
      @submitted="submitted"
      @closed="context = null"
    />
  </section>
</template>
<script setup>
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import { isTokenReason } from '@/constants/executorHostJobs'
import { failureNotes } from '@/utils/executorHostAttach'
import { actionLabel } from '@/utils/executorHostText'
import HostBatchWizard from './HostBatchWizard.vue'
const props = defineProps({ job: { type: Object, required: true } })
const emit = defineEmits(['submitted'])
const { t } = useI18n()
const tr = (k, quantity, p = {}) => t('executorHost.attach.' + k, p, quantity)
const counts = computed(() => props.job.attach_counts)
const credential = computed(() => props.job.attach_credential)
function cancelNote(job) {
  const reasons = (job.reasons || []).filter(r => r.status === 'cancelled' && r.count > 0)
  const types = new Set(reasons.map(r => r.reason_code))
  if (job.token_stop?.reason_code) types.add(job.token_stop.reason_code)
  if (job.auto_stop) types.add('EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES')
  if (types.size > 1) return tr('cancelMixed')
  if (job.token_stop || [...types].some((reason) => isTokenReason(reason))) return tr('canceltoken')
  return tr(job.auto_stop || types.has('EXECUTOR_HOST_CONSECUTIVE_AUTH_FAILURES') ? 'cancelauto' : 'cancelmanual')
}
const rows = computed(() => {
  const job = props.job
  const reason = credential.value?.deploy_block_reason
  const account = job.account_name || '—'
  const preparation = reason
    ? [
        t('assets.bulk.executor.' + reason + 'Reason', { account }),
        t('assets.bulk.executor.' + reason + 'Prepare', { account }),
      ]
    : []
  const row = (key, notes = [], next = '') => ({ key, notes, next, ids: job.attach_assets?.[key] })
  return [
    row('pending'),
    row('inventory_started', [
      tr('started'),
      job.inventory_interrupted > 0 && tr('interruptedScan', job.inventory_interrupted, { n: job.inventory_interrupted }),
    ]),
    row('inventory_not_accepted', [tr('notAccepted')], 'retryInventory'),
    row('inventory_cancelled', [tr('cancelledScan')], 'scanAgain'),
    row('login_failed', [tr('failed'), failureNotes(job), ...preparation]),
    row('untested', credential.value?.deployable ? [tr('untestedNote')] : preparation),
    row('runtime_skipped', [tr('runtime')], 'replace'),
    row('attach_failed', [tr(job.attach_interrupted ? 'registerInterrupted' : 'registerFail')], 'retryAttach'),
    row('cancelled', [cancelNote(job)], 'continue'),
    row('precheck_skipped', [tr('precheck')], 'filter'),
  ].filter((r) => counts.value[r.key] > 0)
})
const context = ref(null)
const open = ref(false)
function launch(row, action) {
  context.value = {
    id: props.job.id,
    n: row.ids.length,
    category: tr(row.key),
    categoryKey: row.key,
    credentialId: !props.job.shared_credential_hidden && props.job.shared_credential?.id,
    account: props.job.account_name,
    action,
    ids: [...row.ids],
    password: credential.value?.secret_type === 'password',
  }
  open.value = true
}
function submitted(job) {
  ElMessage.success(tr('sent', context.value.n, { id: job.id, n: context.value.n, action: actionLabel(context.value.action) }))
  emit('submitted', job)
}
</script>
<style scoped>
table {
  width: 100%;
  table-layout: fixed;
  border-collapse: collapse;
  overflow-wrap: anywhere;
}
th,
td {
  padding: 10px;
  text-align: left;
  vertical-align: top;
  border-bottom: 1px solid var(--ot-border);
}
th:nth-child(2),
td:nth-child(2) {
  width: 90px;
  text-align: right;
}
td:nth-child(2) {
  font-size: 18px;
  font-weight: 600;
}
th:last-child {
  width: 34%;
}
p {
  margin: 4px 0 0;
  color: var(--ot-text-secondary);
}
.el-button {
  white-space: normal;
  height: auto;
  line-height: 1.4;
  margin: 0 6px 6px 0;
  max-width: 100%;
}
</style>
