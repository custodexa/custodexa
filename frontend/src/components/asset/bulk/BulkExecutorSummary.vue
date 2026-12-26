<template>
  <section data-test="executor-summary">
    <b>{{ tr(remaining ? 'partial' : 'all', count, { n: count }) }}</b>
    <p>{{ tr('summary') }}</p>
    <table>
      <thead>
        <tr>
          <th
            v-for="key in ['credential', 'account', 'platform', 'adding', 'total']"
            :key="key"
            :class="{ quantity: key === 'adding' || key === 'total' }"
          >
            {{ tr(key) }}
          </th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="g in groups"
          :key="g.id"
        >
          <td>#{{ g.id }} {{ g.name }}</td>
          <td>{{ g.username }}</td>
          <td :class="{ deploy: g.deployable }">
            {{ tr(g.deployable ? 'deploy' : 'attach') }}
          </td>
          <td class="quantity">
            {{ t('assets.bulk.executor.quantity', g.add) }}
          </td>
          <td class="quantity">
            {{ t('assets.bulk.executor.quantity', g.count) }}
          </td>
        </tr>
      </tbody>
    </table>
    <p>{{ tr(!remaining ? 'allNote' : nonSSH ? 'partialNote' : 'partialNoRdp', remaining, { n: remaining, m: nonSSH }) }}</p>
  </section>
  <el-dialog
    :model-value="confirming"
    append-to-body
    destroy-on-close
    :close-on-click-modal="false"
    width="min(600px,94vw)"
    :title="t('assets.bulk.title')"
    :show-close="!busy"
    :close-on-press-escape="!busy"
    @update:model-value="cancel"
    @closed="emit('closed')"
  >
    <p>{{ t('assets.bulk.confirm', { total: summary.total, pending: summary.pending }) }}</p>
    <section
      v-for="g in groups"
      :key="g.id"
      class="risk"
    >
      <div
        v-if="before[g.id] && before[g.id] !== g.count"
        class="changed"
        role="alert"
      >
        <b>{{ tr(g.password ? 'changedPassword' : 'changedKey', undefined, { id: '#' + g.id }) }}</b>
        <p>{{ tr('changedBody', undefined, { from: before[g.id], to: g.count }) }}</p>
      </div>
      <b>#{{ g.id }} {{ g.name }} · {{ g.username }}</b>
      <p>{{ tr(g.password ? 'password' : 'key', undefined, g) }}</p>
      <p>{{ t('assetExecutor.sharedConfirm.' + (g.password ? 'leakPassword' : 'leakKey'), g, g.count) }}</p>
      <template v-if="g.password">
        <p>{{ t('assetExecutor.sharedConfirm.rotateSend', g, g.count) }}</p>
        <p>{{ t('assetExecutor.sharedConfirm.adviceKey') }}</p>
      </template>
      <el-checkbox
        :model-value="!!ack[g.id]"
        data-test="executor-ack"
        :disabled="busy"
        @update:model-value="ack[g.id] = $event"
      >
        {{ t('assetExecutor.sharedConfirm.' + (g.password ? 'checkPassword' : 'checkKey'), g, g.count) }}
      </el-checkbox>
    </section>
    <template #footer>
      <el-button
        data-test="executor-cancel"
        :disabled="busy"
        @click="cancel"
      >
        {{ t('assets.bulk.back') }}
      </el-button>
      <el-button
        type="primary"
        :disabled="!allChecked"
        :loading="busy"
        data-test="executor-submit"
        @click="allChecked && emit('submit')"
      >
        {{ t('assets.bulk.confirmOk') }}
      </el-button>
    </template>
  </el-dialog>
</template>
<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
const props = defineProps({
  preview: { type: Object, required: true },
  summary: { type: Object, required: true },
  confirming: Boolean,
  busy: Boolean,
  before: { type: Object, required: true },
})
const emit = defineEmits(['cancel', 'submit', 'closed'])
const { t } = useI18n()
const tr = (key, quantity, params = {}) => t('assets.bulk.executor.' + key, params, quantity)
const ack = ref({})
const groups = computed(() => {
  const byId = new Map()
  for (const r of props.preview.rows) {
    const id = r.values.executor_credential_id
    if (id == null) continue
    const c = r.resolved?.executor
    if (!byId.has(id))
      byId.set(id, {
        ...c,
        id,
        password: c?.deploy_block_reason === 'password',
        count: props.preview.executor_totals?.[id],
        add: 0,
      })
    byId.get(id).add++
  }
  return [...byId.values()]
})
const count = computed(() => groups.value.reduce((sum, g) => sum + g.add, 0))
const remaining = computed(() => props.summary.total - count.value)
const nonSSH = computed(() => props.preview.rows.filter((r) => r.values.protocol !== 'ssh').length)
const allChecked = computed(
  () =>
    groups.value.length > 0 &&
    groups.value.length === Object.keys(props.preview.executor_totals || {}).length &&
    groups.value.every(
      (g) => g.credential_id === g.id && Number.isInteger(g.count) && g.count >= g.add && ack.value[g.id]
    )
)
watch([groups, () => props.confirming], () => {
  ack.value = {}
})
function cancel() {
  if (!props.busy) emit('cancel')
}
</script>
<style scoped>
section {
  padding: 12px;
  border-radius: var(--ot-radius-md);
  background: var(--ot-bg-surface);
  line-height: 1.5;
  overflow-wrap: anywhere;
}
p {
  margin: 5px 0;
  color: var(--ot-text-secondary);
}
table {
  border-collapse: collapse;
  table-layout: fixed;
  width: 100%;
  font-size: 13px;
}
th,
td {
  text-align: left;
  padding: 5px;
  border-bottom: 1px solid var(--ot-border);
}
th:first-child {
  width: 38%;
}
th:nth-child(3) {
  width: 21%;
}
.deploy {
  color: var(--ot-success);
}
.risk {
  margin-top: 12px;
  border: 1px solid var(--ot-warning);
}
.quantity {
  text-align: right;
  font-variant-numeric: tabular-nums;
}
.changed {
  color: var(--ot-danger);
  background: color-mix(in srgb, var(--ot-danger) 10%, transparent);
  border: 1px solid var(--ot-danger);
  border-radius: var(--ot-radius-sm);
  padding: 8px 12px;
  margin-bottom: 12px;
}
.risk .el-checkbox {
  --el-checkbox-checked-text-color: var(--ot-text-primary);
  height: auto;
  min-height: 28px;
  white-space: normal;
}
.risk :deep(.el-checkbox__label) {
  line-height: 1.5;
}
</style>
