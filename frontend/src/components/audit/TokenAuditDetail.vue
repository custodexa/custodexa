<template>
  <div
    v-if="eligible"
    class="token-audit"
  >
    <button
      type="button"
      :disabled="busy"
      :aria-expanded="open"
      @click.stop="toggle"
    >
      {{ t('auditLogs.details') }}
    </button>
    <div
      v-if="open"
      role="status"
    >
      {{ busy ? t('common.loading') : error ? t('common.serverError') : summary }}
      <p
        v-for="field in fields"
        :key="field.key"
      >
        {{ field.label }} — {{ field.value }}
      </p>
    </div>
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { getAuditLog } from '@/api/audit'
import { hostAuditFields, hostAuditSummary } from '@/utils/executorHostAudit'
import { summaryText } from './timelineSummary'

const props = defineProps({ event: { type: Object, required: true } })
const { t } = useI18n()
// SourceID 不出站。工作台的跨類別識別固定為「類型:來源表主鍵」。
const auditId = computed(() => Number(/^audit_log:([1-9]\d*)$/.exec(props.event.id)?.[1]))
const eligible = computed(() => {
  const e = props.event
  if (e.type !== 'audit_log' || !Number.isSafeInteger(auditId.value) || !e.api_token_id) return false
  if (e.summary_code === 'timeline.audit_log.login') return e.params?.status === 'denied'
  if (e.summary_code === 'timeline.audit_log.update') return ['asset', 'executor_host_job'].includes(e.params?.resource)
  return e.summary_code === 'timeline.audit_log.inventory_scan_done'
})
const open = ref(false)
const busy = ref(false)
const error = ref(false)
const log = ref(null)
const summary = computed(() => hostAuditSummary(log.value) || summaryText(props.event))
const fields = computed(() => hostAuditFields(log.value).filter(field => field.value !== summary.value))
watch(auditId, () => {
  open.value = false
  log.value = null
})
async function toggle() {
  open.value = !open.value
  if (!open.value || log.value) return
  const id = auditId.value
  busy.value = true
  error.value = false
  try {
    const result = await getAuditLog(id)
    if (id === auditId.value) log.value = result.data || result
  } catch {
    error.value = true
  } finally {
    busy.value = false
  }
}
</script>

<style scoped>
.token-audit { white-space: normal; overflow-wrap: anywhere; }
button { color: var(--el-color-primary); background: none; border: none; cursor: pointer; padding: 0; }
</style>
