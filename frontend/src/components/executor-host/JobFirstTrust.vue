<template>
  <section
    id="first-trust"
    ref="section"
    class="trust"
  >
    <h3>{{ t('executorHost.firstTrust.title', { count }, count) }}</h3>
    <p
      v-if="description"
      class="desc"
    >
      {{ description }}
    </p>
    <output v-if="loading">
      {{ t('executorHost.firstTrust.loading') }}
    </output>
    <div
      v-else-if="failed"
      role="alert"
    >
      <strong>{{ t('executorHost.firstTrust.loadFailed') }}</strong>
      <p>{{ t('executorHost.firstTrust.loadFailedHint', { count }, count) }}</p>
      <el-button @click="load">
        {{ t('executorHost.jobs.reload') }}
      </el-button>
    </div>
    <template v-else-if="rows.length">
      <table>
        <thead>
          <tr>
            <th>{{ t('executorHost.job.col.asset') }}</th>
            <th
              v-for="col in ['address', 'fingerprint', 'setBy', 'at']"
              :key="col"
            >
              {{ t('executorHost.firstTrust.col.' + col) }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="{ id, asset, first_trust: record } in rows"
            :key="id"
          >
            <td>
              {{ asset.name }}
              <HostNameText
                v-if="asset.host"
                :host="asset.host"
              />
              <div
                v-if="record.after_submit"
                class="late"
              >
                {{ lateLabel }}
              </div>
            </td>
            <td>{{ hostAddress(record) }}</td>
            <td class="mono">
              {{ record.algorithm }}<br>{{ record.fingerprint }}
            </td>
            <td>{{ record.address_token_name || '—' }}</td>
            <td>{{ formatDateTime(record.at) }}</td>
          </tr>
        </tbody>
      </table>
      <JobPager
        v-model:page="page"
        :page-size="pageSize"
        :shown="rows.length"
        :total="total"
      >
        {{ t('executorHost.firstTrust.order') }}
      </JobPager>
    </template>
    <div v-else-if="!summary.pending && !summary.no_key && !summary.not_contacted && !summary.mismatch && !summary.out_of_scope_asset_count">
      <strong>{{ t(scoped ? 'executorHost.firstTrust.emptyScoped' : 'executorHost.firstTrust.empty') }}</strong>
      <p v-if="!summary.no_record">
        {{ t(scoped ? 'executorHost.firstTrust.emptyHintScoped' : 'executorHost.firstTrust.emptyHint') }}
      </p>
    </div>
    <p
      v-if="summary.out_of_scope_asset_count"
      class="desc"
    >
      {{ t('executorHost.firstTrust.outOfScope', { count: summary.out_of_scope_asset_count }, summary.out_of_scope_asset_count) }}
    </p>
  </section>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { currentLocale, t } from '@/i18n'
import { listHostJobItems } from '@/api/executorHostJobs'
import { formatDateTime } from '@/utils/format'
import { hostAddress } from '@/utils/executorHostAudit'
import { joinSentences } from '@/utils/executorHostText'
import HostNameText from './HostNameText.vue'
import JobPager from './JobPager.vue'

const props = defineProps({ job: { type: Object, required: true } })
const section = ref()
defineExpose({ scroll: () => section.value?.scrollIntoView?.() })
const summary = computed(() => props.job.first_trust)
const count = computed(() => summary.value.first + summary.value.late)
// 工作層才涵蓋所有範圍外資產，首次記錄小計為零仍可能有其他看不到的台。
const scoped = computed(() => props.job.out_of_scope_asset_count !== 0 || summary.value.out_of_scope_asset_count > 0)
const description = computed(() => {
  const s = summary.value
  // 送出時已有紀錄的台不在六類統計內，不能由零推論核對結果。
  if (!s.no_record && !s.late && !s.out_of_scope_asset_count) return ''
  const intro = s.no_record ? (scoped.value ? 'descScoped' : 'desc') : (scoped.value ? 'descNoneScoped' : 'descNone')
  const parts = Object.entries({
    first: s.first, reused: s.reused, mismatch: s.mismatch, noKey: s.no_key, notContacted: s.not_contacted, pending: s.pending,
  }).filter(([, n]) => n > 0).map(([key, n]) => t('executorHost.firstTrust.part.' + key, { count: n }))
  const zh = currentLocale() === 'zh-TW'
  const categories = zh && parts.length ? parts.join('；') + '。' : joinSentences(parts)
  return joinSentences([
    t('executorHost.firstTrust.' + intro, { no_record: s.no_record }, s.no_record),
    categories,
    s.late && t(parts.length ? 'executorHost.firstTrust.part.lateExtra' : 'executorHost.firstTrust.part.late', { count: s.late }, s.late),
    count.value && t('executorHost.firstTrust.check'),
  ])
})
const lateLabel = computed(() => t('systemAlerts.detail.firstTrustKindValue').split('\n')[0])

const pageSize = 20
const page = ref(1)
const rows = ref([])
const total = ref(0)
const loading = ref(false)
const failed = ref(false)
let sequence = 0
async function load() {
  const seq = ++sequence
  failed.value = false
  loading.value = !!count.value
  rows.value = []
  if (!count.value) return
  try {
    const result = await listHostJobItems(props.job.id, { first_trust: true, page: page.value, page_size: pageSize })
    if (seq !== sequence) return
    rows.value = result.data || []
    total.value = result.total
    failed.value = !rows.value.length
  } catch {
    if (seq === sequence) failed.value = true
  } finally {
    if (seq === sequence) loading.value = false
  }
}
watch(() => props.job.id, () => { page.value = 1 })
watch([() => props.job.id, count, page], load, { immediate: true })
</script>

<style scoped>
output { display: block; }
.trust {
  min-width: 0;
  padding: var(--ot-space-md);
  border: 1px solid var(--ot-border);
  border-radius: 6px;
  overflow-wrap: anywhere;
  line-height: 1.6;
}
h3 { margin: 0; font-size: var(--ot-font-size-md); }
.desc { margin: var(--ot-space-sm) 0; color: var(--ot-text-secondary); }
table { table-layout: fixed; border-collapse: collapse; width: 100%; margin-bottom: var(--ot-space-sm); }
th, td { padding: 8px; text-align: start; vertical-align: top; border-bottom: 1px solid var(--ot-border); }
th { background: var(--ot-bg-elevated); color: var(--ot-text-secondary); font-weight: 500; }
th:nth-child(3) { width: 26%; }
.mono { font-family: monospace; }
.late { font-size: var(--ot-font-size-sm); color: var(--ot-text-secondary); }
</style>
