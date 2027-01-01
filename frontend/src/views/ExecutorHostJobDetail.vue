<!--
  單一工作的進度與結果。摘要與這一頁的逐台結果一起讀、都到齊才更新，台數與列表不會對不上。
  換工作、換頁、換篩選都開始新的一輪讀取，先前還沒回來的結果不會蓋上來。
-->
<template>
  <div class="host-job">
    <router-link
      class="back"
      to="/executor-host-jobs"
      data-test="job-back"
    >
      <ArrowLeft
        :size="14"
        aria-hidden="true"
      />{{ t('executorHost.jobs.title') }}
    </router-link>

    <HostStatePanel
      v-if="gone"
      kind="failed"
      :title="t('executorHost.job.notFoundTitle')"
      :hint="t('executorHost.job.notFoundBody')"
    />
    <HostStatePanel
      v-else-if="!job && error"
      kind="failed"
      :title="t('executorHost.job.loadFailedTitle')"
      :hint="t('executorHost.job.loadFailedBody')"
    >
      <el-button
        :loading="loading"
        data-test="job-reload"
        @click="restart({ keepError: true })"
      >
        {{ t('executorHost.jobs.reload') }}
      </el-button>
    </HostStatePanel>
    <HostStatePanel
      v-else-if="!job"
      kind="loading"
      :title="t('executorHost.job.loading')"
    />

    <template v-else>
      <div class="head">
        <h1 class="title">
          {{ t('executorHost.job.title', { id: job.id, action: actionLabel(job.action) }) }}
          <StatusTag
            :type="status.type"
            data-test="job-status"
          >
            {{ t(`executorHost.jobStatus.${status.key}`) }}
          </StatusTag>
        </h1>
        <el-button
          v-if="job.can_cancel && job.counts.queued > 0"
          v-preview-write
          type="danger"
          plain
          data-test="job-cancel"
          @click="cancelOpen = true"
        >
          {{ t('executorHost.job.cancelButton', { n: job.counts.queued }, job.counts.queued) }}
        </el-button>
      </div>
      <dl
        class="meta"
        data-test="job-meta"
      >
        <div
          v-for="row in meta"
          :key="row.key"
          :data-test="`meta-${row.key}`"
        >
          <dt>{{ t(`executorHost.job.meta.${row.key}`) }}</dt>
          <dd
            :class="{ mono: row.mono }"
            :title="row.time ? formatDateTime(row.time) : undefined"
          >
            <JobInitiator
              v-if="row.key === 'by' && job.api_token"
              :job="job"
            />
            <template v-else>
              {{ row.time ? jobTime(row.time) : row.value }}
            </template>
          </dd>
        </div>
        <div v-if="job.first_trust && (job.action!=='attach' || job.run_login_check)">
          <dt>{{ t('executorHost.firstTrust.metaLabel') }}</dt>
          <dd>
            <el-button
              link
              type="primary"
              @click="trustSection?.scroll()"
            >
              {{ t('executorHost.firstTrust.metaValue', { count: job.first_trust.first + job.first_trust.late }) }}
            </el-button>
          </dd>
        </div>
        <div v-if="job.retry_of_job_id">
          <router-link
            class="link"
            :to="`/executor-host-jobs/${job.retry_of_job_id}`"
            data-test="job-retry-of"
          >
            {{ t('executorHost.jobs.retryOf', { id: job.retry_of_job_id }) }}
          </router-link>
        </div>
        <div v-if="job.retry_of_api_token">
          {{ t('executorHost.token.origin', { name: tokenName(job.retry_of_api_token) }) }}
        </div>
      </dl>

      <div
        v-if="active"
        class="progress"
        data-test="job-progress"
      >
        <div class="progress-text">
          <strong>{{ job.action === 'attach' && job.attach_counts?.precheck_skipped ? t('executorHost.attach.progress', {m:job.item_count-job.attach_counts.precheck_skipped,d:finished-job.attach_counts.precheck_skipped,r:job.item_count-finished,k:job.attach_counts.precheck_skipped}) : t('executorHost.job.progress', { done: finished, left: job.item_count - finished }) }}</strong>
          <span>{{ t('executorHost.job.autoUpdate') }}</span>
        </div>
        <JobCountBar
          :counts="job.counts"
          :total="job.item_count"
        />
      </div>

      <JobNotices :job="job" />

      <div
        v-if="job.auto_stop || job.can_retry || canExportDebug(job)"
        class="acts"
      >
        <el-button
          v-if="job.auto_stop"
          type="primary"
          tag="a"
          href="/credentials"
          target="_blank"
          rel="noopener"
          data-test="job-open-credentials"
        >
          <ArrowRight
            :size="14"
            aria-hidden="true"
            class="btn-icon"
          />{{ t('executorHost.job.stop.openCredentials') }}
        </el-button>
        <template v-if="job.can_retry">
          <el-button
            v-preview-write
            :type="!job.auto_stop && note.primary ? 'primary' : 'default'"
            data-test="job-retry"
            @click="retryOpen = true"
          >
            {{ t('executorHost.job.retry') }}
          </el-button>
          <span
            v-if="!job.auto_stop || job.api_token"
            class="muted"
            data-test="job-retry-note"
          >{{ joinSentences([!job.auto_stop && note.text, job.api_token && t('executorHost.token.byWhoever')]) }}</span>
        </template>
        <JobDebugExport
          v-if="canExportDebug(job)"
          :key="job.id"
          :job="job"
        />
      </div>
      <AttachResults
        v-if="job.status === 'completed' && job.action === 'attach' && job.attach_counts"
        :key="job.id"
        :job="job"
        @submitted="created=>router.push('/executor-host-jobs/'+created.id)"
      />
      <JobReasonTable
        v-else-if="!job.auto_stop && reasonGroups.length"
        :groups="reasonGroups"
        :action="job.action"
        @only="showOnly"
      />

      <JobFirstTrust
        v-if="job.first_trust && (job.action!=='attach' || job.run_login_check)"
        ref="trustSection"
        :job="job"
      />

      <JobStaleNotice
        v-if="error && items"
        :loaded-at="loadedAt"
        :loading="loading"
        @update="restart({ keepError: true })"
      />

      <JobStatusTiles
        :model-value="filter.status"
        :job="job"
        @update:model-value="pickStatus"
      />
      <div
        ref="filterRow"
        class="filter"
      >
        <label :for="reasonId">{{ t('executorHost.job.reason') }}</label>
        <el-select
          :id="reasonId"
          :model-value="reasonValue"
          :placeholder="t('executorHost.job.reasonAll')"
          :empty-values="[null, undefined, '']"
          clearable
          class="reason-select"
          data-test="job-reason-select"
          @update:model-value="pickReason"
        >
          <el-option
            v-for="o in reasonOptions"
            :key="o.value"
            :value="o.value"
            :label="o.label"
          />
        </el-select>
        <span
          v-if="job.action==='attach'"
          class="muted"
        >{{ t('executorHost.attach.filterHint') }}</span>
      </div>
      <HostNotice
        v-if="job.out_of_scope_asset_count > 0"
        data-test="job-out-of-scope"
      >
        <p>{{ t('executorHost.job.outOfScope', { n: job.out_of_scope_asset_count }, job.out_of_scope_asset_count) }}</p>
      </HostNotice>

      <HostStatePanel
        v-if="!items && error"
        kind="failed"
        :title="t('executorHost.job.itemsFailed')"
        :hint="t('executorHost.job.loadFailedBody')"
      >
        <el-button
          :loading="loading"
          data-test="items-reload"
          @click="restart({ keepError: true })"
        >
          {{ t('executorHost.jobs.reload') }}
        </el-button>
      </HostStatePanel>
      <HostStatePanel
        v-else-if="!items"
        kind="loading"
        :title="t('executorHost.job.loading')"
      />
      <HostStatePanel
        v-else-if="!items.length"
        kind="empty"
        :title="t('executorHost.job.noMatch')"
        :hint="filtered ? t('executorHost.job.noMatchFilters', { filters: filterText }) : ''"
      >
        <el-button
          v-if="filtered"
          data-test="job-clear-filters"
          @click="setFilter({})"
        >
          {{ t('executorHost.job.clearFilters') }}
        </el-button>
      </HostStatePanel>
      <template v-else>
        <JobItemsTable
          :items="items"
          :job="job"
        />
        <JobPager
          :page="page"
          :page-size="PAGE_SIZE"
          :shown="items.length"
          :total="itemTotal"
          @update:page="goPage"
        >
          {{ t('executorHost.job.sorted') }}
        </JobPager>
      </template>

      <HostConfirmDialog
        v-model="cancelOpen"
        :title="t('executorHost.job.cancelTitle', { n: job.counts.queued }, job.counts.queued)"
        tone="warning"
        :cancel-text="t('executorHost.job.cancelNo')"
        :confirm-text="t('executorHost.job.cancelYes', { n: job.counts.queued }, job.counts.queued)"
        :disabled="!job.counts.queued"
        :submitting="cancelling"
        :error="cancelError"
        data-test="cancel-dialog"
        @confirm="onCancel"
      >
        <p>{{ t('executorHost.job.cancelBody1', { n: job.counts.queued, m: job.counts.running }, job.counts.queued) }}</p>
        <p class="muted">
          {{ t('executorHost.job.cancelBody2') }}
        </p>
      </HostConfirmDialog>
      <JobRetryDialog
        v-model="retryOpen"
        :job="job"
        @submitted="onRetried"
        @refresh="restart({ keepError: true })"
      />
    </template>
  </div>
</template>

<script setup>
import JobInitiator from '@/components/executor-host/JobInitiator.vue'
import { computed, reactive, ref, useId, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { ArrowLeft, ArrowRight } from 'lucide-vue-next'
import { cancelHostJob, getHostJob, listHostJobItems } from '@/api/executorHostJobs'
import { useJobPoller } from '@/composables/useJobPoller'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import { isHostJobActive, jobStatusView } from '@/constants/executorHostJobs'
import { canExportDebug } from '@/utils/executorHostDebugExport'
import { hostJobError } from '@/utils/executorHostRequest'
import { actionLabel, joinList, joinSentences } from '@/utils/executorHostText'
import { tokenName, groupView, jobMeta, reasonTitle, retryNote } from '@/utils/executorHostJobView'
import { jobTime } from '@/utils/executorHostTime'
import { formatDateTime } from '@/utils/format'
import HostConfirmDialog from '@/components/executor-host/HostConfirmDialog.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import HostStatePanel from '@/components/executor-host/HostStatePanel.vue'
import JobDebugExport from '@/components/executor-host/JobDebugExport.vue'
import JobCountBar from '@/components/executor-host/JobCountBar.vue'
import JobItemsTable from '@/components/executor-host/JobItemsTable.vue'
import JobNotices from '@/components/executor-host/JobNotices.vue'
import JobPager from '@/components/executor-host/JobPager.vue'
import JobFirstTrust from '@/components/executor-host/JobFirstTrust.vue'
import AttachResults from '@/components/executor-host/AttachResults.vue'
import {attachReason} from '@/utils/executorHostAttach'
import JobReasonTable from '@/components/executor-host/JobReasonTable.vue'
import JobRetryDialog from '@/components/executor-host/JobRetryDialog.vue'
import JobStaleNotice from '@/components/executor-host/JobStaleNotice.vue'
import JobStatusTiles from '@/components/executor-host/JobStatusTiles.vue'
import StatusTag from '@/components/executor-host/StatusTag.vue'

const PAGE_SIZE = 50

const { t } = useI18n()
const route = useRoute()
const trustSection = ref(null)
watch([trustSection, () => route.hash], ([section, hash]) => {
  if (hash === '#first-trust') section?.scroll()
}, { flush: 'post' })
const router = useRouter()
const reasonId = `job-reason-${useId()}`

const job = ref(null)
// null＝目前的篩選與頁次還沒有讀到
const items = ref(null)
const itemTotal = ref(0)
const page = ref(1)
const filter = reactive({ status: '', reason: '', category: '' })
// 指定登入帳號時摘要不帶名稱，由項目讀到後記著（換篩選後那一頁可能沒有項目）
const loginName = ref('')
const filterRow = ref(null)
const cancelOpen = ref(false)
const cancelling = ref(false)
const cancelError = ref(null)
const retryOpen = ref(false)

const { loading, error, loadedAt, restart, stop } = useJobPoller({
  // 先摘要、後逐台：摘要說結束時，逐台結果一定是結束之後讀的，不會停在執行中
  load: async (isCurrent) => {
    const { id } = route.params
    const query = {
      page: page.value, page_size: PAGE_SIZE, status: filter.status, reason_code: filter.reason, category: filter.category,
    }
    const summary = await getHostJob(id)
    return isCurrent() ? [summary, await listHostJobItems(id, query)] : null
  },
  apply: ([summary, list]) => {
    job.value = summary.data
    items.value = list.data || []
    itemTotal.value = list.total || 0
    const named = items.value.find((i) => i.login_account?.origin === 'specified' && i.login_account.username)
    if (named) loginName.value = named.login_account.username
  },
  isActive: ([summary]) => isHostJobActive(summary.data),
})

const active = computed(() => isHostJobActive(job.value))
const gone = computed(() => [400, 403, 404].includes(error.value?.response?.status)
  && (!job.value || error.value.response.data?.code === 'NOTFOUND_EXECUTOR_HOST_JOB' || error.value.response.status === 403))
const status = computed(() => jobStatusView(job.value))
const meta = computed(() => jobMeta(job.value, loginName.value))
const finished = computed(() => job.value.item_count - (job.value.counts.queued || 0) - (job.value.counts.running || 0))
const note = computed(() => retryNote(job.value.retry_groups || []))
const reasonGroups = computed(() => (job.value.retry_groups || []).filter((g) => g.category !== 'not_started'))

watch(() => route.params.id, (id) => {
  job.value = null
  loginName.value = ''
  cancelOpen.value = false
  retryOpen.value = false
  if (id) setFilter({})
  else stop()
}, { immediate: true })

// 工作結束後不再有排隊中與執行中的計數格，留在那個篩選會只看到空表
watch(active, (now, before) => {
  if (before && !now && ['queued', 'running'].includes(filter.status)) setFilter({})
})
// 自動更新期間符合的台數變少，原本的頁次已經不存在
watch(items, (rows) => {
  if (rows && !rows.length && itemTotal.value > 0 && page.value > 1) goPage(Math.ceil(itemTotal.value / PAGE_SIZE))
})

function goPage(p) {
  page.value = p
  items.value = null
  void restart()
}

function setFilter({ status: s = '', reason = '', category = '' }) {
  Object.assign(filter, { status: s, reason, category })
  goPage(1)
}

const filtered = computed(() => !!(filter.status || filter.reason || filter.category))
const optionValue = (code, category = '') => (category ? `${category}|${code}` : code)
const reasonValue = computed(() => (filter.reason ? optionValue(filter.reason, filter.category) : ''))

const reasonOptions = computed(() => {
  const codes = (job.value.reasons || [])
    .filter((r) => !filter.status || r.status === filter.status)
    .map((r) => r.reason_code)
  if (filter.reason && !filter.category) codes.push(filter.reason)
  const options = [...new Set(codes)].map((code) => ({ value: code, label: titleFor(code) }))
  // 由「只看這幾台」帶進來的條件同時含類別：同一個原因可能分在兩類
  if (filter.category) options.push({ value: reasonValue.value, label: categoryReason() })
  return options
})

function titleFor(code) {
  return (job.value?.action === 'attach' && attachReason(code)) || reasonTitle(code)
}
function categoryReason() {
  const group = { category: filter.category, reason_code: filter.reason }
  return joinList([
    groupView(group, [], job.value.action).title,
    t(`executorHost.job.filterCategory.${filter.category}`),
  ])
}

const filterText = computed(() =>
  joinList([
    filter.status ? t(`executorHost.itemStatus.${filter.status}`) : t('executorHost.job.filterAll'),
    filter.category ? categoryReason() : filter.reason ? titleFor(filter.reason) : t('executorHost.job.reasonAll'),
  ])
)

function pickStatus(s) {
  const keep = !filter.category && filter.reason
    && (!s || (job.value.reasons || []).some((r) => r.status === s && r.reason_code === filter.reason))
  setFilter({ status: s, reason: keep ? filter.reason : '' })
}

function pickReason(value) {
  if (value && value === reasonValue.value) return
  setFilter({ status: filter.status, reason: value || '' })
}

function showOnly(group) {
  setFilter({ reason: group.reason_code, category: group.category })
  filterRow.value?.scrollIntoView?.({ behavior: 'smooth', block: 'start' })
}

watch(cancelOpen, () => { cancelError.value = null })

async function onCancel() {
  if (cancelling.value) return
  cancelling.value = true
  cancelError.value = null
  const id = job.value.id
  try {
    const { data } = await cancelHostJob(id)
    ElMessage.success(data.running_count > 0
      ? t('executorHost.job.cancelDone', { n: data.cancelled_count, m: data.running_count }, data.cancelled_count)
      : t('executorHost.job.cancelDoneEnded', { n: data.cancelled_count }, data.cancelled_count))
    cancelOpen.value = false
  } catch (err) {
    if (err?.response?.data?.code === 'RULE_EXECUTOR_HOST_JOB_NOTHING_QUEUED') {
      ElMessage.info(t('executorHost.job.cancelNothing'))
      cancelOpen.value = false
    } else {
      cancelError.value = {
        title: t('executorHost.job.cancelFailed'),
        ...(err?.response ? { body: hostJobError(err).body } : { title: t('executorHost.job.cancelNoResponse'), body: '' }),
      }
    }
  } finally {
    cancelling.value = false
  }
  if (job.value?.id === id) void restart({ keepError: true })
}

function onRetried(created) {
  ElMessage.success(job.value.api_token
    ? t('executorHost.token.toast', { id: created.id, count: created.item_count }, created.item_count)
    : t('executorHost.job.retryDone', { id: created.id, n: created.item_count }, created.item_count))
  void router.push(`/executor-host-jobs/${created.id}`)
}
</script>

<style scoped>
.host-job {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.back,
.link {
  color: var(--ot-primary);
  text-decoration: none;
}

.back {
  display: inline-flex;
  gap: 4px;
  align-items: center;
  align-self: flex-start;
  font-size: var(--ot-font-size-sm);
}

.back:hover,
.link:hover {
  text-decoration: underline;
}

.head {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ot-space-sm) var(--ot-space-md);
  align-items: center;
  justify-content: space-between;
}

.title {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 10px;
  align-items: center;
  margin: 0;
  font-size: var(--ot-font-size-xl);
  font-weight: 600;
}

.meta {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 22px;
  margin: 0;
  font-size: var(--ot-font-size-sm);
}

.meta > div {
  display: flex;
  gap: 6px;
}

.meta dt {
  flex: none;
  color: var(--ot-text-secondary);
}

.meta dd {
  margin: 0;
  overflow-wrap: anywhere;
}

.mono {
  font-family: var(--ot-font-mono);
}

.progress {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.progress-text {
  display: flex;
  flex-wrap: wrap;
  gap: 2px var(--ot-space-md);
  justify-content: space-between;
  font-size: var(--ot-font-size-sm);
}

.progress-text span,
.muted {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.acts {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ot-space-sm) 12px;
  align-items: center;
}

.acts :deep(.el-button + .el-button) {
  margin-left: 0;
}

.btn-icon {
  margin-right: 6px;
}

.filter {
  display: flex;
  gap: 10px;
  align-items: center;
  font-size: var(--ot-font-size-sm);
}

.filter label {
  flex: none;
  color: var(--ot-text-secondary);
}

.reason-select {
  width: 300px;
  max-width: 100%;
}
</style>
