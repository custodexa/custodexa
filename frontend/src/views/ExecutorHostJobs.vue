<!--
  工作清單：平台在主機上建立、重新部署、移除專用帳號，或批次測試登入與盤點的紀錄，依編號新到舊。
  讀取中、讀取失敗、沒有工作分開呈現；讀取失敗不寫成 0 筆，也不留著舊的分頁。
-->
<template>
  <div class="host-jobs">
    <PageHeader
      :title="t('executorHost.jobs.title')"
      :description="t('executorHost.jobs.desc')"
    >
      <template #actions>
        <el-button
          :loading="loading && rows !== null"
          data-test="jobs-refresh"
          @click="restart({ keepError: true })"
        >
          <RefreshCw
            :size="14"
            aria-hidden="true"
            class="btn-icon"
          />{{ t('common.refresh') }}
        </el-button>
      </template>
    </PageHeader>

    <HostStatePanel
      v-if="failed"
      kind="failed"
      :title="t('executorHost.jobs.failedTitle')"
      :hint="t('executorHost.jobs.failedBody')"
    >
      <el-button
        :loading="loading"
        data-test="jobs-reload"
        @click="restart({ keepError: true })"
      >
        {{ t('executorHost.jobs.reload') }}
      </el-button>
    </HostStatePanel>
    <HostStatePanel
      v-else-if="rows === null"
      kind="loading"
      :title="t('executorHost.jobs.loading')"
    />
    <HostStatePanel
      v-else-if="!rows.length"
      kind="empty"
      :title="t('executorHost.jobs.emptyTitle')"
      :hint="t('executorHost.jobs.emptyBody')"
    >
      <el-button
        data-test="jobs-go-assets"
        @click="router.push('/assets')"
      >
        {{ t('executorHost.jobs.goAssets') }}
      </el-button>
    </HostStatePanel>
    <template v-else>
      <JobStaleNotice
        v-if="error"
        :loaded-at="loadedAt"
        :loading="loading"
        @update="restart({ keepError: true })"
      />
      <el-table
        :data="rows"
        row-key="id"
        data-test="jobs-table"
      >
        <el-table-column
          :label="t('executorHost.jobs.col.job')"
          width="72"
        >
          <template #default="{ row }">
            <span class="mono">#{{ row.id }}</span>
          </template>
        </el-table-column>
        <el-table-column
          :label="t('executorHost.jobs.col.action')"
          min-width="128"
        >
          <template #default="{ row }">
            <div class="action">
              <span>{{ actionLabel(row.action) }}</span>
              <StatusTag
                :type="jobStatusView(row).type"
                data-test="job-status"
              >
                {{ t(`executorHost.jobStatus.${jobStatusView(row).key}`) }}
              </StatusTag>
            </div>
            <HostNameText
              v-if="row.single_asset"
              :host="row.single_asset.host || row.single_asset.name"
            />
            <div
              v-if="row.retry_of_job_id"
              class="sub"
              data-test="job-retry-of"
            >
              {{ t('executorHost.jobs.retryOf', { id: row.retry_of_job_id }) }}
            </div>
            <div
              v-if="row.retry_of_api_token"
              class="sub"
            >
              {{ t('executorHost.token.origin', { name: row.retry_of_api_token.name }) }}
            </div>
          </template>
        </el-table-column>
        <el-table-column
          :label="t('executorHost.jobs.col.hosts')"
          width="64"
          prop="item_count"
        />
        <el-table-column
          :label="t('executorHost.jobs.col.results')"
          min-width="120"
        >
          <template #default="{ row }">
            <div
              class="counts"
              data-test="job-counts"
            >
              <span
                v-for="c in countsOf(row)"
                :key="c.key"
                :class="`is-${c.key}`"
              >{{ t('executorHost.jobs.count', { status: t(`executorHost.itemStatus.${c.key}`), n: c.n }) }}</span>
            </div>
            <JobCountBar
              :counts="row.counts"
              :total="row.item_count"
            />
            <div
              v-if="row.out_of_scope_asset_count > 0"
              class="sub"
              data-test="job-out-of-scope"
            >
              {{ t('executorHost.job.outOfScope', { n: row.out_of_scope_asset_count }, row.out_of_scope_asset_count) }}
            </div>
          </template>
        </el-table-column>
        <el-table-column
          :label="t('executorHost.jobs.col.by')"
          min-width="100"
        >
          <template #default="{ row }">
            <JobInitiator
              v-if="row.api_token"
              :job="row"
            />
            <template v-else>
              {{ row.initiated_by_name }}
            </template>
          </template>
        </el-table-column>
        <el-table-column
          v-for="col in timeCols"
          :key="col.field"
          :label="col.label"
          min-width="98"
        >
          <template #default="{ row }">
            <span
              class="time"
              :title="row[col.field] ? formatDateTime(row[col.field]) : undefined"
            >{{ jobTime(row[col.field]) }}</span>
          </template>
        </el-table-column>
        <el-table-column
          :label="t('executorHost.jobs.col.actions')"
          width="76"
        >
          <template #default="{ row }">
            <router-link
              class="link"
              :to="linkOf(row)"
              :aria-label="`${t('executorHost.jobs.view')} #${row.id}`"
            >
              {{ t('executorHost.jobs.view') }}
            </router-link>
          </template>
        </el-table-column>
      </el-table>
      <JobPager
        :page="page"
        :page-size="PAGE_SIZE"
        :shown="rows.length"
        :total="total"
        @update:page="goPage"
      />
    </template>
  </div>
</template>

<script setup>
import JobInitiator from '@/components/executor-host/JobInitiator.vue'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { RefreshCw } from 'lucide-vue-next'
import { listHostJobs } from '@/api/executorHostJobs'
import { useJobPoller } from '@/composables/useJobPoller'
import { isHostJobActive, jobStatusView } from '@/constants/executorHostJobs'
import { actionLabel } from '@/utils/executorHostText'
import { jobTime } from '@/utils/executorHostTime'
import { formatDateTime } from '@/utils/format'
import PageHeader from '@/components/PageHeader.vue'
import HostNameText from '@/components/executor-host/HostNameText.vue'
import HostStatePanel from '@/components/executor-host/HostStatePanel.vue'
import JobCountBar from '@/components/executor-host/JobCountBar.vue'
import JobPager from '@/components/executor-host/JobPager.vue'
import JobStaleNotice from '@/components/executor-host/JobStaleNotice.vue'
import StatusTag from '@/components/executor-host/StatusTag.vue'

const PAGE_SIZE = 20
const POLL_MS = 10000

const { t } = useI18n()
const router = useRouter()
const rows = ref(null)
const total = ref(0)
const page = ref(1)

const { loading, error, loadedAt, restart } = useJobPoller({
  load: () => listHostJobs({ page: page.value, page_size: PAGE_SIZE }),
  apply: (res) => {
    rows.value = res.data || []
    total.value = res.total || 0
  },
  isActive: (res) => (res.data || []).some(isHostJobActive),
  interval: POLL_MS,
})

// 沒有權限時不留著先前的內容；其他失敗保留已讀到的，另外寫明停在什麼時候
const failed = computed(() => !!error.value && (rows.value === null || error.value.response?.status === 403))
const timeCols = computed(() => [
  { field: 'created_at', label: t('executorHost.jobs.col.submitted') },
  { field: 'ended_at', label: t('executorHost.jobs.col.ended') },
])

const COUNT_ORDER = ['succeeded', 'failed', 'interrupted', 'running', 'queued', 'skipped', 'cancelled']
const countsOf = (row) => COUNT_ORDER.map((key) => ({ key, n: row.counts?.[key] || 0 })).filter((c) => c.n > 0)
const linkOf = (row) => `/executor-host-jobs/${row.id}`

function goPage(p) {
  page.value = p
  rows.value = null
  void restart()
}

onMounted(() => restart())
</script>

<style scoped>
.host-jobs {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.btn-icon {
  margin-right: 6px;
}

.link {
  color: var(--ot-primary);
  text-decoration: none;
}

.link:hover {
  text-decoration: underline;
}

.mono {
  font-family: var(--ot-font-mono);
}

.action {
  display: flex;
  flex-wrap: wrap;
  gap: 2px 6px;
  align-items: center;
}

.sub,
.time {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.time {
  font-variant-numeric: tabular-nums;
}

.counts {
  display: flex;
  flex-wrap: wrap;
  gap: 0 12px;
  margin-bottom: 4px;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.counts .is-succeeded {
  color: var(--ot-success);
}

.counts .is-failed {
  color: var(--ot-danger);
}

.counts .is-interrupted {
  color: var(--ot-warning);
}
</style>
