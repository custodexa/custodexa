<!-- JobItemsTable：進度頁的逐台表。排序由伺服器決定；同一台展開的內容在自動更新後保留。 -->
<template>
  <el-table
    :data="items"
    row-key="id"
    class="items-table"
    data-test="job-items"
  >
    <el-table-column
      :label="t('executorHost.job.col.asset')"
      min-width="140"
    >
      <template #default="{ row }">
        <div class="asset">
          <span class="name">{{ row.asset.name }}</span>
          <span
            v-if="row.asset.deleted"
            class="deleted"
          >{{ t('executorHost.deletedAsset') }}</span>
          <HostNameText :host="row.asset.host" />
        </div>
      </template>
    </el-table-column>
    <el-table-column
      v-if="job.action !== 'attach'"
      :label="t('executorHost.job.col.login')"
      width="96"
    >
      <template #default="{ row }">
        <span
          :class="{ mono: row.login_account?.username }"
          data-test="item-login"
        >{{ loginText(row) }}</span>
      </template>
    </el-table-column>
    <el-table-column
      :label="t('executorHost.job.col.status')"
      width="104"
    >
      <template #default="{ row }">
        <StatusTag
          :type="itemStatusView(row.status).type"
          data-test="item-status"
        >
          {{ t(`executorHost.itemStatus.${itemStatusView(row.status).key}`) }}
        </StatusTag>
      </template>
    </el-table-column>
    <el-table-column
      :label="t('executorHost.job.col.progress')"
      min-width="320"
    >
      <template #default="{ row }">
        <HostItemProgress
          :item="row"
          :job="job"
        />
        <div
          v-if="row.first_trust"
          class="first-trust"
          data-test="item-first-trust"
        >
          {{ t('executorHost.item.firstTrust') }}
        </div>
      </template>
    </el-table-column>
    <el-table-column
      :label="t('executorHost.job.col.time')"
      width="92"
    >
      <template #default="{ row }">
        <div
          v-if="row.started_at"
          class="times"
          :title="`${formatDateTime(row.started_at)} / ${formatDateTime(row.ended_at)}`"
          data-test="item-time"
        >
          <span>{{ itemTime(row.started_at, job.created_at) }}</span>
          <span>{{ itemTime(row.ended_at, job.created_at) }}</span>
        </div>
      </template>
    </el-table-column>
  </el-table>
</template>

<script setup>
import { useI18n } from 'vue-i18n'
import { formatDateTime } from '@/utils/format'
import { itemTime } from '@/utils/executorHostTime'
import { itemStatusView } from '@/constants/executorHostJobs'
import HostItemProgress from '@/components/executor-host/HostItemProgress.vue'
import HostNameText from '@/components/executor-host/HostNameText.vue'
import StatusTag from '@/components/executor-host/StatusTag.vue'

defineProps({
  items: { type: Array, required: true },
  job: { type: Object, required: true },
})
const { t } = useI18n()

/** 沒有權限看帳號名時寫「有可用的登入帳號」，真的沒有才寫「—」 */
function loginText(row) {
  if (row.login_account?.username) return row.login_account.username
  return !row.login_account && row.login_account_available ? t('executorHost.login.available') : '—'
}
</script>

<style scoped>
.first-trust {
  margin-top: var(--ot-space-sm);
}

.items-table {
  width: 100%;
}

.items-table :deep(.el-table__cell) {
  vertical-align: top;
}

.items-table :deep(.cell) {
  overflow-wrap: anywhere;
}

.asset {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.deleted {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.mono {
  font-family: var(--ot-font-mono);
}

.times {
  display: flex;
  flex-direction: column;
  font-size: var(--ot-font-size-sm);
  font-variant-numeric: tabular-nums;
  color: var(--ot-text-secondary);
}
</style>
