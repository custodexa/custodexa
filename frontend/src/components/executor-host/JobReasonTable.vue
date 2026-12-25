<!-- JobReasonTable：沒有完成的台數依原因分組，每組一句下一步。分組與台數都由伺服器給。 -->
<template>
  <table
    class="reason-table"
    data-test="job-reasons"
  >
    <thead>
      <tr>
        <th scope="col">
          {{ t('executorHost.job.group.title') }}
        </th>
        <th
          scope="col"
          class="n"
        >
          {{ t('executorHost.job.group.hosts') }}
        </th>
        <th class="act" />
      </tr>
    </thead>
    <tbody>
      <tr
        v-for="row in rows"
        :key="`${row.group.category}|${row.group.reason_code}`"
        :data-test="`reason-${row.group.category}-${row.group.reason_code}`"
      >
        <td>
          <div class="title">
            <strong>{{ row.title }}</strong>
            <el-tag
              v-if="needsCheckFirst(row.group)"
              type="warning"
              size="small"
              data-test="reason-not-advised"
            >
              {{ t('executorHost.job.group.notAdvised') }}
            </el-tag>
            <el-tag
              v-if="row.group.not_ready_count > 0"
              type="warning"
              size="small"
              data-test="reason-unavailable"
            >
              {{ t('executorHost.job.group.unavailable') }}
            </el-tag>
          </div>
          <div
            v-if="row.detail"
            class="desc"
          >
            {{ row.detail }}
          </div>
        </td>
        <td class="n">
          {{ row.group.count }}
        </td>
        <td class="act">
          <el-button
            link
            type="primary"
            data-test="reason-only"
            @click="emit('only', row.group)"
          >
            {{ t('executorHost.job.group.only', { n: row.group.count }) }}
          </el-button>
        </td>
      </tr>
    </tbody>
  </table>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { groupView, needsCheckFirst } from '@/utils/executorHostJobView'

const props = defineProps({
  groups: { type: Array, required: true },
  action: { type: String, required: true },
})
const emit = defineEmits(['only'])
const { t } = useI18n()
const rows = computed(() => props.groups.map((group) => ({ group, ...groupView(group, props.groups, props.action) })))
</script>

<style scoped>
.reason-table {
  width: 100%;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  border-spacing: 0;
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-md);
}

th,
td {
  padding: 10px 12px;
  text-align: left;
  vertical-align: top;
}

th {
  font-weight: 500;
  color: var(--ot-text-secondary);
  background: var(--ot-bg-elevated);
}

td {
  border-top: 1px solid var(--ot-border);
}

.title {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}

.desc {
  color: var(--ot-text-secondary);
  overflow-wrap: anywhere;
}

.n {
  width: 80px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  text-align: right;
}

.act {
  width: 150px;
  text-align: right;
}

.act :deep(.el-button) {
  height: auto;
  white-space: normal;
}
</style>
