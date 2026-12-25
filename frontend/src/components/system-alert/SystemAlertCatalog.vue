<template>
  <div
    class="system-alert-catalog"
    data-test="system-alert-catalog"
  >
    <el-alert
      type="info"
      :closable="false"
      show-icon
      class="catalog-intro"
      :title="$t('systemAlerts.catalog.intro')"
    />
    <el-alert
      v-if="!canAdjust"
      type="warning"
      :closable="false"
      show-icon
      class="catalog-intro"
      data-test="catalog-readonly"
      :title="$t('systemAlerts.catalog.readonlyHint')"
    />

    <div
      v-loading="loading"
      class="catalog-body"
    >
      <template v-if="groups.length">
        <section
          v-for="group in groups"
          :key="group.key"
          class="catalog-group"
          :data-test="`catalog-group-${group.key}`"
        >
          <h3 class="catalog-group__title">
            {{ groupLabel(group.key) }}
          </h3>
          <table class="catalog-table">
            <thead>
              <tr>
                <th>{{ $t('systemAlerts.catalog.columnType') }}</th>
                <th>{{ $t('systemAlerts.catalog.columnDefault') }}</th>
                <th>{{ $t('systemAlerts.catalog.columnEffective') }}</th>
                <th v-if="hasRecent">
                  {{ $t('systemAlerts.catalog.columnRecent') }}
                </th>
                <th v-if="canAdjust" />
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="row in group.rows"
                :key="row.key"
                :data-test="`catalog-row-${row.key}`"
              >
                <td>
                  <div class="catalog-type__name">
                    {{ typeName(row.key) }}
                  </div>
                  <div class="catalog-type__desc">
                    {{ typeDescription(row.key) }}
                  </div>
                  <div
                    v-if="PUSH_NOTES[row.key]"
                    class="catalog-type__desc"
                    :data-test="`catalog-push-${row.key}`"
                  >
                    {{ $t(`systemAlerts.catalog.${PUSH_NOTES[row.key]}`) }}
                  </div>
                </td>
                <td>
                  <el-tag
                    size="small"
                    :type="tagType(row.default_severity)"
                    effect="plain"
                  >
                    {{ levelLabel(row.default_severity) }}
                  </el-tag>
                </td>
                <td>
                  <el-tag
                    size="small"
                    :type="tagType(row.effective_severity)"
                  >
                    {{ levelLabel(row.effective_severity) }}
                  </el-tag>
                  <el-tag
                    v-if="row.adjusted"
                    size="small"
                    type="info"
                    class="catalog-adjusted"
                    :data-test="`catalog-adjusted-${row.key}`"
                  >
                    {{ $t('systemAlerts.catalog.adjusted') }}
                  </el-tag>
                </td>
                <td
                  v-if="hasRecent"
                  :data-test="`catalog-recent-${row.key}`"
                >
                  {{ row.recent_30d === undefined ? '' : $t('systemAlerts.catalog.recentCount', { count: row.recent_30d }) }}
                </td>
                <td v-if="canAdjust">
                  <el-button
                    v-preview-write
                    link
                    type="primary"
                    :data-test="`catalog-adjust-${row.key}`"
                    @click="openAdjust(row)"
                  >
                    {{ $t('systemAlerts.catalog.adjust') }}
                  </el-button>
                </td>
              </tr>
            </tbody>
          </table>
        </section>
        <p
          class="catalog-total"
          data-test="catalog-total"
        >
          {{ $t('systemAlerts.catalog.total', { count: types.length }) }}
        </p>
      </template>
      <EmptyState
        v-else-if="!loading"
        :title="$t('systemAlerts.catalog.empty')"
      />
    </div>

    <!-- 只有調分級一個動作：沒有停用開關，也沒有刪除入口 -->
    <el-dialog
      v-model="dialogVisible"
      :title="$t('systemAlerts.catalog.dialogTitle')"
      width="520px"
      data-test="catalog-dialog"
    >
      <template v-if="editing">
        <div class="catalog-type__name">
          {{ typeName(editing.key) }}
        </div>
        <div class="catalog-type__desc catalog-dialog__desc">
          {{ typeDescription(editing.key) }}
        </div>
        <el-form label-position="top">
          <el-form-item :label="$t('systemAlerts.catalog.dialogLevelLabel')">
            <el-radio-group
              v-model="selected"
              class="catalog-levels"
            >
              <el-radio
                v-for="level in LEVELS"
                :key="level"
                :value="level"
                :data-test="`catalog-level-${level}`"
              >
                <strong>{{ levelLabel(level) }}</strong>
                <span class="catalog-level__hint">{{ optionHint(level) }}</span>
              </el-radio>
            </el-radio-group>
          </el-form-item>
        </el-form>
        <SeverityImpactPreview
          v-if="canPreviewImpact"
          v-show="selected !== editing.effective_severity"
          :key="openCount"
          :type="editing.key"
          :from="editing.effective_severity"
          :to="selected"
        />
        <p
          class="catalog-dialog__note"
          data-test="catalog-dialog-note"
        >
          {{ $t(`systemAlerts.catalog.${DIALOG_NOTES[editing.key] || 'dialogNote'}`) }}
        </p>
        <p
          class="catalog-dialog__note"
          data-test="catalog-dialog-note-recorded"
        >
          {{ $t('systemAlerts.catalog.dialogNoteRecorded') }}
        </p>
      </template>
      <template #footer>
        <el-button @click="dialogVisible = false">
          {{ $t('common.cancel') }}
        </el-button>
        <el-button
          v-preview-write
          type="primary"
          :loading="saving"
          :disabled="unchanged"
          data-test="catalog-save"
          @click="save"
        >
          {{ $t('common.save') }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import EmptyState from '@/components/EmptyState.vue'
import SeverityImpactPreview from '@/components/system-alert/SeverityImpactPreview.vue'
import { getSystemAlertTypes, updateSystemAlertSeverity } from '@/api/systemAlerts'
import { can } from '@/composables/useCapabilities'
import { canEnter, ENTRY_RULES } from '@/router/entryRules'
import { CHANNEL_CHANGED_TYPE, SEVERITY_CHANGED_TYPE } from '@/constants/systemAlertPush'
import { resolveApiError } from '@/api/error'
import { t } from '@/i18n'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'

const LEVELS = ['high', 'medium', 'low']
const TAG_TYPES = { high: 'danger', medium: 'warning', low: 'info' }
// 後端分組鍵（snake）→ 前端 i18n 鍵（camel）。登錄新增分組時兩邊一起補。
const GROUP_I18N = {
  address_transport: 'addressTransport',
  secret: 'secret',
  identity_privilege: 'identityPrivilege',
  security_settings: 'securitySettings',
  notification: 'notification',
}
// 推送不完全依通道設定的兩類：目錄多一行推送說明，對話框的第一句也換成專句
const PUSH_NOTES = {
  [CHANNEL_CHANGED_TYPE]: 'pushChannelChanged',
  [SEVERITY_CHANGED_TYPE]: 'pushAlways',
}
const DIALOG_NOTES = {
  [CHANNEL_CHANGED_TYPE]: 'dialogNoteChannelChanged',
  [SEVERITY_CHANGED_TYPE]: 'dialogNoteAlwaysPushed',
}

const types = ref([])
const loading = ref(false)
const dialogVisible = ref(false)
const editing = ref(null)
const selected = ref('high')
const saving = ref(false)
// 選的就是目前的分級：沒有可儲存的變更
const unchanged = computed(() => selected.value === editing.value?.effective_severity)
// 每次開啟對話框遞增：影響預覽據此重新掛載、重讀通道清單
const openCount = ref(0)

// 由 can() 決定唯讀或可調（後端才是強制點）
const canAdjust = computed(() => can('systemalert:manage'))
// 筆數欄只在後端有帶時顯示（呼叫者沒有稽核檢視時整欄缺席）
const hasRecent = computed(() => types.value.some((r) => r.recent_30d !== undefined))

const groups = computed(() => {
  const order = []
  const byKey = {}
  for (const row of types.value) {
    if (!byKey[row.group]) {
      byKey[row.group] = { key: row.group, rows: [] }
      order.push(byKey[row.group])
    }
    byKey[row.group].rows.push(row)
  }
  return order
})

const groupLabel = (key) => (GROUP_I18N[key] ? t(`systemAlerts.groups.${GROUP_I18N[key]}`) : key)
const typeName = (key) => t(`systemAlerts.types.${key}.name`)
const typeDescription = (key) => t(`systemAlerts.types.${key}.description`)
const levelLabel = (level) => (LEVELS.includes(level) ? t(`enum.alertLevel.${level}`) : level)
const tagType = (level) => TAG_TYPES[level] || 'info'
// 選項說明；「（預設）」接在該類型預設分級的那一項
const optionHint = (level) => {
  const hint = t(`systemAlerts.catalog.option${level[0].toUpperCase()}${level.slice(1)}`)
  return editing.value?.default_severity === level ? `${hint}${t('systemAlerts.catalog.optionDefault')}` : hint
}
// 影響預覽要讀通道清單，只給能管理通知通道的人；告警分級調整不受推送設定限制，沒有影響可列
const canPreviewImpact = computed(
  () => canEnter(ENTRY_RULES['/notification-channels']) && editing.value?.key !== SEVERITY_CHANGED_TYPE,
)

const load = async () => {
  loading.value = true
  try {
    const resp = await getSystemAlertTypes()
    const list = resp?.types ?? resp?.data?.types
    types.value = Array.isArray(list) ? list : []
  } catch {
    types.value = []
    ElMessage.error(t('systemAlerts.catalog.loadFailed'))
  } finally {
    loading.value = false
  }
}

const openAdjust = (row) => {
  editing.value = row
  selected.value = row.effective_severity
  openCount.value += 1
  dialogVisible.value = true
}

const save = async () => {
  if (!editing.value || unchanged.value) return
  // 儲存途中可能按「取消」或改開別的類型：只關閉這一次開啟的對話框
  const opened = openCount.value
  saving.value = true
  try {
    await updateSystemAlertSeverity(editing.value.key, selected.value, { skipErrorToast: true })
    ElMessage.success(t('systemAlerts.catalog.saved'))
    if (opened === openCount.value) dialogVisible.value = false
    await load()
  } catch (err) {
    const resp = err?.response
    ElMessage.error(resolveApiError(resp?.data, resp?.status, t('systemAlerts.catalog.saveFailed')))
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.catalog-intro {
  margin-bottom: var(--ot-space-md);
}

.catalog-group {
  margin-bottom: var(--ot-space-lg);
  padding: var(--ot-space-md);
  background-color: var(--ot-bg-surface);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-lg);
}

.catalog-group__title {
  margin: 0 0 var(--ot-space-sm);
  font-size: 15px;
}

.catalog-table {
  width: 100%;
  border-collapse: collapse;
}

.catalog-table th,
.catalog-table td {
  padding: var(--ot-space-sm) var(--ot-space-md);
  text-align: left;
  vertical-align: top;
  border-bottom: 1px solid var(--ot-border-subtle);
}

.catalog-table th {
  font-weight: 500;
  color: var(--ot-text-secondary);
  font-size: 13px;
}

.catalog-type__name {
  font-weight: 500;
}

.catalog-type__desc {
  color: var(--ot-text-secondary);
  font-size: 13px;
}

.catalog-adjusted {
  margin-left: var(--ot-space-xs);
}

.catalog-total {
  color: var(--ot-text-secondary);
  font-size: 13px;
}

.catalog-levels {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: var(--ot-space-sm);
}

.catalog-level__hint {
  margin-left: var(--ot-space-sm);
  color: var(--ot-text-secondary);
}

.catalog-dialog__desc {
  margin-bottom: var(--ot-space-md);
}

.catalog-dialog__note {
  margin: var(--ot-space-sm) 0 0;
  color: var(--ot-text-secondary);
  font-size: 13px;
}
</style>
