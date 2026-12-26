<!--
  JobRetryDialog：選要重試哪些台。依伺服器給的類別分段、依原因分列，預設只勾伺服器標為預設的。
  共用金鑰的總台數超過原工作確認的數字時，對話框不關、選擇保留，改要求重新確認；
  每次被擋都清掉勾選換新數字，改選原因時先前的確認一併作廢。
  重試移除可能是第一次真的刪除：後果、兩種來源的台數與輸入台數，都和批次移除相同。
-->
<template>
  <HostDialogShell
    :model-value="modelValue"
    :title="t('executorHost.retry.title', { id: job.id })"
    :submitting="submitting"
    width="640px"
    data-test="retry-dialog"
    @update:model-value="(v) => emit('update:modelValue', v)"
  >
    <HostNotice
      v-if="error"
      tone="danger"
      focusable
      :title="error.title"
      data-test="retry-error"
    >
      <p v-if="error.removeChanged || error.body">
        {{ error.removeChanged ? removeChangedText(removeKinds) : error.body }}
      </p>
    </HostNotice>
    <div class="groups">
      <template
        v-for="section in sections"
        :key="section.category"
      >
        <div
          class="cat"
          :data-test="`retry-cat-${section.category}`"
        >
          {{ section.label }}
        </div>
        <div
          v-for="g in section.groups"
          :key="keyOf(g)"
          class="line"
        >
          <el-checkbox
            :model-value="selected.has(keyOf(g))"
            :disabled="submitting"
            :data-test="`retry-group-${g.category}-${g.reason_code}`"
            @update:model-value="(v) => toggle(g, v === true)"
          >
            {{ retryGroupTitle(g, job.retry_groups, job.action) }}
          </el-checkbox>
          <span class="n">{{ g.count }}</span>
        </div>
      </template>
    </div>
    <p
      class="summary"
      data-test="retry-summary"
    >
      <template v-if="picked.length">
        <template
          v-for="(line, i) in summary"
          :key="i"
        >
          <strong v-if="line.strong">{{ line.text }}</strong>
          <template v-else>
            {{ line.text }}
          </template>
          {{ gap }}
        </template>
      </template>
      <template v-else>
        {{ emptyHint }}
      </template>
    </p>
    <RemoveHostsConfirm
      v-if="removeCount > 0"
      v-model="typed"
      :kinds="removeKinds"
      :count="removeCount"
      :skipped="removeSkipped"
      :disabled="submitting || !!removeNow"
    />
    <SharedTotalConfirm
      v-if="changed && picked.length"
      v-model="ack"
      scope="retry"
      :password="job.action === 'attach' && job.attach_credential?.secret_type === 'password'"
      :total="changed.total"
      :changed-from="changed.from"
      :count="count"
      :disabled="submitting"
    />
    <template #actions>
      <el-button
        :disabled="submitting"
        data-test="retry-cancel"
        @click="emit('update:modelValue', false)"
      >
        {{ t('common.cancel') }}
      </el-button>
      <el-button
        v-preview-write
        :type="removeCount > 0 ? 'danger' : 'primary'"
        :disabled="!canSubmit"
        :loading="submitting || !!removeNow"
        data-test="retry-submit"
        @click="onSubmit"
      >
        {{ picked.length ? t('executorHost.retry.submit', { n: count }, count) : t('executorHost.retry.submitNone') }}
      </el-button>
    </template>
  </HostDialogShell>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { retryHostJob } from '@/api/executorHostJobs'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import { RETRY_CATEGORIES } from '@/constants/executorHostJobs'
import { confirmedRemoveBody, hostJobError, removeChangedText, REMOVE_CHANGED } from '@/utils/executorHostRequest'
import { retryGroupTitle, retrySummary } from '@/utils/executorHostJobView'
import { joinSentences } from '@/utils/executorHostText'
import HostDialogShell from '@/components/executor-host/HostDialogShell.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import RemoveHostsConfirm from '@/components/executor-host/RemoveHostsConfirm.vue'
import SharedTotalConfirm from '@/components/executor-host/SharedTotalConfirm.vue'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  job: { type: Object, required: true },
})
// refresh：伺服器說工作的狀態和畫面不同，請呼叫端重新讀取
const emit = defineEmits(['update:modelValue', 'submitted', 'refresh'])
const { t, locale } = useI18n()

const selected = ref(new Set())
const submitting = ref(false)
const error = ref(null)
const changed = ref(null)
const ack = ref(false)
const typed = ref('')
// 送出時伺服器說要移除的內容變了：先列它回的台數。手上的確認值已經作廢，頁面讀到新的分組之前不能送
const removeNow = ref(null)

const keyOf = (g) => `${g.category}|${g.reason_code}`
const groups = computed(() => props.job.retry_groups || [])
const picked = computed(() => groups.value.filter((g) => selected.value.has(keyOf(g))))
const count = computed(() => picked.value.reduce((n, g) => n + g.count, 0))
// 句子之間：中文與日文不留空白
const gap = computed(() => (locale.value === 'en-US' ? ' ' : ''))
const isRemove = computed(() => props.job.action === 'remove')
const total = (pick) => picked.value.reduce((n, g) => n + (pick(g) || 0), 0)
const removeKinds = computed(() => removeNow.value
  || { created: total((g) => g.remove?.created), adopted: total((g) => g.remove?.adopted) })
// 主機上會執行移除的台數；已移除、只剩清除平台設定的不在內，另有一句說明
const removeCount = computed(() => (isRemove.value ? removeKinds.value.created + removeKinds.value.adopted : 0))
const removeSkipped = computed(() => total((g) => g.host_write_count) - removeCount.value)
const summary = computed(() => retrySummary(props.job, picked.value, isRemove.value ? removeCount.value : null))
const canSubmit = computed(() => !submitting.value && picked.value.length > 0 && (!changed.value || ack.value)
  && !removeNow.value
  && (removeCount.value === 0 || typed.value.trim() === String(removeCount.value)))
// 要確認的內容變了，先前輸入的不算；讀到新的分組時，台數剛好相同也要重新輸入
watch(() => [removeKinds.value.created, removeKinds.value.adopted].join(), () => { typed.value = '' })
watch(() => props.job.retry_groups, () => {
  removeNow.value = null
  typed.value = ''
})

const sections = computed(() => {
  const order = [...new Set(groups.value.map((g) => g.category))]
  return order.map((category) => ({
    category,
    label: t(`executorHost.retry.cat.${RETRY_CATEGORIES.includes(category) ? category : 'other'}`),
    groups: groups.value.filter((g) => g.category === category),
  }))
})
const emptyHint = computed(() => joinSentences([
  t('executorHost.retry.pick'),
  groups.value.some((g) => g.category === 'credential_check') && t('executorHost.retry.pickCredential'),
]))

function clearConfirm() {
  changed.value = null
  ack.value = false
  typed.value = ''
}

watch(() => props.modelValue, (open) => {
  if (!open) return
  selected.value = new Set(groups.value.filter((g) => g.default_selected).map(keyOf))
  error.value = null
  clearConfirm()
}, { immediate: true })

function toggle(group, on) {
  const next = new Set(selected.value)
  if (on) next.add(keyOf(group))
  else next.delete(keyOf(group))
  selected.value = next
  error.value = null
  clearConfirm()
}

async function onSubmit() {
  if (!canSubmit.value) return
  submitting.value = true
  error.value = null
  const body = { groups: picked.value.map(({ category, reason_code }) => ({ category, reason_code })) }
  if (changed.value) body.confirmed_total = changed.value.total
  if (isRemove.value) body.confirmed_remove = confirmedRemoveBody(picked.value.map((g) => g.remove))
  try {
    const res = await retryHostJob(props.job.id, body)
    emit('submitted', res.data)
    emit('update:modelValue', false)
  } catch (err) {
    onRejected(err)
  } finally {
    submitting.value = false
  }
}

function onRejected(err) {
  const { code, params } = err?.response?.data || {}
  const e = hostJobError(err)
  if (e.placement === 'total') {
    changed.value = { from: props.job.confirmed_total ?? null, total: e.count }
    ack.value = false
    return
  }
  clearConfirm()
  if (code === 'RULE_EXECUTOR_HOST_RETRY_EMPTY') {
    ElMessage.error(t('executorHost.job.retryNone'))
    emit('refresh')
    emit('update:modelValue', false)
    return
  }
  const failed = t('executorHost.retry.failed')
  if (code === 'VALIDATION_EXECUTOR_HOST_JOB_FIELD' && params?.field === 'groups') {
    error.value = { title: t('executorHost.retry.invalidGroups'), body: '' }
    emit('refresh')
  } else if (code === 'NOTFOUND_BATCH_ITEMS_UNAVAILABLE') {
    error.value = { title: failed, body: t('executorHost.retry.unavailable', { n: params?.count ?? count.value }, params?.count ?? count.value) }
  } else {
    error.value = { title: e.title || failed, body: e.body, removeChanged: code === REMOVE_CHANGED }
    if (code === REMOVE_CHANGED) removeNow.value = { created: params?.created || 0, adopted: params?.adopted || 0 }
    if (['RULE_EXECUTOR_HOST_JOB_NOT_ENDED', REMOVE_CHANGED].includes(code)) emit('refresh')
  }
}
</script>

<style scoped>
.groups {
  flex: none;
  overflow: hidden;
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-md);
}

.cat {
  padding: 8px 12px;
  font-size: var(--ot-font-size-sm);
  line-height: 1.5;
  color: var(--ot-text-secondary);
  background: var(--ot-bg-surface);
}

.line {
  display: flex;
  gap: var(--ot-space-md);
  align-items: center;
  justify-content: space-between;
  padding: 4px 12px;
  border-top: 1px solid var(--ot-border);
}

.line + .cat {
  border-top: 1px solid var(--ot-border);
}

.el-checkbox,
.line :deep(.el-checkbox) {
  --el-checkbox-checked-text-color: var(--ot-text-primary);

  flex: 1;
  height: auto;
  min-height: 28px;
  margin: 0;
  white-space: normal;
}

.line :deep(.el-checkbox__label) {
  line-height: 1.5;
}

.n {
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.summary {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.7;
  color: var(--ot-text-secondary);
}
</style>
