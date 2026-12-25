<!--
  HostSingleEntry：還沒有專用帳號時的入口。不能由平台建立時停用按鈕並就地寫原因，不把入口藏起來。
  插槽放原有的「設定」與說明連結；它們不受這裡的停用影響。
-->
<template>
  <div
    class="entry"
    data-test="host-entry"
  >
    <div class="row">
      <el-button
        v-preview-write
        type="primary"
        size="small"
        :disabled="!!blocked"
        data-test="host-entry-create"
        @click="emit('create')"
      >
        {{ t('executorHost.entry.create') }}
      </el-button>
      <slot />
    </div>
    <p data-test="host-entry-note">
      {{ blocked || t('executorHost.entry.difference') }}
      <JobLink
        v-if="job && blocked"
        :id="job.job_id"
        :text="t('executorHost.entry.viewJob', { id: job.job_id })"
      />
    </p>
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { listAssetAccounts } from '@/api/assetAccounts'
import { can } from '@/composables/useCapabilities'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import JobLink from '@/components/executor-host/JobLink.vue'

const props = defineProps({
  assetId: { type: [Number, String], required: true },
  protocol: { type: String, default: '' },
  windowsFamily: { type: Boolean, default: false },
  // 這台還沒結束的項目；沒有時為 null
  job: { type: Object, default: null },
  // 區塊每次重新讀取時遞增
  revision: { type: Number, default: 0 },
})
const emit = defineEmits(['create'])
const { t } = useI18n()

const supported = computed(() => props.protocol === 'ssh' && !props.windowsFamily)
// null＝還不知道（讀取中或讀不到）：不擋，由對話框裡的登入帳號欄位說明
const hasLogin = ref(null)
const blocked = computed(() => {
  if (!supported.value) return t('executorHost.entry.unsupported')
  if (props.job) return t(`executorHost.entry.${props.job.status === 'queued' ? 'queuedJob' : 'activeJob'}`)
  if (!can('credential:create') && !can('credential:bind')) return t('assetExecutor.dialog.noPermission')
  return hasLogin.value === false ? t('executorHost.entry.noLogin') : ''
})

let token = 0
watch(() => [props.assetId, props.revision, supported.value], async () => {
  const current = ++token
  hasLogin.value = null
  if (!supported.value) return
  try {
    const res = await listAssetAccounts(props.assetId, { skipErrorToast: true })
    if (current === token) hasLogin.value = (res?.data || []).some((a) => a.has_password || a.has_private_key)
  } catch {
    // 維持不知道
  }
}, { immediate: true })
</script>

<style scoped>
.entry {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-xs);
  margin-top: var(--ot-space-xs);
}

.row {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ot-space-sm);
  align-items: center;
}

.row :deep(.el-button + .el-button) {
  margin-left: 0;
}

.entry p {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  color: var(--ot-text-secondary);
}
</style>
