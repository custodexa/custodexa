<!--
  HostDeploymentRow：「主機上的帳號」一列。主機動作放在這裡，和標題列只動平台資料的更換、清除分開。
  沒有部署紀錄時不推定帳號是誰準備的，也不寫來源限定；不能由平台部署時原位寫原因。
-->
<template>
  <div
    class="row"
    data-test="deployment-row"
  >
    <div class="top">
      <strong>{{ t('executorHost.deployment.title') }}</strong>
      <span data-test="deployment-origin">{{ t(`executorHost.deployment.origin.${originKey}`) }}</span>
      <el-tag
        v-if="!none"
        size="small"
        :type="pending ? 'warning' : 'success'"
        data-test="deployment-state"
      >
        {{ t(`executorHost.deployment.state.${pending ? 'pending' : 'deployed'}`) }}
      </el-tag>
      <span
        v-if="deployed && deployment.deployed_at"
        class="muted"
        :title="formatDateTime(deployment.deployed_at)"
      >{{ t('executorHost.deployment.lastDeployed', { time: jobTime(deployment.deployed_at) }) }}</span>
      <span class="acts">
        <el-button
          v-if="canDeploy"
          v-preview-write
          link
          type="primary"
          size="small"
          data-test="deployment-redeploy"
          @click="emit('redeploy')"
        >
          {{ t(none ? 'executorHost.deployment.deploy' : 'executorHost.deployment.redeploy') }}
        </el-button>
        <el-button
          v-if="!none"
          v-preview-write
          link
          type="danger"
          size="small"
          data-test="deployment-remove"
          @click="emit('remove')"
        >
          {{ t('executorHost.deployment.remove') }}
        </el-button>
      </span>
    </div>

    <div
      v-if="deployed && sourceKey"
      class="line"
      data-test="deployment-source"
    >
      <span class="muted">{{ t('executorHost.deployment.source.label') }}</span>
      <el-tag
        v-if="sourceKey === 'uncertain'"
        size="small"
        type="warning"
      >
        {{ t('executorHost.deployment.source.uncertain') }}
      </el-tag>
      <span v-else>{{ t(`executorHost.deployment.source.${sourceKey}`, { n: deployment.source_count }) }}</span>
      <el-tag
        v-if="outdated"
        size="small"
        type="warning"
        data-test="deployment-outdated"
      >
        {{ t('executorHost.deployment.source.outdated') }}
      </el-tag>
      <span v-if="sourceKey === 'uncertain'">{{ t('executorHost.deployment.source.uncertainNote') }}</span>
    </div>
    <p
      v-if="outdated"
      class="muted"
    >
      {{ sourceListCount ? t('executorHost.deployment.source.outdatedNote', { n: sourceListCount }, sourceListCount) : t('executorHost.deployment.source.outdatedNoteNoCount') }}
    </p>

    <template v-if="none">
      <div
        v-if="check"
        class="line"
        data-test="deployment-last-check"
      >
        <span class="muted">{{ t('executorHost.deployment.lastCheck.label') }}</span>
        <span>{{ t(`executorHost.deployment.lastCheck.${check.key}`, { time: check.time }) }}</span>
      </div>
      <p
        class="muted"
        data-test="deployment-none-note"
      >
        {{ noneNote }}
      </p>
    </template>
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { getExecutorLoginCheck } from '@/api/assetExecutor'
import { useSourceListCount } from '@/composables/useSourceListCount'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import { joinSentences } from '@/utils/executorHostText'
import { jobTime } from '@/utils/executorHostTime'
import { formatDateTime } from '@/utils/format'

const props = defineProps({
  assetId: { type: [Number, String], required: true },
  executor: { type: Object, required: true },
  // 區塊每次重新讀取時遞增
  revision: { type: Number, default: 0 },
})
const emit = defineEmits(['redeploy', 'remove'])
const { t } = useI18n()

const deployment = computed(() => props.executor.deployment || { status: 'none' })
const deployed = computed(() => deployment.value.status === 'deployed')
const pending = computed(() => deployment.value.status === 'pending')
const none = computed(() => !deployed.value && !pending.value)
const originKey = computed(() => (none.value ? 'none' : deployment.value.origin === 'adopted' ? 'adopted' : 'created'))
const sourceKey = computed(() =>
  (['restricted', 'unrestricted', 'uncertain'].includes(deployment.value.source_state) ? deployment.value.source_state : ''))
const outdated = computed(() => deployed.value && sourceKey.value === 'restricted' && deployment.value.source_outdated === true)

const passwordType = computed(() => props.executor.secret_type !== 'ssh_key')
const canDeploy = computed(() => !pending.value && !passwordType.value && props.executor.has_public_key === true)

// 最近一次測試登入：undefined＝讀取中、null＝讀不到
const lastCheck = ref(undefined)
const check = computed(() => {
  const c = lastCheck.value
  if (c === undefined) return null
  if (c === null) return { key: 'unknown', time: '' }
  if (!c.tested || c.stale) return { key: 'untested', time: '' }
  return { key: c.success ? 'passed' : 'failed', time: jobTime(c.checked_at) }
})
const noneNote = computed(() => {
  if (passwordType.value) return t('executorHost.deployment.blockedPassword')
  if (!props.executor.has_public_key) return t('executorHost.deployment.blockedNoKey')
  return joinSentences([
    t('executorHost.deployment.noneNote'),
    check.value?.key === 'untested' && t('executorHost.deployment.noneUntested'),
  ])
})

let token = 0
watch(() => [props.assetId, props.revision, none.value], async () => {
  const current = ++token
  lastCheck.value = undefined
  if (!none.value) return
  let next = null
  try {
    next = await getExecutorLoginCheck(props.assetId)
  } catch {
    next = null
  }
  if (current === token) lastCheck.value = next
}, { immediate: true })

const { count: sourceListCount, probe } = useSourceListCount()
watch(() => (outdated.value ? props.assetId : 0), (id) => {
  if (id) void probe([Number(id)])
}, { immediate: true })
</script>

<style scoped>
.row {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin-top: var(--ot-space-xs);
  padding: 10px 12px;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-md);
  overflow-wrap: anywhere;
}

.top,
.line {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 8px;
  align-items: center;
}

.acts {
  display: inline-flex;
  flex: none;
  margin-left: auto;
}

.muted {
  margin: 0;
  color: var(--ot-text-secondary);
}
</style>
