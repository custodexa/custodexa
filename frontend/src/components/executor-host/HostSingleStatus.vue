<!--
  HostSingleStatus：專用帳號區塊裡這一台最近一次主機動作。進行中、停下、完成各一種框。
  結果不確定時不寫失敗也不寫成功；讀不到結果時說讀不到。
-->
<template>
  <div
    v-if="stale && active"
    class="stale"
    role="status"
    data-test="single-stale"
  >
    {{ t('executorHost.progress.stale', { time: jobTime(loadedAt) }) }}
    <el-button
      link
      type="primary"
      size="small"
      :loading="loading"
      data-test="single-update-now"
      @click="emit('refresh')"
    >
      {{ t('executorHost.job.updateNow') }}
    </el-button>
  </div>

  <div
    v-if="active"
    class="box"
    role="status"
    data-test="single-active"
  >
    <div class="top">
      <component
        :is="queued ? Clock : RefreshCw"
        :size="15"
        aria-hidden="true"
        class="icon"
      />
      <strong
        class="title"
        data-test="single-title"
      >{{ queued ? t('executorHost.progress.queuedTitle') : runningTitle }}</strong>
      <span class="acts">
        <el-button
          v-if="canCancel"
          v-preview-write
          size="small"
          :loading="busy === 'cancel'"
          data-test="single-cancel"
          @click="emit('cancel')"
        >
          {{ t('executorHost.progress.cancel') }}
        </el-button>
        <JobLink
          :id="item.job_id"
          :text="t('executorHost.progress.viewJob')"
        />
      </span>
    </div>
    <HostStepTrack
      :item="item"
      :action="item.action"
      :run-inventory="item.run_inventory !== false"
    />
    <p>{{ activeBody }}</p>
    <p
      v-if="actionError"
      class="error"
      role="alert"
      data-test="single-action-error"
    >
      {{ actionError }}
    </p>
  </div>

  <template v-else-if="stopped">
    <div
      class="box is-warning"
      data-test="single-stopped"
    >
      <div class="top">
        <TriangleAlert
          :size="15"
          aria-hidden="true"
          class="icon"
        />
        <strong
          class="title"
          data-test="single-title"
        >{{ stopped.title }}</strong>
        <span class="acts">
          <el-button
            v-if="stopped.action === 'retry'"
            v-preview-write
            size="small"
            :type="stopped.primary ? 'primary' : 'default'"
            :loading="busy === 'retry'"
            data-test="single-retry"
            @click="emit('retry')"
          >
            {{ t('executorHost.single.retry') }}
          </el-button>
          <JobLink
            :id="item.job_id"
            :text="t('executorHost.entry.viewJob', { id: item.job_id })"
          />
        </span>
      </div>
      <HostStepTrack
        :item="item"
        :action="item.action"
        :run-inventory="item.run_inventory !== false"
      />
      <p
        v-for="(line, i) in stopped.lines"
        :key="i"
        data-test="single-line"
      >
        {{ line }}
      </p>
      <HostDiagnostic
        :text="item.diagnostic"
        :expired="item.diagnostic_expired"
        inline
      />
      <p
        v-if="stopped.impact"
        class="impact"
        data-test="single-impact"
      >
        {{ t('executorHost.single.impact') }}
      </p>
      <HostDebugInfo :item="item" />
      <el-button
        v-if="stopped.action.startsWith('takeOver')"
        v-preview-write
        size="small"
        class="take-over"
        :loading="busy === 'takeOver'"
        data-test="single-take-over"
        @click="emit(stopped.action === 'takeOver' && item.action === 'provision' ? 'take-over' : 'readopt')"
      >
        {{ t(`executorHost.single.${stopped.action}`) }}
      </el-button>
      <p
        v-if="actionError"
        class="error"
        role="alert"
        data-test="single-action-error"
      >
        {{ actionError }}
      </p>
    </div>
    <HostFlagNotes
      :flags="item.flags"
      :account="item.executor_username"
    />
  </template>

  <template v-else-if="done">
    <HostNotice
      :tone="done.tone"
      class="done"
      data-test="single-done"
    >
      <p>
        {{ done.title }}
      </p>
      <p
        v-if="done.detail"
        class="done-detail"
      >
        {{ done.detail }}
      </p>
    </HostNotice>
    <HostFlagNotes
      :flags="result.item.flags"
      :account="result.item.executor_username"
    />
  </template>
  <HostNotice
    v-else-if="unread"
    data-test="single-unread"
  >
    <p>{{ t(unreadEnded ? 'executorHost.single.resultUnread' : 'executorHost.batch.menu.loadFailed') }}</p>
    <JobLink
      :id="unread"
      :text="t('executorHost.entry.viewJob', { id: unread })"
    />
  </HostNotice>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { Clock, RefreshCw, TriangleAlert } from 'lucide-vue-next'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import { isItemActive } from '@/constants/executorHostJobs'
import { resultView, shownByLoginCheck, stoppedView } from '@/utils/executorHostSingle'
import { jobTime } from '@/utils/executorHostTime'
import HostDebugInfo from '@/components/executor-host/HostDebugInfo.vue'
import HostDiagnostic from '@/components/executor-host/HostDiagnostic.vue'
import HostFlagNotes from '@/components/executor-host/HostFlagNotes.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import HostStepTrack from '@/components/executor-host/HostStepTrack.vue'
import JobLink from '@/components/executor-host/JobLink.vue'

const props = defineProps({
  // 伺服器回的最近一次主機動作；沒有時為 null
  item: { type: Object, default: null },
  deployment: { type: Object, default: null },
  // 看著它結束的結果 { item, job, before }
  result: { type: Object, default: null },
  // 讀不到這台結果的工作編號；unreadEnded 為否時不知道工作結束了沒有
  unread: { type: Number, default: 0 },
  unreadEnded: { type: Boolean, default: true },
  canCancel: { type: Boolean, default: false },
  // 這台屬於多台的工作：不在這裡取消
  isBatch: { type: Boolean, default: false },
  stale: { type: Object, default: null },
  loadedAt: { type: Date, default: null },
  loading: { type: Boolean, default: false },
  // cancel｜retry｜takeOver
  busy: { type: String, default: '' },
  actionError: { type: String, default: '' },
})
const emit = defineEmits(['cancel', 'retry', 'take-over', 'readopt', 'refresh'])
const { t, te } = useI18n()

const active = computed(() => isItemActive(props.item))
const queued = computed(() => props.item?.status === 'queued')
const runningTitle = computed(() => {
  const key = `executorHost.progress.runningTitle.${props.item.action}`
  return te(key) ? t(key) : t('executorHost.itemStatus.running')
})
const activeBody = computed(() => {
  if (queued.value) {
    if (props.canCancel) return t('executorHost.progress.queuedBody')
    return t(props.isBatch ? 'executorHost.progress.queuedBodyBatch' : 'executorHost.progress.runningBodyNoLogin')
  }
  const login = props.item.login_account?.username
  return login ? t('executorHost.progress.runningBody', { login }) : t('executorHost.progress.runningBodyNoLogin')
})
const stopped = computed(() => {
  if (!props.item || active.value || shownByLoginCheck(props.item, props.deployment)) return null
  return stoppedView(props.item, props.deployment)
})
const done = computed(() => (props.result ? resultView(props.result, props.result.before) : null))
</script>

<style scoped>
.box {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: var(--ot-space-xs);
  padding: 10px 12px;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  background: var(--ot-bg-elevated);
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-md);
  overflow-wrap: anywhere;
}

.box.is-warning {
  border-color: var(--ot-warning);
}

.box p {
  margin: 0;
}

.top {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 8px;
  align-items: center;
}

.icon {
  flex: none;
  color: var(--ot-primary);
}

.is-warning .icon {
  color: var(--ot-warning);
}

.title {
  flex: 1;
  min-width: 200px;
}

.acts {
  display: inline-flex;
  flex: none;
  gap: 8px;
  align-items: center;
}

.impact {
  color: var(--ot-warning);
}

.error {
  color: var(--ot-danger);
}

.take-over {
  align-self: flex-start;
}

.stale {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-warning);
}

.done {
  margin-top: var(--ot-space-xs);
}

.done-detail {
  color: var(--ot-text-secondary);
}
</style>
