<!--
  JobNotices：進度頁上方的結論與提示。順序固定：自動停下或結論、規則檔沒能還原、規則檔留在主機上、
  已設定但還不能用。規則檔沒能還原的下一步是先到主機檢查，不和「還不能用」併在一起。
-->
<template>
  <HostNotice
    v-if="token"
    tone="danger"
    :title="token.title"
    data-test="job-token-stop"
  >
    <p
      v-for="line in token.lines"
      :key="line"
    >
      {{ line }}
    </p>
    <router-link
      v-if="canViewTokens"
      :to="{ path: '/users/' + job.initiated_by, query: { tab: 'apiTokens' } }"
    >
      {{ t('executorHost.token.view', { user: job.initiated_by_name }) }}
    </router-link>
  </HostNotice>
  <HostNotice
    v-else-if="stop"
    :tone="job.action === 'attach' ? 'warning' : 'danger'"
    :title="stop.title"
    data-test="job-auto-stop"
  >
    <p>{{ stop.what }}</p>
    <p>{{ stop.next }}</p>
  </HostNotice>
  <HostNotice
    v-else-if="end"
    :tone="end.tone"
    :title="end.title"
    data-test="job-end"
  >
    <p v-if="end.hint">
      {{ end.hint }}
    </p>
    <p v-if="job.action === 'provision'">
      {{ t('executorHost.job.end.loginUntouched') }}
    </p>
  </HostNotice>
  <HostNotice
    v-if="!job.token_stop && isTokenStop(job.stop_reason)"
    tone="warning"
    :title="t('executorHost.token.outOfScope')"
    data-test="job-token-partial"
  />
  <HostNotice
    v-if="scope"
    tone="warning"
    :title="t('executorHost.token.scopeTitle', scope, scope.count)"
  >
    <p>{{ t('executorHost.token.scopeBody', scope) }}</p>
    <p>{{ t(continues ? 'executorHost.token.scopeNext' : 'executorHost.token.scopeStopped', scope, scope.count) }}</p>
  </HostNotice>
  <HostNotice
    v-if="notices.rule_restore_failed?.count > 0"
    tone="warning"
    :title="t('executorHost.job.restore.title', { n: notices.rule_restore_failed.count }, notices.rule_restore_failed.count)"
    data-test="job-restore-failed"
  >
    <p>{{ t('executorHost.job.restore.body', { n: notices.rule_restore_failed.count }, notices.rule_restore_failed.count) }}</p>
    <p>{{ hostNames(notices.rule_restore_failed) }}</p>
  </HostNotice>
  <HostNotice
    v-if="notices.rule_file_kept?.count > 0"
    :title="t('executorHost.job.kept.title', { n: notices.rule_file_kept.count }, notices.rule_file_kept.count)"
    data-test="job-rule-kept"
  >
    <p>{{ t('executorHost.job.kept.body', { n: notices.rule_file_kept.count }, notices.rule_file_kept.count) }}</p>
    <p>{{ hostNames(notices.rule_file_kept) }}</p>
  </HostNotice>
  <HostNotice
    v-if="job.action !== 'attach' && notices.not_ready?.count > 0"
    tone="warning"
    :title="t('executorHost.job.notReady.title', { n: notices.not_ready.count }, notices.not_ready.count)"
    data-test="job-not-ready"
  >
    <p>{{ notReadyBody(notices.not_ready) }}</p>
  </HostNotice>
</template>

<script setup>
import { attachEnd, attachStop } from '@/utils/executorHostAttach'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { canEnter, ENTRY_RULES } from '@/router/entryRules'
import { isHostJobActive, isTokenStop } from '@/constants/executorHostJobs'
import { tokenName, tokenStopText, autoStopText, endText, hostNames, notReadyBody } from '@/utils/executorHostJobView'
import HostNotice from '@/components/executor-host/HostNotice.vue'

const props = defineProps({
  job: { type: Object, required: true },
})
const { t } = useI18n()
const token = computed(() => tokenStopText(props.job))
const canViewTokens = computed(() => Number(props.job.initiated_by) > 0 && canEnter(ENTRY_RULES['/users']))
const continues = computed(() => {
  const job = props.job
  return isHostJobActive(job) && !job.stop_reason && !job.token_stop && !job.auto_stop
})
const scope = computed(() => {
  const job = props.job
  const count = job.reasons?.find(r => r.status === 'cancelled' && r.reason_code === 'EXECUTOR_HOST_TOKEN_SCOPE_LOST')?.count
  return count > 0 && { count, user: job.initiated_by_name, name: tokenName(job.api_token) }
})
const notices = computed(() => props.job.notices || {})
const stop = computed(() =>
  props.job.auto_stop
    ? props.job.action === 'attach'
      ? attachStop(props.job)
      : autoStopText(props.job.auto_stop)
    : null
)
// 進行中還沒有結論；已取消的由標題旁的狀態與計數格表達
const end = computed(() =>
  props.job.status === 'completed' && !isTokenStop(props.job.stop_reason)
    ? props.job.action === 'attach' && props.job.attach_counts
      ? attachEnd(props.job)
      : endText(props.job)
    : null
)
</script>
