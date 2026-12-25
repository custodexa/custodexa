<!--
  JobNotices：進度頁上方的結論與提示。順序固定：自動停下或結論、規則檔沒能還原、規則檔留在主機上、
  已設定但還不能用。規則檔沒能還原的下一步是先到主機檢查，不和「還不能用」併在一起。
-->
<template>
  <HostNotice
    v-if="stop"
    tone="danger"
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
    <p v-if="job.action === 'provision'">
      {{ t('executorHost.job.end.loginUntouched') }}
    </p>
  </HostNotice>
  <HostNotice
    v-if="notices.rule_restore_failed?.count > 0"
    tone="warning"
    :title="t('executorHost.job.restore.title', { n: notices.rule_restore_failed.count })"
    data-test="job-restore-failed"
  >
    <p>{{ t('executorHost.job.restore.body', { n: notices.rule_restore_failed.count }) }}</p>
    <p>{{ hostNames(notices.rule_restore_failed) }}</p>
  </HostNotice>
  <HostNotice
    v-if="notices.rule_file_kept?.count > 0"
    :title="t('executorHost.job.kept.title', { n: notices.rule_file_kept.count })"
    data-test="job-rule-kept"
  >
    <p>{{ t('executorHost.job.kept.body', { n: notices.rule_file_kept.count }) }}</p>
    <p>{{ hostNames(notices.rule_file_kept) }}</p>
  </HostNotice>
  <HostNotice
    v-if="notices.not_ready?.count > 0"
    tone="warning"
    :title="t('executorHost.job.notReady.title', { n: notices.not_ready.count })"
    data-test="job-not-ready"
  >
    <p>{{ notReadyBody(notices.not_ready) }}</p>
  </HostNotice>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { autoStopText, endText, hostNames, notReadyBody } from '@/utils/executorHostJobView'
import HostNotice from '@/components/executor-host/HostNotice.vue'

const props = defineProps({
  job: { type: Object, required: true },
})
const { t } = useI18n()
const notices = computed(() => props.job.notices || {})
const stop = computed(() => (props.job.auto_stop ? autoStopText(props.job.auto_stop) : null))
// 進行中還沒有結論；已取消的由標題旁的狀態與計數格表達
const end = computed(() => (props.job.status === 'completed' ? endText(props.job) : null))
</script>
