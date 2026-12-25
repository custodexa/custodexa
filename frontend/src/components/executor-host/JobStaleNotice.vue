<!-- JobStaleNotice：自動更新失敗時，說明畫面停在什麼時候讀到的結果；已讀到的內容照常顯示。 -->
<template>
  <HostNotice
    tone="warning"
    :title="t('executorHost.job.staleTitle')"
    data-test="job-stale"
  >
    <p>{{ t('executorHost.job.staleBody', { time: jobTime(loadedAt) }) }}</p>
    <el-button
      size="small"
      :loading="loading"
      data-test="job-update-now"
      @click="emit('update')"
    >
      {{ t('executorHost.job.updateNow') }}
    </el-button>
  </HostNotice>
</template>

<script setup>
import { useI18n } from 'vue-i18n'
import { jobTime } from '@/utils/executorHostTime'
import HostNotice from '@/components/executor-host/HostNotice.vue'

defineProps({
  loadedAt: { type: Date, default: null },
  loading: { type: Boolean, default: false },
})
const emit = defineEmits(['update'])
const { t } = useI18n()
</script>
