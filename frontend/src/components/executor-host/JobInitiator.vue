<template>
  <i18n-t
    keypath="executorHost.token.viaBadge"
    scope="global"
  >
    <template #user>
      {{ job.initiated_by_name }}
    </template>
    <template #badge>
      <el-tag
        size="small"
        effect="plain"
      >
        {{ $t('auditLogs.viaBadge') }}
      </el-tag>
    </template>
    <template #name>
      {{ tokenName(job.api_token) }}
    </template>
  </i18n-t>
</template>

<script setup>
import { tokenName } from '@/utils/executorHostJobView'

defineProps({ job: { type: Object, required: true } })
</script>
