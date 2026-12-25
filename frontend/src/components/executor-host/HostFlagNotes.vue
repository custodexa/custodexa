<!-- HostFlagNotes：主機回報的提示，放在結果說明下方。 -->
<template>
  <HostNotice
    v-for="flag in views"
    :key="flag.key"
    :tone="flag.tone"
    :title="flag.title"
    class="note"
    :data-test="`host-flag-${flag.key}`"
  >
    <p>{{ flag.detail }}</p>
  </HostNotice>
</template>

<script setup>
import { computed } from 'vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import { flagViews } from '@/utils/executorHostText'

const props = defineProps({
  flags: { type: Array, default: () => [] },
  account: { type: String, default: '' },
})
const views = computed(() => flagViews(props.flags, { account: props.account }))
</script>

<style scoped>
.note {
  margin-top: var(--ot-space-xs);
}
</style>
