<!-- JobLink：從資產抽屜或精靈到工作進度頁。開新分頁，抽屜裡還沒儲存的內容不會因此丟掉。 -->
<template>
  <a
    class="job-link"
    :href="`/executor-host-jobs/${id}`"
    target="_blank"
    rel="noopener"
    data-test="job-link"
  >{{ text }}<ExternalLink
    :size="12"
    aria-hidden="true"
  /></a>
</template>

<script setup>
import { ExternalLink } from 'lucide-vue-next'

defineProps({
  id: { type: Number, required: true },
  text: { type: String, required: true },
})
</script>

<style scoped>
.job-link {
  display: inline-flex;
  gap: 3px;
  align-items: center;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-primary);
  text-decoration: none;
}

.job-link:hover {
  text-decoration: underline;
}
</style>
