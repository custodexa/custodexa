<!--
  SourceAddressPreview：來源位址清單輸入框下方的逐項檢查與用途、風險。只供呈現，權威驗證在後端。
  不合法的原因逐項列出來，不藏在滑過提示裡。
-->
<template>
  <div
    class="preview"
    data-test="source-preview"
  >
    <p
      v-if="!parsed.items.length"
      data-test="source-preview-empty"
    >
      {{ t('executorHost.policySource.empty') }}
    </p>
    <template v-else>
      <div class="tags">
        <span>{{ t('executorHost.policySource.checked') }}</span>
        <el-tag
          v-for="item in parsed.items"
          :key="item.text"
          size="small"
          :type="item.problem ? 'danger' : 'info'"
          :effect="item.problem ? 'light' : 'plain'"
          class="mono"
          :data-problem="item.problem || undefined"
          data-test="source-preview-item"
        >
          {{ item.text }}
        </el-tag>
      </div>
      <ul
        v-if="parsed.rejected"
        class="problems"
        role="alert"
      >
        <li
          v-for="item in problems"
          :key="item.text"
          data-test="source-preview-problem"
        >
          {{ t('executorHost.policySource.errLine', { item: item.text, reason: t(`executorHost.policySource.err.${item.problem}`, item.params) }) }}
        </li>
        <li data-test="source-preview-rejected">
          {{ t('executorHost.policySource.rejected') }}
        </li>
      </ul>
    </template>
    <p>{{ t('executorHost.policySource.usage') }}</p>
    <p class="risk">
      {{ t('executorHost.policySource.risk') }}
      <el-button
        link
        type="primary"
        size="small"
        data-test="source-preview-more"
        @click="emit('info')"
      >
        {{ t('executorHost.policySource.learnMore') }}
      </el-button>
    </p>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { parseSourceAddresses } from '@/utils/sourceAddressPreview'

const props = defineProps({ value: { type: [String, Number, Boolean], default: '' } })
const emit = defineEmits(['info'])
const { t } = useI18n()

const parsed = computed(() => parseSourceAddresses(props.value))
const problems = computed(() => parsed.value.items.filter((i) => i.problem))
</script>

<style scoped>
.preview {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-xs);
  width: 100%;
  font-size: var(--ot-font-size-xs);
  line-height: 1.6;
  color: var(--ot-text-secondary);
}

.preview p {
  margin: 0;
}

.risk {
  color: var(--ot-warning);
}

.mono {
  font-family: var(--ot-font-mono);
}

.tags {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ot-space-xs);
  align-items: center;
}

.problems {
  padding: 0;
  margin: 0;
  color: var(--ot-danger);
  list-style: none;
  overflow-wrap: anywhere;
}
</style>
