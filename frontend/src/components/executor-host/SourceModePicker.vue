<!--
  SourceModePicker：重新部署時的來源限定三選一。
  單台：知道目前設定才給「維持」並寫出是什麼設定；不知道就不給、也不預選。
  批次：「各台維持目前的設定」恆可選，不知道的台數由下一步另外處理。
-->
<template>
  <div class="field">
    <div class="field-label">
      {{ t('executorHost.source.label') }}
    </div>
    <ChoiceCards
      :cards="cards"
      :model-value="modelValue"
      :label="t('executorHost.source.label')"
      :disabled="disabled"
      @update:model-value="(v) => emit('update:modelValue', v)"
    />
    <p
      v-if="unknownNote"
      class="hint is-warning"
      data-test="source-unknown-note"
    >
      {{ unknownNote }}
    </p>
    <p
      v-if="sourceListCount === 0"
      class="hint"
      data-test="source-empty"
    >
      {{ t('executorHost.restrict.empty') }}
      <a
        :href="POLICY_LINK"
        target="_blank"
        rel="noopener"
      >{{ t('executorHost.restrict.goPolicy') }}</a>
    </p>
    <HostNotice
      v-if="modelValue === 'apply'"
      tone="warning"
      :title="t('executorHost.source.applyRiskTitle')"
      data-test="source-apply-risk"
    >
      <p>{{ batch ? t('executorHost.restrict.riskBatch') : t('executorHost.restrict.risk', { login: login || '—' }) }}</p>
    </HostNotice>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { POLICY_LINK } from '@/utils/executorHostForm'
import { joinSentences } from '@/utils/executorHostText'
import ChoiceCards from '@/components/executor-host/ChoiceCards.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'

const props = defineProps({
  modelValue: { type: String, default: '' },
  hideKeep: Boolean,
  batch: { type: Boolean, default: false },
  // 單台的部署紀錄：{ status, source_state, source_count, source_outdated }
  deployment: { type: Object, default: null },
  // null＝還沒讀到，不當成 0；讀取失敗時另由 sourceUnavailable 說明
  sourceListCount: { type: Number, default: null },
  sourceUnavailable: { type: Boolean, default: false },
  login: { type: String, default: '' },
  disabled: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue'])

const { t } = useI18n()

const keepCard = computed(() => {
  if (props.hideKeep) return null
  if (props.batch) return { key: 'keep', title: t('executorHost.source.keepBatch'), desc: t('executorHost.source.keepBatchDesc') }
  const d = props.deployment
  if (d?.source_state === 'restricted') {
    return {
      key: 'keep',
      title: t('executorHost.source.keep'),
      desc: joinSentences([
        t('executorHost.source.keepRestricted', { n: d.source_count }, d.source_count),
        d.source_outdated ? t('executorHost.source.keepOutdated') : '',
      ]),
    }
  }
  if (d?.source_state === 'unrestricted') return { key: 'keep', title: t('executorHost.source.keep'), desc: t('executorHost.source.keepUnrestricted') }
  return null
})
const cards = computed(() => [
  keepCard.value,
  {
    key: 'apply',
    title: props.sourceListCount ? t('executorHost.source.apply', { n: props.sourceListCount }, props.sourceListCount) : t('executorHost.source.applyEmpty'),
    desc: t('executorHost.source.applyDesc'),
    disabled: !props.sourceListCount,
    reason: props.sourceListCount === null ? t(`executorHost.restrict.${props.sourceUnavailable ? 'unknown' : 'checking'}`) : '',
  },
  { key: 'none', title: t('executorHost.source.none'), desc: t('executorHost.source.noneDesc') },
].filter(Boolean))

const unknownNote = computed(() => {
  if (props.batch || keepCard.value) return ''
  // 尚未確認的也有紀錄，只是還沒有確定的結果
  const { status, source_state: state } = props.deployment || {}
  return t(state === 'uncertain' || status === 'pending' ? 'executorHost.source.unknownUncertain' : 'executorHost.source.unknownFirst')
})
</script>

<style scoped>
.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.field-label {
  font-size: var(--ot-font-size-sm);
  font-weight: 600;
}

.hint {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  color: var(--ot-text-secondary);
}

.hint.is-warning {
  color: var(--ot-warning);
}

.hint a {
  color: var(--ot-primary);
}
</style>
