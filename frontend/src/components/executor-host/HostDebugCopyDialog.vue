<!--
  HostDebugCopyDialog：複製單台偵錯資訊之前的預覽。內容含主機原文時才用警告框提醒。
  瀏覽器不允許複製時選取全文並把焦點移到文字框，按鍵盤就能複製。
-->
<template>
  <HostDialogShell
    :model-value="modelValue"
    :title="t('executorHost.debug.copy.title')"
    width="640px"
    @update:model-value="(v) => emit('update:modelValue', v)"
    @opened="submitButton?.$el?.focus()"
    @closed="emit('closed')"
  >
    <HostNotice
      v-if="withHostText"
      tone="warning"
      data-test="host-debug-reminder"
    >
      <p>{{ t('executorHost.debug.copy.reminder') }}</p>
    </HostNotice>
    <p
      v-else
      class="plain"
      data-test="host-debug-plain"
    >
      {{ t('executorHost.debug.copy.plain') }}
    </p>
    <div>
      <label
        class="text-label"
        :for="textId"
      >{{ t('executorHost.debug.copy.textLabel') }}</label>
      <textarea
        :id="textId"
        ref="textEl"
        class="text"
        readonly
        spellcheck="false"
        :value="text"
        data-test="host-debug-text"
      />
    </div>
    <p
      v-if="result === 'done'"
      class="status is-done"
      role="status"
      data-test="host-debug-copied"
    >
      <CircleCheck
        :size="15"
        aria-hidden="true"
        class="status-icon"
      />
      {{ t('executorHost.debug.copy.done') }}
    </p>
    <p
      v-else-if="result === 'failed'"
      class="status is-failed"
      role="alert"
      data-test="host-debug-copy-failed"
    >
      <CircleX
        :size="15"
        aria-hidden="true"
        class="status-icon"
      />
      {{ t('executorHost.debug.copy.failed') }}
    </p>
    <template #actions>
      <el-button
        data-test="host-debug-close"
        @click="emit('update:modelValue', false)"
      >
        {{ t('common.close') }}
      </el-button>
      <el-button
        ref="submitButton"
        type="primary"
        data-test="host-debug-submit"
        @click="copy"
      >
        <Copy
          :size="14"
          aria-hidden="true"
          class="copy-icon"
        />
        {{ t('executorHost.debug.copy.submit') }}
      </el-button>
    </template>
  </HostDialogShell>
</template>

<script setup>
import { computed, ref, useId, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { CircleCheck, CircleX, Copy } from 'lucide-vue-next'
import HostDialogShell from '@/components/executor-host/HostDialogShell.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import { debugCopyText, debugInfoOf, hasHostText } from '@/utils/executorHostDebug'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  item: { type: Object, required: true },
})
const emit = defineEmits(['update:modelValue', 'closed'])

const { t } = useI18n()
const textId = useId()
const textEl = ref(null)
const submitButton = ref(null)
// ''｜done｜failed
const result = ref('')
const info = computed(() => debugInfoOf(props.item))
const text = computed(() => (info.value ? debugCopyText(props.item) : ''))
const withHostText = computed(() => !!info.value && hasHostText(info.value))

async function copy() {
  try {
    // 非安全來源的頁面沒有這個介面，與被拒走同一條路
    await navigator.clipboard.writeText(text.value)
    result.value = 'done'
  } catch {
    result.value = 'failed'
    textEl.value?.focus()
    textEl.value?.select()
    // 選取會捲到結尾；從開頭看起才對得上說明
    if (textEl.value) textEl.value.scrollTop = 0
  }
}

// 每次打開都從頭開始，不留上一次的結果
watch(() => props.modelValue, (visible) => {
  if (visible) result.value = ''
})
</script>

<style scoped>
.plain {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  color: var(--ot-text-secondary);
}

.text-label {
  display: block;
  margin-bottom: 6px;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.text {
  box-sizing: border-box;
  display: block;
  width: 100%;
  height: min(330px, 45vh);
  padding: 10px 12px;
  overflow-y: auto;
  overflow-wrap: anywhere;
  font-family: var(--ot-font-mono);
  font-size: var(--ot-font-size-xs);
  line-height: 1.65;
  color: var(--ot-text-primary);
  white-space: pre-wrap;
  resize: none;
  background: var(--ot-bg-page);
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-md);
}

.text:focus {
  border-color: var(--ot-primary);
  outline: none;
}

.text::selection {
  color: #fff;
  background: var(--ot-primary-fill);
}

.status {
  display: flex;
  gap: 6px;
  align-items: flex-start;
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.55;
}

.status-icon {
  flex: none;
  margin-top: 3px;
}

.status.is-done {
  color: var(--ot-success);
}

.status.is-failed {
  color: var(--ot-danger);
}

.copy-icon {
  margin-right: 6px;
}
</style>
