<!--
  HostDialogShell：單台動作對話框的外框。標題下寫主機名，內文過長時只捲內文，頁尾固定。
  送出中不能關閉。
-->
<template>
  <el-dialog
    :model-value="modelValue"
    :width="width"
    append-to-body
    align-center
    destroy-on-close
    :close-on-click-modal="false"
    :close-on-press-escape="!submitting"
    :show-close="!submitting"
    :before-close="beforeClose"
    class="host-job-dialog"
    @update:model-value="(v) => emit('update:modelValue', v)"
    @opened="emit('opened')"
    @closed="emit('closed')"
  >
    <template #header="{ titleId, titleClass }">
      <div class="head">
        <span
          :id="titleId"
          :class="titleClass"
        >{{ title }}</span>
        <span
          v-if="$slots.subtitle"
          class="sub"
          data-test="host-dialog-subtitle"
        ><slot name="subtitle" /></span>
      </div>
    </template>
    <div class="body">
      <slot />
    </div>
    <template #footer>
      <div class="foot">
        <span
          class="note"
          data-test="host-dialog-note"
        >{{ note }}</span>
        <div class="acts">
          <slot name="actions" />
        </div>
      </div>
    </template>
  </el-dialog>
</template>

<script setup>
const props = defineProps({
  modelValue: { type: Boolean, default: false },
  title: { type: String, required: true },
  width: { type: String, default: '620px' },
  note: { type: String, default: '' },
  submitting: { type: Boolean, default: false },
})
// closing：右上角或 Esc 剛按下。update:modelValue 要等關閉動畫結束才會發出
const emit = defineEmits(['update:modelValue', 'opened', 'closing', 'closed'])

function beforeClose(done) {
  if (props.submitting) return
  emit('closing')
  done()
}
</script>

<style scoped>
.head {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding-right: 24px;
}

.sub {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  overflow-wrap: anywhere;
}

.body {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
  max-height: calc(100vh - 220px);
  padding: 2px;
  overflow-y: auto;
}

.foot {
  display: flex;
  gap: var(--ot-space-md);
  align-items: center;
  justify-content: space-between;
}

.note {
  flex: 1;
  min-width: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  color: var(--ot-text-secondary);
  text-align: left;
}

.acts {
  display: flex;
  flex: none;
}
</style>

<!-- 對話框傳送到 body；窄視窗時留邊，不能用 scoped -->
<style>
.el-dialog.host-job-dialog {
  max-width: calc(100vw - 32px);
}

.host-job-dialog .host-job-target {
  font-family: var(--ot-font-mono);
  color: var(--ot-text-primary);
}
</style>
