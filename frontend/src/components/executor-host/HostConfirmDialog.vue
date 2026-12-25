<!--
  HostConfirmDialog：會改動主機、需要先看清後果的確認框（接管、在主機上移除、取消排隊中的台數）。
  驚嘆號色分兩種：danger＝會刪除或交出權限；warning＝只拿掉平台自己加上的部分。
-->
<template>
  <el-dialog
    :model-value="modelValue"
    :title="title"
    width="560px"
    append-to-body
    align-center
    destroy-on-close
    :close-on-click-modal="false"
    :close-on-press-escape="!submitting"
    :show-close="!submitting"
    :before-close="(done) => { if (!submitting) done() }"
    class="host-job-dialog"
    @update:model-value="(v) => emit('update:modelValue', v)"
    @closed="emit('closed')"
  >
    <div class="main">
      <CircleAlert
        :size="20"
        aria-hidden="true"
        class="mark"
        :class="`is-${tone}`"
      />
      <div class="texts">
        <slot />
        <HostNotice
          v-if="error"
          tone="danger"
          focusable
          :title="error.title"
          data-test="confirm-error"
        >
          <p v-if="error.body">
            {{ error.body }}
          </p>
          <el-button
            v-if="error.recheck"
            size="small"
            data-test="precheck-again"
            @click="emit('recheck')"
          >
            {{ t('executorHost.wizard.recheck') }}
          </el-button>
        </HostNotice>
      </div>
    </div>
    <template #footer>
      <el-button
        :disabled="submitting"
        data-test="confirm-cancel"
        @click="emit('update:modelValue', false)"
      >
        {{ cancelText || t('common.cancel') }}
      </el-button>
      <el-button
        v-preview-write
        :type="confirmType"
        :disabled="disabled || submitting || checking"
        :loading="submitting || checking"
        data-test="confirm-submit"
        @click="emit('confirm')"
      >
        {{ confirmText }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup>
import { useI18n } from 'vue-i18n'
import { CircleAlert } from 'lucide-vue-next'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import HostNotice from '@/components/executor-host/HostNotice.vue'

defineProps({
  modelValue: { type: Boolean, default: false },
  title: { type: String, required: true },
  tone: { type: String, default: 'danger' },
  confirmText: { type: String, required: true },
  cancelText: { type: String, default: '' },
  confirmType: { type: String, default: 'danger' },
  disabled: { type: Boolean, default: false },
  submitting: { type: Boolean, default: false },
  // 送出前檢查還沒回來：確認鈕顯示進行中，仍可取消
  checking: { type: Boolean, default: false },
  // { title, body, recheck }：送出或檢查被擋時就地顯示；recheck 給重新檢查的按鈕
  error: { type: Object, default: null },
})
const emit = defineEmits(['update:modelValue', 'confirm', 'recheck', 'closed'])
const { t } = useI18n()
</script>

<style scoped>
.main {
  display: flex;
  gap: var(--ot-space-sm);
  align-items: flex-start;
}

.mark {
  flex: none;
  margin-top: 2px;
}

.mark.is-danger {
  color: var(--ot-danger);
}

.mark.is-warning {
  color: var(--ot-warning);
}

.texts {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: var(--ot-space-sm);
  min-width: 0;
  max-height: calc(100vh - 220px);
  overflow-y: auto;
  line-height: 1.7;
  overflow-wrap: anywhere;
}

.texts :deep(p) {
  margin: 0;
}

.texts :deep(ul) {
  padding-left: 18px;
  margin: 0;
}

.texts :deep(.muted) {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}
</style>
