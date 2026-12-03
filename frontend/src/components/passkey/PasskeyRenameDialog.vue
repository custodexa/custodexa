<template>
  <!-- 改名：不需要確認、不必碰金鑰 -->
  <el-dialog
    :model-value="modelValue"
    :title="t('passkey.dialog.renameTitle')"
    width="480px"
    append-to-body
    :close-on-click-modal="false"
    data-test="pk-rename-dialog"
    @update:model-value="(v) => emit('update:modelValue', v)"
  >
    <div class="pk-field">
      <label
        class="pk-field-label"
        for="pk-rename-name"
      >{{ t('passkey.dialog.nameLabel') }}</label>
      <el-input
        id="pk-rename-name"
        ref="nameRef"
        v-model="name"
        maxlength="64"
        show-word-limit
        data-test="pk-rename-name"
        :class="{ 'is-error': nameError }"
        @keyup.enter="save"
      />
      <span
        v-if="nameError"
        class="pk-field-error"
        data-test="pk-rename-error"
      >{{ nameError }}</span>
      <span
        v-else
        class="pk-field-help"
      >{{ t('passkey.dialog.renameHelp') }}</span>
    </div>
    <template #footer>
      <el-button @click="emit('update:modelValue', false)">
        {{ t('common.cancel') }}
      </el-button>
      <el-button
        type="primary"
        data-test="pk-rename-save"
        :loading="saving"
        :disabled="!canSave"
        @click="save"
      >
        {{ t('common.save') }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup>
import { ref, computed, nextTick, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { renamePasskey } from '@/api/passkeys'
import { resolveApiError } from '@/api/error'
import { isNameTaken, errorCode, errorStatus } from './passkeyShared'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  passkey: { type: Object, default: null },
  passkeys: { type: Array, default: () => [] },
})
const emit = defineEmits(['update:modelValue', 'renamed'])
const { t } = useI18n()

const name = ref('')
const nameRef = ref(null)
const saving = ref(false)
const serverError = ref('')

const nameError = computed(() => {
  if (serverError.value) return serverError.value
  return isNameTaken(props.passkeys, name.value, props.passkey?.id)
    ? t('passkey.dialog.nameTaken', { name: name.value.trim() })
    : ''
})
// 名稱沒改或空白時「儲存」停用
const canSave = computed(
  () => !!name.value.trim() && name.value.trim() !== (props.passkey?.name || '') && !nameError.value && !saving.value
)

const reset = async () => {
  name.value = props.passkey?.name || ''
  serverError.value = ''
  saving.value = false
  await nextTick()
  nameRef.value?.focus()
  nameRef.value?.select?.()
}

const save = async () => {
  if (!canSave.value || !props.passkey) return
  saving.value = true
  serverError.value = ''
  const trimmed = name.value.trim()
  try {
    const res = await renamePasskey(props.passkey.id, trimmed)
    emit('renamed', { id: props.passkey.id, name: res?.data?.name || trimmed })
    emit('update:modelValue', false)
  } catch (error) {
    serverError.value =
      errorCode(error) === 'CONFLICT_PASSKEY_NAME'
        ? t('passkey.dialog.nameTaken', { name: trimmed })
        : resolveApiError(error?.response?.data, errorStatus(error))
  } finally {
    saving.value = false
  }
}

// 每次打開都從頭開始（名稱、驗證碼、提示都不沿用上一次）
watch(
  () => props.modelValue,
  (open) => {
    if (open) void reset()
  }
)

defineExpose({ name, save })
</script>

<style scoped>
.pk-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.pk-field-label {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-primary);
}

.pk-field-help {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
  line-height: 1.5;
}

.pk-field-error {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-danger);
  line-height: 1.5;
}

.is-error :deep(.el-input__wrapper) {
  box-shadow: 0 0 0 1px var(--ot-danger) inset;
}
</style>
