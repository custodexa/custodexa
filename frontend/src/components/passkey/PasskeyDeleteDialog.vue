<template>
  <!-- 刪除 passkey。確認隨刪除請求送出、只用於這一把：
       有驗證器 App 以驗證碼（F-3）；只有 passkey 以任一把可用的 passkey（F-4），刪到最後一把先提醒（F-5）；
       沒有任何可用的確認方式時說明找管理者（F-6）。 -->
  <el-dialog
    :model-value="modelValue"
    :title="passkey ? t('passkey.dialog.deleteTitle', { name: passkey.name }) : ''"
    width="480px"
    append-to-body
    :close-on-click-modal="false"
    data-test="pk-delete-dialog"
    @update:model-value="close"
  >
    <div class="pk-body">
      <!-- F-6 -->
      <div
        v-if="mode === 'none'"
        data-test="pk-delete-no-confirm"
      >
        {{ t('passkey.dialog.noConfirm') }}
      </div>

      <template v-else>
        <el-alert
          v-if="isLast"
          type="warning"
          :closable="false"
          data-test="pk-delete-last"
          :title="t('passkey.dialog.lastTitle')"
          :description="t('passkey.dialog.lastDesc')"
        />
        <el-alert
          v-if="notice"
          :type="notice.type"
          :closable="false"
          :title="notice.title"
          :description="notice.desc"
          data-test="pk-delete-notice"
        />

        <!-- F-3 以驗證碼確認 -->
        <template v-if="mode === 'totp'">
          <div>{{ t('passkey.dialog.deleteDescCode', { name: passkey?.name }) }}</div>
          <div class="pk-field">
            <label
              class="pk-field-label"
              for="pk-delete-code"
            >{{ t('passkey.dialog.codeLabel') }}</label>
            <el-input
              id="pk-delete-code"
              ref="codeRef"
              v-model="code"
              maxlength="6"
              inputmode="numeric"
              autocomplete="one-time-code"
              class="pk-code-input"
              data-test="pk-delete-code"
              :class="{ 'is-error': codeError }"
              :disabled="busy"
              :placeholder="t('login.codePlaceholder')"
              @input="(v) => (code = v.replace(/\D/g, ''))"
              @keyup.enter="submit"
            />
            <span
              v-if="codeError"
              class="pk-field-error"
              data-test="pk-delete-code-error"
            >{{ codeError }}</span>
            <span
              v-else
              class="pk-field-help"
            >{{ t('passkey.dialog.codeHelpDelete') }}</span>
          </div>
        </template>

        <!-- F-4、F-5 以 passkey 確認 -->
        <template v-else>
          <div v-if="isLast">
            {{ t('passkey.dialog.lastSelfConfirm') }}
          </div>
          <div v-else>
            {{ t('passkey.dialog.deleteDescPk', { name: exampleName }) }}
          </div>
          <el-button
            type="danger"
            class="pk-confirm-btn"
            data-test="pk-delete-confirm"
            :loading="busy"
            @click="submit"
          >
            <KeyRound
              v-if="!busy"
              class="pk-icon"
            />
            {{ busy ? t('passkey.login.waitingButton') : t('passkey.dialog.deleteConfirmBtn') }}
          </el-button>
          <div
            v-if="!isLast"
            class="pk-hint"
          >
            {{ t('passkey.dialog.deletePurpose', { name: passkey?.name }) }}
          </div>
        </template>
      </template>
    </div>

    <template #footer>
      <el-button
        v-if="mode === 'none'"
        @click="close"
      >
        {{ t('common.close') }}
      </el-button>
      <template v-else>
        <el-button @click="close">
          {{ t('common.cancel') }}
        </el-button>
        <el-button
          v-if="mode === 'totp'"
          type="danger"
          data-test="pk-delete-submit"
          :loading="busy"
          :disabled="code.length !== 6"
          @click="submit"
        >
          {{ t('common.delete') }}
        </el-button>
      </template>
    </template>
  </el-dialog>
</template>

<script setup>
import { ref, computed, nextTick, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { KeyRound } from 'lucide-vue-next'
import { deletePasskey, passkeyConfirmOptions } from '@/api/passkeys'
import { resolveApiError } from '@/api/error'
import { getPasskeyAssertion, WebAuthnError, WEBAUTHN_RESULT } from '@/utils/webauthn'
import { errorCode, errorStatus, VERIFY_FAILED_CODES, CODE_ERROR_CODES } from './passkeyShared'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  passkey: { type: Object, default: null },
  passkeys: { type: Array, default: () => [] },
  totpEnabled: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue', 'deleted'])
const { t } = useI18n()

const usable = computed(() => props.passkeys.filter((p) => p.usable_now))
const serverNoConfirm = ref(false)
const mode = computed(() => {
  if (props.totpEnabled) return 'totp'
  if (serverNoConfirm.value || usable.value.length === 0) return 'none'
  return 'passkey'
})
// 刪到最後一種兩步驟驗證（沒有驗證器 App、只剩這一把）
const isLast = computed(() => !props.totpEnabled && props.passkeys.length === 1)
// 說明句「可以是任何一把，包括「…」」舉的是要刪的這一把（它還能用時，拿它來確認也可以）；
// 要刪的這一把目前不能用時，改舉一把可用的
const exampleName = computed(() => {
  const self = usable.value.find((p) => p.id === props.passkey?.id)
  return (self || usable.value[0] || {}).name || ''
})

const code = ref('')
const codeRef = ref(null)
const codeError = ref('')
const busy = ref(false)
const notice = ref(null)
let generation = 0

const reset = async () => {
  generation += 1
  code.value = ''
  codeError.value = ''
  busy.value = false
  notice.value = null
  serverNoConfirm.value = false
  await nextTick()
  codeRef.value?.focus()
}

const close = () => {
  generation += 1
  busy.value = false
  emit('update:modelValue', false)
}

const handleError = (error) => {
  const c = errorCode(error)
  if (errorStatus(error) === 423) {
    notice.value = { type: 'error', title: resolveApiError(error.response?.data, 423, t('login.lockedFallback')), desc: '' }
  } else if (CODE_ERROR_CODES.has(c)) {
    codeError.value = resolveApiError(error.response?.data, errorStatus(error))
    code.value = ''
    void nextTick(() => codeRef.value?.focus())
  } else if (c === 'RULE_PASSKEY_ADMIN_REQUIRED' || c === 'RULE_PASSKEY_NONE_USABLE') {
    serverNoConfirm.value = true
  } else if (c === 'RULE_PASSKEY_CHALLENGE_EXPIRED') {
    notice.value = { type: 'info', title: t('passkey.login.cancelTitle'), desc: t('passkey.login.cancelDesc') }
  } else if (VERIFY_FAILED_CODES.has(c)) {
    notice.value = { type: 'error', title: t('passkey.login.failTitle'), desc: t('passkey.login.failDesc') }
  } else {
    notice.value = { type: 'error', title: resolveApiError(error?.response?.data, errorStatus(error)), desc: '' }
  }
}

const submit = async () => {
  if (busy.value || !props.passkey) return
  if (mode.value === 'totp' && code.value.length !== 6) return
  const myGen = ++generation
  const stale = () => myGen !== generation
  busy.value = true
  notice.value = null
  codeError.value = ''
  try {
    let confirmation
    if (mode.value === 'totp') {
      confirmation = { code: code.value }
    } else {
      const opts = await passkeyConfirmOptions('delete', props.passkey.id)
      if (stale()) return
      confirmation = { passkey_assertion: await getPasskeyAssertion(opts) }
      if (stale()) return
    }
    await deletePasskey(props.passkey.id, confirmation)
    if (stale()) return
    emit('deleted', props.passkey)
    emit('update:modelValue', false)
  } catch (error) {
    if (stale()) return
    if (error instanceof WebAuthnError) {
      notice.value =
        error.kind === WEBAUTHN_RESULT.CANCELLED
          ? { type: 'info', title: t('passkey.login.cancelTitle'), desc: t('passkey.login.cancelDesc') }
          : { type: 'error', title: t('passkey.login.failTitle'), desc: t('passkey.login.failDesc') }
    } else {
      handleError(error)
    }
  } finally {
    if (!stale()) busy.value = false
  }
}

// 每次打開都從頭開始（名稱、驗證碼、提示都不沿用上一次）
watch(
  () => props.modelValue,
  (open) => {
    if (open) void reset()
  }
)

defineExpose({ code, submit, mode })
</script>

<style scoped>
.pk-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  font-size: var(--ot-font-size-md);
  line-height: 1.65;
}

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

.pk-code-input :deep(input) {
  letter-spacing: 0.3em;
}

.pk-confirm-btn {
  width: 100%;
  margin-left: 0;
}

.pk-icon {
  width: 16px;
  height: 16px;
  margin-right: 6px;
}

.pk-hint {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  line-height: 1.6;
}
</style>
