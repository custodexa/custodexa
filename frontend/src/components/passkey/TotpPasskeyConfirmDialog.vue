<template>
  <!-- 只有 passkey 的人設定驗證器 App 前，以既有 passkey 確認。
       確認隨設定請求送出，只換這一次設定；成功後交出新的密鑰。 -->
  <el-dialog
    :model-value="modelValue"
    :title="t('passkey.dialog.bindTitle')"
    width="480px"
    append-to-body
    :close-on-click-modal="false"
    data-test="pk-totp-confirm-dialog"
    @update:model-value="close"
  >
    <div class="pk-body">
      <el-alert
        v-if="notice"
        :type="notice.type"
        :closable="false"
        :title="notice.title"
        :description="notice.desc"
        data-test="pk-totp-confirm-notice"
      />
      <div>{{ t('passkey.dialog.bindDesc') }}</div>
      <el-button
        type="primary"
        class="pk-confirm-btn"
        data-test="pk-totp-confirm"
        :loading="busy"
        @click="submit"
      >
        <KeyRound
          v-if="!busy"
          class="pk-icon"
        />
        {{ busy ? t('passkey.login.waitingButton') : t('passkey.dialog.bindConfirmBtn') }}
      </el-button>
      <div
        v-if="!busy"
        class="pk-hint"
      >
        {{ t('passkey.dialog.bindPurpose') }}
      </div>
    </div>
    <template #footer>
      <el-button @click="close">
        {{ t('common.cancel') }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup>
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { KeyRound } from 'lucide-vue-next'
import { getMFASetup } from '@/api/auth'
import { passkeyConfirmOptions } from '@/api/passkeys'
import { resolveApiError } from '@/api/error'
import { getPasskeyAssertion, WebAuthnError, WEBAUTHN_RESULT } from '@/utils/webauthn'
import { errorCode, errorStatus, VERIFY_FAILED_CODES } from './passkeyShared'

const props = defineProps({ modelValue: { type: Boolean, default: false } })
const emit = defineEmits(['update:modelValue', 'confirmed'])
const { t } = useI18n()

const busy = ref(false)
const notice = ref(null)
let generation = 0

const reset = () => {
  generation += 1
  busy.value = false
  notice.value = null
}

const close = () => {
  generation += 1
  busy.value = false
  emit('update:modelValue', false)
}

const cancelNotice = () => ({ type: 'info', title: t('passkey.login.cancelTitle'), desc: t('passkey.dialog.bindCancelDesc') })
const failNotice = () => ({ type: 'error', title: t('passkey.login.failTitle'), desc: t('passkey.login.failDesc') })

const submit = async () => {
  if (busy.value) return
  const myGen = ++generation
  const stale = () => myGen !== generation
  busy.value = true
  notice.value = null
  try {
    const opts = await passkeyConfirmOptions('totp')
    if (stale()) return
    const assertion = await getPasskeyAssertion(opts)
    if (stale()) return
    const setup = await getMFASetup({ passkey_assertion: assertion }, { skipErrorToast: true })
    if (stale()) return
    emit('confirmed', setup)
    emit('update:modelValue', false)
  } catch (error) {
    if (stale()) return
    if (error instanceof WebAuthnError) {
      notice.value = error.kind === WEBAUTHN_RESULT.CANCELLED ? cancelNotice() : failNotice()
    } else if (errorStatus(error) === 423) {
      notice.value = { type: 'error', title: resolveApiError(error.response?.data, 423, t('login.lockedFallback')), desc: '' }
    } else if (errorCode(error) === 'RULE_PASSKEY_CHALLENGE_EXPIRED') {
      notice.value = cancelNotice()
    } else if (VERIFY_FAILED_CODES.has(errorCode(error))) {
      notice.value = failNotice()
    } else {
      notice.value = { type: 'error', title: resolveApiError(error?.response?.data, errorStatus(error)), desc: '' }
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

defineExpose({ submit })
</script>

<style scoped>
.pk-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  font-size: var(--ot-font-size-md);
  line-height: 1.65;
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
  color: var(--ot-text-primary);
  border-left: 2px solid var(--ot-primary);
  padding-left: 8px;
  line-height: 1.6;
}
</style>
