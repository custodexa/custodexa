<template>
  <!-- 登入第二步：驗證碼與 passkey 擇一。
       methods 來自登入回應的 mfa_methods；舊後端沒有這個欄位時視為只有驗證碼 -->
  <div
    class="mfa-panel"
    data-test="second-step"
  >
    <!-- 停在這一步超過 5 分鐘（A-5 右） -->
    <template v-if="expired">
      <el-alert
        class="pk-alert"
        data-test="pk-expired"
        type="error"
        :closable="false"
        :title="t('passkey.login.expiredTitle')"
        :description="t('passkey.login.expiredDesc')"
      />
      <el-button
        type="primary"
        class="login-btn"
        size="large"
        @click="emit('back')"
      >
        {{ t('passkey.login.expiredButton') }}
      </el-button>
    </template>

    <!-- 沒有可用方式（A-6）：不發正式登入，說明找誰 -->
    <template v-else-if="blocked">
      <el-alert
        class="pk-alert"
        data-test="pk-blocked"
        type="warning"
        :closable="false"
        :title="blocked.title"
        :description="blocked.desc"
      />
      <el-button
        class="login-btn pk-plain-btn"
        size="large"
        @click="emit('back')"
      >
        {{ t('login.backToCredentials') }}
      </el-button>
    </template>

    <template v-else>
      <el-alert
        v-if="cancelled"
        class="pk-alert"
        data-test="pk-cancelled"
        type="info"
        :closable="false"
        :title="t('passkey.login.cancelTitle')"
        :description="t('passkey.login.cancelDesc')"
      />
      <el-alert
        v-if="failed"
        class="pk-alert"
        data-test="pk-failed"
        type="error"
        :closable="false"
        :title="t('passkey.login.failTitle')"
        :description="hasTotp ? t('passkey.login.failDescWithCode') : t('passkey.login.failDesc')"
      />

      <!-- 自其他網址進站（A-7）：不呼叫瀏覽器，給正式網址的按鈕 -->
      <template v-if="wrongOrigin">
        <div
          class="pk-note"
          data-test="pk-wrong-origin"
        >
          <div class="pk-note-title">
            {{ t('passkey.login.wrongUrlTitle') }}
          </div>
          <div class="pk-note-desc">
            {{ wrongUrlLead }}<span class="pk-url">{{ currentOrigin }}</span>{{ wrongUrlTail }}
          </div>
        </div>
        <el-button
          type="primary"
          class="login-btn"
          size="large"
          data-test="pk-go-official"
          @click="goOfficial"
        >
          <ArrowRight class="pk-btn-icon" />
          {{ t('passkey.login.wrongUrlGo', { host: officialHost }) }}
        </el-button>
        <div
          v-if="hasTotp"
          class="pk-divider"
        >
          <span>{{ t('passkey.login.orCode') }}</span>
        </div>
      </template>

      <!-- passkey 可用（A-2、A-3、A-4、A-5） -->
      <template v-else-if="passkeyUsable">
        <p class="mfa-hint">
          {{ hasTotp ? t('passkey.login.bothHint') : t('passkey.login.onlyPkHint') }}
        </p>
        <el-button
          type="primary"
          class="login-btn pk-btn"
          size="large"
          data-test="pk-use"
          :loading="waiting"
          @click="startPasskey"
        >
          <KeyRound
            v-if="!waiting"
            class="pk-btn-icon"
          />
          {{ waiting ? t('passkey.login.waitingButton') : t('passkey.login.useButton') }}
        </el-button>
        <div
          class="pk-sub"
          data-test="pk-sub"
        >
          {{ waiting ? t('passkey.login.waitingHint') : t('passkey.login.useButtonSub') }}
        </div>
        <!-- 使用安全金鑰的引導：只在 passkey 可用時出現，按下前後都留著 -->
        <div
          class="pk-sub"
          data-test="pk-security-key-hint"
        >
          {{ t('passkey.securityKeyHint') }}
        </div>
        <div
          v-if="hasTotp"
          class="pk-divider"
        >
          <span>{{ t('passkey.login.orCode') }}</span>
        </div>
      </template>

      <!-- 只剩驗證碼（A-1、A-8） -->
      <template v-else>
        <p class="mfa-hint">
          {{ t('login.mfaHint') }}
        </p>
        <div
          v-if="hasPasskey && !browserSupported"
          class="pk-sub pk-sub--left"
          data-test="pk-browser-note"
        >
          {{ t('passkey.login.bothBrowser') }}
        </div>
        <div
          v-else-if="passkeyLostNote"
          class="pk-sub pk-sub--left"
          data-test="pk-other-domain-note"
        >
          {{ t('passkey.login.otherDomainOnlyCode') }}
        </div>
      </template>

      <div
        v-if="hasTotp"
        class="pk-code"
        :class="{ 'pk-dim': waiting }"
      >
        <el-input
          ref="codeInputRef"
          v-model="code"
          class="mfa-input"
          size="large"
          maxlength="6"
          inputmode="numeric"
          autocomplete="one-time-code"
          :disabled="waiting"
          :placeholder="t('login.codePlaceholder')"
          @input="onCodeInput"
          @keyup.enter="verifyCode"
        />
        <el-button
          type="primary"
          class="login-btn mfa-verify-btn"
          size="large"
          :loading="verifying"
          :disabled="code.length !== CODE_LENGTH || waiting"
          @click="verifyCode"
        >
          {{ t('login.verify') }}
        </el-button>
      </div>

      <el-button
        text
        class="mfa-back-btn"
        :disabled="waiting"
        @click="emit('back')"
      >
        {{ t('login.backToCredentials') }}
      </el-button>
    </template>
  </div>
</template>

<script setup>
import { ref, computed, nextTick, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { KeyRound, ArrowRight } from 'lucide-vue-next'
import { verifyMFA } from '@/api/auth'
import { mfaPasskeyOptions, mfaPasskeyVerify } from '@/api/passkeys'
import { resolveApiError } from '@/api/error'
import {
  isWebAuthnSupported,
  isOriginMismatch,
  originHost,
  getPasskeyAssertion,
  WebAuthnError,
  WEBAUTHN_RESULT,
} from '@/utils/webauthn'

const props = defineProps({
  pendingToken: { type: String, required: true },
  // 登入回應的 mfa_methods；null＝舊後端（只有驗證碼）
  methods: { type: Array, default: null },
  // 登入回應的 mfa_unavailable_reason：沒有可用方式時說明原因；有可用方式時也可能帶
  // passkey_registered_elsewhere，表示帳號的 passkey 在目前網址不能用（A-8 右）
  unavailableReason: { type: String, default: '' },
})
const emit = defineEmits(['success', 'locked', 'back'])

const { t } = useI18n()
const CODE_LENGTH = 6
const PENDING_EXPIRED = 'AUTH_MFA_PENDING_TOKEN_INVALID'

const effectiveMethods = computed(() => (Array.isArray(props.methods) ? props.methods : ['totp']))
const hasTotp = computed(() => effectiveMethods.value.includes('totp'))
const hasPasskey = computed(() => effectiveMethods.value.includes('passkey'))
const browserSupported = ref(isWebAuthnSupported())

// 伺服器在取選項時才說 passkey 不能用（網址設定改變、沒有一把能用）
const passkeyRevoked = ref('') // '' | 'http' | 'domain'
// 只剩驗證碼並說明 passkey 登錄於另一個網址（A-8 右）：登入回應直接帶原因，或取選項時才被拒
const passkeyLostNote = computed(
  () =>
    hasTotp.value &&
    (passkeyRevoked.value === 'domain' ||
      (!hasPasskey.value && props.unavailableReason === 'passkey_registered_elsewhere'))
)

const passkeyUsable = computed(
  () => hasPasskey.value && browserSupported.value && !passkeyRevoked.value
)

const code = ref('')
const codeInputRef = ref(null)
const verifying = ref(false)
const waiting = ref(false)
const cancelled = ref(false)
const failed = ref(false)
const expired = ref(false)
const officialOrigin = ref('')
const prefetched = ref(null)

const currentOrigin = computed(() => window.location.origin)
const wrongOrigin = computed(() => hasPasskey.value && !passkeyRevoked.value && !!officialOrigin.value)
const officialHost = computed(() => originHost(officialOrigin.value))
// 說明句中的網址用等寬字顯示：把句子以 {url} 切成前後兩段
const wrongUrlParts = computed(() => t('passkey.login.wrongUrlDesc', { url: '\u0000' }).split('\u0000'))
const wrongUrlLead = computed(() => wrongUrlParts.value[0] || '')
const wrongUrlTail = computed(() => wrongUrlParts.value[1] || '')

const blocked = computed(() => {
  const domain = { title: t('passkey.login.blockedTitle'), desc: t('passkey.login.blockedDomain') }
  const http = { title: t('passkey.login.blockedTitle'), desc: t('passkey.login.blockedHttp') }
  if (effectiveMethods.value.length === 0) {
    return props.unavailableReason === 'passkey_registered_elsewhere' ? domain : http
  }
  if (hasTotp.value) return null
  // 只有 passkey
  if (passkeyRevoked.value === 'domain') return domain
  if (passkeyRevoked.value === 'http') return http
  if (!browserSupported.value) {
    return { title: t('passkey.login.browserTitle'), desc: t('passkey.login.browserDesc') }
  }
  return null
})

const errorCode = (error) => error?.response?.data?.code

const focusCode = async () => {
  if (!hasTotp.value) return
  await nextTick()
  codeInputRef.value?.focus()
}

// 伺服器錯誤的共同分流；回傳 true 表示已處理成整頁狀態（鎖定、逾時、功能不可用）
const handleTerminalError = (error) => {
  const status = error?.response?.status
  const c = errorCode(error)
  if (status === 423) {
    emit('locked', resolveApiError(error.response?.data, status, t('login.lockedFallback')))
    return true
  }
  if (c === PENDING_EXPIRED) {
    expired.value = true
    return true
  }
  if (c === 'RULE_PASSKEY_UNAVAILABLE') {
    passkeyRevoked.value = 'http'
    return true
  }
  if (c === 'RULE_PASSKEY_NONE_USABLE') {
    passkeyRevoked.value = 'domain'
    return true
  }
  return false
}

// 先取好選項：點下按鈕時直接呼叫瀏覽器（部分瀏覽器要求在使用者按下的當下呼叫），
// 也在呼叫瀏覽器之前就知道是不是從其他網址進站
const prefetchOptions = async () => {
  prefetched.value = null
  try {
    const opts = await mfaPasskeyOptions(props.pendingToken)
    if (isOriginMismatch(opts?.origin)) {
      officialOrigin.value = opts.origin
      return
    }
    prefetched.value = opts
  } catch (error) {
    handleTerminalError(error)
  }
}

const resetNotices = () => {
  cancelled.value = false
  failed.value = false
}

const startPasskey = async () => {
  if (waiting.value) return
  resetNotices()
  waiting.value = true
  let finished = false
  try {
    let opts = prefetched.value
    prefetched.value = null
    if (!opts) {
      opts = await mfaPasskeyOptions(props.pendingToken)
      if (isOriginMismatch(opts?.origin)) {
        officialOrigin.value = opts.origin
        return
      }
    }
    const credential = await getPasskeyAssertion(opts)
    const response = await mfaPasskeyVerify(props.pendingToken, credential)
    finished = true
    emit('success', response)
  } catch (error) {
    if (error instanceof WebAuthnError) {
      if (error.kind === WEBAUTHN_RESULT.UNSUPPORTED) browserSupported.value = false
      else if (error.kind === WEBAUTHN_RESULT.CANCELLED) cancelled.value = true
      else failed.value = true
    } else if (handleTerminalError(error)) {
      finished = true
    } else if (errorCode(error) === 'RULE_PASSKEY_CHALLENGE_EXPIRED') {
      // 挑戰值過期＝等候太久，與取消同一句（不計入鎖定）
      cancelled.value = true
    } else {
      failed.value = true
    }
  } finally {
    waiting.value = false
    if (!finished && passkeyUsable.value && !officialOrigin.value) void prefetchOptions()
  }
}

const goOfficial = () => {
  window.location.assign(`${officialOrigin.value.replace(/\/+$/, '')}/login`)
}

const onCodeInput = (value) => {
  code.value = value.replace(/\D/g, '')
}

const verifyCode = async () => {
  if (code.value.length !== CODE_LENGTH || verifying.value || waiting.value) return
  verifying.value = true
  resetNotices()
  try {
    const response = await verifyMFA({ pending_token: props.pendingToken, code: code.value })
    emit('success', response)
  } catch (error) {
    if (handleTerminalError(error)) return
    console.error('MFA 驗證錯誤:', error?.response?.data?.code || error?.message)
    code.value = ''
    void focusCode()
  } finally {
    verifying.value = false
  }
}

onMounted(() => {
  if (hasPasskey.value && browserSupported.value) void prefetchOptions()
  void focusCode()
})

defineExpose({ code, verifyCode, startPasskey })
</script>

<style scoped>
.mfa-panel {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.mfa-hint {
  margin: 0;
  color: var(--ot-text-secondary);
  font-size: var(--ot-font-size-sm);
  text-align: center;
  line-height: 1.6;
}

.login-btn {
  width: 100%;
  margin-left: 0;
}

.pk-btn-icon {
  width: 16px;
  height: 16px;
  margin-right: var(--ot-space-xs);
}

.pk-sub {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
  line-height: 1.6;
  text-align: center;
}

.pk-sub--left {
  text-align: left;
}

.pk-divider {
  display: flex;
  align-items: center;
  gap: var(--ot-space-sm);
  color: var(--ot-text-disabled);
  font-size: var(--ot-font-size-xs);
}

.pk-divider::before,
.pk-divider::after {
  content: '';
  flex: 1;
  border-top: 1px dashed var(--ot-border-subtle);
}

.pk-divider span {
  white-space: nowrap;
}

.pk-code {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.pk-dim {
  opacity: 0.45;
}

.mfa-input :deep(input) {
  text-align: center;
  font-size: var(--ot-font-size-lg);
  letter-spacing: 0.5em;
}

.mfa-back-btn {
  margin-left: 0;
  color: var(--ot-text-secondary);
}

.mfa-back-btn:hover {
  color: var(--ot-primary);
}

.pk-alert :deep(.el-alert__title) {
  font-weight: 600;
}

.pk-alert :deep(.el-alert__description) {
  line-height: 1.6;
}

/* 一般說明框（不是警告）：沿用登入頁明文連線說明的淡底細框 */
.pk-note {
  padding: 10px 14px;
  border-radius: var(--ot-radius-sm);
  background-color: color-mix(in srgb, var(--ot-primary) 8%, transparent);
  border: 1px solid color-mix(in srgb, var(--ot-primary) 25%, transparent);
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
}

.pk-note-title {
  color: var(--ot-text-primary);
  font-weight: 600;
}

.pk-note-desc {
  margin-top: 2px;
  color: var(--ot-text-secondary);
}

.pk-url {
  color: var(--ot-text-primary);
  font-family: var(--ot-font-mono, monospace);
  word-break: break-all;
}
</style>
