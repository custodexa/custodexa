<template>
  <!-- 強制註冊與補綁驗證器 App。
       mode=enroll：第一次註冊的憑證；methods 來自 enrollment_methods（舊後端沒有＝只有驗證器 App）。
       mode=bind：以 passkey 通過第二步、帳號須保留驗證器 App 時的補綁憑證（C-7）。 -->
  <div
    class="mfa-panel"
    data-test="enroll-step"
  >
    <!-- C-1 選擇方式 -->
    <template v-if="view === 'choose'">
      <el-alert
        class="change-hint"
        type="info"
        :closable="false"
        show-icon
        :title="t('passkey.enroll.chooseTitle')"
        :description="t('passkey.enroll.chooseDesc')"
      />
      <button
        type="button"
        class="enroll-opt"
        data-test="enroll-opt-totp"
        @click="chooseTotp"
      >
        <span class="enroll-opt-body">
          <span class="enroll-opt-title">{{ t('passkey.enroll.optTotpTitle') }}</span>
          <span class="enroll-opt-desc">{{ t('passkey.enroll.optTotpDesc') }}</span>
        </span>
        <ChevronRight class="enroll-opt-icon" />
      </button>
      <button
        type="button"
        class="enroll-opt"
        data-test="enroll-opt-passkey"
        @click="choosePasskey"
      >
        <span class="enroll-opt-body">
          <span class="enroll-opt-title">{{ t('passkey.enroll.optPkTitle') }}</span>
          <span class="enroll-opt-desc">{{ t('passkey.enroll.optPkDesc') }}</span>
        </span>
        <ChevronRight class="enroll-opt-icon" />
      </button>
    </template>

    <!-- C-2、C-6、C-7 驗證器 App -->
    <template v-else-if="view === 'totp'">
      <el-alert
        class="change-hint"
        type="info"
        :closable="false"
        show-icon
        data-test="enroll-totp-alert"
        :title="totpAlert.title"
        :description="totpAlert.desc"
      />
      <div
        v-if="setupLoading"
        class="enroll-loading"
      >
        {{ t('login.generatingSecret') }}
      </div>
      <template v-else>
        <MfaQrCode
          v-if="otpauthUrl"
          :value="otpauthUrl"
        />
        <div
          v-if="secret"
          class="enroll-secret"
        >
          <span class="enroll-secret-label">{{ t('login.manualSecretLabel') }}</span>
          <code class="enroll-secret-value">{{ secret }}</code>
        </div>
        <el-input
          ref="codeInputRef"
          v-model="code"
          class="mfa-input"
          size="large"
          maxlength="6"
          inputmode="numeric"
          autocomplete="one-time-code"
          :placeholder="t('login.codePlaceholder')"
          @input="onCodeInput"
          @keyup.enter="confirmTotp"
        />
        <el-alert
          v-if="totpError"
          class="change-error"
          type="error"
          :title="totpError"
          :closable="false"
          show-icon
        />
        <el-button
          type="primary"
          class="login-btn mfa-verify-btn"
          size="large"
          :loading="confirming"
          :disabled="code.length !== 6"
          @click="confirmTotp"
        >
          {{ t('login.confirmEnrollment') }}
        </el-button>
      </template>
    </template>

    <!-- 自其他網址進站（同登入第二步 A-7）：不呼叫瀏覽器，給正式網址的按鈕；仍可改選驗證器 App -->
    <template v-else-if="view === 'passkey' && officialOrigin">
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
    </template>

    <!-- C-3、C-4 登錄 passkey -->
    <template v-else-if="view === 'passkey'">
      <el-alert
        v-if="pkCancelled"
        class="change-hint"
        type="info"
        :closable="false"
        data-test="enroll-pk-cancelled"
        :title="t('passkey.login.cancelTitle')"
        :description="t('passkey.enroll.cancelDesc')"
      />
      <el-alert
        v-else
        class="change-hint"
        type="info"
        :closable="false"
        show-icon
        :title="t('passkey.enroll.pkTitle')"
        :description="t('passkey.enroll.pkDesc')"
      />
      <div class="pk-field">
        <label
          class="pk-field-label"
          for="enroll-pk-name"
        >{{ t('passkey.enroll.nameLabel') }}</label>
        <el-input
          id="enroll-pk-name"
          ref="nameInputRef"
          v-model="pkName"
          size="large"
          maxlength="64"
          data-test="enroll-pk-name"
          :disabled="pkWaiting"
          :placeholder="t('passkey.enroll.namePlaceholder')"
          @keyup.enter="startPasskey"
        />
        <span class="pk-field-help">{{ t('passkey.enroll.nameHelp') }}</span>
      </div>
      <el-alert
        v-if="pkError"
        class="change-error"
        type="error"
        :title="pkError"
        :closable="false"
        show-icon
        data-test="enroll-pk-error"
      />
      <el-button
        type="primary"
        class="login-btn"
        size="large"
        data-test="enroll-pk-start"
        :loading="pkWaiting"
        :disabled="!pkName.trim()"
        @click="startPasskey"
      >
        <KeyRound
          v-if="!pkWaiting"
          class="pk-btn-icon"
        />
        {{ pkWaiting ? t('passkey.login.waitingButton') : t('passkey.enroll.start') }}
      </el-button>
      <div
        v-if="pkWaiting"
        class="pk-sub"
      >
        {{ t('passkey.enroll.waitingHint') }}
      </div>
      <!-- 使用安全金鑰的引導：按下前就看得到，等待時仍留著 -->
      <div
        class="pk-sub"
        data-test="pk-security-key-hint"
      >
        {{ t('passkey.securityKeyHint') }}
      </div>
    </template>

    <el-button
      v-if="canChooseOther && view !== 'choose' && !pkWaiting"
      text
      class="mfa-back-btn"
      data-test="enroll-choose-other"
      @click="backToChoose"
    >
      {{ t('passkey.enroll.chooseOther') }}
    </el-button>
    <el-button
      text
      class="mfa-back-btn"
      :disabled="pkWaiting"
      @click="emit('back')"
    >
      {{ t('login.backToCredentials') }}
    </el-button>
  </div>
</template>

<script setup>
import { ref, computed, nextTick, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { ArrowRight, ChevronRight, KeyRound } from 'lucide-vue-next'
import MfaQrCode from '@/components/MfaQrCode.vue'
import { mfaEnrollSetup, mfaEnrollConfirm } from '@/api/auth'
import { enrollPasskeyOptions, enrollPasskeyFinish } from '@/api/passkeys'
import { resolveApiError } from '@/api/error'
import {
  isWebAuthnSupported,
  isOriginMismatch,
  originHost,
  createPasskey,
  WebAuthnError,
  WEBAUTHN_RESULT,
} from '@/utils/webauthn'

const props = defineProps({
  token: { type: String, required: true },
  // 登入回應的 enrollment_methods；null＝舊後端（只有驗證器 App）
  methods: { type: Array, default: null },
  mode: { type: String, default: 'enroll' }, // enroll | bind
  // 登入回應的 enrollment_totp_required：可以管理其他使用者的帳號只能設定驗證器 App（C-6）
  totpRequired: { type: Boolean, default: false },
})
const emit = defineEmits(['success', 'back'])
const { t } = useI18n()

const passkeyOffered = computed(
  () => props.mode === 'enroll' && Array.isArray(props.methods) && props.methods.includes('passkey') && isWebAuthnSupported()
)
const canChooseOther = computed(() => passkeyOffered.value)

const view = ref(passkeyOffered.value ? 'choose' : 'totp')

// —— 驗證器 App ——
const setupLoading = ref(false)
const secret = ref('')
const otpauthUrl = ref('')
const code = ref('')
const codeInputRef = ref(null)
const confirming = ref(false)
const totpError = ref('')

const totpAlert = computed(() => {
  if (props.mode === 'bind') {
    return { title: t('passkey.enroll.bindTitle'), desc: t('passkey.enroll.bindDesc') }
  }
  if (passkeyOffered.value) {
    return { title: t('passkey.enroll.totpTitle'), desc: t('passkey.enroll.totpDesc') }
  }
  if (props.totpRequired) {
    return { title: t('passkey.enroll.adminTitle'), desc: t('passkey.enroll.adminDesc') }
  }
  // 沒有選擇畫面時（只有驗證器 App 可選），沿用現況的說明：使用者還沒看過「需要設定才能登入」
  return { title: t('login.enrollAlertTitle'), desc: t('login.enrollAlertDesc') }
})

const loadSetup = async () => {
  if (secret.value) return
  setupLoading.value = true
  totpError.value = ''
  try {
    const setup = await mfaEnrollSetup(props.token)
    secret.value = setup.secret
    otpauthUrl.value = setup.otpauth_url || ''
    await nextTick()
    codeInputRef.value?.focus()
  } catch (error) {
    totpError.value = resolveApiError(error.response?.data, error.response?.status, t('login.enrollSetupFailed'))
    console.error('MFA 註冊設定錯誤:', error?.response?.data?.code || error?.message)
  } finally {
    setupLoading.value = false
  }
}

const onCodeInput = (value) => {
  code.value = value.replace(/\D/g, '')
}

const confirmTotp = async () => {
  if (code.value.length !== 6 || confirming.value) return
  confirming.value = true
  totpError.value = ''
  try {
    const response = await mfaEnrollConfirm(code.value, props.token)
    emit('success', response, {})
  } catch (error) {
    totpError.value = resolveApiError(error.response?.data, error.response?.status, t('login.enrollConfirmFailed'))
    if (error.response?.status === 401) totpError.value += t('login.linkExpiredSuffix')
    code.value = ''
    codeInputRef.value?.focus()
    console.error('MFA 綁定錯誤:', error?.response?.data?.code || error?.message)
  } finally {
    confirming.value = false
  }
}

const chooseTotp = () => {
  view.value = 'totp'
  void loadSetup()
}

// —— passkey ——
const pkName = ref('')
const nameInputRef = ref(null)
const pkWaiting = ref(false)
const pkCancelled = ref(false)
const pkError = ref('')
// 伺服器回的唯一允許來源與目前網址不同時記下正式網址；之後不再呼叫瀏覽器
const officialOrigin = ref('')
const currentOrigin = computed(() => window.location.origin)
const officialHost = computed(() => originHost(officialOrigin.value))
// 說明句中的網址用等寬字顯示：把句子以 {url} 切成前後兩段
const wrongUrlParts = computed(() => t('passkey.login.wrongUrlDesc', { url: '\u0000' }).split('\u0000'))
const wrongUrlLead = computed(() => wrongUrlParts.value[0] || '')
const wrongUrlTail = computed(() => wrongUrlParts.value[1] || '')

const goOfficial = () => {
  window.location.assign(`${officialOrigin.value.replace(/\/+$/, '')}/login`)
}

const choosePasskey = async () => {
  view.value = 'passkey'
  await nextTick()
  nameInputRef.value?.focus()
}

const backToChoose = () => {
  view.value = 'choose'
  pkCancelled.value = false
  pkError.value = ''
  totpError.value = ''
}

const startPasskey = async () => {
  const name = pkName.value.trim()
  if (!name || pkWaiting.value) return
  pkWaiting.value = true
  pkCancelled.value = false
  pkError.value = ''
  try {
    const options = await enrollPasskeyOptions(props.token)
    // 在呼叫瀏覽器之前比對來源：不符時在其他網址登錄的 passkey 無法使用，改給正式網址
    if (isOriginMismatch(options?.origin)) {
      officialOrigin.value = options.origin
      return
    }
    const credential = await createPasskey(options)
    const response = await enrollPasskeyFinish(props.token, name, credential)
    emit('success', response, { passkeyName: name })
  } catch (error) {
    if (error instanceof WebAuthnError) {
      if (error.kind === WEBAUTHN_RESULT.CANCELLED) pkCancelled.value = true
      else pkError.value = t('passkey.login.failTitle')
    } else if (error?.response?.data?.code === 'RULE_PASSKEY_CHALLENGE_EXPIRED') {
      pkCancelled.value = true
    } else {
      pkError.value = resolveApiError(error?.response?.data, error?.response?.status, t('login.enrollConfirmFailed'))
      if (error?.response?.status === 401) pkError.value += t('login.linkExpiredSuffix')
    }
  } finally {
    pkWaiting.value = false
  }
}

onMounted(() => {
  if (view.value === 'totp') void loadSetup()
})

defineExpose({ view, code, pkName })
</script>

<style scoped>
.mfa-panel {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.login-btn {
  width: 100%;
  margin-left: 0;
}

.change-hint,
.change-error {
  margin-bottom: 0;
}

.enroll-opt {
  display: flex;
  align-items: flex-start;
  gap: var(--ot-space-md);
  width: 100%;
  padding: 12px 14px;
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-md);
  background-color: var(--ot-bg-surface);
  color: var(--ot-text-primary);
  text-align: left;
  cursor: pointer;
  font: inherit;
}

.enroll-opt:hover,
.enroll-opt:focus-visible {
  border-color: var(--ot-primary);
  background-color: color-mix(in srgb, var(--ot-primary) 8%, transparent);
  outline: none;
}

.enroll-opt-body {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.enroll-opt-title {
  font-size: var(--ot-font-size-md);
  font-weight: 600;
}

.enroll-opt-desc {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
  line-height: 1.6;
}

.enroll-opt-icon {
  width: 16px;
  height: 16px;
  margin-top: 2px;
  color: var(--ot-primary);
  flex: none;
}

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

.mfa-input :deep(input) {
  text-align: center;
  font-size: var(--ot-font-size-lg);
  letter-spacing: 0.5em;
}

.mfa-back-btn {
  margin-left: 0;
  color: var(--ot-text-secondary);
}

.mfa-back-btn + .mfa-back-btn {
  margin-top: calc(-1 * var(--ot-space-sm));
}

.mfa-back-btn:hover {
  color: var(--ot-primary);
}

.enroll-loading {
  text-align: center;
  color: var(--ot-text-secondary);
  font-size: var(--ot-font-size-sm);
  padding: var(--ot-space-md) 0;
}

.enroll-secret {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-xs);
  padding: var(--ot-space-sm) var(--ot-space-md);
  background-color: var(--ot-bg-page);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
}

.enroll-secret-label {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.enroll-secret-value {
  font-family: var(--ot-font-mono, monospace);
  font-size: var(--ot-font-size-md);
  letter-spacing: 0.15em;
  color: var(--ot-text-primary);
  word-break: break-all;
}
</style>
