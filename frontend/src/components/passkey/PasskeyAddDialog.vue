<template>
  <!-- 新增 passkey。確認隨「這一次新增」送出：
       有驗證器 App 的人命名與驗證碼同一步（E-1）；只有 passkey 的人連續兩次系統視窗（E-2、E-3）；
       帳號沒有任何第二步時免確認（E-4、E-7）。 -->
  <el-dialog
    :model-value="modelValue"
    :title="t('passkey.dialog.addTitle')"
    width="480px"
    append-to-body
    :close-on-click-modal="false"
    class="pk-dialog"
    data-test="pk-add-dialog"
    @update:model-value="close"
  >
    <div class="pk-steps">
      <span :class="phase === 'done' ? 'pk-step-ok' : 'pk-step-on'">
        {{ stepMode === 'first' ? t('passkey.dialog.step1Register') : t('passkey.dialog.step1Confirm') }}
      </span>
      <span :class="{ 'pk-step-on': phase === 'done' }">{{ t('passkey.dialog.step2Done') }}</span>
    </div>

    <!-- E-7 完成（第一次新增） -->
    <div
      v-if="phase === 'done'"
      class="pk-body"
      data-test="pk-add-first-done"
    >
      <el-alert
        type="success"
        :closable="false"
        show-icon
        :title="t('passkey.dialog.firstDoneTitle', { name: doneName })"
        :description="t('passkey.dialog.firstDoneDesc')"
      />
      <div class="pk-hint">
        {{ t('passkey.dialog.firstDoneSpare') }}
      </div>
    </div>

    <div
      v-else
      class="pk-body"
    >
      <el-alert
        v-if="notice"
        :type="notice.type"
        :closable="false"
        :title="notice.title"
        :description="notice.desc"
        data-test="pk-add-notice"
      />

      <div class="pk-field">
        <label
          class="pk-field-label"
          for="pk-add-name"
        >{{ t('passkey.dialog.nameLabel') }}</label>
        <el-input
          id="pk-add-name"
          ref="nameRef"
          v-model="name"
          maxlength="64"
          show-word-limit
          data-test="pk-add-name"
          :class="{ 'is-error': nameError }"
          :disabled="busy"
          @keyup.enter="submit"
        />
        <span
          v-if="nameError"
          class="pk-field-error"
          data-test="pk-add-name-error"
        >{{ nameError }}</span>
        <span
          v-else
          class="pk-field-help"
        >{{ t('passkey.dialog.nameHelp') }}</span>
      </div>

      <div
        v-if="mode === 'totp'"
        class="pk-field"
      >
        <label
          class="pk-field-label"
          for="pk-add-code"
        >{{ t('passkey.dialog.codeLabel') }}</label>
        <el-input
          id="pk-add-code"
          ref="codeRef"
          v-model="code"
          maxlength="6"
          inputmode="numeric"
          autocomplete="one-time-code"
          class="pk-code-input"
          data-test="pk-add-code"
          :class="{ 'is-error': codeError }"
          :disabled="busy"
          :placeholder="t('login.codePlaceholder')"
          @input="(v) => (code = v.replace(/\D/g, ''))"
          @keyup.enter="submit"
        />
        <span
          v-if="codeError"
          class="pk-field-error"
          data-test="pk-add-code-error"
        >{{ codeError }}</span>
        <span
          v-else
          class="pk-field-help"
        >{{ t('passkey.dialog.codeHelpAdd') }}</span>
      </div>

      <!-- 等待中（E-3、E-6） -->
      <template v-if="busy">
        <div
          v-if="confirmedStep"
          class="pk-confirmed"
          data-test="pk-add-confirmed"
        >
          <Check class="pk-icon" />{{ t('passkey.dialog.confirmed') }}
        </div>
        <el-button
          type="primary"
          class="pk-wait"
          data-test="pk-add-wait"
          loading
        >
          {{ waitText }}
        </el-button>
        <div
          v-if="mode !== 'passkey'"
          class="pk-hint"
        >
          {{ t('passkey.login.waitingHint') }}
        </div>
      </template>
      <template v-else-if="!alreadyRegistered">
        <div
          v-if="mode === 'passkey'"
          class="pk-hint"
          data-test="pk-add-two-windows"
        >
          <div>{{ t('passkey.dialog.twoWindowsLead') }}</div>
          <div>{{ t('passkey.dialog.twoWindowsFirst', { name: exampleName }) }}</div>
          <div>{{ t('passkey.dialog.twoWindowsSecond') }}</div>
        </div>
        <div
          v-else
          class="pk-hint"
        >
          {{ t('passkey.dialog.keyHint') }}
        </div>
      </template>
      <!-- 使用安全金鑰的引導：等待前後都留著，跳出的視窗不是預期的那一個時看得到 -->
      <div
        v-if="showKeyHint"
        class="pk-hint"
        data-test="pk-security-key-hint"
      >
        {{ t('passkey.securityKeyHint') }}
      </div>
    </div>

    <template #footer>
      <template v-if="phase === 'done'">
        <el-button
          type="primary"
          data-test="pk-add-finish"
          @click="close"
        >
          {{ t('passkey.dialog.done') }}
        </el-button>
      </template>
      <template v-else-if="alreadyRegistered">
        <el-button @click="close">
          {{ t('common.close') }}
        </el-button>
        <el-button
          type="primary"
          data-test="pk-add-try-another"
          @click="tryAnother"
        >
          {{ t('passkey.dialog.tryAnother') }}
        </el-button>
      </template>
      <template v-else>
        <el-button @click="close">
          {{ t('common.cancel') }}
        </el-button>
        <el-button
          v-if="!busy"
          type="primary"
          data-test="pk-add-submit"
          :disabled="!canSubmit"
          @click="submit"
        >
          <KeyRound class="pk-icon" />
          {{ mode === 'passkey' ? t('passkey.dialog.confirmAndStart') : t('passkey.dialog.start') }}
        </el-button>
      </template>
    </template>
  </el-dialog>
</template>

<script setup>
import { ref, computed, nextTick, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { KeyRound, Check } from 'lucide-vue-next'
import { passkeyRegisterOptions, passkeyRegisterFinish, passkeyConfirmOptions } from '@/api/passkeys'
import { resolveApiError } from '@/api/error'
import {
  createPasskey,
  getPasskeyAssertion,
  isOriginMismatch,
  isWebAuthnSupported,
  WebAuthnError,
  WEBAUTHN_RESULT,
} from '@/utils/webauthn'
import { isNameTaken, errorCode, errorStatus, VERIFY_FAILED_CODES, CODE_ERROR_CODES } from './passkeyShared'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  passkeys: { type: Array, default: () => [] },
  totpEnabled: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue', 'added', 'wrong-origin'])
const { t } = useI18n()

// totp：以驗證碼確認；passkey：以既有 passkey 確認（兩次視窗）；first：沒有任何第二步，免確認
const mode = computed(() => {
  if (props.totpEnabled) return 'totp'
  return props.passkeys.length > 0 ? 'passkey' : 'first'
})
const exampleName = computed(() => (props.passkeys.find((p) => p.usable_now) || props.passkeys[0] || {}).name || '')

const name = ref('')
const code = ref('')
const nameRef = ref(null)
const codeRef = ref(null)
const busy = ref(false)
const waitText = ref('')
const confirmedStep = ref(false)
const notice = ref(null)
const codeError = ref('')
const serverNameError = ref('')
const alreadyRegistered = ref(false)
const phase = ref('form') // form | done
const doneName = ref('')
// 瀏覽器不支援時不會跳出視窗，引導句沒有意義；同一把重複登錄時改看換一把的說明
const showKeyHint = computed(() => isWebAuthnSupported() && !alreadyRegistered.value)
let generation = 0

const nameError = computed(() => {
  if (serverNameError.value) return serverNameError.value
  return isNameTaken(props.passkeys, name.value) ? t('passkey.dialog.nameTaken', { name: name.value.trim() }) : ''
})

const canSubmit = computed(() => {
  if (!name.value.trim() || nameError.value) return false
  if (mode.value === 'totp') return code.value.length === 6
  return true
})

const reset = async () => {
  generation += 1
  name.value = ''
  code.value = ''
  busy.value = false
  confirmedStep.value = false
  notice.value = null
  codeError.value = ''
  serverNameError.value = ''
  alreadyRegistered.value = false
  phase.value = 'form'
  doneName.value = ''
  await nextTick()
  nameRef.value?.focus()
}

const close = () => {
  // 等待中關掉：什麼都沒有新增、確認不保留；之後回來的結果一律丟棄
  generation += 1
  busy.value = false
  emit('update:modelValue', false)
}

const tryAnother = () => {
  alreadyRegistered.value = false
  notice.value = null
  code.value = ''
}

const setNotice = (type, title, desc) => {
  notice.value = { type, title, desc }
}

const failNotice = () => setNotice('error', t('passkey.login.failTitle'), t('passkey.login.failDesc'))

// 伺服器錯誤的分流
const handleServerError = (error) => {
  const c = errorCode(error)
  if (errorStatus(error) === 423) {
    setNotice('error', resolveApiError(error.response?.data, 423, t('login.lockedFallback')), '')
  } else if (CODE_ERROR_CODES.has(c)) {
    codeError.value = resolveApiError(error.response?.data, errorStatus(error))
    code.value = ''
    void nextTick(() => codeRef.value?.focus())
  } else if (c === 'CONFLICT_PASSKEY_NAME') {
    serverNameError.value = t('passkey.dialog.nameTaken', { name: name.value.trim() })
  } else if (c === 'CONFLICT_PASSKEY_ALREADY_REGISTERED') {
    alreadyRegistered.value = true
    setNotice('error', t('passkey.dialog.alreadyTitle'), t('passkey.dialog.alreadyDesc'))
  } else if (c === 'RULE_PASSKEY_LIMIT_REACHED') {
    setNotice('error', t('passkey.dialog.limitServer'), '')
  } else if (c === 'RULE_PASSKEY_CHALLENGE_EXPIRED') {
    cancelNotice()
  } else if (VERIFY_FAILED_CODES.has(c)) {
    failNotice()
  } else {
    setNotice('error', resolveApiError(error?.response?.data, errorStatus(error)), '')
  }
}

// 取消或等候太久：有驗證器 App 的人驗證碼已經用掉，清空並請他等下一組（E-9）
const cancelNotice = () => {
  if (mode.value === 'totp') {
    code.value = ''
    setNotice('info', t('passkey.login.cancelTitle'), t('passkey.dialog.cancelTotpDesc'))
    void nextTick(() => codeRef.value?.focus())
  } else if (mode.value === 'passkey') {
    setNotice('info', t('passkey.login.cancelTitle'), t('passkey.dialog.cancelPkOnlyDesc'))
  } else {
    setNotice('info', t('passkey.login.cancelTitle'), t('passkey.login.cancelDesc'))
  }
}

// 自其他網址開啟本頁：不呼叫瀏覽器，關閉對話框並由卡片顯示正式網址
class WrongOrigin extends Error {
  constructor(origin) {
    super('wrong origin')
    this.origin = origin
  }
}
const checkOrigin = (opts) => {
  if (isOriginMismatch(opts?.origin)) throw new WrongOrigin(opts.origin)
  return opts
}

const submit = async () => {
  if (!canSubmit.value || busy.value) return
  const myGen = ++generation
  const trimmed = name.value.trim()
  busy.value = true
  confirmedStep.value = false
  notice.value = null
  codeError.value = ''
  serverNameError.value = ''
  const stale = () => myGen !== generation
  try {
    let confirmation = {}
    if (mode.value === 'totp') {
      confirmation = { code: code.value }
      waitText.value = t('passkey.login.waitingButton')
    } else if (mode.value === 'passkey') {
      waitText.value = t('passkey.dialog.progress1')
      const confirmOpts = checkOrigin(await passkeyConfirmOptions('register'))
      if (stale()) return
      const assertion = await getPasskeyAssertion(confirmOpts)
      if (stale()) return
      confirmation = { passkey_assertion: assertion }
    } else {
      waitText.value = t('passkey.login.waitingButton')
    }
    const options = checkOrigin(await passkeyRegisterOptions(confirmation))
    if (stale()) return
    if (mode.value === 'passkey') {
      confirmedStep.value = true
      waitText.value = t('passkey.dialog.progress2')
    }
    const credential = await createPasskey(options)
    if (stale()) return
    const res = await passkeyRegisterFinish(trimmed, credential)
    if (stale()) return
    const view = res?.data || { name: trimmed }
    if (mode.value === 'first') {
      doneName.value = view.name || trimmed
      phase.value = 'done'
      emit('added', view, { first: true })
    } else {
      emit('added', view, { first: false })
      emit('update:modelValue', false)
    }
  } catch (error) {
    if (stale()) return
    if (error instanceof WrongOrigin) {
      emit('wrong-origin', error.origin)
      emit('update:modelValue', false)
    } else if (error instanceof WebAuthnError) {
      if (error.kind === WEBAUTHN_RESULT.CANCELLED) cancelNotice()
      else if (error.kind === WEBAUTHN_RESULT.ALREADY_REGISTERED) {
        alreadyRegistered.value = true
        setNotice('error', t('passkey.dialog.alreadyTitle'), t('passkey.dialog.alreadyDesc'))
        if (mode.value === 'totp') code.value = ''
      } else {
        failNotice()
        if (mode.value === 'totp') code.value = ''
      }
    } else {
      handleServerError(error)
    }
  } finally {
    if (!stale()) {
      busy.value = false
      confirmedStep.value = false
    }
  }
}

// 每次打開都從頭開始（名稱、驗證碼、提示都不沿用上一次）
watch(
  () => props.modelValue,
  (open) => {
    if (open) void reset()
  }
)

// 步驟列的字以打開當下的狀態為準：第一次新增完成後清單多了一把，mode 會變，
// 但使用者這一次並沒有做確認，完成畫面不該改口
const stepMode = ref('first')
watch(
  () => props.modelValue,
  (open) => {
    if (open) stepMode.value = mode.value
  },
  { immediate: true }
)

defineExpose({ name, code, submit, mode })
</script>

<style scoped>
.pk-steps {
  display: flex;
  gap: 18px;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-disabled);
  margin-bottom: 14px;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--ot-border-subtle);
}

.pk-step-on {
  color: var(--ot-primary);
  font-weight: 600;
}

.pk-step-ok {
  color: var(--ot-success);
}

.pk-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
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

.pk-hint {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  line-height: 1.65;
}

.pk-icon {
  width: 14px;
  height: 14px;
  margin-right: 6px;
}

.pk-confirmed {
  display: flex;
  align-items: center;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-success);
}

.pk-wait {
  width: 100%;
  margin-left: 0;
}
</style>
