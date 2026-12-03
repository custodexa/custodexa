<template>
  <div class="profile">
    <PageHeader
      :title="$t('menu.profile')"
      :description="$t('profile.headerDesc')"
    />

    <div class="profile-grid">
      <!-- 基本資料（唯讀） -->
      <div
        v-loading="infoLoading"
        class="profile-card"
      >
        <div class="card-title">
          {{ $t('profile.basicInfo') }}
        </div>
        <el-descriptions
          :column="1"
          border
        >
          <el-descriptions-item :label="$t('common.username')">
            {{ account.username || '—' }}
          </el-descriptions-item>
          <el-descriptions-item :label="$t('profile.fullNameLabel')">
            {{ account.full_name || '—' }}
          </el-descriptions-item>
          <el-descriptions-item label="Email">
            {{ account.email || '—' }}
          </el-descriptions-item>
          <el-descriptions-item :label="$t('common.role')">
            <el-space
              wrap
              :size="6"
            >
              <el-tag
                v-for="r in account.roles || []"
                :key="r"
                size="small"
              >
                {{ roleLabel(r) }}
              </el-tag>
            </el-space>
          </el-descriptions-item>
          <el-descriptions-item :label="$t('profile.mfaLabel')">
            <!-- 兩種因子分開寫：綠色標籤只寫「已啟用」，旁邊用一般文字列出有哪幾種 -->
            <el-tag
              :type="anyFactor ? 'success' : 'info'"
              size="small"
              data-test="mfa-status-tag"
            >
              {{ anyFactor ? $t('passkey.profile.on') : $t('profile.statusDisabled') }}
            </el-tag>
            <span
              v-if="anyFactor"
              class="mfa-status-parts"
              data-test="mfa-status-parts"
            >
              <span
                v-for="(part, i) in factorParts"
                :key="i"
                class="mfa-status-part"
              >{{ part }}{{ i < factorParts.length - 1 ? $t('passkey.profile.partSep') : '' }}</span>
            </span>
          </el-descriptions-item>
        </el-descriptions>
        <!-- 身分欄位為權威、唯讀（PAM 治理）；LDAP 帳號另註明由目錄服務管理 -->
        <div class="card-hint">
          {{ identityNote }}
        </div>
      </div>

      <!-- 自助顯示名：LDAP 帳號亦可自助（本地欄位，不參與目錄同步） -->
      <div
        v-loading="infoLoading"
        class="profile-card"
      >
        <div class="card-title">
          {{ $t('profile.displayNameCard') }}
        </div>
        <div class="card-hint">
          {{ $t('profile.displayNameCardDesc') }}
        </div>
        <el-descriptions
          :column="1"
          border
        >
          <el-descriptions-item :label="$t('profile.currentDisplayName')">
            {{ account.display_name || '—' }}
          </el-descriptions-item>
        </el-descriptions>
        <el-form
          label-position="top"
          @submit.prevent
        >
          <el-form-item :label="$t('profile.displayNameField')">
            <el-input
              v-model="displayNameInput"
              maxlength="100"
              show-word-limit
              :placeholder="$t('profile.displayNamePlaceholder')"
              @keyup.enter="handleSaveDisplayName"
            />
          </el-form-item>
        </el-form>
        <el-alert
          v-if="displayNameError"
          class="display-name-error"
          type="error"
          :title="displayNameError"
          :closable="false"
          show-icon
        />
        <div class="display-name-hint">
          {{ $t('profile.displayNameHint') }}
        </div>
        <div class="display-name-actions">
          <el-button
            v-preview-write
            type="primary"
            :loading="displayNameSaving"
            @click="handleSaveDisplayName"
          >
            {{ $t('common.save') }}
          </el-button>
          <el-button
            v-preview-write
            :disabled="displayNameSaving || (!displayNameInput && !account.local_display_name)"
            @click="handleClearDisplayName"
          >
            {{ $t('profile.clearDisplayName') }}
          </el-button>
        </div>
      </div>

      <!-- 自助改密；外部身分帳號（LDAP／OIDC）的憑證由提供者管理，不提供表單
           （整卡換成說明 alert；判定自 is_ldap 泛化為 external_credential——
           只認 is_ldap 會讓 OIDC 供應帳號看到一個按下必被後端擋的改密表單） -->
      <div class="profile-card">
        <div class="card-title">
          {{ $t('common.changePassword') }}
        </div>
        <el-alert
          v-if="isExternalCredential"
          :title="externalPasswordTitle"
          :description="externalPasswordDesc"
          type="info"
          :closable="false"
        />
        <el-form
          v-if="!isExternalCredential"
          ref="pwdFormRef"
          :model="pwdForm"
          :rules="pwdRules"
          label-position="top"
          @submit.prevent
        >
          <el-form-item
            :label="$t('profile.currentPassword')"
            prop="oldPassword"
          >
            <el-input
              v-model="pwdForm.oldPassword"
              type="password"
              show-password
              autocomplete="current-password"
            />
          </el-form-item>
          <el-form-item
            :label="$t('common.newPassword')"
            prop="newPassword"
          >
            <el-input
              v-model="pwdForm.newPassword"
              type="password"
              show-password
              autocomplete="new-password"
            />
          </el-form-item>
          <el-form-item
            :label="$t('profile.confirmNewPassword')"
            prop="confirmPassword"
          >
            <el-input
              v-model="pwdForm.confirmPassword"
              type="password"
              show-password
              autocomplete="new-password"
              @keyup.enter="handleChangePassword"
            />
          </el-form-item>
          <el-alert
            v-if="pwdError"
            class="pwd-error"
            type="error"
            :title="pwdError"
            :closable="false"
            show-icon
          />
          <el-button
            v-preview-write
            type="primary"
            :loading="pwdChanging"
            @click="handleChangePassword"
          >
            {{ $t('profile.updatePassword') }}
          </el-button>
        </el-form>
      </div>

      <!-- 兩步驟驗證：整列寬，驗證器 App 與 passkey 兩區 -->
      <div
        v-loading="infoLoading"
        class="profile-card profile-wide"
        data-test="mfa-card"
      >
        <div class="card-title">
          {{ $t('profile.mfaCardTitle') }}
        </div>
        <div class="card-hint">
          {{ $t('passkey.profile.cardDesc') }}
        </div>

        <!-- 只剩無法使用的 passkey、沒有驗證器 App -->
        <el-alert
          v-if="onlyOldPasskeys"
          type="warning"
          :closable="false"
          data-test="mfa-only-old"
          :title="$t('passkey.profile.onlyOldTitle')"
          :description="$t('passkey.profile.onlyOldDesc')"
        />

        <!-- 驗證器 App 一區 -->
        <div
          class="mfa-sec"
          data-test="totp-section"
        >
          <div class="mfa-sec-head">
            <div class="mfa-sec-main">
              <div class="mfa-sec-title">
                {{ $t('passkey.profile.totpTitle') }}
                <el-tag
                  :type="mfaEnabled ? 'success' : 'info'"
                  size="small"
                >
                  {{ mfaEnabled ? $t('passkey.profile.on') : $t('passkey.profile.off') }}
                </el-tag>
              </div>
              <div class="mfa-sec-desc">
                {{ mfaEnabled ? $t('passkey.profile.totpDescOn') : $t('passkey.profile.totpDescOff') }}
              </div>
            </div>
            <div class="mfa-sec-actions">
              <template v-if="mfaEnabled">
                <el-button
                  v-if="!resetOpen"
                  v-preview-write
                  size="small"
                  data-test="mfa-reset-open"
                  :disabled="keepTotp"
                  @click="openReset"
                >
                  {{ $t('profile.mfaResetTitle') }}
                </el-button>
                <el-button
                  v-if="!disableOpen && !resetOpen"
                  v-preview-write
                  size="small"
                  :type="keepTotp ? undefined : 'danger'"
                  data-test="mfa-disable-open"
                  :disabled="keepTotp"
                  @click="openDisable"
                >
                  {{ $t('passkey.profile.totpDisable') }}
                </el-button>
              </template>
              <el-button
                v-else-if="!mfaSetup"
                v-preview-write
                size="small"
                data-test="mfa-setup"
                :loading="setupLoading"
                :disabled="onlyOldPasskeys || totpSetupBlockedByOrigin"
                @click="handleGenerateMFASetup"
              >
                {{ $t('profile.generateSecret') }}
              </el-button>
            </div>
          </div>

          <!-- 管理者有 passkey：不能重新設定或停用 -->
          <div
            v-if="mfaEnabled && keepTotp"
            class="mfa-sec-body"
          >
            <div
              class="mfa-gray"
              data-test="mfa-keep-totp"
            >
              {{ $t('passkey.profile.adminKeepTotp') }}
            </div>
          </div>

          <!-- 重新設定驗證器：須輸入目前驗證器的驗證碼（沿用現況） -->
          <div
            v-if="mfaEnabled && resetOpen"
            class="mfa-sec-body mfa-reset"
            data-test="mfa-reset"
          >
            <div class="mfa-reset-desc">
              {{ $t('profile.mfaResetDesc') }}
            </div>
            <el-form
              label-position="top"
              @submit.prevent
            >
              <el-form-item :label="$t('profile.mfaResetCodeLabel')">
                <el-input
                  v-model="resetCode"
                  maxlength="6"
                  inputmode="numeric"
                  class="mfa-code-input"
                  :placeholder="$t('login.codePlaceholder')"
                  data-test="mfa-reset-code"
                  @input="handleResetCodeInput"
                  @keyup.enter="handleResetMFA"
                />
              </el-form-item>
            </el-form>
            <div
              v-if="resetError"
              class="mfa-reset-error"
              data-test="mfa-reset-error"
            >
              {{ resetError }}
            </div>
            <div class="mfa-reset-desc">
              {{ $t('profile.mfaResetLostHint') }}
            </div>
            <div class="mfa-reset-actions">
              <el-button
                size="small"
                @click="closeReset"
              >
                {{ $t('common.cancel') }}
              </el-button>
              <el-button
                v-preview-write
                size="small"
                type="primary"
                :loading="resetting"
                data-test="mfa-reset-submit"
                @click="handleResetMFA"
              >
                {{ $t('profile.mfaResetContinue') }}
              </el-button>
            </div>
          </div>

          <!-- 停用驗證器 App：按下才展開密碼欄 -->
          <div
            v-if="mfaEnabled && disableOpen"
            class="mfa-sec-body"
            data-test="mfa-disable-form"
          >
            <el-form
              label-position="top"
              @submit.prevent
            >
              <el-form-item :label="$t('profile.disableMfaLabel')">
                <el-input
                  ref="disableInputRef"
                  v-model="disablePassword"
                  type="password"
                  class="mfa-password-input"
                  :placeholder="$t('profile.currentPassword')"
                  show-password
                  @keyup.enter="handleDisableMFA"
                />
              </el-form-item>
            </el-form>
            <div
              class="mfa-gray"
              data-test="mfa-disable-note"
            >
              {{ passkeys.length ? $t('passkey.profile.disableKeepPasskeys') : $t('passkey.profile.disableNoPasskeys') }}
            </div>
            <div class="mfa-reset-actions">
              <el-button
                size="small"
                @click="closeDisable"
              >
                {{ $t('common.cancel') }}
              </el-button>
              <el-button
                v-preview-write
                size="small"
                type="danger"
                data-test="mfa-disable-submit"
                :loading="disabling"
                :disabled="!disablePassword"
                @click="handleDisableMFA"
              >
                {{ $t('passkey.profile.totpDisable') }}
              </el-button>
            </div>
          </div>

          <!-- K-3 就地顯示 QR code 與密鑰（沿用現況的設定內容） -->
          <div
            v-if="!mfaEnabled && mfaSetup"
            class="mfa-sec-body"
            data-test="mfa-setup-panel"
          >
            <el-alert
              v-if="resetWarning"
              :title="$t('profile.mfaResetWarnTitle')"
              :description="$t('profile.mfaResetWarnDesc')"
              type="warning"
              :closable="false"
              show-icon
              data-test="mfa-reset-warning"
            />
            <div class="mfa-setup">
              <MfaQrCode :value="mfaSetup.otpauth_url" />
              <div class="mfa-setup-fields">
                <div class="setup-field">
                  <div class="setup-label">
                    {{ $t('profile.scanQr') }}
                  </div>
                  <div class="setup-value">
                    <code>{{ mfaSetup.secret }}</code>
                    <el-button
                      size="small"
                      text
                      @click="copyToClipboard(mfaSetup.secret)"
                    >
                      {{ $t('common.copy') }}
                    </el-button>
                  </div>
                </div>
                <div class="setup-field">
                  <div class="setup-label">
                    {{ $t('profile.otpauthLabel') }}
                  </div>
                  <div class="setup-value">
                    <code>{{ mfaSetup.otpauth_url }}</code>
                    <el-button
                      size="small"
                      text
                      @click="copyToClipboard(mfaSetup.otpauth_url)"
                    >
                      {{ $t('common.copy') }}
                    </el-button>
                  </div>
                </div>
                <el-form
                  label-position="top"
                  @submit.prevent
                >
                  <el-form-item :label="$t('profile.enableCodeLabel')">
                    <el-input
                      v-model="enableCode"
                      maxlength="6"
                      inputmode="numeric"
                      class="mfa-code-input"
                      :placeholder="$t('login.codePlaceholder')"
                      @input="handleEnableCodeInput"
                      @keyup.enter="handleEnableMFA"
                    />
                  </el-form-item>
                </el-form>
                <el-alert
                  v-if="waitHint"
                  :title="$t('profile.mfaResetWaitTitle')"
                  :description="$t('profile.mfaResetWaitDesc')"
                  type="info"
                  :closable="false"
                  show-icon
                  data-test="mfa-reset-wait"
                />
                <div class="mfa-reset-actions">
                  <el-button
                    size="small"
                    data-test="mfa-setup-cancel"
                    @click="cancelSetup"
                  >
                    {{ $t('common.cancel') }}
                  </el-button>
                  <el-button
                    v-preview-write
                    size="small"
                    type="primary"
                    :loading="enabling"
                    :disabled="enableCode.length !== 6"
                    @click="handleEnableMFA"
                  >
                    {{ $t('profile.enableMFA') }}
                  </el-button>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- passkey 一區 -->
        <PasskeySection
          :passkeys="passkeys"
          :available="passkeyAvailable"
          :limit="passkeyLimit"
          :totp-enabled="mfaEnabled"
          :constrained="constrained"
          :only-old="onlyOldPasskeys"
          :loading="passkeysLoading"
          :origin="passkeyOrigin"
          @added="loadPasskeys"
          @renamed="onPasskeyRenamed"
          @deleted="loadPasskeys"
        />
        <div
          v-if="passkeysError"
          class="mfa-reset-error"
          data-test="pk-load-error"
        >
          {{ passkeysError }}
        </div>
      </div>

      <TotpPasskeyConfirmDialog
        v-model="totpConfirmOpen"
        @confirmed="onTotpConfirmed"
      />

      <!-- API token：全寬放在最下方，與密碼、兩步驟驗證同屬「本人的登入與存取設定」 -->
      <ApiTokenSection
        class="profile-wide"
        :account="account"
      />
    </div>
  </div>
</template>

<script setup>
import { ref, computed, nextTick, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import PageHeader from '@/components/PageHeader.vue'
import MfaQrCode from '@/components/MfaQrCode.vue'
import ApiTokenSection from '@/components/api-token/ApiTokenSection.vue'
import PasskeySection from '@/components/passkey/PasskeySection.vue'
import TotpPasskeyConfirmDialog from '@/components/passkey/TotpPasskeyConfirmDialog.vue'
import { roleLabel } from '@/constants/roles'
import { t } from '@/i18n'
import { resolveApiError } from '@/api/error'
import { setAccessToken } from '@/utils/session'
import { applyCurrentUser } from '@/composables/useCapabilities'
import {
  getCurrentUser,
  getMFASetup,
  enableMFA,
  disableMFA,
  changePassword,
  updateProfileDisplayName,
} from '@/api/auth'
import { listPasskeys } from '@/api/passkeys'
import { isOriginMismatch } from '@/utils/webauthn'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'

const MFA_CODE_LENGTH = 6
const DISPLAY_NAME_MAX = 100

// —— 基本資料 ——
const infoLoading = ref(false)
const account = ref({})
const mfaEnabled = ref(false)

// —— 外部憑證判定 ——
// external_credential 是權威旗標（LDAP／OIDC 一體適用）；舊後端未回該欄時
// 退回 is_ldap，使新前端搭舊後端不致把 LDAP 帳號誤判為可改密
const isExternalCredential = computed(
  () => account.value.external_credential === true || account.value.is_ldap === true
)

// 說明文案分流：LDAP 沿用既有目錄服務措辭，其餘外部身分走通用 IdP 措辭
const externalPasswordTitle = computed(() =>
  account.value.is_ldap ? t('profile.ldapTitle') : t('profile.externalPasswordTitle')
)
const externalPasswordDesc = computed(() =>
  account.value.is_ldap ? t('profile.ldapDesc') : t('profile.externalPasswordDesc')
)
const identityNote = computed(() => {
  if (account.value.is_ldap) return t('profile.ldapIdentityNote')
  if (isExternalCredential.value) return t('profile.externalIdentityNote')
  return t('profile.identityReadonlyHint')
})

// —— 自助顯示名 ——
const displayNameInput = ref('')
const displayNameError = ref('')
const displayNameSaving = ref(false)

// —— passkey（清單、功能可用狀態）——
const passkeys = ref([])
const passkeyAvailable = ref(true)
const passkeyLimit = ref(10)
const passkeysLoading = ref(false)
const passkeysError = ref('')
// 清單回應的 origin（唯一允許的來源）；舊後端沒有這個值
const passkeyOrigin = ref('')

const loadPasskeys = async () => {
  passkeysLoading.value = true
  passkeysError.value = ''
  try {
    const res = await listPasskeys()
    passkeys.value = Array.isArray(res?.data) ? res.data : []
    passkeyAvailable.value = res?.available !== false
    passkeyLimit.value = Number(res?.limit) || 10
    passkeyOrigin.value = typeof res?.origin === 'string' ? res.origin : ''
  } catch (error) {
    passkeysError.value = t('passkey.profile.loadFailed')
    console.error('取得 passkey 清單失敗:', error?.response?.data?.code || error?.message)
  } finally {
    passkeysLoading.value = false
  }
}

const onPasskeyRenamed = ({ id, name }) => {
  passkeys.value = passkeys.value.map((p) => (p.id === id ? { ...p, name } : p))
}

// 可以管理其他使用者的帳號：須保留驗證器 App（以 /auth/me 的有效權限判定，強制點在後端）
const constrained = computed(
  () => Array.isArray(account.value.permissions) && account.value.permissions.includes('user:manage')
)
const anyFactor = computed(() => mfaEnabled.value || passkeys.value.length > 0)
const factorParts = computed(() => {
  const parts = []
  if (mfaEnabled.value) parts.push(t('passkey.profile.partTotp'))
  if (passkeys.value.length) parts.push(t('passkey.profile.partPasskeys', { n: passkeys.value.length }))
  return parts
})
// 只剩登錄於另一個位址的 passkey、又沒有驗證器 App：沒有辦法確認本人
const onlyOldPasskeys = computed(
  () => !mfaEnabled.value && passkeys.value.length > 0 && passkeys.value.every((p) => !p.usable_now)
)
// 管理者有 passkey 時必須保留驗證器 App：不能重新設定或停用
const keepTotp = computed(() => constrained.value && passkeys.value.length > 0)

const loadAccount = async () => {
  infoLoading.value = true
  try {
    const info = await getCurrentUser()
    account.value = info || {}
    mfaEnabled.value = Boolean(info?.totp_enabled)
    // 編輯欄回填原始 local_display_name（null 顯示空字串），顯示一律走 resolved display_name
    displayNameInput.value = info?.local_display_name || ''
  } catch (error) {
    console.error('取得帳號資訊失敗:', error)
  } finally {
    infoLoading.value = false
  }
}

// 送出前的本地驗證（與後端同規則）：長度上限、拒控制字元/換行
const displayNameLocalError = (value) => {
  if ([...value].length > DISPLAY_NAME_MAX) return t('profile.displayNameInvalid')
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(value)) return t('profile.displayNameInvalid')
  return ''
}

// 送出顯示名更新（save＝設定，clear＝清空回退）。成功後同步 account、localStorage.user
// 與側欄（自訂事件），無需重新登入即反映
const submitDisplayName = async (rawValue) => {
  displayNameSaving.value = true
  displayNameError.value = ''
  try {
    const info = await updateProfileDisplayName(rawValue)
    account.value = info || {}
    displayNameInput.value = info?.local_display_name || ''
    // 合併回快取（保留登入時其他欄位），並廣播給側欄即時反映。
    // PATCH 回應也帶能力投影：整批替換共用能力狀態，快取只留顯示用欄位（不是能力的權威）
    try {
      applyCurrentUser(info)
      // 能力只活在記憶體（applyCurrentUser），快取只留顯示欄位
      const display = { ...(info || {}) }
      delete display.permissions
      delete display.scope_summary
      const cached = JSON.parse(localStorage.getItem('user') || '{}')
      localStorage.setItem('user', JSON.stringify({ ...cached, ...display }))
      window.dispatchEvent(new Event('ot-user-updated'))
    } catch (e) {
      console.error('同步使用者快取失敗:', e)
    }
    ElMessage.success(t('profile.displayNameSaved'))
  } catch (error) {
    displayNameError.value = resolveApiError(
      error.response?.data,
      error.response?.status,
      t('profile.displayNameInvalid')
    )
    console.error('更新顯示名失敗:', error)
  } finally {
    displayNameSaving.value = false
  }
}

const handleSaveDisplayName = async () => {
  const trimmed = displayNameInput.value.trim()
  const localErr = displayNameLocalError(trimmed)
  if (localErr) {
    displayNameError.value = localErr
    return
  }
  await submitDisplayName(trimmed)
}

const handleClearDisplayName = async () => {
  // 清空送空字串，後端 trim 後寫回 NULL（回退 full_name/username）
  await submitDisplayName('')
}

// —— 自助改密（沿 Login 強制改密表單：就近錯誤、成功換發新 token）——
const pwdFormRef = ref(null)
const pwdForm = ref({ oldPassword: '', newPassword: '', confirmPassword: '' })
const pwdError = ref('')
const pwdChanging = ref(false)

const pwdRules = computed(() => ({
  oldPassword: [{ required: true, message: t('login.ruleOldPasswordRequired'), trigger: 'blur' }],
  newPassword: [{ required: true, message: t('login.ruleNewPasswordRequired'), trigger: 'blur' }],
  confirmPassword: [
    { required: true, message: t('login.ruleConfirmRequired'), trigger: 'blur' },
    {
      validator: (rule, value, callback) => {
        if (value !== pwdForm.value.newPassword) {
          callback(new Error(t('login.ruleConfirmMismatch')))
        } else {
          callback()
        }
      },
      trigger: 'blur',
    },
  ],
}))

const handleChangePassword = async () => {
  if (!pwdFormRef.value) return
  await pwdFormRef.value.validate(async (valid) => {
    if (!valid) return
    pwdChanging.value = true
    pwdError.value = ''
    try {
      const response = await changePassword({
        old_password: pwdForm.value.oldPassword,
        new_password: pwdForm.value.newPassword,
      })
      // 改密撤銷舊 refresh 憑證：以回應的新 access token 續存，不中斷會話。
      // 新的 refresh 憑證由後端以 httpOnly cookie 換發，前端不經手
      if (response?.token) setAccessToken(response.token)
      if (response?.user) {
        localStorage.setItem('user', JSON.stringify(response.user))
      }
      ElMessage.success(t('profile.passwordUpdated'))
      pwdForm.value = { oldPassword: '', newPassword: '', confirmPassword: '' }
      pwdFormRef.value.resetFields()
    } catch (error) {
      // 政策違規等：就近顯示（API skipErrorToast）
      pwdError.value = resolveApiError(
        error.response?.data,
        error.response?.status,
        t('login.changePasswordFailed')
      )
      console.error('自助改密錯誤:', error)
    } finally {
      pwdChanging.value = false
    }
  })
}

// —— MFA 管理（原 MainLayout dialog 邏輯遷入）——
const mfaSetup = ref(null)
const setupLoading = ref(false)
const enableCode = ref('')
const enabling = ref(false)
const disablePassword = ref('')
const disabling = ref(false)
const disableOpen = ref(false)
const disableInputRef = ref(null)
const totpConfirmOpen = ref(false)

// 已啟用 MFA 時重新設定驗證器：須輸入目前驗證器的驗證碼
const resetOpen = ref(false)
const resetCode = ref('')
const resetting = ref(false)
const resetError = ref('')
// 重設後的新密鑰步驟：舊驗證器已失效的警示、啟用遇重放時的等待提示
const resetWarning = ref(false)
const waitHint = ref(false)

// 這三個碼的錯誤就地顯示在輸入欄下方，不再另跳全域提示
const RESET_INLINE_CODES = [
  'RULE_MFA_CURRENT_CODE_REQUIRED',
  'RULE_MFA_INVALID_CODE',
  'RULE_MFA_REPLAY',
]
const skipResetToast = (error) => RESET_INLINE_CODES.includes(error?.response?.data?.code)

const openReset = () => {
  resetOpen.value = true
  resetCode.value = ''
  resetError.value = ''
}

const closeReset = () => {
  resetOpen.value = false
  resetCode.value = ''
  resetError.value = ''
}

const handleResetCodeInput = (value) => {
  resetCode.value = value.replace(/\D/g, '')
}

const handleResetMFA = async () => {
  resetError.value = ''
  if (resetCode.value.length !== MFA_CODE_LENGTH) {
    resetError.value = t('apiError.RULE_MFA_CURRENT_CODE_REQUIRED')
    return
  }
  resetting.value = true
  try {
    const response = await getMFASetup({ code: resetCode.value }, { skipErrorToast: skipResetToast })
    mfaSetup.value = {
      secret: response.secret,
      otpauth_url: response.otpauth_url,
    }
    // 密鑰已換、尚未啟用：回到啟用步驟，並說明舊驗證器已失效
    mfaEnabled.value = false
    resetWarning.value = true
    waitHint.value = false
    closeReset()
  } catch (error) {
    console.error('重設驗證器失敗:', error?.response?.data?.code)
    const data = error?.response?.data
    if (skipResetToast(error)) {
      resetError.value = resolveApiError(data, error.response.status)
    }
  } finally {
    resetting.value = false
  }
}

// 設定驗證器 App 要先以 passkey 確認、而目前是自其他網址開啟：動手前擋下（說明在 passkey 一區）
const totpSetupBlockedByOrigin = computed(
  () => passkeys.value.some((p) => p.usable_now) && isOriginMismatch(passkeyOrigin.value)
)

// 設定驗證器 App：帳號已有 passkey 時先以既有 passkey 確認（K-1），否則直接產生密鑰（沿用現況）
const handleGenerateMFASetup = async () => {
  if (totpSetupBlockedByOrigin.value) return
  if (passkeys.value.some((p) => p.usable_now)) {
    totpConfirmOpen.value = true
    return
  }
  await generateMFASetup()
}

const onTotpConfirmed = (setup) => {
  mfaSetup.value = { secret: setup.secret, otpauth_url: setup.otpauth_url }
  enableCode.value = ''
}

// 出現 QR code 後按取消：驗證器 App 維持未啟用（K-5 右）
const cancelSetup = () => {
  mfaSetup.value = null
  enableCode.value = ''
  waitHint.value = false
  resetWarning.value = false
}

const openDisable = async () => {
  disableOpen.value = true
  disablePassword.value = ''
  await nextTick()
  disableInputRef.value?.focus()
}

const closeDisable = () => {
  disableOpen.value = false
  disablePassword.value = ''
}

const generateMFASetup = async () => {
  setupLoading.value = true
  try {
    const response = await getMFASetup()
    mfaSetup.value = {
      secret: response.secret,
      otpauth_url: response.otpauth_url,
    }
  } catch (error) {
    console.error('產生 MFA 金鑰失敗:', error)
  } finally {
    setupLoading.value = false
  }
}

const handleEnableCodeInput = (value) => {
  enableCode.value = value.replace(/\D/g, '')
}

// 重設流程的啟用步驟遇重放時改以等待提示呈現，其餘錯誤照常 toast
const skipEnableReplayToast = (error) =>
  resetWarning.value && error?.response?.data?.code === 'RULE_MFA_REPLAY'

const handleEnableMFA = async () => {
  if (enableCode.value.length !== MFA_CODE_LENGTH) return
  enabling.value = true
  try {
    waitHint.value = false
    if (resetWarning.value) {
      await enableMFA({ code: enableCode.value }, { skipErrorToast: skipEnableReplayToast })
    } else {
      await enableMFA({ code: enableCode.value })
    }
    ElMessage.success(t('passkey.profile.totpEnabled'))
    mfaEnabled.value = true
    mfaSetup.value = null
    resetWarning.value = false
    enableCode.value = ''
  } catch (error) {
    if (skipEnableReplayToast(error)) {
      // 新舊驗證器同一時間步的碼：不是設定失敗，保留 QR 與密鑰、不重新產生，等下一組碼
      waitHint.value = true
      enableCode.value = ''
    } else {
      console.error('啟用 MFA 失敗:', error)
    }
  } finally {
    enabling.value = false
  }
}

const handleDisableMFA = async () => {
  if (!disablePassword.value) return
  disabling.value = true
  try {
    await disableMFA({ password: disablePassword.value })
    // 帳號還有 passkey 時兩步驟驗證仍在（用 passkey），只說停用了驗證器 App
    ElMessage.success(passkeys.value.length ? t('passkey.profile.totpDisabled') : t('profile.mfaDisabledMessage'))
    mfaEnabled.value = false
    closeDisable()
  } catch (error) {
    console.error('停用 MFA 失敗:', error)
  } finally {
    disabling.value = false
  }
}

const copyToClipboard = async (text) => {
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success(t('profile.copiedToClipboard'))
  } catch (error) {
    console.error('複製失敗:', error)
    ElMessage.error(t('common.copyFailed'))
  }
}

onMounted(() => {
  void loadAccount()
  void loadPasskeys()
})
</script>

<style scoped>
.profile-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: var(--ot-space-md);
  align-items: start;
}

.profile-wide {
  grid-column: 1 / -1;
}

.profile-card {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
  padding: var(--ot-space-lg);
  background-color: var(--ot-bg-surface);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-lg);
}

.card-title {
  font-size: var(--ot-font-size-md);
  font-weight: 600;
  color: var(--ot-text-primary);
}

.card-hint {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  margin-top: calc(-1 * var(--ot-space-xs));
}

.display-name-hint {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  line-height: 1.5;
}

.display-name-error {
  margin-bottom: 0;
}

.display-name-actions {
  display: flex;
  gap: var(--ot-space-sm);
}

.pwd-error {
  margin-bottom: var(--ot-space-md);
}

.mfa-status-parts {
  margin-left: 6px;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

/* 每一項不拆行（「passkey 1 把」不在數字前斷開） */
.mfa-status-part {
  white-space: nowrap;
}

/* 兩步驟驗證卡內的一區（驗證器 App、passkey 共用同一個外框樣式） */
.mfa-sec {
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
  background-color: var(--ot-bg-page);
}

.mfa-sec-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--ot-space-md);
  padding: 14px 16px;
}

.mfa-sec-main {
  min-width: 0;
}

.mfa-sec-title {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--ot-space-sm);
  font-size: var(--ot-font-size-md);
  font-weight: 600;
  color: var(--ot-text-primary);
}

.mfa-sec-desc {
  margin-top: 4px;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  line-height: 1.6;
}

.mfa-sec-actions {
  display: flex;
  gap: var(--ot-space-sm);
  flex: none;
  align-items: center;
}

.mfa-sec-actions .el-button + .el-button {
  margin-left: 0;
}

.mfa-sec-body {
  border-top: 1px solid var(--ot-border-subtle);
  padding: 12px 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.mfa-gray {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  line-height: 1.6;
}

.mfa-code-input,
.mfa-password-input {
  max-width: 260px;
}

.mfa-setup {
  display: flex;
  gap: 20px;
  align-items: flex-start;
}

.mfa-setup-fields {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.mfa-setup-fields .el-form-item {
  margin-bottom: 0;
}

.mfa-reset {
  gap: 8px;
}

.mfa-reset-desc {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.mfa-reset-error {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-danger);
}

.mfa-reset-actions {
  display: flex;
  gap: 8px;
}

.setup-field {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-xs);
}

.setup-label {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.setup-value {
  display: flex;
  align-items: center;
  gap: var(--ot-space-sm);
  padding: var(--ot-space-sm);
  background-color: var(--ot-bg-page);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
}

.setup-value code {
  flex: 1;
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-primary);
  word-break: break-all;
}
</style>
