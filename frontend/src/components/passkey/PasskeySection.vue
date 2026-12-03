<template>
  <!-- 兩步驟驗證卡的 passkey 一區：清單、空狀態、無法使用的標示、
       功能不可用與被擋下的說明；新增、改名、刪除的對話框（PK-E、PK-F）。 -->
  <div
    class="mfa-sec"
    data-test="pk-section"
  >
    <div class="mfa-sec-head">
      <div class="mfa-sec-main">
        <div class="mfa-sec-title">
          {{ t('passkey.profile.pkTitle') }}
          <span
            v-if="passkeys.length"
            class="mfa-sec-count"
            data-test="pk-count"
          >{{ t('passkey.profile.pkCount', { n: passkeys.length, limit }) }}</span>
        </div>
        <div class="mfa-sec-desc">
          {{ t('passkey.profile.pkDesc') }}
          <el-button
            v-if="available"
            link
            type="primary"
            class="pk-phone-link"
            data-test="pk-phone-toggle"
            @click="phoneOpen = !phoneOpen"
          >
            {{ phoneOpen ? t('passkey.profile.phoneHide') : t('passkey.profile.phoneLink') }}
            <ChevronDown
              v-if="!phoneOpen"
              class="pk-chev"
            />
          </el-button>
          <div
            v-if="phoneOpen && available"
            class="pk-phone-body"
            data-test="pk-phone-body"
          >
            {{ t('passkey.profile.phoneBody') }}
          </div>
        </div>
      </div>
      <div class="mfa-sec-actions">
        <el-button
          v-if="available"
          v-preview-write
          size="small"
          data-test="pk-add"
          :disabled="!canAdd"
          @click="addOpen = true"
        >
          <Plus class="pk-btn-icon" />{{ t('passkey.profile.add') }}
        </el-button>
      </div>
    </div>

    <div class="mfa-sec-body">
      <!-- 系統網址不能用 passkey -->
      <div
        v-if="!available"
        class="pk-note"
        data-test="pk-unavailable"
      >
        <div class="pk-note-title">
          {{ t('passkey.profile.unavailableTitle') }}
        </div>
        <div class="pk-note-desc">
          {{ unavailableLead }}<span class="pk-url">{{ currentOrigin }}</span>{{ unavailableTail }}
        </div>
      </div>
      <!-- 管理者還沒有驗證器 App -->
      <div
        v-else-if="adminNeedsTotp"
        class="pk-note"
        data-test="pk-admin-no-totp"
      >
        <div class="pk-note-title">
          {{ t('passkey.profile.adminNoTotpTitle') }}
        </div>
        <div class="pk-note-desc">
          {{ t('passkey.profile.adminNoTotpDesc') }}
        </div>
      </div>
      <!-- 自其他網址開啟本頁 -->
      <div
        v-else-if="wrongOrigin"
        class="pk-note"
        data-test="pk-wrong-origin"
      >
        <div class="pk-note-title">
          {{ t('passkey.profile.wrongUrlTitle') }}
        </div>
        <div class="pk-note-desc">
          <span class="pk-url">{{ wrongOrigin }}</span><br>
          {{ wrongLead }}<span class="pk-url">{{ currentOrigin }}</span>{{ wrongTail }}
        </div>
      </div>
      <!-- 瀏覽器不支援 -->
      <div
        v-else-if="!browserSupported && !onlyOld"
        class="pk-gray"
        data-test="pk-browser"
      >
        {{ t('passkey.profile.browserUnsupported') }}
      </div>
      <!-- 達上限 -->
      <div
        v-else-if="atLimit"
        class="pk-gray"
        data-test="pk-limit"
      >
        {{ t('passkey.profile.limitReached') }}
      </div>

      <PasskeyList
        v-if="passkeys.length"
        :passkeys="passkeys"
        :highlight-id="highlightId"
        :delete-disabled="onlyOld || deleteBlockedByOrigin"
        @rename="openRename"
        @delete="openDelete"
      />
      <div
        v-else-if="available && !adminNeedsTotp && !loading"
        class="pk-empty"
        data-test="pk-empty"
      >
        {{ t('passkey.profile.empty') }}
      </div>
    </div>

    <PasskeyAddDialog
      v-model="addOpen"
      :passkeys="passkeys"
      :totp-enabled="totpEnabled"
      @added="onAdded"
      @wrong-origin="(o) => (officialOrigin = o)"
    />
    <PasskeyRenameDialog
      v-model="renameOpen"
      :passkey="target"
      :passkeys="passkeys"
      @renamed="onRenamed"
    />
    <PasskeyDeleteDialog
      v-model="deleteOpen"
      :passkey="target"
      :passkeys="passkeys"
      :totp-enabled="totpEnabled"
      @deleted="onDeleted"
    />
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Plus, ChevronDown } from 'lucide-vue-next'
import PasskeyList from './PasskeyList.vue'
import PasskeyAddDialog from './PasskeyAddDialog.vue'
import PasskeyRenameDialog from './PasskeyRenameDialog.vue'
import PasskeyDeleteDialog from './PasskeyDeleteDialog.vue'
import { isWebAuthnSupported, isOriginMismatch } from '@/utils/webauthn'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'

const props = defineProps({
  passkeys: { type: Array, default: () => [] },
  available: { type: Boolean, default: true },
  limit: { type: Number, default: 10 },
  totpEnabled: { type: Boolean, default: false },
  // 可以管理其他使用者的帳號（須保留驗證器 App）
  constrained: { type: Boolean, default: false },
  // 只剩無法使用的 passkey、又沒有驗證器 App
  onlyOld: { type: Boolean, default: false },
  loading: { type: Boolean, default: false },
  // 清單回應的 origin（唯一允許的來源）：與目前網址不同時一載入就顯示自其他網址開啟的說明，
  // 並在動手前擋下要在這個網址呼叫瀏覽器的動作。舊後端沒有這個值時維持取選項後才知道
  origin: { type: String, default: '' },
})
const emit = defineEmits(['added', 'renamed', 'deleted'])
const { t } = useI18n()

const browserSupported = ref(isWebAuthnSupported())
const phoneOpen = ref(false)
const addOpen = ref(false)
const renameOpen = ref(false)
const deleteOpen = ref(false)
const target = ref(null)
const highlightId = ref(null)
// 取選項時才發現的正式網址（舊後端的清單沒有 origin 時）
const officialOrigin = ref('')
const wrongOrigin = computed(
  () => officialOrigin.value || (isOriginMismatch(props.origin) ? props.origin : '')
)
// 沒有驗證器 App 時刪除要用 passkey 確認，在這個網址做不到：先擋下
const deleteBlockedByOrigin = computed(() => Boolean(wrongOrigin.value) && !props.totpEnabled)

const currentOrigin = computed(() => window.location.origin)
const split = (key, params) => t(key, { ...params, url: '\u0000' }).split('\u0000')
const unavailableParts = computed(() => split('passkey.profile.unavailableDesc'))
const unavailableLead = computed(() => unavailableParts.value[0] || '')
const unavailableTail = computed(() => unavailableParts.value[1] || '')
const wrongParts = computed(() => split('passkey.profile.wrongUrlDesc'))
const wrongLead = computed(() => wrongParts.value[0] || '')
const wrongTail = computed(() => wrongParts.value[1] || '')

const atLimit = computed(() => props.passkeys.length >= props.limit)
const adminNeedsTotp = computed(() => props.constrained && !props.totpEnabled)
const canAdd = computed(
  () =>
    props.available &&
    browserSupported.value &&
    !atLimit.value &&
    !adminNeedsTotp.value &&
    !wrongOrigin.value &&
    !props.onlyOld
)

const openRename = (row) => {
  target.value = row
  renameOpen.value = true
}
const openDelete = (row) => {
  target.value = row
  deleteOpen.value = true
}

const onAdded = (view, { first }) => {
  highlightId.value = view?.id ?? null
  // 第一次新增由對話框的完成步驟說明；第二把起用頂端提示（E-8）
  if (!first) ElMessage.success(t('passkey.dialog.addedToast', { name: view?.name || '' }))
  emit('added', view)
}
const onRenamed = (row) => {
  ElMessage.success(t('passkey.dialog.renamed'))
  emit('renamed', row)
}
const onDeleted = (row) => {
  ElMessage.success(t('passkey.dialog.deleted', { name: row?.name || '' }))
  emit('deleted', row)
}

defineExpose({ canAdd, addOpen, officialOrigin, wrongOrigin })
</script>

<style scoped>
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

.mfa-sec-count {
  font-size: var(--ot-font-size-sm);
  font-weight: 400;
  color: var(--ot-text-secondary);
}

.mfa-sec-desc {
  margin-top: 4px;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  line-height: 1.6;
}

.pk-phone-link {
  margin-left: 6px;
  vertical-align: baseline;
  font-size: var(--ot-font-size-sm);
}

.pk-chev {
  width: 12px;
  height: 12px;
  margin-left: 2px;
}

.pk-phone-body {
  margin-top: 6px;
  padding: 8px 12px;
  border-left: 2px solid var(--ot-border);
  line-height: 1.7;
}

.mfa-sec-actions {
  display: flex;
  gap: var(--ot-space-sm);
  flex: none;
  align-items: center;
}

.pk-btn-icon {
  width: 14px;
  height: 14px;
  margin-right: 4px;
}

.mfa-sec-body {
  border-top: 1px solid var(--ot-border-subtle);
  padding: 12px 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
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

.pk-gray {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  line-height: 1.6;
}

.pk-empty {
  border: 1px dashed var(--ot-border);
  border-radius: var(--ot-radius-sm);
  padding: 18px;
  text-align: center;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  line-height: 1.7;
}
</style>
