<!--
  HostLoginAccountSelect：單台操作時選用哪個帳號登入主機。
  預選這台的預設帳號；平台沒有密碼也沒有金鑰的帳號列出但不能選，並寫明原因。
-->
<template>
  <div class="login-field">
    <div class="field-label">
      {{ t('executorHost.login.label') }}
    </div>
    <el-select
      :model-value="modelValue?.id"
      :loading="loading"
      :disabled="disabled || loading"
      :placeholder="t('executorHost.login.label')"
      :aria-label="t('executorHost.login.label')"
      class="full"
      data-test="host-login-select"
      @update:model-value="onPick"
    >
      <el-option
        v-for="acc in accounts"
        :key="acc.id"
        :label="labelOf(acc)"
        :value="acc.id"
        :disabled="!hasSecret(acc)"
        :class="{ 'login-option-tall': !hasSecret(acc) }"
      >
        <div class="login-option">
          <span>{{ labelOf(acc) }}</span>
          <span
            v-if="!hasSecret(acc)"
            class="why"
          >{{ t('executorHost.login.noSecret') }}</span>
        </div>
      </el-option>
    </el-select>
    <p
      v-if="failed"
      class="hint is-danger"
      data-test="host-login-failed"
    >
      {{ t('executorHost.login.loadFailed') }}
    </p>
    <p
      v-else
      class="hint"
    >
      {{ t(short ? 'executorHost.login.hintShort' : 'executorHost.login.hint') }}
    </p>
  </div>
</template>

<script setup>
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { listAssetAccounts } from '@/api/assetAccounts'

const props = defineProps({
  // { id, username, is_default, has_password, has_private_key } 或 null
  modelValue: { type: Object, default: null },
  assetId: { type: [Number, String], required: true },
  short: { type: Boolean, default: false },
  disabled: { type: Boolean, default: false },
  // 上一次由操作者指定的帳號（重新選擇時預選）；沒有就用預設帳號
  preferId: { type: Number, default: 0 },
})
const emit = defineEmits(['update:modelValue'])

const { t } = useI18n()
const accounts = ref([])
const loading = ref(false)
const failed = ref(false)
let seq = 0

const hasSecret = (acc) => !!(acc.has_password || acc.has_private_key)
const typeOf = (acc) => t(acc.has_private_key ? 'executorHost.login.typeKey' : 'executorHost.login.typePassword')
const labelOf = (acc) => t(acc.is_default ? 'executorHost.login.optDefault' : 'executorHost.login.opt', { account: acc.username, type: typeOf(acc) })

async function load() {
  const current = ++seq
  loading.value = true
  failed.value = false
  emit('update:modelValue', null)
  try {
    const res = await listAssetAccounts(props.assetId, { skipErrorToast: true })
    if (current !== seq) return
    accounts.value = res?.data || []
    const usable = accounts.value.filter(hasSecret)
    emit('update:modelValue', usable.find((a) => a.id === props.preferId) || usable.find((a) => a.is_default) || null)
  } catch {
    if (current !== seq) return
    accounts.value = []
    failed.value = true
  } finally {
    if (current === seq) loading.value = false
  }
}

function onPick(id) {
  emit('update:modelValue', accounts.value.find((a) => a.id === id) || null)
}

watch(() => props.assetId, load, { immediate: true })
</script>

<style scoped>
.login-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.field-label {
  font-size: var(--ot-font-size-sm);
  font-weight: 600;
}

.full {
  width: 100%;
}

.hint {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  color: var(--ot-text-secondary);
}

.hint.is-danger {
  color: var(--ot-danger);
}

.login-option {
  display: flex;
  flex-direction: column;
  line-height: 1.5;
}

.why {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}
</style>

<!-- 下拉傳送到 body，兩行選項的高度不能用 scoped -->
<style>
.el-select-dropdown__item.login-option-tall {
  height: auto;
  padding-top: 6px;
  padding-bottom: 6px;
}
</style>
