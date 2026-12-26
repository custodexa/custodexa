<!--
  SharedKeySelect：選憑證庫既有的共用金鑰。只列用途為堡壘機專用帳號、而且有公鑰的金鑰；
  沒有公鑰的寫不到主機上。讀取失敗與沒有可選分開說。
-->
<template>
  <div class="shared-key">
    <el-select
      :model-value="modelValue?.id"
      :loading="loading"
      :disabled="disabled"
      :placeholder="t('executorHost.key.shared.placeholder')"
      :aria-label="t('executorHost.key.shared.placeholder')"
      filterable
      class="full"
      data-test="shared-key-select"
      @update:model-value="onPick"
    >
      <el-option
        v-for="item in options"
        :key="item.id"
        :label="nameOf(item)"
        :value="item.id"
      >
        {{ t('executorHost.key.shared.option', { name: nameOf(item), account: item.username, n: item.binding_count || 0 }, item.binding_count || 0) }}
      </el-option>
    </el-select>
    <p
      v-if="failed"
      class="hint is-danger"
      data-test="shared-key-failed"
    >
      {{ t('executorHost.key.shared.loadFailed') }}
      <el-button
        link
        type="primary"
        size="small"
        @click="load"
      >
        {{ t('executorHost.jobs.reload') }}
      </el-button>
    </p>
    <p
      v-else-if="!loading && !options.length"
      class="hint"
      data-test="shared-key-empty"
    >
      {{ t('executorHost.key.shared.empty') }}
    </p>
    <p
      v-else-if="modelValue"
      class="hint"
      data-test="shared-key-meta"
    >
      {{ t('executorHost.key.shared.meta', { account: modelValue.username, n: modelValue.binding_count || 0 }, modelValue.binding_count || 0) }}
    </p>
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { listCredentials } from '@/api/credentials'
import { credentialDisplayName } from '@/constants/credentials'

defineProps({
  modelValue: { type: Object, default: null },
  disabled: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue'])

const { t } = useI18n()
const options = ref([])
const loading = ref(true)
const failed = ref(false)
const nameOf = (item) => credentialDisplayName(item)

// 公鑰指紋由私鑰算出；沒有指紋表示平台沒有保存這把金鑰的公鑰
const usable = (item) => item.purpose === 'executor' && item.secret_type === 'ssh_key' && !!item.username && !!item.private_key_fingerprint

async function load() {
  loading.value = true
  failed.value = false
  try {
    const res = await listCredentials({ scope: 'shared', protocol: 'ssh' })
    options.value = (res?.data || []).filter(usable)
  } catch {
    options.value = []
    failed.value = true
  } finally {
    loading.value = false
  }
}
onMounted(load)

function onPick(id) {
  emit('update:modelValue', options.value.find((o) => o.id === id) || null)
}
</script>

<style scoped>
.shared-key {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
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
</style>
