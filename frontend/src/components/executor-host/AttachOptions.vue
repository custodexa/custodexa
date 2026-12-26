<template>
  <section class="attach-options">
    <strong>{{ tr('pick') }}</strong>
    <p v-if="!allowed">
      {{ t('assetExecutor.dialog.needBind') }}
    </p>
    <output v-else-if="loading">
      {{ t('common.loading') }}
    </output>
    <p
      v-else-if="failed"
      role="alert"
    >
      {{ bulk('loadFailed') }}
      <el-button
        link
        type="primary"
        @click="load"
      >
        {{ t('common.retry') }}
      </el-button>
    </p>
    <p v-else-if="!options.length">
      {{ bulk('empty') }}
    </p>
    <template v-else>
      <BulkExecutorPicker
        required-choice
        :row="{ protocol: 'ssh', raw: {}, executor_credential_id: credential?.id }"
        :options="options"
        @pick="emit('update:credential', $event)"
      />
      <p
        v-if="error"
        role="alert"
        class="error"
      >
        {{ error }}
      </p>
      <p v-if="credential">
        {{
          bulk(credential.binding_count ? 'used' : 'unused', credential.binding_count, {
            account: credential.username,
            n: credential.binding_count,
          })
        }}
        <b :class="{ ok: credential.deployable }">{{ bulk(credential.deployable ? 'deploy' : 'attach') }}</b>
        {{ credential.deployable ? bulk('deployHelp') : bulk(credential.deploy_block_reason + 'Reason') }}
      </p>
      <label
        v-if="credential"
        :for="accountId"
      >
        {{ t('executorHost.audit.field.accountName') }}
        <el-input
          :id="accountId"
          data-test="attach-account"
          :model-value="credential.username"
          readonly
        />
      </label>
      <p>{{ tr('accountHint') }}</p>
      <el-checkbox
        :model-value="check"
        data-test="attach-check"
        @update:model-value="emit('update:check', $event)"
      >
        {{
          tr('check')
        }}
      </el-checkbox>
      <p v-if="check && credential">
        {{ joinSentences([tr('connect'), tr(credential.deployable ? 'deploy' : credential.deploy_block_reason)]) }}
      </p>
    </template>
  </section>
</template>
<script>
let nextAccountId = 0
</script>
<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import BulkExecutorPicker from '@/components/asset/bulk/BulkExecutorPicker.vue'
import { listCredentials } from '@/api/credentials'
import { can } from '@/composables/useCapabilities'
import { joinSentences } from '@/utils/executorHostText'
const props = defineProps({
  credential: { type: Object, default: null },
  check: Boolean,
  error: { type: String, default: '' },
})
const emit = defineEmits(['update:credential', 'update:check'])
const { t } = useI18n()
const accountId = `attach-account-${++nextAccountId}`
const tr = (k) => t('executorHost.attach.' + k, { account: props.credential?.username })
const bulk = (k, quantity, p = {}) => t('assets.bulk.executor.' + k, p, quantity)
const allowed = computed(() => can('credential:bind'))
const options = ref([])
const loading = ref(false)
const failed = ref(false)
async function load() {
  if (!allowed.value) return
  failed.value = false
  loading.value = true
  try {
    const { data } = await listCredentials({ scope: 'shared', protocol: 'ssh' })
    options.value = data.filter(
      (c) =>
        c.scope === 'shared' &&
        (c.purpose === 'executor' || (!c.purpose && c.binding_count === 0)) &&
        ['password', 'ssh_key'].includes(c.secret_type) &&
        c.actions?.bind?.allowed !== false
    )
  } catch {
    failed.value = true
  } finally {
    loading.value = false
  }
}
onMounted(load)
watch(allowed, (ok) => {
  if (ok) void load()
  else emit('update:credential', null)
})
</script>
<style scoped>
.attach-options {
  display: grid;
  gap: 8px;
  min-width: 0;
}
output {
  display: block;
}
p,
output {
  margin: 0;
  color: var(--ot-text-secondary);
  overflow-wrap: anywhere;
}
.ok {
  color: var(--ot-success);
}
.error {
  color: var(--ot-danger);
}
</style>
