<!--
  NewKeyOwnerField：產生一把共用的金鑰時，新憑證歸屬哪個節點。

  只有節點範圍的人要選；能管理全域憑證的人不出現這一欄，歸屬為全域。
  讀取中不能當成全域；讀取失敗時只有伺服器標明是全域的人照用全域，其餘 owner 為 null，上層因此不能送出。
  owner：{ kind: 'global' } 或 { kind: 'node', node_id }；path 供送出前的摘要顯示。
-->
<template>
  <div
    v-show="visible"
    class="owner-field"
    data-test="new-key-owner"
  >
    <div class="field-label">
      <span
        class="req"
        aria-hidden="true"
      >*</span>{{ t('credentials.ownership.label') }}
    </div>
    <CredentialOwnershipSelect
      :model-value="{ kind: 'node', node_id: nodeId }"
      purpose="credential_create"
      node-only
      active
      :disabled="disabled"
      @update:model-value="(v) => (nodeId = v.node_id)"
      @state="(s) => (state = s)"
    />
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import CredentialOwnershipSelect from '@/components/credential/CredentialOwnershipSelect.vue'

defineProps({
  disabled: { type: Boolean, default: false },
})
// status：loading｜failed｜none｜unpicked｜ready
const emit = defineEmits(['change'])

const { t } = useI18n()
const nodeId = ref(null)
const state = ref({ loading: true })

const isGlobal = computed(() => !state.value.loading && state.value.allowGlobal === true)
const visible = computed(() => !isGlobal.value)
const status = computed(() => {
  const s = state.value
  if (s.loading) return 'loading'
  if (s.allowGlobal === true) return 'ready'
  if (s.failed) return 'failed'
  if (s.none) return 'none'
  return s.ready && nodeId.value ? 'ready' : 'unpicked'
})

watch([status, nodeId, isGlobal], () => {
  const ready = status.value === 'ready'
  let owner = null
  if (ready) owner = isGlobal.value ? { kind: 'global' } : { kind: 'node', node_id: nodeId.value }
  emit('change', { status: status.value, owner, path: ready && !isGlobal.value ? state.value.nodePath || '' : '' })
}, { immediate: true })
</script>

<style scoped>
.owner-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.field-label {
  font-size: var(--ot-font-size-sm);
  font-weight: 600;
}

.req {
  margin-right: 4px;
  color: var(--ot-danger);
}
</style>
