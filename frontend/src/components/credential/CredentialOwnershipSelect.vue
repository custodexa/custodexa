<!--
  CredentialOwnershipSelect：憑證管理歸屬欄（全域或節點）。

  節點選項來自平面節點列表的用途參數（credential_create、credential_update、
  credential_convert_scope），只消費伺服器標示：
    - 回應有 `selectable_all` 才是範圍化判定成立的主體；此時只有 `selectable=true` 的節點可選，
      其餘只作定位祖先、以停用列呈現；`selectable_all=false` 且沒有任何可選節點＝選項為空，
      無法送出（伺服器本來就會拒）。
    - 回應不附 `selectable_all`：沿現行全部節點可選。
  「全域」選項只在回應不是範圍化、或 `selectable_all=true`（可管理全域）時出現。
  讀取失敗時不說成「沒有可選的節點」，寫明失敗並可重新讀取。選全域不需要節點清單，因此伺服器在目前使用者的
  範圍摘要裡標明這個用途的權限為全域時，仍可選全域並送出；摘要是節點範圍或沒有這一項時，讀到清單之前不能送出。
  前端不走節點樹計算範圍。
-->
<template>
  <div
    class="ownership-select"
    data-test="ownership-select"
  >
    <el-radio-group
      v-if="allowGlobal && !nodeOnly"
      :model-value="modelValue.kind"
      :disabled="disabled"
      data-test="ownership-kind"
      @update:model-value="onKind"
    >
      <el-radio value="global">
        {{ t('credentials.ownership.global') }}
        <span class="sub">{{ t('credentials.ownership.globalSub') }}</span>
      </el-radio>
      <el-radio value="node">
        {{ t('credentials.ownership.node') }}
      </el-radio>
    </el-radio-group>
    <el-select
      v-if="modelValue.kind === 'node'"
      :model-value="modelValue.node_id ?? undefined"
      :loading="loading"
      :disabled="disabled"
      :empty-values="[null, undefined]"
      :placeholder="t('credentials.ownership.nodePlaceholder')"
      filterable
      class="full"
      data-test="ownership-node"
      @update:model-value="onNode"
    >
      <!-- 路徑太長時截前面、留最後一段節點名，滑過看完整路徑 -->
      <template #label="{ label }">
        <span
          class="picked"
          :title="label"
          data-test="ownership-node-picked"
        ><span class="picked-lead">{{ splitPath(label).lead }}</span><span class="picked-last">{{ splitPath(label).last }}</span></span>
      </template>
      <el-option
        v-for="node in nodes"
        :key="node.id"
        :label="node.path || node.name"
        :value="node.id"
        :disabled="!node.selectable"
        :data-test="`ownership-node-option-${node.id}`"
      >
        {{ node.path || node.name }}
      </el-option>
      <template #empty>
        <div
          class="empty"
          data-test="ownership-node-empty"
        >
          {{ loadFailed ? t('credentials.ownership.loadFailed') : t('credentials.ownership.noSelectable') }}
        </div>
      </template>
    </el-select>
    <p
      v-if="showLoadFailed"
      class="hint warn"
      role="alert"
      data-test="ownership-load-failed"
    >
      {{ t('credentials.ownership.loadFailed') }}
      <el-button
        link
        type="primary"
        size="small"
        data-test="ownership-reload"
        @click="load"
      >
        {{ t('assetExecutor.reload') }}
      </el-button>
    </p>
    <p
      v-else-if="modelValue.kind === 'node' && noSelectable && !loading"
      class="hint warn"
      data-test="ownership-none"
    >
      {{ t('credentials.ownership.noSelectable') }}
    </p>
    <!-- 編輯對話框：逐項說明兩種歸屬各由誰管理；呼叫端給了 hint（例如拒絕原因）時以 hint 為準 -->
    <template v-if="explain && !hint">
      <p
        v-if="allowGlobal"
        class="hint"
        data-test="ownership-explain-global"
      >
        {{ t('credentials.ownership.globalExplain') }}
      </p>
      <p
        class="hint"
        data-test="ownership-explain-node"
      >
        {{ t('credentials.ownership.nodeExplain') }}
      </p>
    </template>
    <p
      v-else-if="!showLoadFailed"
      class="hint"
      data-test="ownership-hint"
    >
      {{ hint || t('credentials.ownership.hint') }}
    </p>
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { getAssetGroups } from '@/api/assets'
import { useCapabilities } from '@/composables/useCapabilities'

// 節點用途對應的權限點，與伺服器的用途參數一致
const PURPOSE_PERMISSIONS = {
  credential_create: 'credential:create',
  credential_update: 'credential:update',
  credential_convert_scope: 'credential:convert-scope',
}

const props = defineProps({
  // { kind: 'global'|'node', node_id: number|null }
  modelValue: { type: Object, default: () => ({ kind: 'node', node_id: null }) },
  // 節點用途：credential_create | credential_update | credential_convert_scope
  purpose: { type: String, required: true },
  // 對話框開啟時才載入，關閉再開重新載入
  active: { type: Boolean, default: false },
  hint: { type: String, default: '' },
  // 為真時以「全域：…」「節點：…」兩句說明取代預設的一句提示（編輯對話框）
  explain: { type: Boolean, default: false },
  disabled: { type: Boolean, default: false },
  // 只選節點：不出現「全域」選項；能不能用全域由 state 的 allowGlobal 告訴呼叫端
  nodeOnly: { type: Boolean, default: false },
})

const emit = defineEmits(['update:modelValue', 'state'])

const { t } = useI18n()

const nodes = ref([])
const selectableAll = ref(undefined)
const loading = ref(false)
const loadFailed = ref(false)
let seq = 0

const scoped = computed(() => typeof selectableAll.value === 'boolean')
const { scopeSummary } = useCapabilities()
// 只認伺服器標明的全域；沒有這一項就當成不知道
const knownGlobal = computed(() => scopeSummary.value.some(
  (e) => e?.permission === PURPOSE_PERMISSIONS[props.purpose] && e.binding_scope === 'global'))
const allowGlobal = computed(() => (loadFailed.value ? knownGlobal.value : !scoped.value || selectableAll.value === true))
// 停在全域而且可以用全域時不需要節點清單，讀取失敗不打擾
const showLoadFailed = computed(() => loadFailed.value && (props.modelValue.kind === 'node' || !allowGlobal.value))
const noSelectable = computed(() => !loading.value && !nodes.value.some((n) => n.selectable))

function normalize(res) {
  selectableAll.value = typeof res?.selectable_all === 'boolean' ? res.selectable_all : undefined
  return (res?.data || []).map((g) => ({
    id: g.id,
    name: g.name,
    path: g.path,
    // 不帶 selectable 的回應（非範圍化）全部可選
    selectable: g.selectable === undefined ? true : g.selectable === true,
  }))
}

function splitPath(label) {
  const cut = String(label).lastIndexOf(' / ')
  return cut < 0 ? { lead: '', last: label } : { lead: label.slice(0, cut), last: label.slice(cut) }
}

async function load() {
  const current = ++seq
  loading.value = true
  loadFailed.value = false
  try {
    const res = await getAssetGroups({ purpose: props.purpose })
    if (current !== seq) return
    nodes.value = normalize(res)
  } catch (err) {
    if (current !== seq) return
    nodes.value = []
    selectableAll.value = undefined
    loadFailed.value = true
    console.error('[CredentialOwnershipSelect] 載入節點失敗:', err?.response?.status)
  } finally {
    if (current === seq) loading.value = false
  }
}

watch(() => props.active, (open) => { if (open) void load() }, { immediate: true })

// 呼叫端靠這個狀態決定能不能送出：節點模式下沒有選到可選節點、或根本沒有可選節點
watch(
  [() => props.modelValue, nodes, loading, loadFailed, knownGlobal],
  () => {
    const m = props.modelValue
    // 範圍化主體沒有全域選項：模型停在全域時改回節點，免得送出一個伺服器必拒的值
    if (!loading.value && !loadFailed.value && !allowGlobal.value && m.kind === 'global') {
      emit('update:modelValue', { kind: 'node', node_id: null })
      return
    }
    const node = m.kind === 'node' ? nodes.value.find((n) => n.id === m.node_id && n.selectable) : null
    emit('state', {
      loading: loading.value,
      failed: loadFailed.value,
      none: !loadFailed.value && noSelectable.value,
      ready: !loading.value && (m.kind === 'global' ? !loadFailed.value || knownGlobal.value : !!node),
      allowGlobal: allowGlobal.value,
      // 讀取失敗時照範圍化處理：呼叫端因此明送歸屬、沒有選好就不送出
      scoped: scoped.value || loadFailed.value,
      nodePath: node ? node.path || node.name : '',
    })
  },
  { deep: true, immediate: true },
)

function onKind(kind) {
  emit('update:modelValue', { kind, node_id: kind === 'node' ? props.modelValue.node_id ?? null : null })
}

function onNode(id) {
  emit('update:modelValue', { kind: 'node', node_id: id ?? null })
}

defineExpose({ nodes, allowGlobal, scoped, load })
</script>

<style scoped>
.ownership-select {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-sm);
  width: 100%;
}

.full {
  width: 100%;
}

.picked {
  display: flex;
  min-width: 0;
}

.picked-lead {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: pre;
}

.picked-last {
  flex: none;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: pre;
}

.sub {
  margin-left: var(--ot-space-xs);
  color: var(--ot-text-secondary);
  font-size: var(--ot-font-size-sm);
}

.hint {
  margin: 0;
  color: var(--ot-text-secondary);
  font-size: var(--ot-font-size-sm);
}

.hint.warn {
  color: var(--ot-warning);
}

.empty {
  padding: var(--ot-space-sm);
  color: var(--ot-text-secondary);
  font-size: var(--ot-font-size-sm);
}
</style>
