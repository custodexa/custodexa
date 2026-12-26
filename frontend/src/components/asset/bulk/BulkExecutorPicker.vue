<template>
  <button
    ref="trigger"
    type="button"
    class="trigger"
    :class="{ empty: !value }"
    :data-test="requiredChoice ? 'attach-select' : 'executor-picker'"
    :disabled="!!readonly"
    :aria-invalid="invalid"
    :aria-expanded="open"
    :aria-label="t(requiredChoice ? 'executorHost.attach.pick' : 'assets.bulk.executor.label') + ' ' + (value || placeholder)"
    @click="toggle"
    @keydown.down.prevent="show"
  >
    <span>{{ value || placeholder }}</span><ChevronDown
      :size="14"
      aria-hidden="true"
    />
  </button>
  <small v-if="readonly">
    {{ readonly }}
    <el-button
      v-if="value"
      link
      type="primary"
      data-test="executor-clear"
      @click="emit('pick', null)"
    >
      {{ tr('clear') }}
    </el-button>
  </small>
  <small v-else-if="resolved">{{
    tr(resolved.deployable ? 'rowDeploy' : 'rowAttach', undefined, { account: resolved.username })
  }}</small>
  <small v-if="!requiredChoice && !readonly && picked?.deploy_block_reason">{{ tr(picked.deploy_block_reason + 'Reason') }}</small>
  <div
    v-if="open && !readonly"
    ref="panel"
    popover="auto"
    class="options"
    @toggle="onToggle"
    @keydown.esc.stop.prevent="close"
    @keydown.down.prevent="move(1)"
    @keydown.up.prevent="move(-1)"
    @focusout="leave"
  >
    <button
      v-if="!requiredChoice"
      ref="noneOption"
      type="button"
      data-test="executor-option"
      @click="select(null)"
    >
      {{ tr('none') }}<small>{{ tr('noneHelp') }}</small>
    </button>
    <button
      v-for="c in options"
      :key="c.id"
      type="button"
      :data-test="requiredChoice ? 'attach-choice-' + c.id : 'executor-option'"
      :aria-pressed="row.executor_credential_id === c.id"
      @click="select(c)"
    >
      <span class="line"><span>#{{ c.id }} {{ c.name }}</span>
        <strong :class="{ deploy: c.deployable }">{{ tr(c.deployable ? 'deploy' : 'attach') }}</strong></span>
      <small>{{ tr(c.binding_count ? 'used' : 'unused', c.binding_count, { account: c.username, n: c.binding_count }) }}</small>
      <small
        v-if="c.deploy_block_reason"
        class="reason"
      >{{ tr(c.deploy_block_reason + 'Reason') }}</small>
    </button>
    <footer v-if="options.length">
      {{ tr('only') }}<br><b>{{ tr('deploy') }}</b> {{ tr('deployHelp') }}<br>
      <b>{{ tr('attach') }}</b> {{ tr('attachHelp') }}
    </footer>
    <footer
      v-else-if="row.protocol === 'ssh' && loadFailed"
      role="alert"
    >
      {{ tr('loadFailed') }}
      <button
        type="button"
        data-test="executor-retry"
        @click="retry"
      >
        {{ t('common.retry') }}
      </button>
    </footer>
    <output v-else-if="row.protocol === 'ssh' && loading">
      {{ t('common.loading') }}
    </output>
    <footer v-else-if="row.protocol === 'ssh'">
      <a
        href="/credentials"
        target="_blank"
        rel="noopener"
      >{{ tr('empty') }}</a>
    </footer>
  </div>
</template>
<script setup>
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ChevronDown } from 'lucide-vue-next'
import { can } from '@/composables/useCapabilities'

const props = defineProps({
  row: { type: Object, required: true },
  options: { type: Array, required: true },
  requiredChoice: Boolean,
  invalid: Boolean,
  loading: Boolean,
  loadFailed: Boolean,
  resolved: { type: Object, default: null },
})
const emit = defineEmits(['pick', 'retry'])
const { t } = useI18n()
const tr = (key, quantity, params = {}) => t('assets.bulk.executor.' + key, params, quantity)
const placeholder = computed(() => props.requiredChoice ? t('executorHost.attach.pick') : tr('none'))
const trigger = ref(null)
const panel = ref(null)
const open = ref(false)
const readonly = computed(() =>
  !can('asset:executor-manage') ? tr('readonly') : !can('credential:bind') ? t('assetExecutor.dialog.needBind') : ''
)
watch(readonly, (reason) => {
  if (reason) open.value = false
})
const picked = computed(
  () => props.resolved || props.options.find((c) => c.id === props.row.executor_credential_id) || props.row.executor_ref
)
const value = computed(() => {
  const id = props.row.executor_credential_id
  if (id == null) return props.row.raw.executor_credential_id
  const c = readonly.value ? null : picked.value
  return '#' + id + (c?.name ? ' ' + c.name : '') + (c?.username ? ' · ' + c.username : '')
})
function close() {
  open.value = false
  trigger.value?.focus()
}
function select(c) {
  emit('pick', c)
  close()
}
function onToggle(e) {
  if (e.newState === 'closed') open.value = false
}
function leave(e) {
  if (e.relatedTarget && !panel.value?.contains(e.relatedTarget) && e.relatedTarget !== trigger.value)
    open.value = false
}
const noneOption = ref(null)
function retry() {
  // 重試按鈕隨載入開始而卸載，先把焦點交回一直存在的選項。
  noneOption.value?.focus()
  emit('retry')
}
function move(delta) {
  const buttons = [...panel.value.querySelectorAll('button')]
  buttons[(buttons.indexOf(document.activeElement) + delta + buttons.length) % buttons.length].focus()
}
function toggle() {
  if (open.value) close()
  else return show()
}
async function show() {
  if (readonly.value) return
  open.value = true
  await nextTick()
  const el = panel.value
  if (!el) return
  el.showPopover?.()
  const r = trigger.value.getBoundingClientRect()
  el.style.left = Math.max(8, Math.min(r.left, window.innerWidth - el.offsetWidth - 12)) + 'px'
  el.style.top = Math.max(8, Math.min(r.bottom + 4, window.innerHeight - el.offsetHeight - 12)) + 'px'
  const current = el.querySelector('button[aria-pressed=true]') || el.querySelector('button')
  current?.focus()
}
</script>
<style scoped>
.trigger,
.options button {
  color: var(--ot-text-primary);
  background: var(--ot-bg-surface);
  font: inherit;
  cursor: pointer;
  text-align: left;
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-sm);
  width: 100%;
  padding: 2px 7px;
}
.trigger,
.line {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  min-height: 24px;
}
.trigger.empty,
small,
footer,
output {
  color: var(--ot-text-secondary);
}
.trigger:disabled {
  color: var(--ot-text-disabled);
  cursor: not-allowed;
}
button:focus {
  outline: 2px solid var(--ot-primary);
  outline-offset: -2px;
}
.trigger[aria-invalid='true'] {
  border-color: var(--ot-danger);
}
.trigger span,
.line span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
button:focus span,
button:hover span {
  white-space: normal;
  overflow-wrap: anywhere;
}
strong,
svg {
  flex-shrink: 0;
}
small,
footer,
output {
  display: block;
  font-size: 12px;
  line-height: 1.5;
  overflow-wrap: anywhere;
}
.options {
  position: fixed;
  inset: auto;
  margin: 0;
  width: min(490px, 94vw);
  max-height: min(540px, 75vh);
  overflow: auto;
  overscroll-behavior: contain;
  border: 1px solid var(--ot-border);
  background: var(--ot-bg-elevated);
  border-radius: var(--ot-radius-md);
  padding: 6px;
  font-size: 13px;
  line-height: 1.5;
}
.options button {
  background: transparent;
  border: none;
  padding: 6px 10px;
}
.options button:is(:hover, :focus, [aria-pressed='true']) {
  background: var(--ot-bg-hover);
}
.options [data-test='executor-retry'] {
  color: var(--ot-primary);
  width: auto;
}
.reason {
  display: none;
}
button:is(:focus, :hover) .reason {
  display: block;
}
.deploy {
  color: var(--ot-success);
}
footer,
output {
  border-top: 1px solid var(--ot-border);
  padding: 8px;
}
a {
  color: var(--ot-primary);
}
</style>
