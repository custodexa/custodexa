<!--
  HostPlanPreview：將在主機上做的事。單台常駐、規則內容可展開；批次預設收合整塊。
  規則內容與部署腳本寫入的兩行一致，由後端測試對照。
-->
<template>
  <section
    class="plan"
    data-test="host-plan"
  >
    <div class="plan-head">
      <strong>{{ t(batch ? 'executorHost.plan.batchTitle' : 'executorHost.plan.title') }}</strong>
      <el-button
        link
        type="primary"
        size="small"
        :aria-expanded="open ? 'true' : 'false'"
        data-test="host-plan-toggle"
        @click="open = !open"
      >
        {{ toggleText }}
        <component
          :is="open ? ChevronUp : ChevronDown"
          :size="13"
          aria-hidden="true"
          class="chev"
        />
      </el-button>
    </div>
    <template v-if="!batch || open">
      <ol class="steps">
        <li
          v-for="s in steps"
          :key="s"
        >
          {{ s }}
        </li>
      </ol>
      <div
        v-if="open"
        class="rules"
        data-test="host-plan-rules"
      >
        <p>{{ t('executorHost.plan.ruleFile') }}</p>
        <pre>{{ rules }}</pre>
        <p>{{ t('executorHost.plan.ruleNote', { account: name }) }}</p>
      </div>
      <p class="after">
        {{ t(runInventory ? 'executorHost.plan.after' : 'executorHost.plan.afterNoInventory', { account: name }) }}
      </p>
    </template>
  </section>
</template>

<script setup>
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ChevronDown, ChevronUp } from 'lucide-vue-next'

const props = defineProps({
  login: { type: String, default: '' },
  account: { type: String, default: '' },
  runInventory: { type: Boolean, default: true },
  batch: { type: Boolean, default: false },
})

const { t } = useI18n()
const open = ref(false)
const name = computed(() => props.account || '—')
const loginName = computed(() => (props.batch ? t('executorHost.plan.batchLogin') : props.login || '—'))
const steps = computed(() =>
  ['s1', 's2', 's3', 's4', 's5'].map((k) => t(`executorHost.plan.${k}`, { login: loginName.value, account: name.value })))
const rules = computed(() => [
  `${name.value} ALL=(root) NOPASSWD: /usr/sbin/chpasswd`,
  `${name.value} ALL=(root) NOPASSWD: /usr/bin/tar -cf - -C /etc sudoers sudoers.d`,
].join('\n'))
const toggleText = computed(() => {
  if (props.batch) return t(open.value ? 'executorHost.plan.collapse' : 'executorHost.plan.expand')
  return t(open.value ? 'executorHost.plan.hide' : 'executorHost.plan.show')
})
</script>

<style scoped>
.plan {
  font-size: var(--ot-font-size-sm);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
}

.plan-head {
  display: flex;
  gap: var(--ot-space-sm);
  align-items: center;
  justify-content: space-between;
  padding: 10px 12px;
}

.chev {
  margin-left: 3px;
}

.steps {
  padding: 0 12px 10px 30px;
  margin: 0;
  line-height: 1.65;
}

.rules {
  padding: 0 12px 10px;
}

.rules p,
.after {
  margin: 0;
  line-height: 1.6;
  color: var(--ot-text-secondary);
}

.rules pre {
  padding: 8px 10px;
  margin: 8px 0;
  overflow-x: auto;
  font-family: var(--ot-font-mono);
  font-size: var(--ot-font-size-xs);
  line-height: 1.6;
  background: var(--ot-bg-surface);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-sm);
}

.after {
  padding: 10px 12px;
  border-top: 1px solid var(--ot-border-subtle);
}
</style>
