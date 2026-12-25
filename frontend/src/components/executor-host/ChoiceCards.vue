<!--
  ChoiceCards：單選卡片。金鑰來源、來源限定、同名帳號的處理與批次動作共用。
  選到的卡片可用同名插槽帶出下一層欄位；欄位在按鈕之外，不會變成巢狀的互動元素。
-->
<template>
  <div
    class="choice-cards"
    :style="columns > 1 ? { '--cols': columns } : null"
    :class="{ 'is-row': columns > 1 }"
    role="radiogroup"
    :aria-label="label"
  >
    <div
      v-for="card in cards"
      :key="card.key"
      class="choice-card"
      :class="{ active: modelValue === card.key, off: card.disabled || disabled }"
    >
      <button
        type="button"
        role="radio"
        class="choice-main"
        :aria-checked="modelValue === card.key ? 'true' : 'false'"
        :disabled="card.disabled || disabled"
        :data-test="`choice-${card.key}`"
        @click="pick(card.key)"
      >
        <span
          class="dot"
          aria-hidden="true"
        />
        <span class="texts">
          <span class="head">
            <strong>{{ card.title }}</strong>
            <el-tag
              v-if="card.tag"
              size="small"
              type="primary"
            >{{ card.tag }}</el-tag>
          </span>
          <span
            v-if="card.desc"
            class="desc"
          >{{ card.desc }}</span>
          <span
            v-if="card.reason"
            class="desc"
            :data-test="`choice-reason-${card.key}`"
          >{{ card.reason }}</span>
        </span>
      </button>
      <div
        v-if="modelValue === card.key && $slots[card.key]"
        class="choice-body"
      >
        <slot :name="card.key" />
      </div>
    </div>
  </div>
</template>

<script setup>
const props = defineProps({
  cards: { type: Array, required: true },
  modelValue: { type: String, default: '' },
  label: { type: String, default: '' },
  disabled: { type: Boolean, default: false },
  // 等寬並排的欄數（批次精靈）；預設直排。放不下時自動折行
  columns: { type: Number, default: 1 },
})
const emit = defineEmits(['update:modelValue'])

function pick(key) {
  if (key !== props.modelValue) emit('update:modelValue', key)
}
</script>

<style scoped>
.choice-cards {
  display: grid;
  gap: 10px;
}

/* minmax(0, 1fr)：長路徑或長名稱不把卡片撐開 */
.choice-cards.is-row {
  grid-template-columns: repeat(auto-fit, minmax(max(200px, calc((100% - (var(--cols) - 1) * 10px) / var(--cols))), 1fr));
}

.choice-card {
  min-width: 0;
  background: var(--ot-bg-page);
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-md);
}

.choice-card.active {
  background: var(--ot-primary-dim);
  border-color: var(--ot-primary);
}

.choice-main {
  display: flex;
  gap: var(--ot-space-sm);
  align-items: flex-start;
  width: 100%;
  padding: 10px 12px;
  font: inherit;
  color: inherit;
  text-align: left;
  cursor: pointer;
  background: transparent;
  border: 0;
  border-radius: inherit;
}

.choice-main:focus-visible {
  outline: 2px solid var(--ot-primary);
  outline-offset: 1px;
}

.choice-card.off .choice-main {
  cursor: not-allowed;
}

.choice-card.off strong {
  color: var(--ot-text-disabled);
}

.dot {
  flex: none;
  width: 14px;
  height: 14px;
  margin-top: 3px;
  border: 1px solid var(--ot-text-disabled);
  border-radius: 50%;
}

.choice-card.active .dot {
  border: 4px solid var(--ot-primary);
}

.texts {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  overflow-wrap: anywhere;
}

.head {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ot-space-xs) var(--ot-space-sm);
  align-items: center;
}

.desc {
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
  color: var(--ot-text-secondary);
}

.choice-body {
  min-width: 0;
  padding: 0 12px 12px calc(12px + 14px + var(--ot-space-sm));
}
</style>
