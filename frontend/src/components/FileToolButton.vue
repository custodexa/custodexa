<template>
  <!-- 停用時仍可聚焦，滑鼠停留與鍵盤聚焦都讀得到原因；原生 disabled 兩者都做不到。
       提示掛在外層：它會改寫觸發元素的 aria 屬性，掛在按鈕上會蓋掉展開狀態 -->
  <el-tooltip
    :visible="hinting && reason !== ''"
    :content="reason"
    placement="bottom"
    popper-class="file-tool-tip"
  >
    <span
      class="file-tool-wrap"
      @mouseenter="hovered = true"
      @mouseleave="hovered = false"
      @focusin="focused = true"
      @focusout="focused = false"
    >
      <el-button
        ref="button"
        size="small"
        class="file-tool"
        :class="{ 'is-off': reason, 'is-open': expanded }"
        :title="reason ? null : tip"
        :aria-label="ariaLabel"
        :aria-disabled="reason ? 'true' : null"
        :aria-expanded="expanded === null ? null : expanded"
        v-bind="$attrs"
        @click="press"
      >
        {{ label }}<span
          v-if="count !== null"
          class="file-tool-count"
        >{{ count || '' }}</span>
      </el-button>
    </span>
  </el-tooltip>
</template>

<script setup>
// 圖形連線工具列的剪貼簿與檔案按鈕：停用時說明原因，可附還沒結束的件數
import { computed, ref } from 'vue'

defineOptions({ inheritAttrs: false })

const props = defineProps({
  label: { type: String, required: true },
  tip: { type: String, default: '' },
  // 停用原因；空字串代表可以按
  reason: { type: String, default: '' },
  count: { type: Number, default: null },
  expanded: { type: Boolean, default: null },
})
const emit = defineEmits(['press'])

const button = ref(null)
const hovered = ref(false)
const focused = ref(false)
const hinting = computed(() => hovered.value || focused.value)
const ariaLabel = computed(() => [props.label, props.count || '', props.reason].filter(Boolean).join(' '))

function press() {
  if (!props.reason) emit('press')
}

defineExpose({ focus: () => button.value?.$el?.focus() })
</script>

<style scoped>
.file-tool-wrap { display: inline-flex; }
.file-tool.is-off,
.file-tool.is-off:hover,
.file-tool.is-off:focus {
  border-color: var(--ot-border-subtle);
  background: var(--ot-bg-surface);
  color: var(--ot-text-disabled);
  cursor: not-allowed;
}
.file-tool.is-open { border-color: var(--ot-primary); color: var(--ot-primary); }

/* 沒有數字時也留寬度：開始或結束下載時工具列不會換行 */
.file-tool-count {
  display: inline-block;
  min-width: 16px;
  margin-left: 5px;
  color: var(--ot-primary);
  text-align: right;
}
</style>

<style>
.file-tool-tip { max-width: 320px; line-height: 1.6; }
</style>
