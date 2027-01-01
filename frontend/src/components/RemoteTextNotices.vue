<template>
  <!-- 遠端有新文字但沒有放進本機時的說明卡，蓋在畫面上緣，不改變遠端解析度。
       data-local-keys 加在每張卡片，不加在外層：最後一張關閉後，按鍵要能回到遠端 -->
  <div
    v-if="remoteTextNotices.length"
    ref="root"
    class="remote-text-notices"
  >
    <div
      v-for="notice in remoteTextNotices"
      :key="notice.id"
      class="remote-text-notice"
      role="status"
      data-local-keys
      data-clipboard-neutral
      data-test="remote-text-notice"
    >
      <Info
        class="remote-text-icon"
        :size="16"
        aria-hidden="true"
      />
      <!-- 換掉整個節點：新內容的文字與上一則相同，讀屏仍會收到變更 -->
      <span
        :key="notice.revision"
        class="remote-text-body"
      >{{ $t('guacClient.remoteTextKept', { name: notice.name }) }}</span>
      <button
        type="button"
        class="remote-text-close"
        :aria-label="$t('guacClient.policyNoticeDismiss')"
        @keydown.enter="ignoreRepeat"
        @click="dismissRemoteText(notice.id)"
      >
        <X
          :size="14"
          aria-hidden="true"
        />
      </button>
    </div>
  </div>
</template>

<script setup>
import { nextTick, ref, watch } from 'vue'
import { Info, X } from 'lucide-vue-next'
import { dismissRemoteText, remoteTextNotices } from '@/composables/sharedClipboard'

// emptied：有焦點的最後一張消失了，由外層把焦點移回遠端畫面或終端機
const emit = defineEmits(['emptied'])
const root = ref(null)

// 按住 Enter 不放時，焦點已經移到下一張，不可以接著把它關掉
function ignoreRepeat(event) {
  if (event.repeat) event.preventDefault()
}

// 有焦點的卡片消失時才移動焦點。這裡在畫面更新之前執行，還看得到焦點在哪一張
watch(remoteTextNotices, async (next, previous) => {
  const index = [...(root.value?.children ?? [])].findIndex((card) => card.contains(document.activeElement))
  if (index < 0 || next.some((notice) => notice.id === previous[index]?.id)) return
  await nextTick()
  const buttons = root.value?.querySelectorAll('.remote-text-close') ?? []
  if (buttons.length) buttons[Math.min(index, buttons.length - 1)].focus()
  else emit('emptied')
})
</script>

<style scoped>
.remote-text-notices {
  position: absolute;
  top: 12px;
  left: 50%;
  z-index: 7;
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: max-content;
  max-width: min(620px, calc(100% - 24px));
  transform: translateX(-50%);
}

.remote-text-notice {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  padding: 9px 12px 9px 14px;
  border: 1px solid var(--ot-primary);
  border-radius: 8px;
  background: var(--ot-bg-elevated);
  box-shadow: 0 6px 18px rgba(0, 0, 0, 0.45);
  color: var(--ot-text-primary);
  font-size: 13px;
  line-height: 1.6;
}

.remote-text-icon { flex-shrink: 0; margin-top: 3px; color: var(--ot-primary); }
.remote-text-body { min-width: 0; overflow-wrap: anywhere; }

.remote-text-close {
  display: inline-flex;
  flex-shrink: 0;
  margin: -1px -5px 0 0;
  padding: 4px;
  border: 0;
  border-radius: 4px;
  background: transparent;
  color: var(--ot-text-secondary);
  cursor: pointer;
}
.remote-text-close:hover { color: var(--ot-text-primary); }
.remote-text-close:focus-visible { outline: 2px solid var(--ot-primary); outline-offset: 1px; }
</style>
