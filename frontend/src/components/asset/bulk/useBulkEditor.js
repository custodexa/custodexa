import { defineComponent, h, nextTick, onBeforeUnmount, onMounted, ref, resolveComponent } from 'vue'

// 欄位保留在表格內，畫面外用原生輸入框保留值、角色與 Tab 次序。
// 每張表共用一個觀察器。第一次捲入或聚焦時才建立完整的編輯器，
// 之後保留元件，避免捲動時關閉選單、打斷輸入法或丟失焦點。
export function useBulkEditor(defer) {
  const pending = new WeakMap()
  let observer
  onBeforeUnmount(() => observer?.disconnect())

  return defineComponent({
    name: 'BulkEditor',
    inheritAttrs: false,
    props: { type: { type: String, required: true }, display: { type: String, default: undefined } },
    setup(props, { attrs, slots }) {
      const editor = resolveComponent(props.type)
      const control = () => h(editor, attrs, slots)
      if (!defer() || typeof IntersectionObserver === 'undefined') return control

      const ready = ref(false)
      const input = ref(null)
      function activate() {
        observer.unobserve(input.value)
        pending.delete(input.value)
        ready.value = true
      }
      onMounted(() => {
        observer ??= new IntersectionObserver(entries => {
          for (const e of entries) {
            if (e.isIntersecting) pending.get(e.target)?.()
          }
        })
        pending.set(input.value, activate)
        observer.observe(input.value)
      })
      onBeforeUnmount(() => {
        if (input.value) {
          observer.unobserve(input.value)
          pending.delete(input.value)
        }
      })

      // Tab 或錯誤清單跳轉可能比捲動通知早到。把焦點交給同一格的新控制項。
      async function focus(event) {
        const cell = event.target.closest('[data-cell]') || event.target.parentElement
        activate()
        await nextTick()
        cell.querySelector('input')?.focus({ preventScroll: true })
      }
      return () => {
        if (ready.value) return control()
        const value = attrs.modelValue ?? attrs['model-value']
        const common = { ref: input, disabled: attrs.disabled, onFocus: focus }
        if (props.type === 'el-input') {
          return h('input', { ...common, class: 'editor-preview', value, placeholder: attrs.placeholder, inputmode: attrs.inputmode })
        }
        const combo = { role: 'combobox', 'aria-expanded': 'false' }
        if (props.type === 'el-autocomplete') {
          return h('span', combo, h('input', { ...common, class: 'editor-preview', role: 'textbox', value }))
        }
        // 與選擇器相同，所選項目的文字與負責接收焦點的輸入框分開。
        return h('span', { class: 'editor-preview select-preview', title: attrs.title }, [
          h('input', { ...common, ...combo }),
          props.display ?? value,
        ])
      }
    },
  })
}
