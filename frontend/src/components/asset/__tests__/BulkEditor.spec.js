import { afterEach, expect, it, vi } from 'vitest'
import { enableAutoUnmount, mount } from '@vue/test-utils'
import { defineComponent, h, nextTick, ref } from 'vue'
import ElementPlus from 'element-plus'
import { useBulkEditor } from '../bulk/useBulkEditor'

enableAutoUnmount(afterEach)
afterEach(() => vi.unstubAllGlobals())

it('批次表格在捲入前保留每個欄位，鍵盤與捲動都能啟用完整編輯器', async () => {
  let notify
  const unobserve = vi.fn()
  vi.stubGlobal('IntersectionObserver', class {
    constructor(fn) { notify = fn }
    observe() {}
    unobserve = unobserve
    disconnect() {}
  })
  const name = ref('web')
  const table = defineComponent({
    setup() {
      const Editor = useBulkEditor(() => true)
      return () => h('div', [
        h('div', h(Editor, {
          type: 'el-input', modelValue: name.value,
          'onUpdate:modelValue': value => { name.value = value },
        })),
        h('div', h(Editor, { type: 'el-select', 'model-value': 'ssh' })),
        h('div', h(Editor, { type: 'el-select', disabled: true })),
        h('div', h(Editor, { type: 'el-input', 'model-value': '22' })),
        h('div', h(Editor, { type: 'el-autocomplete', modelValue: 'db' })),
      ])
    },
  })
  const w = mount(table, { attachTo: document.body, global: { plugins: [ElementPlus] } })
  const [first, second, third, port, tags] = w.findAll('input')
  expect(first.element.value).toBe('web')
  expect(second.attributes('role')).toBe('combobox')
  expect.soft(second.element.parentElement.textContent).toBe('ssh')
  expect.soft(port.element.value).toBe('22')
  expect.soft(tags.attributes('role')).toBe('textbox')
  expect.soft(tags.element.parentElement.getAttribute('role')).toBe('combobox')
  expect(third.element.disabled).toBe(true)
  first.element.focus()
  await nextTick()
  await nextTick()
  const field = w.get('.el-input input')
  expect(document.activeElement).toBe(field.element)
  await field.setValue('ops')
  expect(name.value).toBe('ops')
  notify([{ target: second.element, isIntersecting: true }])
  await nextTick()
  expect(w.findAll('.el-select')).toHaveLength(1)
  expect(unobserve).toHaveBeenCalledTimes(2)
})
