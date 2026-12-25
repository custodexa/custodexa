import { afterEach, describe, expect, it } from 'vitest'
import { enableAutoUnmount, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import PolicyKeyRow from '../PolicyKeyRow.vue'

// 來源位址清單在輸入框下方逐項檢查；其他文字型設定不出現。
enableAutoUnmount(afterEach)

const SOURCE = { key: 'executor_source_addresses', type: 'text', label: '堡壘機來源位址', max_length: 4096 }
const OTHER = { key: 'login_banner_title', type: 'text', label: '登入告示標題', max_length: 120 }
const mountRow = (policy, value) => mount(PolicyKeyRow, { global: { plugins: [ElementPlus] }, props: { policy, value } })

describe('來源位址清單的檢查', () => {
  it('合法與不合法分開標，不合法的寫出原因並說存檔會被拒', () => {
    const w = mountRow(SOURCE, '10.20.0.5, 10.20.0.300')
    const items = w.findAll('[data-test="source-preview-item"]')
    expect(items).toHaveLength(2)
    expect(items[0].attributes('data-problem')).toBeUndefined()
    expect(items[1].attributes('data-problem')).toBeTruthy()
    expect(w.get('[data-test="source-preview-problem"]').text()).toContain('10.20.0.300')
    expect(w.find('[data-test="source-preview-rejected"]').exists()).toBe(true)
    expect(w.find('[data-test="group-preview"]').exists()).toBe(false)
  })

  it('其他設定不出現', () => {
    expect(mountRow(OTHER, '10.20.0.5').find('[data-test="source-preview"]').exists()).toBe(false)
  })
})
