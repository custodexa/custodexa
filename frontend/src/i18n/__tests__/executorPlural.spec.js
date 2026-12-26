import { describe, expect, it } from 'vitest'
import { createI18n } from 'vue-i18n'
import en from '../locales/en-US.json'
import ja from '../locales/ja-JP.json'
import { executorPlural } from './executorPlural'

const { t } = createI18n({ legacy: false, locale: 'en-US', messages: { 'en-US': en } }).global

describe('專用帳號英文單複數', () => {
  it.each(Object.entries(executorPlural))('%s 依 %s 分別顯示 1 與 2', (key, field) => {
    const message = key.split('.').reduce((node, part) => node[part], en)
    const forms = message.split(' | ')
    expect(forms).toHaveLength(2)
    for (const n of [1, 2]) {
      const params = Object.fromEntries([...message.matchAll(/\{(\w+)\}/g)].map(([, name]) => [name, 3 - n]))
      params[field] = n
      if (key === 'executorHost.wizard.submit') params.n = String(params.n)
      const result = t(key, params, n)
      expect(result).toBe(forms[n - 1].replace(/\{(\w+)\}/g, (_, name) => params[name]).trim())
      if (n === 1) expect(result).not.toMatch(/\b(?:1 (?:hosts|assets|entries|requests)|these 1|all 1)\b/i)
    }
  })
})

it.each(['assetExecutor', 'executorHost', 'hostInventory'])('%s 統一使用ログイン', (key) => {
  expect(JSON.stringify(ja[key])).not.toContain('サインイン')
})

it('預檢的全部篩選顯示單台數量，不寫 All 1', () => {
  expect(t('executorHost.wizard.filter.all', { n: 1 })).toBe('All (1)')
})
