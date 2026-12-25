import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { getAssetGroups } from '@/api/assets'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import CredentialOwnershipSelect from '../CredentialOwnershipSelect.vue'
import NewKeyOwnerField from '@/components/executor-host/NewKeyOwnerField.vue'

// 節點讀取失敗與「沒有可選的節點」是兩件事；讀不到時不能當成可以用全域。
vi.mock('@/api/assets', () => ({ getAssetGroups: vi.fn() }))
enableAutoUnmount(afterEach)

const NODES = [
  { id: 1, name: '台北機房', path: '台北機房', selectable: false },
  { id: 5, name: '核心資料庫', path: '台北機房 / 核心資料庫', selectable: true },
]
const scoped = { data: NODES, selectable_all: false }
const global = { plugins: [ElementPlus, i18n] }
const bind = (permission, binding_scope) => setCapabilitiesForTests([permission], { scope: [{ permission, binding_scope }] })
const lastState = (w) => w.emitted('state').at(-1)[0]
const mountSelect = async (props = {}) => {
  const w = mount(CredentialOwnershipSelect, {
    global, props: { modelValue: { kind: 'node', node_id: null }, purpose: 'credential_create', active: true, ...props },
  })
  await flushPromises()
  return w
}

beforeEach(() => {
  vi.mocked(getAssetGroups).mockReset().mockResolvedValue(scoped)
  vi.spyOn(console, 'error').mockImplementation(() => {})
})
afterEach(() => {
  vi.restoreAllMocks()
  resetCapabilities()
})

describe('歸屬選擇器', () => {
  it('讀取失敗：寫明失敗並可重新讀取，不說成沒有可選的節點，也不出現全域', async () => {
    vi.mocked(getAssetGroups).mockRejectedValueOnce(new Error('network'))
    const w = await mountSelect()
    expect(w.get('[data-test="ownership-load-failed"]').text()).toContain('載入節點失敗')
    expect(w.find('[data-test="ownership-none"]').exists()).toBe(false)
    expect(w.find('[data-test="ownership-kind"]').exists()).toBe(false)
    expect(lastState(w)).toMatchObject({ failed: true, none: false, ready: false, allowGlobal: false })

    await w.get('[data-test="ownership-reload"]').trigger('click')
    await flushPromises()
    expect(getAssetGroups).toHaveBeenCalledTimes(2)
    expect(w.find('[data-test="ownership-load-failed"]').exists()).toBe(false)
    expect(lastState(w)).toMatchObject({ failed: false, none: false, scoped: true })
  })

  it('讀取失敗、伺服器標明是全域：選全域照樣能送出，不顯示失敗；改選節點才要重新讀取', async () => {
    bind('credential:create', 'global')
    vi.mocked(getAssetGroups).mockRejectedValue(new Error('network'))
    const w = await mountSelect({ modelValue: { kind: 'global', node_id: null } })
    expect(w.find('[data-test="ownership-kind"]').exists()).toBe(true)
    expect(w.find('[data-test="ownership-load-failed"]').exists()).toBe(false)
    expect(lastState(w)).toMatchObject({ ready: true, allowGlobal: true, scoped: true })
    await w.setProps({ modelValue: { kind: 'node', node_id: null } })
    expect(w.find('[data-test="ownership-load-failed"]').exists()).toBe(true)
    expect(lastState(w).ready).toBe(false)
  })

  it('讀取失敗、只有別的權限是全域或這個權限是節點範圍：不當成全域', async () => {
    vi.mocked(getAssetGroups).mockRejectedValue(new Error('network'))
    for (const [permission, scope] of [['credential:update', 'global'], ['credential:create', 'nodes']]) {
      bind(permission, scope)
      const w = await mountSelect({ modelValue: { kind: 'global', node_id: null } })
      expect(lastState(w)).toMatchObject({ ready: false, allowGlobal: false })
      expect(w.find('[data-test="ownership-load-failed"]').exists()).toBe(true)
    }
  })

  it('讀取失敗時不改使用者停在的歸屬，也不能送出', async () => {
    vi.mocked(getAssetGroups).mockRejectedValue(new Error('network'))
    const w = await mountSelect({ modelValue: { kind: 'global', node_id: null } })
    expect(w.emitted('update:modelValue')).toBeUndefined()
    expect(lastState(w).ready).toBe(false)
  })

  it('讀到了但沒有可選的節點：說沒有，不說失敗', async () => {
    vi.mocked(getAssetGroups).mockResolvedValue({ data: [NODES[0]], selectable_all: false })
    const w = await mountSelect()
    expect(w.find('[data-test="ownership-none"]').exists()).toBe(true)
    expect(w.find('[data-test="ownership-load-failed"]').exists()).toBe(false)
    expect(lastState(w)).toMatchObject({ none: true, failed: false, ready: false })
  })

  it('選定節點後回報完整路徑；長路徑保留最後一段', async () => {
    const w = await mountSelect({ modelValue: { kind: 'node', node_id: 5 } })
    expect(lastState(w)).toMatchObject({ ready: true, nodePath: '台北機房 / 核心資料庫' })
    const picked = w.get('[data-test="ownership-node-picked"]')
    expect(picked.attributes('title')).toBe('台北機房 / 核心資料庫')
    expect(picked.get('.picked-last').text()).toBe('/ 核心資料庫')
  })

  it('只選節點的用法：能用全域的人也不出現全域選項，由狀態告訴呼叫端', async () => {
    vi.mocked(getAssetGroups).mockResolvedValue({ data: NODES.map((n) => ({ ...n, selectable: undefined })) })
    const w = await mountSelect({ nodeOnly: true })
    expect(w.find('[data-test="ownership-kind"]').exists()).toBe(false)
    expect(lastState(w).allowGlobal).toBe(true)
  })
})

describe('新共用金鑰的歸屬欄', () => {
  const mountOwner = async () => {
    const w = mount(NewKeyOwnerField, { global, attachTo: document.body })
    await flushPromises()
    return w
  }
  const last = (w) => w.emitted('change').at(-1)[0]

  it('能管理全域的人不出現這一欄，歸屬為全域', async () => {
    vi.mocked(getAssetGroups).mockResolvedValue({ data: NODES.map((n) => ({ ...n, selectable: undefined })) })
    const w = await mountOwner()
    expect(w.get('[data-test="new-key-owner"]').isVisible()).toBe(false)
    expect(last(w)).toEqual({ status: 'ready', owner: { kind: 'global' }, path: '' })
  })

  it('節點範圍的人要選；選之前不能送出，選了帶路徑', async () => {
    const w = await mountOwner()
    expect(w.get('[data-test="new-key-owner"]').isVisible()).toBe(true)
    expect(last(w)).toMatchObject({ status: 'unpicked', owner: null })
    w.getComponent(CredentialOwnershipSelect).vm.$emit('update:modelValue', { kind: 'node', node_id: 5 })
    await flushPromises()
    expect(last(w)).toEqual({ status: 'ready', owner: { kind: 'node', node_id: 5 }, path: '台北機房 / 核心資料庫' })
  })

  it('讀取失敗：回報失敗、歸屬不當成全域', async () => {
    vi.mocked(getAssetGroups).mockRejectedValue(new Error('network'))
    const w = await mountOwner()
    expect(w.get('[data-test="new-key-owner"]').isVisible()).toBe(true)
    expect(last(w)).toMatchObject({ status: 'failed', owner: null })
  })

  it('讀取失敗、伺服器標明是全域：歸屬照用全域，不出現這一欄', async () => {
    bind('credential:create', 'global')
    vi.mocked(getAssetGroups).mockRejectedValue(new Error('network'))
    const w = await mountOwner()
    expect(w.get('[data-test="new-key-owner"]').isVisible()).toBe(false)
    expect(last(w)).toEqual({ status: 'ready', owner: { kind: 'global' }, path: '' })
  })

  it('沒有可選的節點：回報 none', async () => {
    vi.mocked(getAssetGroups).mockResolvedValue({ data: [NODES[0]], selectable_all: false })
    expect(last(await mountOwner())).toMatchObject({ status: 'none', owner: null })
  })
})
