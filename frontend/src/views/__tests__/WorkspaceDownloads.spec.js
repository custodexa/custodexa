// 圖形連線還有下載時，關閉分頁與重新連線要先問；主控台未收束的合在同一個對話框。
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises, enableAutoUnmount } from '@vue/test-utils'
import { isVNode } from 'vue'
import ElementPlus, { ElMessageBox } from 'element-plus'

enableAutoUnmount(afterEach)

const stub = vi.hoisted(() => (name, emits = [], props = []) => ({ default: { name, props, emits, template: '<div />' } }))
vi.mock('@/components/SshTerminal.vue', () => stub('SshTerminal'))
vi.mock('@/components/GuacamoleClient.vue', () => stub('GuacamoleClient', ['status-change', 'downloads-change'], ['assetId', 'protocol', 'assetName', 'accountId', 'active', 'sftpEnabled']))
vi.mock('@/components/DbConsole/DbConsole.vue', () => stub('DbConsole', ['unsettled-change'], ['assetId']))
vi.mock('@/components/FileManager.vue', () => stub('FileManager'))
vi.mock('@/components/SnippetDrawer.vue', () => stub('SnippetDrawer'))
vi.mock('@/components/SessionStatsPanel.vue', () => stub('SessionStatsPanel'))
vi.mock('@/components/ShareDialog.vue', () => stub('ShareDialog'))
vi.mock('@/components/TerminalWatermark.vue', () => stub('TerminalWatermark'))
vi.mock('@/components/K8sPodSelector.vue', () => stub('K8sPodSelector'))
vi.mock('@/components/AccountSelector.vue', () => stub('AccountSelector'))
vi.mock('vue-router', () => ({ useRoute: () => ({ query: {} }), useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }))
vi.mock('@/api/assets', () => ({ getAssetList: vi.fn().mockResolvedValue({ data: [], total: 0 }), getAsset: vi.fn() }))
vi.mock('@/api/assetAccounts', () => ({ listAssetAccounts: vi.fn().mockResolvedValue({ data: [], total: 0 }) }))

import Workspace from '../Workspace.vue'

const DOWNLOADS = (n) => `還有 ${n} 個檔案沒有下載完，斷線會停止下載。`
const UNSETTLED = (n) => `有 ${n} 個主控台分頁存在結果未知的語句或未提交的交易。關閉即結束連線；已送出的語句都已留下稽核紀錄。`

let wrapper
let confirm

// 對話框內文：一段是字串，兩段是節點
const paragraphs = () => {
  const message = confirm.mock.calls.at(-1)[0]
  if (!isVNode(message)) return [message]
  return message.children.map((p) => p.children)
}
const guac = (i) => wrapper.findAllComponents({ name: 'GuacamoleClient' })[i]
const keys = () => wrapper.vm.tabs.map((tab) => tab.name)

async function menu(tabName, command) {
  const i = keys().indexOf(tabName)
  await wrapper.findAll('.tab-label')[i].trigger('contextmenu')
  wrapper.findComponent({ name: 'WorkspaceTabMenu' }).vm.$emit('select', command)
  await flushPromises()
}

beforeEach(async () => {
  confirm = vi.spyOn(ElMessageBox, 'confirm').mockReset()
  wrapper = mount(Workspace, { global: { plugins: [ElementPlus] } })
  await flushPromises()
  for (const name of ['a', 'b', 'c']) await wrapper.vm.openTab({ id: name.charCodeAt(0), name, protocol: 'rdp' })
  await wrapper.vm.openTab({ id: 9, name: 'db', protocol: 'mysql' }, 'console')
  await flushPromises()
  guac(0).vm.$emit('downloads-change', 1)
  guac(2).vm.$emit('downloads-change', 2)
  await flushPromises()
})
afterEach(() => vi.restoreAllMocks())

describe('關閉分頁', () => {
  it.each([
    ['close', 'a', 1, ['b', 'c', 'db']],
    ['closeOthers', 'b', 3, ['b']],
    ['closeLeft', 'b', 1, ['b', 'c', 'db']],
    ['closeRight', 'b', 2, ['a', 'b']],
    ['closeAll', 'b', 3, []],
  ])('%s：數字是這次要關閉的合計，取消時全部維持原狀', async (command, on, count, left) => {
    confirm.mockRejectedValueOnce('cancel')
    await menu(on, command)
    expect(paragraphs()).toEqual([DOWNLOADS(count)])
    expect(confirm.mock.calls[0][1]).toBe('關閉分頁將結束連線')
    expect(confirm.mock.calls[0][2].confirmButtonText).toBe('關閉分頁')
    expect(keys()).toEqual(['a', 'b', 'c', 'db'])
    confirm.mockResolvedValueOnce('confirm')
    await menu(on, command)
    expect(keys()).toEqual(left)
  })

  it('沒有下載的分頁直接關閉', async () => {
    await menu('b', 'close')
    expect(confirm).not.toHaveBeenCalled()
    expect(keys()).toEqual(['a', 'c', 'db'])
  })

  it('下載都有結果之後不再詢問', async () => {
    guac(0).vm.$emit('downloads-change', 0)
    await flushPromises()
    await menu('a', 'close')
    expect(confirm).not.toHaveBeenCalled()
  })

  it('同時有主控台未收束時只有一個對話框，分兩段', async () => {
    wrapper.findComponent({ name: 'DbConsole' }).vm.$emit('unsettled-change', true)
    confirm.mockRejectedValue('cancel')
    await menu('b', 'closeAll')
    expect(confirm).toHaveBeenCalledTimes(1)
    expect(paragraphs()).toEqual([DOWNLOADS(3), UNSETTLED(1)])
    await menu('db', 'close')
    expect(paragraphs()).toEqual([UNSETTLED(1)])
  })
})

describe('重新連線', () => {
  it('還有下載時與按「斷線」問同一句，確認後才重新撥接', async () => {
    confirm.mockRejectedValueOnce('cancel')
    await menu('c', 'reconnect')
    expect([paragraphs()[0], confirm.mock.calls[0][1]]).toEqual([DOWNLOADS(2), '現在要斷線嗎？'])
    expect(confirm.mock.calls[0][2]).toMatchObject({ confirmButtonText: '斷線', cancelButtonText: '繼續使用' })
    expect(wrapper.vm.tabs[2].epoch || 0).toBe(0)
    confirm.mockResolvedValueOnce('confirm')
    await menu('c', 'reconnect')
    expect(wrapper.vm.tabs[2].epoch).toBe(1)
    expect(wrapper.vm.tabs[2].pendingDownloads).toBe(0)
  })
  it('沒有下載時直接重新撥接', async () => {
    await menu('b', 'reconnect')
    expect(confirm).not.toHaveBeenCalled()
    expect(wrapper.vm.tabs[1].epoch).toBe(1)
  })
})

it('只有目前顯示的分頁接收鍵盤；VNC 的檔案傳輸設定隨資產帶入', async () => {
  wrapper.vm.activeKey = wrapper.vm.tabs[1].key
  await flushPromises()
  expect([0, 1, 2].map((i) => guac(i).props('active'))).toEqual([false, true, false])
  await wrapper.vm.openTab({ id: 5, name: 'v', protocol: 'vnc', sftp_enabled: true })
  await flushPromises()
  expect(guac(3).props('sftpEnabled')).toBe(true)
  expect(guac(0).props('sftpEnabled')).toBe(false)
  await menu('v', 'duplicate')
  expect(guac(4).props('sftpEnabled')).toBe(true)
})
