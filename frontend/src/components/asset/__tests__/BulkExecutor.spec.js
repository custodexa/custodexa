import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus, { ElMessage, ElMessageBox } from 'element-plus'
import { computed, nextTick } from 'vue'
import BulkExecutorSummary from '../bulk/BulkExecutorSummary.vue'
import BulkExecutorDone from '../bulk/BulkExecutorDone.vue'
import AssetBulkDialog from '../bulk/AssetBulkDialog.vue'
import { importAssets, previewAssetImport } from '@/api/assets'
import { listCredentials } from '@/api/credentials'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import {
  applyProtocolChange,
  duplicateRow,
  isBlankRow,
  rowFromReport,
  rowToPayload,
  templateCsv,
} from '@/utils/assetBulk'
import { bulkFieldLabel, bulkProblemText } from '@/composables/useBulkErrorReport'
import { resolveApiError } from '@/api/error'

vi.mock('@/api/credentials', () => ({ listCredentials: vi.fn() }))
vi.mock('@/api/assets', () => ({ importAssets: vi.fn(), previewAssetImport: vi.fn() }))
enableAutoUnmount(afterEach)
vi.setConfig({ testTimeout: 20000 })
const field = 'executor_credential_id'
const perms = ['asset:executor-manage', 'credential:bind']
const long = 'Operations'.repeat(10)
const choices = [null, 'password', 'missing_public_key', 'invalid_account_name'].map((reason, i) => ({
  id: 41 + i,
  name: i ? 'Ops' + i : long,
  username: 'svc' + i,
  binding_count: i ? 0 : 2,
  purpose: i ? undefined : 'executor',
  scope: 'shared',
  deployable: !reason,
  deploy_block_reason: reason,
  secret_type: i === 1 ? 'password' : 'ssh_key',
}))
const executor = (id) => (id ? { ...choices[id - 41], credential_id: id } : null)
const report = (rows) => ({
  ok: true,
  rows: rows.map((values, index) => ({ index, values, resolved: { executor: executor(values[field]) }, errors: [] })),
  executor_totals: Object.fromEntries(rows.filter((r) => r[field]).map((r) => [r[field], 5])),
})
const by = (name) => document.querySelector('[data-test="' + name + '"]')
const all = (name) => [...document.querySelectorAll('[data-test="' + name + '"]')]
class ObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
  takeRecords() {
    return []
  }
}
vi.stubGlobal('MutationObserver', ObserverStub)
vi.stubGlobal('ResizeObserver', ObserverStub)
const tableStub = {
  name: 'ElTable',
  props: ['data'],
  provide() {
    return { stubRows: computed(() => this.data || []) }
  },
  template: '<div class="table-stub"><slot /></div>',
}
const columnStub = {
  name: 'ElTableColumn',
  props: ['label', 'prop'],
  inject: { stubRows: { default: null } },
  computed: {
    rows() {
      const r = this.stubRows
      return Array.isArray(r) ? r : r?.value || []
    },
  },
  template:
    '<div class="col-stub"><div v-for="(row, i) in rows" :key="i"><slot :row="row" :column="{}" :$index="i" /></div></div>',
}
async function open(...ids) {
  const w = mount(AssetBulkDialog, {
    attachTo: document.body,
    props: { modelValue: true },
    global: {
      plugins: [ElementPlus],
      stubs: {
        ElTable: tableStub,
        ElTableColumn: columnStub,
        ElTreeSelect: true,
        ElSelect: { template: '<div><slot /></div>' },
        ElOption: { props: ['label', 'value'], template: '<span>{{ label }}</span>' },
        BulkFieldHelp: true,
        HostBatchWizard: {
          name: 'HostBatchWizard',
          props: ['modelValue', 'selectedIds', 'importContext'],
          template: '<div />',
        },
      },
    },
  })
  await flushPromises()
  w.vm.reset()
  w.vm.rows = ids.map((id, i) =>
    rowFromReport({
      values: { name: 'app' + i, protocol: id === -1 ? 'rdp' : 'ssh', host: 'host' + i, [field]: id > 0 ? id : null },
    })
  )
  await flushPromises()
  return w
}
beforeEach(() => {
  setCapabilitiesForTests(perms)
  listCredentials.mockResolvedValue({
    data: [
      ...choices,
      { ...choices[0], id: 90, purpose: 'login' },
      { ...choices[0], id: 91, actions: { bind: { allowed: false } } },
    ],
  })
  previewAssetImport.mockImplementation(async ({ rows }) => report(rows))
  importAssets.mockImplementation(async ({ rows }) => ({
    created: rows.length,
    asset_ids: rows.map((_, i) => 101 + i),
    executors: rows.map((r) => executor(r[field])),
  }))
  vi.spyOn(ElMessageBox, 'confirm').mockResolvedValue('confirm')
})
afterEach(() => {
  resetCapabilities()
  vi.restoreAllMocks()
  vi.clearAllMocks()
})
it('CSV 第十四欄保留錯字，複製、改協定和留空', () => {
  expect(templateCsv()).toMatch(/db_tls_mode,executor_credential_id\r\n$/)
  const r = rowFromReport({ values: { protocol: 'ssh', [field]: 41 } })
  expect(isBlankRow(r)).toBe(false)
  expect(rowToPayload(duplicateRow(r)).row[field]).toBe(41)
  expect(applyProtocolChange(r, 'rdp')).toContain(field)
  expect(rowToPayload(r).row).not.toHaveProperty(field)
  const bad = rowFromReport({ values: { protocol: 'ssh' }, raw: { [field]: 'bad' } })
  expect(rowToPayload(bad).localErrors[0].field).toBe(field)
})
it('欄位專屬錯誤與登入憑證通用錯誤分開', () => {
  expect(bulkFieldLabel(field)).toBe('堡壘機專用帳號')
  expect(bulkProblemText({ field, code: 'CONFLICT_ACCOUNT_USERNAME', params: { account: 'ops' } })).toContain(
    '這一列的登入憑證也是帳號 ops'
  )
  expect(bulkProblemText({ field, code: 'RULE_CREDENTIAL_PURPOSE_MISMATCH' })).toContain('人員連線')
  expect(bulkProblemText({ field, code: 'NOTFOUND_CREDENTIAL' })).toBe(
    bulkProblemText({ field: 'credential_id', code: 'NOTFOUND_CREDENTIAL' })
  )
})
it.each(perms)('缺 %s 停用挑選器', async (perm) => {
  setCapabilitiesForTests(perms.filter((p) => p !== perm))
  await open(null)
  expect(by('executor-picker').disabled).toBe(true)
})
it.each([field, undefined])('CSV 403 依 field=%s 決定是否指出專用帳號', async (f) => {
  const w = await open(null)
  w.vm.mode = 'csv'
  const data = { code: 'AUTH_PERMISSION_DENIED', field: f }
  previewAssetImport.mockRejectedValueOnce({ response: { status: 403, data } })
  await w.vm.onFile({ name: 'test.csv' })
  await nextTick()
  expect(w.text()).toContain(f ? '這份檔案的「executor_credential_id」' : resolveApiError(data, 403))
})
it('鍵盤開啟、列出四種且不列登入或拒絕掛載的憑證，長名稱聚焦與焦點返回', async () => {
  await open(null)
  const b = by('executor-picker')
  b.focus()
  b.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }))
  await flushPromises()
  const opts = all('executor-option')
  expect(opts).toHaveLength(5)
  expect(opts[1].textContent).toContain(long)
  expect(opts[1].textContent).toContain('目前用在 2 台')
  for (const [i, s] of ['密碼', '沒有保存公鑰', '帳號名稱不符合'].entries())
    expect(opts[i + 2].textContent).toContain(s)
  opts[1].click()
  await flushPromises()
  expect(document.activeElement).toBe(b)
  expect(b.textContent).toContain('#41 ' + long + ' · svc0')
})
it('錯誤清單跳到第二列的專用帳號欄', async () => {
  const w = await open(41, 42)
  const p = report(w.vm.rows)
  p.rows[1].errors = [{ field, code: 'NOTFOUND_CREDENTIAL' }]
  previewAssetImport.mockResolvedValueOnce(p)
  await w.vm.runCheck()
  await flushPromises()
  by('bulk-error-jump').click()
  await flushPromises()
  expect(document.activeElement === all('executor-picker')[0]).toBe(true)
  expect(document.activeElement.closest('[data-cell]').dataset.cell).toBe(w.vm.rows[1].key + '-' + field)
})
it('改選使確認失效，取消再開也必須重新勾選', async () => {
  const w = await open(41)
  await w.vm.runCheck()
  await w.vm.runImport()
  await flushPromises()
  expect(importAssets).not.toHaveBeenCalled()
  by('executor-ack').click()
  await nextTick()
  expect(by('executor-submit').disabled).toBe(false)
  by('executor-cancel').click()
  await flushPromises()
  w.vm.rows[0][field] = 42
  await nextTick()
  expect(by('bulk-import')).toBeNull()
  await w.vm.runCheck()
  await w.vm.runImport()
  await flushPromises()
  expect(by('executor-ack').querySelector('input').checked).toBe(false)
  expect(by('executor-submit').disabled).toBe(true)
  expect(document.body.textContent).toContain('任一台外洩')
})
it('409 台數改變後顯示新舊值並清空勾選', async () => {
  const w = await open(41)
  await w.vm.runCheck()
  await w.vm.runImport()
  await flushPromises()
  importAssets.mockRejectedValueOnce({
    response: { status: 409, data: { code: 'CONFLICT_ASSET_IMPORT_STATE_CHANGED', executor_totals: { 41: 6 } } },
  })
  by('executor-ack').click()
  await nextTick()
  by('executor-submit').click()
  await flushPromises()
  expect(document.querySelector('.risk .changed[role=alert]')).toBeTruthy()
  expect(document.body.textContent).toContain('剛才確認的是 5 台，目前預計共 6 台')
  expect(by('executor-ack').querySelector('input').checked).toBe(false)
})
it('逐筆確認、混合分組及勾選，送出工作後標記並選取剩餘資產', async () => {
  const w = await open(41, 41, 42, null, -1)
  await w.vm.runCheck()
  await w.vm.runImport()
  await flushPromises()
  expect(all('executor-ack')).toHaveLength(2)
  by('executor-ack').click()
  await nextTick()
  expect(by('executor-submit').disabled).toBe(true)
  all('executor-ack')[1].click()
  await nextTick()
  by('executor-submit').click()
  await flushPromises()
  expect(importAssets.mock.calls[0][0].confirmed_executor_totals).toEqual({ 41: 5, 42: 5 })
  expect(all('executor-redeploy')).toHaveLength(1)
  expect(all('executor-verify')).toHaveLength(2)
  expect(all('executor-provision')).toHaveLength(1)
  expect(all('executor-asset')).toHaveLength(4)
  by('executor-asset').click()
  await nextTick()
  by('executor-redeploy').click()
  await nextTick()
  const wizard = w.getComponent({ name: 'HostBatchWizard' })
  expect(wizard.props('selectedIds')).toEqual([102])
  expect(wizard.props('importContext').action).toBe('redeploy')
  wizard.vm.$emit('submitted', { id: 1301 })
  await nextTick()
  expect(w.text()).toContain('#1301')
  expect(w.get('.submitted').text()).toContain('#1301')
  expect(all('executor-asset').map((b) => b.querySelector('input').checked)).toEqual([true, false, true, true])
})
it('留空沿用舊確認與完成畫面、兩次請求沒有新增鍵', async () => {
  const w = await open(null)
  await w.vm.runCheck()
  await w.vm.runImport()
  await flushPromises()
  for (const fn of [previewAssetImport, importAssets]) {
    const payload = fn.mock.calls[0][0]
    expect(payload.rows[0]).not.toHaveProperty(field)
    expect(payload).not.toHaveProperty('confirmed_executor_totals')
  }
  expect(by('executor-next')).toBeNull()
  expect(ElMessageBox.confirm).toHaveBeenCalledOnce()
})

it('CSV 帶入編號並保留檔案列號，送出前失去個別掛載權後不再顯示該憑證的名稱、台數或確認', async () => {
  const w = await open()
  const file = { name: 'test.csv' }
  const r = { line: 8, name: 'app', protocol: 'ssh', host: 'host', executor_credential_id: 41 }
  previewAssetImport.mockResolvedValueOnce({ ...report([r]), rows: [{ ...report([r]).rows[0], line: 8 }] })
  await w.vm.onFile(file)
  await w.vm.runCheck()
  expect(previewAssetImport.mock.calls[1][0]).toMatchObject({ source: 'csv', rows: [r] })
  await w.vm.runImport()
  await flushPromises()
  importAssets.mockRejectedValueOnce({
    response: {
      status: 409,
      data: {
        code: 'CONFLICT_ASSET_IMPORT_STATE_CHANGED',
        rows: [{ index: 0, values: r, resolved: {}, errors: [{ field, code: 'NOTFOUND_CREDENTIAL' }] }],
      },
    },
  })
  by('executor-ack').click()
  await nextTick()
  by('executor-submit').click()
  await flushPromises()
  expect(by('executor-summary')).toBeNull()
  expect(by('executor-ack')).toBeNull()
  expect(by('executor-picker').textContent).not.toContain(long)
  expect(w.vm.check.preview.executor_totals).toBeUndefined()
})

it('完成畫面在 500 台時整組預選，展開後可取消全選，撤權後只顯示說明', async () => {
  const results = Array.from({ length: 500 }, (_, i) => ({
    id: 1000 + i,
    name: 'app-' + i,
    host: 'host-' + i,
    protocol: i >= 470 ? 'rdp' : 'ssh',
    executor: executor(i < 300 ? 41 : i < 420 ? 42 : null),
  }))
  const w = mount(BulkExecutorDone, {
    attachTo: document.body,
    props: { results },
    global: { plugins: [ElementPlus], stubs: { HostBatchWizard: true } },
  })
  expect(w.text()).toContain('已勾選 300 台（這一組全部）')
  expect(w.text()).toContain('已勾選 120 台（這一組全部）')
  expect(w.text()).toContain('已勾選 50 台（這一組全部）')
  expect(w.text()).toContain('另有 30 台協定不是 ssh')
  expect(all('executor-asset')).toHaveLength(0)
  await w.get('button[aria-expanded]').trigger('click')
  expect(all('executor-asset')).toHaveLength(300)
  await w.get('th input').setValue(false)
  expect(by('executor-redeploy').disabled).toBe(true)
  expect(by('executor-verify').disabled).toBe(true)
  setCapabilitiesForTests(['credential:bind'])
  await nextTick()
  expect(w.text()).toContain('請有這個權限的管理員')
  expect(w.find('button').exists()).toBe(false)
})
it('三種只能掛載的原因都有對應準備方式且沒有重新部署按鈕', () => {
  const results = [42, 43, 44].map((id) => ({ id, name: 'app', host: 'host', protocol: 'ssh', executor: executor(id) }))
  const w = mount(BulkExecutorDone, {
    attachTo: document.body,
    props: { results },
    global: { plugins: [ElementPlus], stubs: { HostBatchWizard: true } },
  })
  expect(all('executor-verify')).toHaveLength(3)
  expect(all('executor-redeploy')).toHaveLength(0)
  for (const text of ['這組密碼', '與這把私鑰對應的公鑰', '帳號名稱不符合']) expect(w.text()).toContain(text)
})

const denied = (f) => ({ response: { status: 403, data: { code: 'AUTH_PERMISSION_DENIED', field: f } } })
async function confirmDialog(w) {
  await w.vm.runCheck()
  await w.vm.runImport()
  await flushPromises()
  for (const ack of all('executor-ack')) ack.click()
  await nextTick()
}

it('空值、42、rdp、41 逐列對齊，送出相符的主機', async () => {
  const w = await open(null, 42, -1, 41)
  await confirmDialog(w)
  by('executor-submit').click()
  await flushPromises()
  expect(w.getComponent(BulkExecutorDone).props('results').map(a => [a.id, a.executor?.credential_id ?? null]))
    .toEqual([[101, null], [102, 42], [103, null], [104, 41]])
  by('executor-redeploy').click()
  await nextTick()
  expect(w.getComponent({ name: 'HostBatchWizard' }).props('selectedIds')).toEqual([104])
})

it('確認中 403 清掉預檢、名稱與舊選項，重新載入兩欄', async () => {
  const w = await open(41)
  w.vm.rows[0].executor_ref = choices[0]
  await confirmDialog(w)
  expect(by('executor-picker').textContent).toContain(long)
  listCredentials.mockResolvedValueOnce({ data: [choices[1], { id: 99, name: 'Login', scope: 'shared', purpose: 'login' }] })
  importAssets.mockRejectedValueOnce(denied(field))
  by('executor-submit').click()
  await flushPromises()
  expect(w.vm.check).toBeNull()
  expect(w.vm.rows[0].executor_ref).toBeNull()
  expect(by('executor-picker').textContent).not.toContain(long)
  expect(by('bulk-credential').textContent).toContain('#99 Login')
  expect(by('bulk-credential').textContent).not.toContain(long)
  by('executor-picker').click()
  await flushPromises()
  expect(all('executor-option').map(e => e.textContent).join('')).toContain('Ops1')
  expect(all('executor-option').map(e => e.textContent).join('')).not.toContain(long)
})

it('總台數小於本批台數即使勾選仍不能送出', async () => {
  const w = await open(41, 41)
  previewAssetImport.mockResolvedValueOnce({ ...report(w.vm.rows), executor_totals: { 41: 1 } })
  await confirmDialog(w)
  expect(by('executor-submit').disabled).toBe(true)
  by('executor-submit').click()
  expect(importAssets).not.toHaveBeenCalled()
})

it('載入失敗可重試，等候與失敗都不顯示真的空清單', async () => {
  listCredentials.mockRejectedValue(new Error('load failed'))
  await open(null)
  by('executor-picker').click()
  await flushPromises()
  expect(document.body.textContent).toContain('沒有載到共用憑證清單，請重試。')
  expect(document.body.textContent).not.toContain('憑證庫裡還沒有')
  let finish
  listCredentials.mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
  by('executor-retry').click()
  await nextTick()
  expect(document.body.textContent).toContain('載入中')
  expect(document.body.textContent).not.toContain('憑證庫裡還沒有')
  finish({ data: [] })
  await flushPromises()
  expect(document.body.textContent).toContain('憑證庫裡還沒有')
})

it('線上填寫的 403 分辨欄位，撤權後可清除但不能再選', async () => {
  const w = await open(41)
  const message = vi.spyOn(ElMessage, 'error').mockImplementation(() => {})
  previewAssetImport.mockRejectedValueOnce(denied(field))
  await w.vm.runCheck()
  expect(message).toHaveBeenLastCalledWith(expect.stringContaining('需要你對該列節點有專用帳號的管理權限'))
  previewAssetImport.mockRejectedValueOnce(denied())
  await w.vm.runCheck()
  expect(message).toHaveBeenLastCalledWith(resolveApiError(denied().response.data, 403))
  by('executor-picker').click()
  await nextTick()
  setCapabilitiesForTests(['credential:bind'])
  await nextTick()
  expect(by('executor-option')).toBeNull()
  by('executor-clear').click()
  await nextTick()
  expect(w.vm.rows[0][field]).toBeNull()
  expect(by('executor-picker').disabled).toBe(true)
  expect(by('executor-clear')).toBeNull()
})

it('確認、全選與逐台使用產品核取方塊，兩類標籤分色，摘要台數帶單位', async () => {
  const w = await open(41, 42)
  await confirmDialog(w)
  expect(by('executor-ack').classList.contains('el-checkbox')).toBe(true)
  expect(by('executor-summary').querySelector('td.quantity').textContent).toBe('1 台')
  by('executor-submit').click()
  await flushPromises()
  expect(by('executor-asset').classList.contains('el-checkbox')).toBe(true)
  expect(w.findAll('th .el-checkbox')).toHaveLength(2)
  expect(w.findAll('.badge').map(b => b.classes().includes('deploy'))).toEqual([true, false])
})

it('摘要與完成分組納入所有非 ssh，不適用和各組合計等於建立台數', () => {
  const rows = ['ssh', 'ssh', 'rdp', 'vnc', 'mysql', 'k8s'].map((protocol, i) => ({
    id: 101 + i, name: 'app' + i, host: 'host' + i, protocol, [field]: i === 0 ? 41 : null,
  }))
  const global = { plugins: [ElementPlus], stubs: { HostBatchWizard: true } }
  const summary = mount(BulkExecutorSummary, {
    global, props: { preview: report(rows), summary: { total: rows.length }, before: {} },
  })
  expect(summary.text()).toContain('其中 4 台協定不是 ssh')
  const done = mount(BulkExecutorDone, {
    global, props: { results: rows.map(row => ({ ...row, executor: executor(row[field]) })) },
  })
  expect(done.text()).toContain('另有 4 台協定不是 ssh')
  expect(done.findAll('[data-test=executor-asset]').length + 4).toBe(rows.length)
})

it('匯入 重試移除時保留選項焦點，清單回來可用方向鍵', async () => {
  listCredentials.mockRejectedValue(new Error('failed'))
  await open(null)
  by('executor-picker').click()
  await flushPromises()
  let finish
  listCredentials.mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
  by('executor-retry').focus()
  by('executor-retry').click()
  await nextTick()
  expect(document.activeElement).toBe(by('executor-option'))
  finish({ data: choices })
  await flushPromises()
  document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }))
  expect(document.activeElement.textContent).toContain(choices[0].name)
})

it('匯入 撤權後動作是清除', async () => {
  await open(41)
  setCapabilitiesForTests(['credential:bind'])
  await nextTick()
  expect(by('executor-clear').textContent.trim()).toBe('清除')
})

it('舊請求晚到的失敗不蓋掉新清單', async () => {
  const w = await open(null)
  let fail
  listCredentials.mockImplementationOnce(() => new Promise((_, reject) => { fail = reject }))
  w.vm.reloadSSH()
  w.vm.reloadSSH()
  await flushPromises()
  fail(new Error('stale'))
  await flushPromises()
  expect(w.vm.sshLoadFailed).toBe(false)
  expect(w.vm.credentials.ssh[0].id).toBe(choices[0].id)
})
