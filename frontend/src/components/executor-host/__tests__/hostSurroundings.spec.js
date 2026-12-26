// 資產區塊與列表四周的小元件：入口、部署狀態列、全選橫條、列尾選單、來源位址檢查、操作日誌文字。
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n from '@/i18n'
import { LOCALES, deferred, setLocale, stubObservers } from './fixture'
import { resetCapabilities, setCapabilitiesForTests } from '@/composables/useCapabilities'
import { getAssetExecutor, getExecutorLoginCheck } from '@/api/assetExecutor'
import { listAssetAccounts } from '@/api/assetAccounts'
import { precheckHostJob } from '@/api/executorHostJobs'
import { useRowHostMenu } from '@/composables/useRowHostMenu'
import { hostMenuItems } from '@/utils/executorHostMenu'
import { hostAuditFields, hostAuditSummary, isHostBackgroundRow } from '@/utils/executorHostAudit'
import HostDeploymentRow from '../HostDeploymentRow.vue'
import HostSingleEntry from '../HostSingleEntry.vue'
import SelectAllBar from '../SelectAllBar.vue'
import SourceAddressPreview from '../SourceAddressPreview.vue'

vi.mock('@/api/assetExecutor', () => ({ getAssetExecutor: vi.fn(), getExecutorLoginCheck: vi.fn() }))
vi.mock('@/api/assetAccounts', () => ({ listAssetAccounts: vi.fn() }))
vi.mock('@/api/executorHostJobs', () => ({ precheckHostJob: vi.fn() }))
enableAutoUnmount(afterEach)

const show = async (component, props) => {
  const w = mount(component, { props, global: { plugins: [ElementPlus, i18n] } })
  await flushPromises()
  return w
}
const at = (w, id) => w.find(`[data-test="${id}"]`)

beforeEach(() => {
  stubObservers()
  setLocale('zh-TW')
  setCapabilitiesForTests(['asset:executor-manage', 'credential:create', 'credential:bind'])
  vi.mocked(listAssetAccounts).mockReset().mockResolvedValue({ data: [{ id: 1, username: 'root', has_password: true }] })
  vi.mocked(getExecutorLoginCheck).mockReset().mockResolvedValue({ tested: false })
  vi.mocked(precheckHostJob).mockReset().mockResolvedValue({ data: { source_list_count: 3 } })
  vi.mocked(getAssetExecutor).mockReset()
})
afterEach(resetCapabilities)

describe('建立入口', () => {
  const disabled = (w) => at(w, 'host-entry-create').attributes('disabled') !== undefined
  const base = { assetId: 11, protocol: 'ssh' }

  it('可以建立時說明和「設定」的差別；不能時停用並寫原因', async () => {
    const ok = await show(HostSingleEntry, base)
    expect(disabled(ok)).toBe(false)
    expect(at(ok, 'host-entry-note').text()).toContain('平台不會連到主機')
    for (const [props, text] of [
      [{ protocol: 'rdp' }, '目前只支援以 SSH 管理的 Linux 主機'],
      [{ windowsFamily: true }, '目前只支援以 SSH 管理的 Linux 主機'],
      [{ job: { job_id: 1296, status: 'queued' } }, '正在排隊'],
    ]) {
      const w = await show(HostSingleEntry, { ...base, ...props })
      expect(disabled(w)).toBe(true)
      expect(at(w, 'host-entry-note').text()).toContain(text)
    }
    vi.mocked(listAssetAccounts).mockResolvedValue({ data: [{ id: 1, username: 'root' }] })
    expect(at(await show(HostSingleEntry, base), 'host-entry-note').text()).toContain('還沒有能用來登入的帳號')
    setCapabilitiesForTests(['asset:executor-manage'])
    expect(at(await show(HostSingleEntry, base), 'host-entry-note').text()).toContain('憑證權限')
  })

  it('帳號表讀不到：不說成沒有帳號', async () => {
    vi.mocked(listAssetAccounts).mockRejectedValue(new Error('x'))
    const w = await show(HostSingleEntry, base)
    expect(disabled(w)).toBe(false)
    expect(w.text()).not.toContain('還沒有能用來登入的帳號')
  })
})

describe('主機上的帳號', () => {
  const row = (deployment, over = {}) => show(HostDeploymentRow, {
    assetId: 11,
    executor: { configured: true, secret_type: 'ssh_key', has_public_key: true, deployment: { origin: 'created', source_state: '', source_count: 0, source_outdated: false, ...deployment }, ...over },
  })

  it('尚未就緒：只給移除，不顯示來源限定', async () => {
    const w = await row({ status: 'pending', source_state: 'restricted' })
    expect(at(w, 'deployment-state').text()).toBe('尚未就緒')
    expect(at(w, 'deployment-redeploy').exists()).toBe(false)
    expect(at(w, 'deployment-remove').exists()).toBe(true)
    expect(at(w, 'deployment-source').exists()).toBe(false)
  })

  it('來源限定三種說法；不確定時不寫項數，也不寫成不限定', async () => {
    expect(at(await row({ status: 'deployed', source_state: 'unrestricted' }), 'deployment-source').text()).toContain('不限定')
    const old = await row({ status: 'deployed', source_state: 'restricted', source_count: 2, source_outdated: true })
    expect(at(old, 'deployment-outdated').exists()).toBe(true)
    expect(old.text()).toContain('2 項')
    expect(old.text()).toContain('3 項')
    const unsure = at(await row({ status: 'deployed', source_state: 'uncertain', source_count: 2 }), 'deployment-source').text()
    expect(unsure).toContain('不確定')
    expect(unsure).not.toMatch(/2 項|不限定/)
  })

  it('沒有部署紀錄：尚未測試、讀不到各有說法；密碼型與沒有公鑰寫原因、不給部署', async () => {
    const untested = await row({ status: 'none' })
    expect(at(untested, 'deployment-last-check').text()).toContain('還沒有測試過')
    expect(at(untested, 'deployment-remove').exists()).toBe(false)
    expect(at(untested, 'deployment-redeploy').text()).toBe('部署到主機')
    vi.mocked(getExecutorLoginCheck).mockRejectedValue(new Error('x'))
    expect(at(await row({ status: 'none' }), 'deployment-last-check').text()).toContain('讀不到最近一次的結果')
    const pw = await row({ status: 'none' }, { secret_type: 'password' })
    expect(at(pw, 'deployment-redeploy').exists()).toBe(false)
    expect(at(pw, 'deployment-none-note').text()).toContain('用的是密碼')
    expect(at(await row({ status: 'none' }, { has_public_key: false }), 'deployment-none-note').text()).toContain('沒有保存這把金鑰的公鑰')
  })
})

describe('選取目前篩選結果全部', () => {
  const bar = (props) => show(SelectAllBar, { status: 'idle', pageAll: true, pageCount: 100, total: 486, ...props })

  it('本頁全選後才出現；超過上限不給選；失敗說明仍只選本頁', async () => {
    expect(at(await bar({ pageAll: false }), 'select-all-bar').exists()).toBe(false)
    const w = await bar({})
    await at(w, 'select-all-results').trigger('click')
    expect(w.emitted('select-all')).toHaveLength(1)
    const over = await bar({ total: 501 })
    expect(at(over, 'select-all-over').text()).toContain('501')
    expect(at(over, 'select-all-results').exists()).toBe(false)
    expect((await bar({ status: 'failed' })).text()).toContain('沒有選成')
    expect((await bar({ status: 'changed' })).text()).toContain('清單有變動')
    expect((await bar({ status: 'selected', count: 486 })).text()).toContain('全部 486 台（跨頁）')
  })
})

describe('列尾選單', () => {
  const linux = { id: 1, protocol: 'ssh' }
  const enabled = (...args) => hostMenuItems(...args).filter((i) => !i.reason).map((i) => i.action)

  it('依有沒有專用帳號決定能用哪些；讀取中與讀不到時全部停用', () => {
    expect(enabled(linux, 'ready', { configured: false })).toEqual(['provision'])
    expect(enabled(linux, 'ready', { configured: true, secret_type: 'ssh_key', has_public_key: true, deployment: { status: 'deployed' } })).toEqual(['redeploy', 'remove', 'verify'])
    expect(enabled(linux, 'ready', { configured: true, secret_type: 'password', deployment: { status: 'none' } })).toEqual(['verify'])
    expect(enabled(linux, 'loading', null)).toEqual([])
    expect(enabled(linux, 'failed', null)).toEqual([])
    expect(hostMenuItems(linux, 'failed', null)[0].reason).toBe('讀不到這台的狀態')
    expect(enabled({ id: 2, protocol: 'rdp' }, 'ready', null)).toEqual([])
  })

  it.each([{ id: 2, protocol: 'rdp' }, { id: 3, protocol: 'ssh', rotation_channel: 'windows_ssh' }, { id: 4, protocol: 'ssh', rotation_channel: 'windows_winrm' }])('不支援的主機沒有查詢專用帳號：四個都寫不支援，不說還沒有專用帳號 %o', async (asset) => {
    const menu = useRowHostMenu()
    await menu.open(asset)
    expect(getAssetExecutor).not.toHaveBeenCalled()
    const reasons = hostMenuItems(asset, menu.status.value, menu.executor.value).map((i) => i.reason)
    expect(new Set(reasons)).toEqual(new Set(['目前只支援以 SSH 管理的 Linux 主機']))
    expect(reasons).toHaveLength(4)
  })

  it('換到別列後才回來的舊回應不蓋上去', async () => {
    const slow = deferred()
    vi.mocked(getAssetExecutor).mockReturnValueOnce(slow.promise).mockResolvedValueOnce({ configured: false })
    const menu = useRowHostMenu()
    void menu.open(linux)
    await menu.open({ id: 9, protocol: 'ssh' })
    slow.resolve({ configured: true })
    await flushPromises()
    expect(menu.executor.value).toEqual({ configured: false })
  })
})

describe('來源位址逐項檢查', () => {
  it('合法的不列原因；不合法的逐項寫明，並說存檔會被拒', async () => {
    const ok = await show(SourceAddressPreview, { value: '10.20.0.15, 2001:db8:20::/64' })
    expect(at(ok, 'source-preview-rejected').exists()).toBe(false)
    const w = await show(SourceAddressPreview, { value: '10.20.0.15, 10.20.30.5/24, 0.0.0.0/0, bastion-gw.example.com, 10.20.0.*' })
    const lines = w.findAll('[data-test="source-preview-problem"]').map((n) => n.text())
    expect(lines).toHaveLength(4)
    expect(lines[0]).toContain('10.20.30.0/24')
    expect(at(w, 'source-preview-rejected').exists()).toBe(true)
    expect(at(await show(SourceAddressPreview, { value: '' }), 'source-preview-empty').text()).toContain('不能選擇限定來源')
  })
})

describe('操作日誌', () => {
  const log = (details, over = {}) => ({ status: 'success', asset_id: 11, resource_id: 11, details: JSON.stringify(details), ...over })
  const host = (operation, action, over) => log({
    operation, executor_host_job_id: 1296, account_username: 'custodexa-exec', source: 'generate', asset_name: '主機 02',
    host_action: { action: 'provision', login_username: 'sysops', adopt: false, source_restricted: false, ...action },
  }, over)

  it('不確定的結束列：不寫失敗、不寫完成', () => {
    const row = host('executor_host_done', { step: 'host', reason_code: 'EXECUTOR_HOST_TIMEOUT' }, { status: 'unknown' })
    expect(hostAuditSummary(row)).toContain('主機上的結果不確定')
    expect(hostAuditSummary(row)).not.toMatch(/失敗|完成/)
    // 原因碼沒有對應說明、甚至沒有原因碼時，仍要說不確定
    for (const reason_code of ['EXECUTOR_HOST_FUTURE', undefined]) {
      const text = hostAuditSummary(host('executor_host_done', { step: 'host', reason_code }, { status: 'unknown' }))
      expect(text).toContain('主機上的結果不確定')
      expect(text).not.toContain('停在')
    }
    const result = hostAuditFields(row).find((f) => f.key === 'result')
    expect(result.value).toBe('主機上的結果不確定')
    const late = hostAuditSummary(host('executor_host_done', { step: 'host', reason_code: 'EXECUTOR_HOST_TIMEOUT' }, { status: 'unknown' }))
    expect(late).toContain('執行超過時限')
    expect(late.split('主機上的結果不確定')).toHaveLength(2)
  })

  it('開始、完成、失敗、送出、重試、取消各一句', () => {
    expect(hostAuditSummary(host('executor_host_start'))).toBe('主機部署開始（工作 #1296）：主機 02，以 sysops 建立 custodexa-exec')
    expect(hostAuditSummary(host('executor_host_done'))).toContain('完成')
    expect(hostAuditSummary(host('executor_host_done', { step: 'connect', reason_code: 'EXECUTOR_HOST_NEW' }, { status: 'failure' }))).toContain('停在連線並取得 root')
    const submit = { operation: 'executor_host_job_submit', job_id: 1296, action: 'provision', item_count: 500, key_source: 'generate', source_mode: 'apply', source_count: 2, run_inventory: true }
    expect(hostAuditSummary(log(submit))).toBe('送出工作 #1296：在主機上建立，500 台（各台各自產生金鑰）')
    expect(hostAuditSummary(log({ ...submit, job_id: 1295, retry_of_job_id: 1293, item_count: 34 }))).toBe('重試工作 #1293 的 34 台，開出工作 #1295')
    expect(hostAuditFields(log(submit)).find((f) => f.key === 'source').value).toContain('2 項')
    expect(hostAuditFields(log(submit)).find((f) => f.key === 'key').value).toBe('各台各自產生一把金鑰')
    expect(hostAuditFields(log(submit)).find((f) => f.key === 'adopt')).toBeUndefined()
    expect(hostAuditFields(log({ ...submit, adopt: true })).find((f) => f.key === 'adopt').value).toBe('是')
    const shared = { ...submit, key_source: 'shared', shared_credential_id: 70, confirmed_total: 86, item_count: 1, asset_name: '主機 02' }
    expect(hostAuditSummary(log(shared))).toBe('送出工作 #1296：在主機上建立，主機 02')
    expect(hostAuditFields(log(shared)).find((f) => f.key === 'key').value).toBe('共用金鑰（共用憑證 #70）')
    expect(hostAuditSummary(log({ operation: 'executor_host_job_cancel', job_id: 1290, cancelled_count: 8 }))).toBe('取消工作 #1290：排隊中的 8 台不再執行')
    expect(isHostBackgroundRow(host('executor_host_start'))).toBe(true)
    expect(isHostBackgroundRow(log(submit))).toBe(false)
  })

  it('不相關的列與壞掉的明細不處理', () => {
    expect(hostAuditSummary(log({ operation: 'executor_set' }))).toBe('')
    expect(hostAuditSummary({ details: '{bad' })).toBe('')
    expect(hostAuditFields({ details: null })).toEqual([])
  })
})

it('三語的鍵完全一致，參數也一致', () => {
  const walk = (o, p = '') => Object.entries(o).flatMap(([k, v]) => (typeof v === 'object' ? walk(v, `${p}${k}.`) : [[p + k, v]]))
  const zh = new Map(walk(LOCALES['zh-TW']))
  for (const lang of ['en-US', 'ja-JP']) {
    const other = new Map(walk(LOCALES[lang]))
    expect([...other.keys()].sort()).toEqual([...zh.keys()].sort())
    const params = (s) => [...new Set(s.match(/\{\w+\}/g) || [])].sort().join()
    // 譯文可以少用參數，不能用到中文沒有的（「等 n 台」與「還有 m 台」由呼叫端同時提供）
    const extra = [...zh].filter(([k, v]) => params(other.get(k)).split(',').some((p) => p && !params(v).includes(p))).map(([k]) => k)
    expect(extra, lang).toEqual(['executorHost.job.more'])
  }
})
