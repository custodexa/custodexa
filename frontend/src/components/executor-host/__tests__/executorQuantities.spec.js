import { afterEach, beforeEach, expect, it } from 'vitest'
import { enableAutoUnmount, mount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import i18n, { t } from '@/i18n'
import { endText, tokenStopText } from '@/utils/executorHostJobView'
import { attachStop } from '@/utils/executorHostAttach'
import { FIRST_TRUST_TYPE, firstTrustAlert } from '@/components/system-alert/firstTrustAlert'
import { assetRef, setLocale, stubObservers } from './fixture'
import JobFirstTrust from '../JobFirstTrust.vue'
import SharedTotalConfirm from '../SharedTotalConfirm.vue'
import WizardCheckStep from '../WizardCheckStep.vue'

enableAutoUnmount(afterEach)
beforeEach(() => {
  stubObservers()
  setLocale('en-US')
})
afterEach(() => setLocale('zh-TW'))

const render = (component, props) => mount(component, { props, global: { plugins: [ElementPlus, i18n] } })
const stopped = (inFlight, running) =>
  tokenStopText({
    action: 'verify',
    api_token: { name: 'demo' },
    counts: { running, succeeded: 1, interrupted: 0 },
    token_stop: {
      reason_code: 'EXECUTOR_HOST_TOKEN_REVOKED',
      at: '2026-12-25T01:00:00Z',
      in_flight_count: inFlight,
      in_flight_failed: 0,
      cancelled_count: 0,
    },
  }).lines[0]

it('全部成功的結論以成功的主機數選句', () => {
  expect(endText({ item_count: 2, counts: { succeeded: 2 } }).title).toBe('Job ended: all 2 hosts succeeded')
})

it('來源未知的標題以未知台數選句', () => {
  const step = render(WizardCheckStep, {
    action: 'redeploy',
    result: {
      selected_count: 2,
      run_count: 0,
      skip_count: 2,
      unavailable_count: 0,
      first_contact_count: 0,
      source: { restricted: 0, restricted_outdated: 0, unrestricted: 0, unknown: 2 },
      items: [1, 2].map((id) => ({
        asset: assetRef(id),
        result: 'skip',
        reason_code: 'EXECUTOR_HOST_SKIP_SOURCE_UNKNOWN',
      })),
    },
  })
  expect(step.get('[data-test="check-unknown"] .field-label').text()).toBe('What to do with these 2 hosts')
})

it('重試確認以本次選取數選句，不用總台數', () => {
  const confirm = render(SharedTotalConfirm, { scope: 'retry', count: 2, total: 9 })
  expect(confirm.text()).toContain('2 hosts are selected for this retry.')
})

it('自動停下說明以當時執行中的台數選句，不用通過台數', () => {
  const stop = attachStop({
    status: 'completed',
    auto_stop: { in_flight_count: 2, in_flight_passed: 1, in_flight_failed: 1, cancelled_count: 1 },
  })
  expect(stop.next).toBe('The 2 in progress when the job stopped have finished; 1 passed the test sign-in.')
})

it('權限失效以停下當時執行中的台數選句，不用已成功台數', () => {
  expect(stopped(2, 1)).toContain('2 assets were in progress when the job stopped')
})

it('首次信任說明以送出時沒有記錄的台數選句', () => {
  const panel = render(JobFirstTrust, {
    job: {
      id: 1,
      out_of_scope_asset_count: 0,
      first_trust: { first: 0, late: 0, no_record: 2, pending: 2, out_of_scope_asset_count: 0 },
    },
  })
  expect(panel.get('.desc').text()).toContain('2 assets had no host key record.')
})

it('首次信任告警摘要讀取字串形式的工作總台數', () => {
  const alert = firstTrustAlert(
    {
      alert_type: FIRST_TRUST_TYPE,
      actor: 'operator',
      params: { scenario: 'token_job_late', job_id: '31', action: 'verify', item_count: '2', token_name: 'demo' },
    },
    true,
    false,
    false
  )
  expect(alert.summary).toContain('2 assets)')
})

it('只有一台完成剩餘步驟時不寫全部', () => {
  expect(stopped(1, 0)).toBe('The 1 asset in progress when the job stopped completed its remaining steps successfully.')
})

it('匯入說明清楚指出未使用 ssh 的資產包含在空白台數內', () => {
  expect(t('assets.bulk.executor.partialNote', { n: 5, m: 2 })).toContain(
    '5 (of these, not applicable because they do not use ssh: 2)'
  )
})

it('預檢三種篩選的台數都用括號', () => {
  const step = render(WizardCheckStep, {
    action: 'verify',
    result: {
      selected_count: 1,
      run_count: 1,
      skip_count: 0,
      unavailable_count: 0,
      first_contact_count: 0,
      items: [{ asset: assetRef(1), result: 'run' }],
    },
  })
  expect(step.findAll('.el-radio-button').map((button) => button.text())).toEqual([
    'All (1)',
    'Will run (1)',
    'Will skip (0)',
  ])
})
