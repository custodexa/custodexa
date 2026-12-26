import { it, expect } from 'vitest'
import i18n, { t } from '@/i18n'
import { summaryText, abnormalStatus } from '../timelineSummary'

it.each(['success', 'failure'])('取消主機工作只描述請求，狀態另列 %s', (status) => {
  const event = { summary_code: 'timeline.audit_log.cancel', params: { resource: 'executor_host_job', status } }
  expect(summaryText(event)).toBe('請求取消主機工作')
  expect(abnormalStatus(event)).toBe(status === 'success' ? '' : '失敗')
})

it('撤回連線申請保留原摘要', () => {
  expect(summaryText({ summary_code: 'timeline.audit_log.cancel', params: { resource: 'access_request' } })).toBe('撤回申請')
})

it.each([
  ['create', 'executor_set', '設定堡壘機專用帳號', '新增資產'],
  ['delete', 'executor_clear', '清除堡壘機專用帳號', '刪除資產'],
])('時間軸區分資產與專用帳號 %s', (action, operation, expected, ordinary) => {
  const event = {
    type: 'audit_log',
    summary_code: 'timeline.audit_log.' + action,
    params: { resource: 'asset', path: '', status: 'success' },
  }
  expect(summaryText(event)).toBe(ordinary)
  expect(summaryText({ ...event, params: { ...event.params, operation } })).toBe(expected)
})

const executorPath = '/api/v1/assets/2808/executor'
const request = (action, status, path = executorPath, resource = 'asset') => ({
  type: 'audit_log',
  summary_code: 'timeline.audit_log.' + action,
  params: { resource, status, path },
})

it.each(['zh-TW', 'en-US', 'ja-JP'])('%s 單台專用帳號請求與交易紀錄使用相同的成功摘要', (locale) => {
  i18n.global.locale.value = locale
  expect.soft(summaryText(request('delete', 'success'))).toBe(t('auditorWorkbench.events.executorClear'))
  expect.soft(summaryText(request('update', 'success'))).toBe(t('auditorWorkbench.events.executorSet'))
})

for (const locale of ['zh-TW', 'en-US', 'ja-JP']) {
  it.each(['failure', 'denied', 'unknown'])(locale + ' 單台專用帳號請求 %s 不寫成已完成', (status) => {
    i18n.global.locale.value = locale
    for (const [action, label] of [['delete', 'clear'], ['update', 'set']]) {
      const event = request(action, status)
      const result = t('enum.auditStatus.' + status)
      expect.soft(summaryText(event)).toBe([t('assetExecutor.title'), t('assetExecutor.' + label), result].join(' · '))
      expect(abnormalStatus(event)).toBe(result)
    }
  })
}

it.each([
  ['delete', '/api/v1/assets/2808', '刪除資產'],
  ['create', '/api/v1/assets', '新增資產'],
  ['update', '/api/v1/assets/2808/accounts', '更新資產'],
  ['delete', '/api/v1/assets/2808/accounts/3', '刪除資產'],
  ['update', executorPath + '/login-check', '更新資產'],
  ['delete', executorPath + '/public-key', '刪除資產'],
  ['delete', executorPath + '/', '刪除資產'],
  ['update', '/api/v1/assets/abc/executor', '更新資產'],
  ['delete', '/other' + executorPath, '刪除資產'],
  ['read', executorPath, '讀取資產'],
  ['create', executorPath, '新增資產'],
])('其他請求保留原摘要 %s %s', (action, path, expected) => {
  expect(summaryText(request(action, 'success', path))).toBe(expected)
})
