import { describe, it, expect, afterEach } from 'vitest'
import {
  channelAdmitsSeverity,
  groupByThreshold,
  levelInSentence,
  severityImpact,
  thresholdLabel,
} from '../systemAlertPush'
import { setLanguage } from '@/i18n'

const ch = (name, min_severity, enabled = true) => ({ name, min_severity, enabled })

describe('系統告警推送規則', () => {
  afterEach(() => setLanguage('zh-TW'))

  // 期望值與後端 TestSystemAlertThreshold 的九格相同（列＝通道設定，欄＝告警分級）
  it.each([
    ['low', { low: true, medium: true, high: true }],
    ['medium', { low: false, medium: true, high: true }],
    ['high', { low: false, medium: false, high: true }],
  ])('通道設定 %s：各分級是否推送', (threshold, expected) => {
    for (const [severity, admitted] of Object.entries(expected)) {
      expect(channelAdmitsSeverity(threshold, severity), severity).toBe(admitted)
    }
  })

  it('等級無法判定照送；通道設定缺漏視為全部告警', () => {
    expect(channelAdmitsSeverity('high', '')).toBe(true)
    expect(channelAdmitsSeverity('high', 'critical')).toBe(true)
    expect(channelAdmitsSeverity(undefined, 'low')).toBe(true)
  })

  it('依設定分組由寬到嚴，組內維持原順序，未知設定排最後並原樣顯示', () => {
    const groups = groupByThreshold([ch('c', 'custom'), ch('b', 'high'), ch('a', 'medium'), ch('d', 'high')])
    expect(groups).toEqual([
      { threshold: 'medium', names: ['a'] },
      { threshold: 'high', names: ['b', 'd'] },
      { threshold: 'custom', names: ['c'] },
    ])
    expect(thresholdLabel('custom')).toBe('custom')
    expect(thresholdLabel('high')).toBe('只有高等級')
  })

  it('影響：四種結果分開，停用的通道不計', () => {
    const list = [ch('all', 'low'), ch('mid', 'medium'), ch('top', 'high'), ch('off', 'high', false)]
    const names = (i) => Object.fromEntries(['lose', 'gain', 'never', 'keep'].map((k) => [k, i[k].map((c) => c.name)]))
    expect(names(severityImpact(list, 'high', 'low'))).toEqual({ lose: ['mid', 'top'], gain: [], never: [], keep: ['all'] })
    expect(names(severityImpact(list, 'medium', 'high'))).toEqual({ lose: [], gain: ['top'], never: [], keep: ['all', 'mid'] })
    expect(names(severityImpact(list, 'medium', 'low'))).toEqual({ lose: ['mid'], gain: [], never: ['top'], keep: ['all'] })
    expect(severityImpact(list, 'high', 'low').enabled).toBe(3)
  })

  it('句中的等級名稱：英文小寫，中文與日文同標籤', () => {
    expect(levelInSentence('medium')).toBe('中')
    setLanguage('en-US')
    expect(levelInSentence('medium')).toBe('medium')
    setLanguage('ja-JP')
    expect(levelInSentence('medium')).toBe('中')
  })
})
