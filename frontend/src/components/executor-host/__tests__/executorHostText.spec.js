import { describe, it, expect } from 'vitest'
import { readFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { LOCALES, makeItem, makeFailedItem, setLocale, makeCounts, makeJob } from './fixture'
import { t } from '@/i18n'
import { executorPlural } from '@/i18n/__tests__/executorPlural'
import { reasonView, flagViews, stepTrack, stepLabel, loginCheckText, actionLabel } from '@/utils/executorHostText'
import {
  HOST_FLAGS, HOST_ITEM_STATUSES, HOST_JOB_ACTIONS, HOST_KEY_SOURCES, RETRY_CATEGORIES,
  itemStatusView, jobStatusView, isValidAccountName, supportsHostJob,
} from '@/constants/executorHostJobs'

function backendSource(file) {
  const found = [`../backend/internal/model/${file}`, `../../backend/internal/model/${file}`, `/repo/backend/internal/model/${file}`]
    .map((p) => resolve(process.cwd(), p)).find((p) => existsSync(p))
  if (!found) throw new Error(`找不到後端常數檔 ${file}`)
  return readFileSync(found, 'utf-8')
}
const goSource = backendSource('executor_host_job.go')
const goValues = (prefix) =>
  [...goSource.matchAll(new RegExp(`^\\s*${prefix}\\w+\\s*=\\s*"([^"]+)"`, 'gm'))].map((m) => m[1])

const flatten = (obj, prefix = '') => Object.entries(obj).flatMap(([k, v]) =>
  typeof v === 'object' ? flatten(v, `${prefix}${k}.`) : [[`${prefix}${k}`, v]])

describe('列舉與後端一致', () => {
  it.each([
    ['ExecutorHostAction', HOST_JOB_ACTIONS],
    ['ExecutorHostItem', HOST_ITEM_STATUSES],
    ['ExecutorHostKeySource', HOST_KEY_SOURCES],
    ['ExecutorHostFlag', HOST_FLAGS],
  ])('%s', (prefix, mine) => {
    const theirs = goValues(prefix)
    expect(theirs.length).toBeGreaterThan(2)
    expect([...mine].sort()).toEqual([...new Set(theirs)].sort())
  })

  it('後端每個原因碼三語都有標題與說明', () => {
    const codes = [...new Set([...goSource.matchAll(/"(EXECUTOR_HOST_[A-Z0-9_]+)"/g)].map((m) => m[1]))]
    expect(codes.length).toBeGreaterThan(60)
    for (const [lang, messages] of Object.entries(LOCALES)) {
      const missing = codes.filter((c) => {
        const r = messages.executorHost.reason[c]
        return !r?.title?.trim() || !r?.detail?.trim()
      })
      expect(missing, lang).toEqual([])
    }
  })

  it.each(Object.keys(LOCALES))('%s 每個提示旗標、項目狀態、動作、重試分類都有文字', (lang) => {
    const m = LOCALES[lang].executorHost
    for (const f of HOST_FLAGS) expect(m.flag[f].title && m.flag[f].detail, f).toBeTruthy()
    for (const s of HOST_ITEM_STATUSES) expect(m.itemStatus[s], s).toBeTruthy()
    for (const a of HOST_JOB_ACTIONS) expect(m.action[a], a).toBeTruthy()
    for (const c of RETRY_CATEGORIES) expect(m.retry.cat[c], c).toBeTruthy()
  })
})

describe('三語', () => {
  it('鍵完全相同，沒有空字串', () => {
    const keys = (m) => flatten(m).map(([k]) => k).sort()
    const base = keys(LOCALES['zh-TW'])
    expect(keys(LOCALES['en-US'])).toEqual(base)
    expect(keys(LOCALES['ja-JP'])).toEqual(base)
    for (const m of Object.values(LOCALES)) {
      expect(flatten(m).filter(([, v]) => !v.trim())).toEqual([])
    }
  })

  it('沒有會被 vue-i18n 解讀的裸字元', () => {
    for (const [locale, messages] of Object.entries(LOCALES)) {
      const invalid = flatten(messages).filter(([key, value]) => {
        if (locale === 'en-US' && Object.hasOwn(executorPlural, key))
          return value.includes('@') || !/^[^|]+ \| [^|]+$/.test(value)
        return /[@|]/.test(value)
      })
      expect(invalid).toEqual([])
    }
  })
})

describe('reasonView', () => {
  it('認得的碼回標題與說明', () => {
    expect(reasonView('EXECUTOR_HOST_CONNECTION_FAILED')).toMatchObject({ title: '連不到主機', known: true })
  })

  it.each(['zh-TW', 'en-US', 'ja-JP'])('%s：不認得的碼有標題與下一步，代碼不是唯一內容', (lang) => {
    setLocale(lang)
    const r = reasonView('EXECUTOR_HOST_BRAND_NEW')
    expect(r.known).toBe(false)
    expect(r.title.length).toBeGreaterThan(5)
    expect(r.title).not.toContain('EXECUTOR_HOST')
    expect(r.title).not.toContain('executorHost.')
    expect(r.detail).toContain('EXECUTOR_HOST_BRAND_NEW')
    expect(r.detail.length).toBeGreaterThan('EXECUTOR_HOST_BRAND_NEW'.length + 10)
  })

  it.each(['', undefined, null, 'a.b[0]', '<b>x</b>'])('空值或不合文法的碼（%s）也不空白', (code) => {
    const r = reasonView(code)
    expect(r.title).toBe(t('executorHost.reasonFallback.title'))
    expect(r.detail).not.toBe('')
  })
})

describe('flagViews', () => {
  it('要先到主機處理的用警示色，其餘一般資訊色；不認得的略過', () => {
    const v = flagViews(['rule_restore_failed', 'external_name_service', 'brand_new'], { account: 'custodexa-exec' })
    expect(v.map((f) => [f.key, f.tone])).toEqual([['rule_restore_failed', 'warning'], ['external_name_service', 'info']])
    expect(v[1].detail).toContain('custodexa-exec')
  })
})

describe('stepTrack', () => {
  const states = (item, action = 'provision', inv = true) => stepTrack(item, action, inv).map((s) => s.state)

  it('成功：全部完成，record 不另列一段', () => {
    const track = stepTrack(makeItem(), 'provision')
    expect(track.map((s) => s.key)).toEqual(['register', 'connect', 'host', 'login_check', 'inventory'])
    expect(track.every((s) => s.state === 'done')).toBe(true)
  })

  it('不做盤點時沒有盤點那一段', () => {
    expect(stepTrack(makeItem(), 'provision', false).map((s) => s.key)).not.toContain('inventory')
  })

  it('停在寫入主機：前面完成、這一步失敗、後面還沒做', () => {
    expect(states(makeFailedItem())).toEqual(['done', 'done', 'failed', 'pending', 'pending'])
  })

  it('寫回平台紀錄失敗也算在「在主機上建立」那一段', () => {
    const item = makeFailedItem({ failed_step: 'record', steps: [
      { step: 'register', result: 'ok' }, { step: 'connect', result: 'ok' }, { step: 'host', result: 'ok' }, { step: 'record', result: 'failed' }] })
    expect(states(item)).toEqual(['done', 'done', 'failed', 'pending', 'pending'])
  })

  it.each(['failed', 'interrupted'])('結果不確定（項目狀態 %s）：那一步是「不確定」，不是失敗也不是完成', (status) => {
    const item = makeFailedItem({ status, outcome_unknown: true, reason_code: 'EXECUTOR_HOST_INTERRUPTED' })
    const track = stepTrack(item, 'provision')
    expect(track.map((s) => s.state)).toEqual(['done', 'done', 'unknown', 'pending', 'pending'])
    expect(track[2].label).toBe('在主機上建立（不確定）')
  })

  it('結果不確定但沒有給停在哪一步：第一個沒有完成的步驟標不確定', () => {
    const item = makeFailedItem({ status: 'interrupted', outcome_unknown: true, failed_step: '' })
    expect(states(item)).toEqual(['done', 'done', 'unknown', 'pending', 'pending'])
  })

  it('已退回：第一段寫退回', () => {
    const item = makeFailedItem({ failed_step: 'connect', reverted: true, steps: [
      { step: 'register', result: 'reverted' }, { step: 'connect', result: 'failed' }] })
    const track = stepTrack(item, 'provision')
    expect(track[0]).toMatchObject({ state: 'reverted', label: '平台登錄（退回）' })
    expect(track[1].state).toBe('failed')
  })

  it('執行中標目前這一步', () => {
    expect(states(makeItem({ status: 'running', current_step: 'host', steps: [] }))).toEqual(['done', 'done', 'active', 'pending', 'pending'])
  })

  it('重試只重做測試登入：先前完成的步驟不顯示成還沒做', () => {
    const item = makeFailedItem({ failed_step: 'login_check', steps: [{ step: 'login_check', result: 'failed' }] })
    expect(states(item)).toEqual(['done', 'done', 'done', 'failed', 'pending'])
  })

  it('重新部署、移除、只驗證各有自己的步驟名稱', () => {
    expect(stepTrack(makeItem(), 'redeploy').map((s) => s.label)).toEqual(['連線並取得 root', '在主機上部署', '測試登入'])
    expect(stepTrack(makeItem(), 'remove').map((s) => s.label)).toEqual(['連線並取得 root', '在主機上移除', '清除平台上的設定'])
    expect(stepTrack(makeItem(), 'verify').map((s) => s.label)).toEqual(['測試登入', '盤點'])
  })

  it('不認得的步驟名稱有保底說法', () => {
    expect(stepLabel('brand_new', 'provision')).toBe('執行步驟')
    expect(actionLabel('brand_new')).toBe('其他動作')
  })
})

describe('狀態標籤', () => {
  it('全部成功才寫已完成；有失敗、中斷或略過寫已結束', () => {
    const ok = makeJob({ item_count: 3, counts: makeCounts({ succeeded: 3 }) })
    expect(jobStatusView(ok)).toEqual({ key: 'completed', type: 'success' })
    for (const k of ['failed', 'interrupted', 'skipped']) {
      expect(jobStatusView(makeJob({ item_count: 3, counts: makeCounts({ succeeded: 2, [k]: 1 }) }))).toEqual({ key: 'ended', type: 'info' })
    }
    expect(jobStatusView(makeJob({ stop_reason: 'consecutive_auth_failures' })).key).toBe('stopped')
    expect(jobStatusView(makeJob({ status: 'cancelled' })).key).toBe('cancelled')
    expect(jobStatusView({ status: 'brand_new' }).key).toBe('unknown')
  })

  it('不認得的項目狀態不冒充已知狀態', () => {
    expect(itemStatusView('brand_new')).toEqual({ key: 'unknown', type: 'info' })
  })
})

describe('其他', () => {
  it('登入被拒只取第一句，不叫人自己去加公鑰', () => {
    expect(loginCheckText('RULE_EXECUTOR_CHECK_LOGIN_FAILED', 'cx')).toBe('主機拒絕了 cx 的金鑰。')
    expect(loginCheckText('BRAND_NEW', 'cx')).toBe('')
  })

  it.each([['custodexa-exec', true], ['_a', true], ['a'.repeat(32), true], ['a'.repeat(33), false], ['1abc', false], ['Abc', false], ['a b', false], ['', false]])(
    '帳號名稱 %s 合法＝%s', (name, ok) => expect(isValidAccountName(name)).toBe(ok))

  it('只支援以 SSH 管理、不是 Windows 的主機', () => {
    expect(supportsHostJob({ protocol: 'ssh' })).toBe(true)
    expect(supportsHostJob({ protocol: 'rdp' })).toBe(false)
    expect(supportsHostJob({ protocol: 'ssh', rotation_channel: 'windows_ssh' })).toBe(false)
  })
})
