import { describe, it, expect, afterEach } from 'vitest'
import { mount, enableAutoUnmount } from '@vue/test-utils'
import ElementPlus from 'element-plus'
import { makeItem, makeFailedItem, makeJob, setLocale, stubObservers } from './fixture'
import HostItemProgress from '@/components/executor-host/HostItemProgress.vue'
import HostNameText from '@/components/executor-host/HostNameText.vue'
import SharedTotalConfirm from '@/components/executor-host/SharedTotalConfirm.vue'

enableAutoUnmount(afterEach)
stubObservers()

const mountItem = (item, job = makeJob()) =>
  mount(HostItemProgress, { global: { plugins: [ElementPlus] }, props: { item, job } })
const text = (w) => w.text().replace(/\s+/g, ' ')

describe('逐台說明', () => {
  it('成功、排隊、略過、已取消各有說法；沒有連線過的不畫步驟條', () => {
    expect(text(mountItem(makeItem()))).toContain('已建立、測試登入通過，已開始盤點。')
    const queued = mountItem(makeItem({ status: 'queued', steps: [] }))
    expect(text(queued)).toBe('輪到時自動開始')
    const skipped = mountItem(makeItem({ status: 'skipped', steps: [], reason_code: 'EXECUTOR_HOST_SKIP_EXECUTOR_EXISTS' }))
    expect(text(skipped)).toBe('略過：這台已有專用帳號 送出時就判定略過，沒有連線。已經部署過的，要重寫主機上的規則與公鑰，改用「重新部署」。上次還沒做完的，到這台的資產頁按「重試這一台」接著做；要換帳號名稱或金鑰，先用「在主機上移除」拿掉目前的，再重新建立。')
    const cancelled = mountItem(makeItem({ status: 'cancelled', steps: [], reason_code: 'EXECUTOR_HOST_CANCELLED_BY_USER' }))
    expect(text(cancelled)).toBe('已取消，沒有連線 主機與平台上的專用帳號都維持原樣。')
    const revoked = mountItem(makeItem({ status: 'cancelled', steps: [], reason_code: 'EXECUTOR_HOST_AUTHORIZATION_REVOKED' }))
    expect(text(revoked)).toContain('發起者已沒有這台的管理權限')
    for (const w of [queued, skipped, cancelled, revoked]) expect(w.find('[data-test="host-step-track"]').exists()).toBe(false)
  })

  it('移除完成：刪了帳號、只拿掉平台加上的部分、沒有回報，依主機回報的分開寫', () => {
    const removed = (more) => text(mountItem(makeItem({ executor_username: 'svc-exec', ...more }), makeJob({ action: 'remove' })))
    expect(removed({ host_origin: 'created' })).toContain('已從主機移除，並清除了平台上的設定。')
    const adopted = removed({ host_origin: 'adopted' })
    expect(adopted).toContain('已從主機上的 svc-exec 拿掉平台加上的 sudo 規則與公鑰，並清除了平台上的設定。')
    expect(adopted).not.toContain('已從主機移除')
    for (const more of [{ host_origin: '' }, {}, { host_origin: 'adopted', executor_username: '' }]) {
      const w = removed(more)
      expect(w).toContain('已在主機上完成移除，並清除了平台上的設定。')
      expect(w).not.toContain('已從主機移除')
    }
  })

  it('接管的帳號移除後規則檔留在主機上：不說已拿掉 sudo 規則，請主機管理者確認', () => {
    const w = text(mountItem(makeItem({ executor_username: 'svc-exec', host_origin: 'adopted', flags: ['rule_file_kept'] }), makeJob({ action: 'remove' })))
    expect(w).toContain('已清除 svc-exec 的平台設定，並拿掉可辨識的平台公鑰。sudo 規則檔因內容不符，仍留在主機上，請主機管理者確認。')
    expect(w).not.toContain('拿掉平台加上的 sudo 規則')
  })

  it('沒有做盤點的工作不說已開始盤點', () => {
    expect(text(mountItem(makeItem(), makeJob({ run_inventory: false })))).not.toContain('盤點')
  })

  it('寫入後失敗：說明平台已設定但還不能用、以及影響', () => {
    const w = mountItem(makeFailedItem({ reason_code: 'EXECUTOR_HOST_KEY_WRITE_FAILED' }))
    expect(text(w)).toContain('寫入主機時失敗：公鑰沒有放好')
    expect(text(w)).toContain('平台上已設定專用帳號，但專用帳號還不能用。')
    expect(text(w)).toContain('在重試成功或清除之前')
    expect(text(w)).toContain('免密碼規則還沒有寫入')
  })

  it('重新部署時公鑰沒有放好：主機上早就有規則，不寫「規則還沒有寫入」', () => {
    const item = makeFailedItem({ reason_code: 'EXECUTOR_HOST_KEY_WRITE_FAILED' })
    const w = text(mountItem(item, makeJob({ action: 'redeploy' })))
    expect(w).toContain('寫入主機時失敗：公鑰沒有放好')
    expect(w).toContain('在重試成功或清除之前')
    expect(w).not.toContain('免密碼規則還沒有寫入')
  })

  it('結果不確定：不出現失敗或成功的說法，步驟寫不確定', () => {
    const w = mountItem(makeFailedItem({ status: 'interrupted', outcome_unknown: true, reason_code: 'EXECUTOR_HOST_INTERRUPTED' }))
    expect(w.get('[data-test="host-step-host"]').attributes('data-state')).toBe('unknown')
    expect(text(w)).toContain('在主機上建立（不確定）')
    expect(text(w)).toContain('主機上的結果不確定')
    // 影響句本來就會說改密與盤點會失敗，這裡看標題與步驟條
    const headline = w.get('[data-test="host-item-title"]').text() + w.get('[data-test="host-step-track"]').text()
    expect(headline).not.toMatch(/失敗|成功/)
  })

  it('結果不確定而原因碼不認得：仍說不確定，並給保底說明', () => {
    const w = mountItem(makeFailedItem({ status: 'interrupted', outcome_unknown: true, reason_code: 'EXECUTOR_HOST_NEW_ONE' }))
    expect(w.get('[data-test="host-item-title"]').text()).toBe('中斷：主機上的結果不確定')
    expect(text(w)).toContain('EXECUTOR_HOST_NEW_ONE')
  })

  it('不認得的原因碼：標題不空白、代碼不是唯一內容', () => {
    const w = mountItem(makeFailedItem({ reason_code: 'EXECUTOR_HOST_NEW_ONE', not_ready: false }))
    expect(w.get('[data-test="host-item-title"]').text()).toBe('沒有完成，原因還沒有對應的說明')
    expect(w.get('[data-test="host-item-line"]').text()).toContain('EXECUTOR_HOST_NEW_ONE')
  })

  it('測試登入沒通過：寫當次原因；有限定來源時加上清單可能不符', () => {
    const base = { failed_step: 'login_check', reason_code: 'EXECUTOR_HOST_LOGIN_CHECK_FAILED', login_check: { code: 'RULE_EXECUTOR_CHECK_LOGIN_FAILED' } }
    const plain = text(mountItem(makeFailedItem(base)))
    expect(plain).toContain('主機上建好了，測試登入沒通過')
    expect(plain).toContain('主機拒絕了 custodexa-exec 的金鑰。')
    expect(plain).not.toContain('來源位址清單')
    const restricted = text(mountItem(makeFailedItem({ ...base, source_restricted: true }), makeJob({ source_mode: 'apply' })))
    expect(restricted).toContain('重試這一台會以安全政策現在的清單重新寫入主機')
    const kept = text(mountItem(makeFailedItem({ ...base, source_restricted: true }), makeJob({ source_mode: 'keep' })))
    expect(kept).toContain('來源位址清單')
    expect(kept).not.toContain('以安全政策現在的清單重新寫入主機')
  })

  it('預設帳號在送出後換了：寫出新舊兩個帳號', () => {
    const w = mountItem(makeFailedItem({ failed_step: 'connect', reason_code: 'EXECUTOR_HOST_DEFAULT_ACCOUNT_CHANGED', current_default_username: 'deploy', reverted: true, not_ready: false }))
    expect(text(w)).toContain('送出時用的是 sysops，現在的預設帳號是 deploy。')
    expect(text(w)).toContain('平台登錄（退回）')
  })

  it.each([['ready', false], ['credential_check', true], ['host_check', true], ['', false]])('分類 %s 是否標不建議直接重試＝%s', (cat, shown) => {
    const w = mountItem(makeFailedItem({ retry_category: cat }))
    expect(w.find('[data-test="host-item-not-advised"]').exists()).toBe(shown)
  })
})

describe('主機回報的訊息', () => {
  it('以純文字顯示，標記不會被解讀', async () => {
    const raw = '<img src=x onerror="alert(1)"><b>bold</b>'
    const w = mountItem(makeFailedItem({ diagnostic: raw }))
    expect(w.find('[data-test="host-diag-text"]').exists()).toBe(false)
    await w.get('[data-test="host-diag-toggle"]').trigger('click')
    const pre = w.get('[data-test="host-diag-text"]')
    expect(pre.text()).toBe(raw)
    expect(pre.element.children.length).toBe(0)
    expect(w.find('img').exists()).toBe(false)
  })

  it('已清除、與當時就沒有訊息，是兩種說法', () => {
    expect(text(mountItem(makeFailedItem({ diagnostic_expired: true })))).toContain('已清除')
    const none = mountItem(makeFailedItem())
    expect(text(none)).not.toContain('已清除')
    expect(none.find('.host-diag').exists()).toBe(false)
  })

  it('提示旗標放在說明下方，警示與資訊分開', () => {
    const w = mountItem(makeFailedItem({ flags: ['rule_restore_failed', 'sudoers_file_mode'] }))
    expect(w.get('[data-test="host-flag-rule_restore_failed"]').classes()).toContain('is-warning')
    // 規則檔沒能還原時，不能同時寫「已還原」
    expect(text(w)).not.toContain('已還原')
    expect(text(mountItem(makeFailedItem()))).toContain('已還原')
    expect(w.get('[data-test="host-flag-sudoers_file_mode"]').classes()).toContain('is-plain')
  })
})

describe('主機名', () => {
  it('節點編號在不會縮的一段，全名給報讀器與浮出提示', () => {
    const host = 'core-db-ora-rac-node-07.prod.dc2.example.internal'
    const w = mount(HostNameText, { global: { plugins: [ElementPlus] }, props: { host } })
    const el = w.get('[data-test="host-name"]')
    expect(el.get('.keep').text()).toBe('-node-07')
    expect(el.text()).toBe(host)
    expect(el.attributes('aria-label')).toBe(host)
    expect(el.attributes('tabindex')).toBe('0')
  })

  it('IP 位址不拆', () => {
    const w = mount(HostNameText, { global: { plugins: [ElementPlus] }, props: { host: '10.20.31.11' } })
    expect(w.find('.keep').exists()).toBe(false)
    expect(w.text()).toBe('10.20.31.11')
  })
})

describe('總台數確認', () => {
  const batchCount = 412
  const mountTotal = (props) => mount(SharedTotalConfirm, { global: { plugins: [ElementPlus] }, props: { total: 498, count: batchCount, scope: 'batch', ...props } })

  it('四種情境各自的台數說明', () => {
    expect(text(mountTotal())).toContain(`預計有 498 台主機的堡壘機專用帳號使用這把金鑰（含這批 ${batchCount} 台）。`)
    expect(text(mountTotal({ scope: 'one' }))).toContain('（含這一台）')
    expect(text(mountTotal({ scope: 'created' }))).toContain('改選各台各自產生')
    const retry = text(mountTotal({ scope: 'retry', total: 501, count: 21, changedFrom: 498 }))
    expect(retry).toContain('尚未重試')
    expect(retry).toContain('原工作確認 498 台，目前預計共 501 台。請重新確認。')
    expect(retry).toContain('本次選擇重試 21 台。')
  })

  it('送出被擋：寫沒有送出與新舊兩個數字', () => {
    const w = text(mountTotal({ total: 499, changedFrom: 498 }))
    expect(w).toContain('尚未送出')
    expect(w).toContain('剛才確認的是 498 台，目前預計共 499 台。')
  })

  it('英文句子之間有空白', () => {
    setLocale('en-US')
    expect(text(mountTotal({ scope: 'created' }))).toContain('may be affected. The private key')
  })
})
