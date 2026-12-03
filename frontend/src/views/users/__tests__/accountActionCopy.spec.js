// 刪除使用者／停用 MFA 確認框的帳號類型判定與選字。
//
// 守的是「同一個確認框對不同帳號說錯後果」：已綁外部身分的帳號必須講出
// 一併解除綁定；只經身分提供者登入的帳號停用 MFA 不得說「只需密碼」。
import { describe, it, expect, afterEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { t, setLanguage } from '@/i18n'
import {
  ACCOUNT_KIND,
  accountKind,
  deleteConfirmCopy,
  disableMFAConfirmCopy,
  disableMFADescCopy,
  disableMFADescText,
  renderDeleteConfirm,
  renderDisableMFAConfirm,
} from '../accountActionCopy'

const ROWS = {
  local: { username: 'carol', provisioning_origin: 'local', external_credential: false },
  localBound: {
    username: 'dave',
    provisioning_origin: 'local',
    external_credential: false,
    auth_provider_names: ['Azure AD', 'Okta'],
  },
  oidcBound: {
    username: 'erin',
    provisioning_origin: 'oidc',
    external_credential: true,
    auth_provider_names: ['Azure AD'],
  },
  ldap: { username: 'frank', provisioning_origin: 'ldap', is_ldap: true, external_credential: true },
  // 僅外部身分、綁定已全數解除（列上無 provider 名）
  externalOnly: { username: 'gina', provisioning_origin: 'oidc', external_credential: true },
}

const renderText = (vnode) => mount({ render: () => vnode }).text()

afterEach(() => setLanguage('zh-TW'))

describe('accountKind 四類判定', () => {
  it.each([
    ['local', ACCOUNT_KIND.LOCAL],
    ['localBound', ACCOUNT_KIND.MIXED],
    ['oidcBound', ACCOUNT_KIND.EXTERNAL],
    ['ldap', ACCOUNT_KIND.LDAP],
    ['externalOnly', ACCOUNT_KIND.EXTERNAL],
  ])('%s → %s', (name, kind) => {
    expect(accountKind(ROWS[name])).toBe(kind)
  })

  it('舊後端無 provisioning_origin 時以 is_ldap 判定目錄帳號', () => {
    expect(accountKind({ username: 'x', is_ldap: true })).toBe(ACCOUNT_KIND.LDAP)
    expect(accountKind({ username: 'x' })).toBe(ACCOUNT_KIND.LOCAL)
  })

  it('目錄帳號即使綁了外部身分，停用 MFA 仍以目錄帳號選字', () => {
    const row = { ...ROWS.ldap, auth_provider_names: ['Azure AD'] }
    expect(accountKind(row)).toBe(ACCOUNT_KIND.LDAP)
    expect(disableMFAConfirmCopy(row).main.key).toBe('users.disableMFAConfirmLdap')
  })
})

describe('deleteConfirmCopy 選鍵與參數', () => {
  it.each([
    ['local', 'users.deleteConfirmLocal', 'users.deleteTipLocal', null],
    ['localBound', 'users.deleteConfirmExternal', 'users.deleteTipExternal', 'Azure AD、Okta'],
    ['oidcBound', 'users.deleteConfirmExternal', 'users.deleteTipExternal', 'Azure AD'],
    ['ldap', 'users.deleteConfirmLdap', 'users.deleteTipLdap', null],
    ['externalOnly', 'users.deleteConfirmLocal', 'users.deleteTipLocal', null],
  ])('%s → %s', (name, key, tip, providers) => {
    const copy = deleteConfirmCopy(ROWS[name], 'zh-TW')
    expect(copy.main.key).toBe(key)
    expect(copy.tip).toBe(tip)
    expect(copy.main.params.name).toBe(ROWS[name].username)
    expect(copy.main.params.providers ?? null).toBe(providers)
  })

  it('已綁外部身分優先於目錄帳號（綁定會被解除，後果要講出來）', () => {
    const row = { ...ROWS.ldap, auth_provider_names: ['Azure AD'] }
    expect(deleteConfirmCopy(row, 'zh-TW').main.key).toBe('users.deleteConfirmExternal')
  })

  it('英文介面以逗號串接 provider 名', () => {
    expect(deleteConfirmCopy(ROWS.localBound, 'en-US').main.params.providers).toBe('Azure AD, Okta')
  })

  it('外部身分的後果列兩點，目錄帳號一段，本地帳號無後果段', () => {
    expect(deleteConfirmCopy(ROWS.oidcBound, 'zh-TW').impact.items).toHaveLength(2)
    expect(deleteConfirmCopy(ROWS.ldap, 'zh-TW').impact.items).toEqual(['users.deleteImpactLdap'])
    expect(deleteConfirmCopy(ROWS.local, 'zh-TW').impact).toBeNull()
  })
})

describe('disableMFAConfirmCopy 選鍵', () => {
  it.each([
    ['local', 'users.disableMFAConfirmLocal'],
    ['localBound', 'users.disableMFAConfirmMixed'],
    ['oidcBound', 'users.disableMFAConfirmExternal'],
    ['ldap', 'users.disableMFAConfirmLdap'],
    ['externalOnly', 'users.disableMFAConfirmExternal'],
  ])('%s → %s', (name, key) => {
    const copy = disableMFAConfirmCopy(ROWS[name])
    expect(copy.main.key).toBe(key)
    expect(copy.main.params).toEqual({ name: ROWS[name].username })
    expect(copy.signOut).toBe('users.disableMFASignOutNote')
    expect(copy.note).toBe('users.disableMFAPolicyNote')
  })
})

// 停用 MFA 會讓此人既有的登入立即失效：四類帳號的確認框都要講出來，
// 位置在主句之後、政策提醒之前，自成一行
describe('停用 MFA 確認框的登出後果', () => {
  it.each(['local', 'localBound', 'oidcBound', 'ldap', 'externalOnly'])(
    '%s：主句之後、政策提醒之前多一行「目前的登入會立即失效」',
    (name) => {
      const wrapper = mount({ render: () => renderDisableMFAConfirm({ ...ROWS[name], totp_enabled: true }, t) })
      expect(wrapper.find('.account-action-signout').text()).toBe('此人目前的登入會立即失效，需要重新登入。')
      const order = wrapper.findAll('p').map((p) => p.classes()[0])
      expect(order).toEqual(['account-action-main', 'account-action-signout', 'account-action-note'])
    }
  )

  it('有 passkey：紅框仍在，順序為主句、登出後果、紅框、政策提醒', () => {
    const row = { ...ROWS.oidcBound, totp_enabled: false, passkey_count: 2 }
    const wrapper = mount({ render: () => renderDisableMFAConfirm(row, t) })
    expect(wrapper.find('.account-action-passkeys').text()).toContain('會一併移除此人的 2 把 passkey')
    const order = wrapper.findAll('p').map((p) => p.classes()[0])
    expect(order).toEqual([
      'account-action-main',
      'account-action-signout',
      'account-action-passkeys',
      'account-action-note',
    ])
  })

  it('英文與日文介面渲染對應語言的那一行', () => {
    setLanguage('en-US')
    expect(renderText(renderDisableMFAConfirm(ROWS.local, t))).toContain(
      "This person's current sign-ins end immediately, and they will need to sign in again."
    )
    setLanguage('ja-JP')
    expect(renderText(renderDisableMFAConfirm(ROWS.local, t))).toContain(
      'この人の現在のログインは直ちに無効になり、再度ログインが必要になります。'
    )
  })
})

describe('確認框內容渲染（實際文案）', () => {
  it('已綁外部身分的刪除框：主句、兩點後果、改用停用 MFA 的提示', () => {
    const vnode = renderDeleteConfirm(ROWS.localBound, t, 'zh-TW')
    const wrapper = mount({ render: () => vnode })
    expect(wrapper.find('.account-action-main').text()).toContain('一併解除綁定')
    expect(wrapper.find('.account-action-main').text()).toContain('Azure AD、Okta')
    expect(wrapper.findAll('.account-action-impact li')).toHaveLength(2)
    expect(wrapper.find('.account-action-tip').text()).toContain('「停用 MFA」')
    expect(wrapper.find('.account-action-tip').text()).toContain('身分提供者端移除此人')
  })

  it('有可用的 API token：紅框寫出幾把會一併失效，原本的提示保留', () => {
    const wrapper = mount({ render: () => renderDeleteConfirm(ROWS.local, t, 'zh-TW', { apiTokenCount: 3 }) })
    expect(wrapper.find('.account-action-api-tokens').text()).toContain('這個帳號的 3 個可用 API token 會一併失效')
    expect(wrapper.find('.account-action-tip').exists()).toBe(true)
  })

  it('沒有可用的 API token：不出現 API token 段', () => {
    const wrapper = mount({ render: () => renderDeleteConfirm(ROWS.local, t, 'zh-TW', { apiTokenCount: 0 }) })
    expect(wrapper.find('.account-action-api-tokens').exists()).toBe(false)
  })

  it('本地帳號的刪除框沒有後果段，只有主句與提示', () => {
    const wrapper = mount({ render: () => renderDeleteConfirm(ROWS.local, t, 'zh-TW') })
    expect(wrapper.find('.account-action-impact').exists()).toBe(false)
    expect(wrapper.text()).toContain('刪除後無法復原')
    expect(wrapper.text()).not.toContain('解除綁定')
  })

  it('目錄帳號的刪除框講重建與目錄服務端停用', () => {
    const text = renderText(renderDeleteConfirm(ROWS.ldap, t, 'zh-TW'))
    expect(text).toContain('經目錄服務登入')
    expect(text).toContain('系統會建立一個新帳號')
    expect(text).toContain('目錄服務端停用此人')
  })

  it('僅外部身分的停用 MFA 框不說「只需密碼」，並附政策提醒', () => {
    const text = renderText(renderDisableMFAConfirm(ROWS.oidcBound, t))
    expect(text).toContain('身分提供者端的驗證不受影響')
    expect(text).not.toContain('只需密碼')
    expect(text).toContain('下次登入時會要求重新設定。')
  })

  it('英文介面渲染英文文案', () => {
    setLanguage('en-US')
    const text = renderText(renderDeleteConfirm(ROWS.oidcBound, t, 'en-US'))
    expect(text).toContain('deleting it also unlinks them')
    expect(text).toContain('Disable MFA')
  })
})

// passkey 加入後：停用多因素驗證會一併移除全部 passkey，確認框要寫出幾把；
// 詳情頁的說明要列出此人有哪幾種第二因子，後半依登入方式換句
describe('停用 MFA 與 passkey（H-2 到 H-6）', () => {
  it('H-2 本地帳號有驗證器 App 與 4 把 passkey：主句、紅框寫移除 4 把、政策提醒', () => {
    const row = { ...ROWS.local, username: 'lin.mei', totp_enabled: true, passkey_count: 4 }
    const wrapper = mount({ render: () => renderDisableMFAConfirm(row, t) })
    expect(wrapper.find('.account-action-main').text()).toBe(
      '確定要停用使用者 lin.mei 的兩步驟驗證（MFA）嗎？停用後，此人下次登入只需密碼。'
    )
    expect(wrapper.find('.account-action-passkeys').text()).toBe(
      '會一併移除此人的 4 把 passkey（安全金鑰或手機）。之後要再使用，需由本人重新登錄。'
    )
    expect(wrapper.find('.account-action-note').text()).toBe(
      '若安全政策要求此帳號使用兩步驟驗證，下次登入時會要求重新設定。'
    )
    // 紅框在登出後果與政策提醒之間
    const order = wrapper.findAll('p').map((p) => p.classes()[0])
    expect(order).toEqual([
      'account-action-main',
      'account-action-signout',
      'account-action-passkeys',
      'account-action-note',
    ])
  })

  it('H-3 本地加外部身分、只有 passkey 2 把：主句改「完成本系統的第二步」，紅框寫 2 把', () => {
    const row = { ...ROWS.localBound, totp_enabled: false, passkey_count: 2 }
    const text = renderText(renderDisableMFAConfirm(row, t))
    expect(text).toContain('都不需要再完成本系統的第二步')
    expect(text).not.toContain('驗證碼')
    expect(text).toContain('會一併移除此人的 2 把 passkey')
  })

  it('H-4 只經身分提供者、只有驗證器 App：沒有紅框，主句改「完成本系統的第二步」', () => {
    const row = { ...ROWS.oidcBound, totp_enabled: true, passkey_count: 0 }
    const wrapper = mount({ render: () => renderDisableMFAConfirm(row, t) })
    expect(wrapper.find('.account-action-passkeys').exists()).toBe(false)
    expect(wrapper.text()).toContain('不需要再完成本系統的第二步；身分提供者端的驗證不受影響')
    expect(disableMFAConfirmCopy(row).passkeys).toBeNull()
  })

  it('H-5 目錄帳號 1 把：主句不變，紅框寫 1 把', () => {
    const row = { ...ROWS.ldap, totp_enabled: true, passkey_count: 1 }
    const text = renderText(renderDisableMFAConfirm(row, t))
    expect(text).toContain('此人下次登入只需目錄帳號密碼')
    expect(text).toContain('會一併移除此人的 1 把 passkey')
  })

  it('舊後端沒有 passkey_count：不出現紅框（不寫 0 把）', () => {
    const row = { ...ROWS.local, totp_enabled: true }
    expect(disableMFAConfirmCopy(row).passkeys).toBeNull()
  })

  it('英文確認框的紅框與政策提醒', () => {
    setLanguage('en-US')
    const row = { ...ROWS.local, totp_enabled: true, passkey_count: 3 }
    const text = renderText(renderDisableMFAConfirm(row, t))
    expect(text).toContain('This also removes their 3 passkeys (security keys or phones).')
    expect(text).toContain("they'll be asked to set it up again at next sign-in")
  })

  it.each([
    ['local', true, 4, 'passkey.admin.opDesc.localBoth', 'passkey.admin.factorBoth'],
    ['local', true, 0, 'passkey.admin.opDesc.localOne', 'passkey.admin.factorTotp'],
    ['localBound', false, 2, 'passkey.admin.opDesc.mixedOne', 'passkey.admin.factorPasskeys'],
    ['oidcBound', true, 1, 'passkey.admin.opDesc.externalBoth', 'passkey.admin.factorBoth'],
    ['ldap', false, 3, 'passkey.admin.opDesc.ldapOne', 'passkey.admin.factorPasskeys'],
  ])('H-6 詳情說明選鍵：%s totp=%s passkey=%s → %s', (name, totp, n, key, factorKey) => {
    const copy = disableMFADescCopy({ ...ROWS[name], totp_enabled: totp, passkey_count: n })
    expect(copy.key).toBe(key)
    expect(copy.factors.key).toBe(factorKey)
  })

  it('H-6 詳情說明的實際句子（兩種都有、本地帳號）', () => {
    const row = { ...ROWS.local, totp_enabled: true, passkey_count: 4 }
    expect(disableMFADescText(row, t)).toBe(
      '此人已啟用兩步驟驗證（驗證器 App、passkey 4 把）；停用後兩種都會移除，下次登入只需密碼。'
    )
  })

  it('H-6 只有 passkey、只經身分提供者：不說兩種、不說只需密碼', () => {
    const row = { ...ROWS.oidcBound, totp_enabled: false, passkey_count: 2 }
    const text = disableMFADescText(row, t)
    expect(text).toBe(
      '此人已啟用兩步驟驗證（passkey 2 把）；停用後會移除，下次經身分提供者登入時，不需要再完成本系統的第二步。'
    )
  })
})
