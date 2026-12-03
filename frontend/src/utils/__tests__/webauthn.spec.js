import { describe, it, expect, afterEach, vi } from 'vitest'
import {
  base64urlToBuffer,
  bufferToBase64url,
  isWebAuthnSupported,
  isOriginMismatch,
  originHost,
  parseCreationOptions,
  parseRequestOptions,
  credentialToJSON,
  classifyWebAuthnError,
  createPasskey,
  getPasskeyAssertion,
  WEBAUTHN_RESULT,
} from '../webauthn'

const bytes = (...n) => new Uint8Array(n).buffer
const asArr = (buf) => Array.from(new Uint8Array(buf))

const creationJSON = {
  challenge: bufferToBase64url(bytes(1, 2, 3, 250, 251)),
  rp: { name: 'Custodexa', id: 'custodexa.example.com' },
  user: { id: bufferToBase64url(bytes(9, 8, 7)), name: 'chen.wei', displayName: 'chen.wei' },
  pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  excludeCredentials: [{ type: 'public-key', id: bufferToBase64url(bytes(4, 5)) }],
}
const requestJSON = {
  challenge: bufferToBase64url(bytes(255, 254, 0)),
  rpId: 'custodexa.example.com',
  allowCredentials: [{ type: 'public-key', id: bufferToBase64url(bytes(6, 7, 8)) }],
}

const origPKC = window.PublicKeyCredential
const origCreds = navigator.credentials
const setPKC = (value) => {
  Object.defineProperty(window, 'PublicKeyCredential', { value, configurable: true, writable: true })
}
const setCreds = (value) => {
  Object.defineProperty(navigator, 'credentials', { value, configurable: true })
}

afterEach(() => {
  setPKC(origPKC)
  setCreds(origCreds)
  vi.restoreAllMocks()
})

describe('base64url', () => {
  it('來回轉換不失真（含 + / 與補齊位元）', () => {
    const src = bytes(251, 255, 0, 62, 63)
    const s = bufferToBase64url(src)
    expect(s).not.toMatch(/[+/=]/)
    expect(asArr(base64urlToBuffer(s))).toEqual(asArr(src))
  })
})

describe('能力與來源判定', () => {
  it('有 PublicKeyCredential 與 credentials.create/get 才算支援', () => {
    setPKC(function PublicKeyCredential() {})
    setCreds({ create: vi.fn(), get: vi.fn() })
    expect(isWebAuthnSupported()).toBe(true)
  })

  it('沒有 PublicKeyCredential 時不支援', () => {
    setPKC(undefined)
    setCreds({ create: vi.fn(), get: vi.fn() })
    expect(isWebAuthnSupported()).toBe(false)
  })

  it('沒有 navigator.credentials 時不支援', () => {
    setPKC(function PublicKeyCredential() {})
    setCreds(undefined)
    expect(isWebAuthnSupported()).toBe(false)
  })

  it('來源不同才判定為自其他網址進站；沒有來源時不判定', () => {
    expect(isOriginMismatch('https://custodexa.example.com', 'https://custodexa-01.corp.local')).toBe(true)
    expect(isOriginMismatch('https://custodexa.example.com', 'https://custodexa.example.com')).toBe(false)
    expect(isOriginMismatch('https://custodexa.example.com/', 'https://custodexa.example.com')).toBe(false)
    expect(isOriginMismatch('', 'https://x')).toBe(false)
    expect(isOriginMismatch(undefined, 'https://x')).toBe(false)
  })

  // 來源以 URL 標準的 origin 語義比較：協定的預設埠可寫可不寫、主機名稱不分大小寫；
  // 非預設埠、協定或主機不同都是不同來源
  it.each([
    ['https 明寫 443（伺服器端）', 'https://custodexa.example.com:443', 'https://custodexa.example.com'],
    ['https 明寫 443（瀏覽器端）', 'https://custodexa.example.com', 'https://custodexa.example.com:443'],
    ['http 明寫 80', 'http://localhost:80', 'http://localhost'],
    ['兩端都明寫預設埠', 'https://custodexa.example.com:443/', 'https://custodexa.example.com:443'],
    ['主機名稱大小寫不同', 'https://Custodexa.Example.com', 'https://custodexa.example.com'],
  ])('同一個來源：%s', (_, server, current) => {
    expect(isOriginMismatch(server, current)).toBe(false)
  })

  it.each([
    ['非預設埠與省略埠', 'https://custodexa.example.com:8443', 'https://custodexa.example.com'],
    ['https 寫 80 不是預設埠', 'https://custodexa.example.com:80', 'https://custodexa.example.com'],
    ['http 寫 443 不是預設埠', 'http://localhost:443', 'http://localhost'],
    ['兩個不同的非預設埠', 'https://custodexa.example.com:8443', 'https://custodexa.example.com:9443'],
    ['協定不同', 'https://custodexa.example.com', 'http://custodexa.example.com'],
    ['協定不同且各自明寫預設埠', 'https://custodexa.example.com:443', 'http://custodexa.example.com:80'],
    ['主機不同', 'https://custodexa.example.com', 'https://custodexa-01.example.com'],
  ])('不同的來源：%s', (_, server, current) => {
    expect(isOriginMismatch(server, current)).toBe(true)
  })

  it('伺服器沒給來源或給了無法解析的值：沿用原本的判定（沒給不判定；無法解析時去掉尾斜線後比字串）', () => {
    expect(isOriginMismatch(null, 'https://x.example.com')).toBe(false)
    expect(isOriginMismatch('not a url', 'https://x.example.com')).toBe(true)
    expect(isOriginMismatch('not a url/', 'not a url')).toBe(false)
  })

  it('originHost 取主機名稱（含埠）', () => {
    expect(originHost('https://custodexa.example.com')).toBe('custodexa.example.com')
    expect(originHost('https://a.example.com:8443')).toBe('a.example.com:8443')
  })
})

describe('轉換路徑一：瀏覽器沒有原生 JSON 介面（自己的轉換）', () => {
  it('建立選項：challenge、user.id、excludeCredentials[].id 轉為 ArrayBuffer，其餘原樣', () => {
    setPKC(function PublicKeyCredential() {})
    const out = parseCreationOptions(creationJSON)
    expect(asArr(out.challenge)).toEqual([1, 2, 3, 250, 251])
    expect(asArr(out.user.id)).toEqual([9, 8, 7])
    expect(out.user.name).toBe('chen.wei')
    expect(asArr(out.excludeCredentials[0].id)).toEqual([4, 5])
    expect(out.rp).toEqual(creationJSON.rp)
  })

  it('取得選項：challenge、allowCredentials[].id 轉為 ArrayBuffer', () => {
    setPKC(function PublicKeyCredential() {})
    const out = parseRequestOptions(requestJSON)
    expect(asArr(out.challenge)).toEqual([255, 254, 0])
    expect(asArr(out.allowCredentials[0].id)).toEqual([6, 7, 8])
    expect(out.rpId).toBe('custodexa.example.com')
  })

  it('登錄回應轉 JSON：attestationObject、clientDataJSON、transports', () => {
    const cred = {
      id: 'cred-1',
      rawId: bytes(1, 2),
      type: 'public-key',
      authenticatorAttachment: 'cross-platform',
      response: {
        clientDataJSON: bytes(3),
        attestationObject: bytes(4, 5),
        getTransports: () => ['usb'],
      },
      getClientExtensionResults: () => ({}),
    }
    const json = credentialToJSON(cred)
    expect(json).toEqual({
      id: 'cred-1',
      rawId: bufferToBase64url(bytes(1, 2)),
      type: 'public-key',
      authenticatorAttachment: 'cross-platform',
      clientExtensionResults: {},
      response: {
        clientDataJSON: bufferToBase64url(bytes(3)),
        attestationObject: bufferToBase64url(bytes(4, 5)),
        transports: ['usb'],
      },
    })
  })

  it('驗證回應轉 JSON：authenticatorData、signature、userHandle', () => {
    const cred = {
      id: 'cred-2',
      rawId: bytes(7),
      type: 'public-key',
      response: {
        clientDataJSON: bytes(1),
        authenticatorData: bytes(2),
        signature: bytes(3),
        userHandle: bytes(4),
      },
    }
    const json = credentialToJSON(cred)
    expect(json.response).toEqual({
      clientDataJSON: bufferToBase64url(bytes(1)),
      authenticatorData: bufferToBase64url(bytes(2)),
      signature: bufferToBase64url(bytes(3)),
      userHandle: bufferToBase64url(bytes(4)),
    })
    expect(json.clientExtensionResults).toEqual({})
  })
})

describe('轉換路徑二：瀏覽器有原生 JSON 介面', () => {
  it('選項轉換交給 parseCreationOptionsFromJSON／parseRequestOptionsFromJSON', () => {
    const native = function PublicKeyCredential() {}
    native.parseCreationOptionsFromJSON = vi.fn(() => ({ tag: 'native-create' }))
    native.parseRequestOptionsFromJSON = vi.fn(() => ({ tag: 'native-request' }))
    setPKC(native)
    expect(parseCreationOptions(creationJSON)).toEqual({ tag: 'native-create' })
    expect(native.parseCreationOptionsFromJSON).toHaveBeenCalledWith(creationJSON)
    expect(parseRequestOptions(requestJSON)).toEqual({ tag: 'native-request' })
    expect(native.parseRequestOptionsFromJSON).toHaveBeenCalledWith(requestJSON)
  })

  it('憑證轉 JSON 交給 credential.toJSON()', () => {
    const cred = { toJSON: vi.fn(() => ({ id: 'native' })), response: {} }
    expect(credentialToJSON(cred)).toEqual({ id: 'native' })
    expect(cred.toJSON).toHaveBeenCalled()
  })
})

describe('呼叫瀏覽器與失敗分類', () => {
  const domErr = (name) => Object.assign(new Error(name), { name })

  it('NotAllowedError 與 AbortError 都歸為取消（瀏覽器不區分取消與逾時）', () => {
    expect(classifyWebAuthnError(domErr('NotAllowedError'))).toBe(WEBAUTHN_RESULT.CANCELLED)
    expect(classifyWebAuthnError(domErr('AbortError'))).toBe(WEBAUTHN_RESULT.CANCELLED)
  })

  it('InvalidStateError 只在登錄時代表已登錄過', () => {
    expect(classifyWebAuthnError(domErr('InvalidStateError'), { creating: true })).toBe(WEBAUTHN_RESULT.ALREADY_REGISTERED)
    expect(classifyWebAuthnError(domErr('InvalidStateError'))).toBe(WEBAUTHN_RESULT.FAILED)
    expect(classifyWebAuthnError(domErr('SecurityError'))).toBe(WEBAUTHN_RESULT.FAILED)
  })

  it('createPasskey 以 publicKey 呼叫瀏覽器並回 JSON；接受整包伺服器回應', async () => {
    setPKC(function PublicKeyCredential() {})
    const create = vi.fn().mockResolvedValue({
      id: 'c', rawId: bytes(1), type: 'public-key',
      response: { clientDataJSON: bytes(2), attestationObject: bytes(3) },
    })
    setCreds({ create, get: vi.fn() })
    const json = await createPasskey({ publicKey: creationJSON, origin: 'https://custodexa.example.com' })
    expect(asArr(create.mock.calls[0][0].publicKey.challenge)).toEqual([1, 2, 3, 250, 251])
    expect(json.response.attestationObject).toBe(bufferToBase64url(bytes(3)))
  })

  it('createPasskey 遇到已登錄過的金鑰丟出 already_registered', async () => {
    setPKC(function PublicKeyCredential() {})
    setCreds({ create: vi.fn().mockRejectedValue(domErr('InvalidStateError')), get: vi.fn() })
    await expect(createPasskey(creationJSON)).rejects.toMatchObject({ kind: WEBAUTHN_RESULT.ALREADY_REGISTERED })
  })

  it('getPasskeyAssertion 取消時丟出 cancelled；瀏覽器不支援時丟出 unsupported', async () => {
    setPKC(function PublicKeyCredential() {})
    setCreds({ create: vi.fn(), get: vi.fn().mockRejectedValue(domErr('NotAllowedError')) })
    await expect(getPasskeyAssertion({ publicKey: requestJSON })).rejects.toMatchObject({ kind: WEBAUTHN_RESULT.CANCELLED })
    setPKC(undefined)
    await expect(getPasskeyAssertion({ publicKey: requestJSON })).rejects.toMatchObject({ kind: WEBAUTHN_RESULT.UNSUPPORTED })
  })
})

// 兩條轉換路徑交給後端的內容要等價。
// 「原生」一側以 WebAuthn Level 3 的 parseCreationOptionsFromJSON／parseRequestOptionsFromJSON／toJSON
// 規定的轉換實作（base64url 用 Node 的 Buffer 編解碼，與本檔的轉換互不依賴），
// 選項與憑證都用與伺服器實際輸出、瀏覽器實際交回相同的欄位組合。
describe('兩條轉換路徑：同一份資料的輸入輸出等價', () => {
  const dec = (s) => {
    const b = Buffer.from(s, 'base64url')
    return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength)
  }
  const enc = (buf) => Buffer.from(new Uint8Array(buf)).toString('base64url')
  const rand = (n, seed) => Uint8Array.from({ length: n }, (_, i) => (i * 37 + seed * 11 + 251) % 256).buffer

  // 伺服器回的整包（`{ publicKey, origin }`），欄位組合與伺服器的登錄／驗證選項相同
  const serverCreation = {
    origin: 'https://custodexa.example.com',
    publicKey: {
      rp: { name: 'Custodexa', id: 'custodexa.example.com' },
      user: { name: 'chen.wei', displayName: 'chen.wei', id: enc(rand(64, 1)) },
      challenge: enc(rand(32, 2)),
      pubKeyCredParams: [-7, -35, -36, -257, -258, -259, -37, -38, -39, -8].map((alg) => ({ type: 'public-key', alg })),
      timeout: 300000,
      excludeCredentials: [
        { type: 'public-key', id: enc(rand(16, 3)), transports: ['usb', 'nfc'] },
        { type: 'public-key', id: enc(rand(65, 4)), transports: ['internal', 'hybrid'] },
      ],
      authenticatorSelection: { residentKey: 'discouraged', userVerification: 'discouraged' },
      attestation: 'none',
    },
  }
  const serverRequest = {
    origin: 'https://custodexa.example.com',
    publicKey: {
      challenge: enc(rand(32, 5)),
      timeout: 300000,
      rpId: 'custodexa.example.com',
      allowCredentials: [
        { type: 'public-key', id: enc(rand(16, 3)), transports: ['usb', 'nfc'] },
        { type: 'public-key', id: enc(rand(65, 4)) },
      ],
      userVerification: 'discouraged',
    },
  }

  const specNativePKC = () => {
    const P = function PublicKeyCredential() {}
    const creds = (list) => list?.map((c) => ({ ...c, id: dec(c.id) }))
    P.parseCreationOptionsFromJSON = (j) => {
      const out = { ...j, challenge: dec(j.challenge), user: { ...j.user, id: dec(j.user.id) } }
      if (j.excludeCredentials) out.excludeCredentials = creds(j.excludeCredentials)
      return out
    }
    P.parseRequestOptionsFromJSON = (j) => {
      const out = { ...j, challenge: dec(j.challenge) }
      if (j.allowCredentials) out.allowCredentials = creds(j.allowCredentials)
      return out
    }
    return P
  }

  // ArrayBuffer 換成位元組陣列，方便深比較
  const plain = (v) => {
    if (v instanceof ArrayBuffer) return { bytes: Array.from(new Uint8Array(v)) }
    if (Array.isArray(v)) return v.map(plain)
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)]))
    return v
  }

  // 瀏覽器交回的憑證；withToJSON 時附上規格的 toJSON（含原生才有的 publicKey 等欄位）
  const clientData = (type, challenge) =>
    new TextEncoder().encode(JSON.stringify({ type, challenge, origin: 'https://custodexa.example.com', crossOrigin: false })).buffer
  const registration = (withToJSON) => {
    const rawId = rand(16, 9)
    const response = {
      clientDataJSON: clientData('webauthn.create', serverCreation.publicKey.challenge),
      attestationObject: rand(164, 10),
      getTransports: () => ['usb', 'nfc'],
      getAuthenticatorData: () => rand(164, 11),
      getPublicKey: () => rand(91, 12),
      getPublicKeyAlgorithm: () => -7,
    }
    const cred = {
      id: enc(rawId), rawId, type: 'public-key', authenticatorAttachment: 'cross-platform', response,
      getClientExtensionResults: () => ({}),
    }
    if (withToJSON) {
      cred.toJSON = () => ({
        id: cred.id, rawId: enc(rawId), type: 'public-key', authenticatorAttachment: 'cross-platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: enc(response.clientDataJSON),
          authenticatorData: enc(response.getAuthenticatorData()),
          transports: response.getTransports(),
          publicKey: enc(response.getPublicKey()),
          publicKeyAlgorithm: -7,
          attestationObject: enc(response.attestationObject),
        },
      })
    }
    return cred
  }
  const assertion = (withToJSON) => {
    const rawId = rand(65, 4)
    const response = {
      clientDataJSON: clientData('webauthn.get', serverRequest.publicKey.challenge),
      authenticatorData: rand(37, 13),
      signature: rand(71, 14),
      userHandle: rand(64, 1),
    }
    const cred = {
      id: enc(rawId), rawId, type: 'public-key', authenticatorAttachment: null, response,
      getClientExtensionResults: () => ({}),
    }
    if (withToJSON) {
      cred.toJSON = () => ({
        id: cred.id, rawId: enc(rawId), type: 'public-key', authenticatorAttachment: null,
        clientExtensionResults: {},
        response: {
          clientDataJSON: enc(response.clientDataJSON),
          authenticatorData: enc(response.authenticatorData),
          signature: enc(response.signature),
          userHandle: enc(response.userHandle),
        },
      })
    }
    return cred
  }

  // 後端驗證時讀取的欄位。登錄：clientDataJSON、attestationObject、transports；驗證：clientDataJSON、
  // authenticatorData、signature、userHandle；兩者共有 id、rawId、type、authenticatorAttachment、
  // clientExtensionResults。authenticatorAttachment 為 null 與沒有這個欄位對後端相同。
  // 原生 toJSON 在登錄回應另附 authenticatorData、publicKey、publicKeyAlgorithm 三個便利欄位，
  // 內容都可由 attestationObject 推得，後端驗證與保存都不讀，所以不列入比較
  const RESPONSE_KEYS = {
    create: ['clientDataJSON', 'attestationObject', 'transports'],
    get: ['clientDataJSON', 'authenticatorData', 'signature', 'userHandle'],
  }
  const backendView = (json, kind) => {
    const pick = (o, keys) => Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]))
    return {
      ...pick(json, ['id', 'rawId', 'type', 'clientExtensionResults']),
      authenticatorAttachment: json.authenticatorAttachment ?? null,
      response: pick(json.response, RESPONSE_KEYS[kind]),
    }
  }

  const runCreate = async (native) => {
    setPKC(native ? specNativePKC() : function PublicKeyCredential() {})
    const create = vi.fn().mockResolvedValue(registration(native))
    setCreds({ create, get: vi.fn() })
    const json = await createPasskey(serverCreation)
    return { input: create.mock.calls[0][0], json }
  }
  const runGet = async (native) => {
    setPKC(native ? specNativePKC() : function PublicKeyCredential() {})
    const get = vi.fn().mockResolvedValue(assertion(native))
    setCreds({ create: vi.fn(), get })
    const json = await getPasskeyAssertion(serverRequest)
    return { input: get.mock.calls[0][0], json }
  }

  it('登錄：交給瀏覽器的選項相同，交給後端的欄位相同', async () => {
    const manual = await runCreate(false)
    const native = await runCreate(true)
    expect(plain(manual.input)).toEqual(plain(native.input))
    // 二進位欄位確實解成位元組（不是把 base64url 字串原樣交給瀏覽器）
    expect(manual.input.publicKey.user.id).toBeInstanceOf(ArrayBuffer)
    expect(manual.input.publicKey.excludeCredentials[1].id.byteLength).toBe(65)
    expect(manual.input.publicKey).not.toHaveProperty('origin')
    expect(backendView(manual.json, 'create')).toEqual(backendView(native.json, 'create'))
    expect(manual.json.response.attestationObject).toBe(enc(rand(164, 10)))
    expect(manual.json.response.transports).toEqual(['usb', 'nfc'])
  })

  it('驗證：交給瀏覽器的選項相同，交給後端的欄位相同', async () => {
    const manual = await runGet(false)
    const native = await runGet(true)
    expect(plain(manual.input)).toEqual(plain(native.input))
    expect(manual.input.publicKey.allowCredentials[0].id).toBeInstanceOf(ArrayBuffer)
    expect(backendView(manual.json, 'get')).toEqual(backendView(native.json, 'get'))
    expect(manual.json.response.signature).toBe(enc(rand(71, 14)))
    expect(manual.json.response.userHandle).toBe(enc(rand(64, 1)))
  })
})
