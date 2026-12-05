import { describe, it, expect, vi, afterEach } from 'vitest'
import {
  base64urlToBuffer,
  bufferToBase64url,
  createPasskeyCredential,
  getPasskeyAssertion,
} from './webauthn'

describe('webauthn base64url helpers', () => {
  it('round-trips arbitrary byte sequences without padding', () => {
    const src = new Uint8Array([0, 255, 62, 63, 128, 1, 2, 3, 4])
    const encoded = bufferToBase64url(src)
    expect(encoded).not.toContain('=')
    expect(encoded).not.toContain('+')
    expect(encoded).not.toContain('/')
    const decoded = new Uint8Array(base64urlToBuffer(encoded))
    expect(Array.from(decoded)).toEqual(Array.from(src))
  })
})

describe('webauthn browser ceremonies', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('encodes navigator.credentials.create response for server verification', async () => {
    const rawId = new Uint8Array([10, 20, 30]).buffer
    const clientDataJSON = new Uint8Array([1, 2]).buffer
    const attestationObject = new Uint8Array([3, 4]).buffer
    const createMock = vi.fn().mockResolvedValue({
      id: 'ChQe',
      rawId,
      type: 'public-key',
      response: {
        clientDataJSON,
        attestationObject,
        getTransports: () => ['internal', 'hybrid'],
      },
    })
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: { create: createMock, get: vi.fn() },
    })

    const out = await createPasskeyCredential({
      challenge: bufferToBase64url(new Uint8Array([9, 8, 7])),
      rp: { id: 'hermex.test', name: 'hermEX' },
      user: {
        id: bufferToBase64url(new Uint8Array([1, 2, 3])),
        name: 'alice@hermex.test',
        displayName: 'Alice',
      },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      timeout: 60000,
    })

    expect(createMock).toHaveBeenCalledOnce()
    expect(out.rawId).toBe(bufferToBase64url(rawId))
    expect(out.transports).toEqual(['internal', 'hybrid'])
    expect(out.response.attestationObject).toBe(bufferToBase64url(attestationObject))
  })

  it('encodes navigator.credentials.get response including userHandle', async () => {
    const rawId = new Uint8Array([5, 6]).buffer
    const clientDataJSON = new Uint8Array([7, 8]).buffer
    const authenticatorData = new Uint8Array([9, 10]).buffer
    const signature = new Uint8Array([11, 12]).buffer
    const userHandle = new Uint8Array([13, 14]).buffer
    const getMock = vi.fn().mockResolvedValue({
      id: 'BQY',
      rawId,
      type: 'public-key',
      response: {
        clientDataJSON,
        authenticatorData,
        signature,
        userHandle,
      },
    })
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: { create: vi.fn(), get: getMock },
    })

    const out = await getPasskeyAssertion({
      challenge: bufferToBase64url(new Uint8Array([1, 2])),
      timeout: 60000,
      rpId: 'hermex.test',
      userVerification: 'required',
    })

    expect(getMock).toHaveBeenCalledOnce()
    expect(out.response.signature).toBe(bufferToBase64url(signature))
    expect(out.response.userHandle).toBe(bufferToBase64url(userHandle))
  })
})
