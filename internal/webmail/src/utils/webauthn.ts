// Browser WebAuthn helper utilities using native navigator.credentials APIs.

export interface ServerPublicKeyCredentialDescriptor {
  type: 'public-key'
  id: string
  transports?: string[]
}

export interface ServerCreationOptions {
  challenge: string
  rp: { id: string; name: string }
  user: { id: string; name: string; displayName: string }
  pubKeyCredParams: Array<{ type: 'public-key'; alg: number }>
  timeout: number
  attestation?: AttestationConveyancePreference
  excludeCredentials?: ServerPublicKeyCredentialDescriptor[]
  authenticatorSelection?: AuthenticatorSelectionCriteria
}

export interface ServerRequestOptions {
  challenge: string
  timeout: number
  rpId: string
  allowCredentials?: ServerPublicKeyCredentialDescriptor[]
  userVerification?: UserVerificationRequirement
}

export interface ClientRegistrationPayload {
  id: string
  rawId: string
  type: string
  transports?: string[]
  response: {
    clientDataJSON: string
    attestationObject: string
    transports?: string[]
  }
}

export interface ClientAssertionPayload {
  id: string
  rawId: string
  type: string
  response: {
    clientDataJSON: string
    authenticatorData: string
    signature: string
    userHandle?: string
  }
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    Boolean(navigator.credentials?.create) &&
    Boolean(navigator.credentials?.get)
  )
}

export function bufferToBase64url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf)
  let binary = ''
  for (const b of bytes) {
    binary += String.fromCharCode(b)
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

export function base64urlToBuffer(b64u: string): ArrayBuffer {
  const padLen = (4 - (b64u.length % 4)) % 4
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen)
  const raw = atob(b64)
  const out = new Uint8Array(raw.length)
  for (let i = 0; i < raw.length; i++) {
    out[i] = raw.charCodeAt(i)
  }
  return out.buffer
}

function mapDescriptors(
  list?: ServerPublicKeyCredentialDescriptor[],
): PublicKeyCredentialDescriptor[] | undefined {
  if (!list || list.length === 0) return undefined
  return list.map((d) => ({
    type: d.type,
    id: base64urlToBuffer(d.id),
    transports: d.transports as AuthenticatorTransport[] | undefined,
  }))
}

export async function createPasskeyCredential(
  opts: ServerCreationOptions,
): Promise<ClientRegistrationPayload> {
  const publicKey: PublicKeyCredentialCreationOptions = {
    challenge: base64urlToBuffer(opts.challenge),
    rp: opts.rp,
    user: {
      id: base64urlToBuffer(opts.user.id),
      name: opts.user.name,
      displayName: opts.user.displayName,
    },
    pubKeyCredParams: opts.pubKeyCredParams,
    timeout: opts.timeout,
    attestation: opts.attestation ?? 'none',
    excludeCredentials: mapDescriptors(opts.excludeCredentials),
    authenticatorSelection: opts.authenticatorSelection,
  }
  const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null
  if (!cred) {
    throw new Error('Passkey creation returned null')
  }
  const resp = cred.response as AuthenticatorAttestationResponse
  const transports = typeof resp.getTransports === 'function' ? resp.getTransports() : undefined
  return {
    id: cred.id,
    rawId: bufferToBase64url(cred.rawId),
    type: cred.type,
    transports,
    response: {
      clientDataJSON: bufferToBase64url(resp.clientDataJSON),
      attestationObject: bufferToBase64url(resp.attestationObject),
      transports,
    },
  }
}

export async function getPasskeyAssertion(
  opts: ServerRequestOptions,
): Promise<ClientAssertionPayload> {
  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: base64urlToBuffer(opts.challenge),
    timeout: opts.timeout,
    rpId: opts.rpId,
    allowCredentials: mapDescriptors(opts.allowCredentials),
    userVerification: opts.userVerification,
  }
  const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null
  if (!cred) {
    throw new Error('Passkey assertion returned null')
  }
  const resp = cred.response as AuthenticatorAssertionResponse
  const payload: ClientAssertionPayload = {
    id: cred.id,
    rawId: bufferToBase64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bufferToBase64url(resp.clientDataJSON),
      authenticatorData: bufferToBase64url(resp.authenticatorData),
      signature: bufferToBase64url(resp.signature),
    },
  }
  if (resp.userHandle && resp.userHandle.byteLength > 0) {
    payload.response.userHandle = bufferToBase64url(resp.userHandle)
  }
  return payload
}
