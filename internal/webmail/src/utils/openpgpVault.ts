/**
 * Password-sealed OpenPGP identity ("vault").
 *
 * The browser seals the passphrase-decrypted or armored OpenPGP key material
 * under a key derived from the user's password via WebCrypto PBKDF2-SHA256
 * (600,000 iterations) and AES-256-GCM, and persists only the sealed envelope
 * on the server. Browser storage is never touched.
 */
import type { VaultEnvelope } from "./smimeVault"

export interface OpenPGPVaultContent {
  publicKeyArmor: string
  privateKeyArmor: string
  revocationArmor?: string
}

export const OPENPGP_VAULT_ITERATIONS = 600_000

const AAD = new TextEncoder().encode("hermex-openpgp-vault-v1")

export class WrongOpenPGPVaultPassword extends Error {
  constructor() {
    super("the password does not open the stored OpenPGP key")
    this.name = "WrongOpenPGPVaultPassword"
  }
}

function toBase64(bytes: Uint8Array): string {
  const chunk = 0x8000
  const parts: string[] = []
  for (let i = 0; i < bytes.length; i += chunk) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + chunk)))
  }
  return btoa(parts.join(""))
}

function fromBase64(s: string): Uint8Array<ArrayBuffer> {
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

async function deriveKey(password: string, salt: Uint8Array<ArrayBuffer>, iter: number): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"])
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: iter },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  )
}

export async function sealOpenPGPVault(content: OpenPGPVaultContent, password: string): Promise<VaultEnvelope> {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const key = await deriveKey(password, salt, OPENPGP_VAULT_ITERATIONS)
  const plain = new TextEncoder().encode(JSON.stringify(content))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: AAD }, key, plain))
  return {
    v: 1,
    kdf: "PBKDF2-SHA256",
    iter: OPENPGP_VAULT_ITERATIONS,
    salt: toBase64(salt),
    iv: toBase64(iv),
    ct: toBase64(ct),
  }
}

export async function openOpenPGPVault(env: VaultEnvelope, password: string): Promise<OpenPGPVaultContent> {
  if (env.v !== 1 || env.kdf !== "PBKDF2-SHA256") throw new Error("unsupported OpenPGP key vault format")
  const key = await deriveKey(password, fromBase64(env.salt), env.iter)
  let plain: ArrayBuffer
  try {
    plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(env.iv), additionalData: AAD }, key, fromBase64(env.ct))
  } catch {
    throw new WrongOpenPGPVaultPassword()
  }
  return JSON.parse(new TextDecoder().decode(plain)) as OpenPGPVaultContent
}
