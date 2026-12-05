/**
 * Browser-mode OpenPGP identity lifecycle.
 *
 * Keys are sealed under the user's password via PBKDF2-SHA256 + AES-256-GCM
 * before leaving the browser and held in memory only while unlocked.
 */
import api, { type OpenPGPKeyInfo } from "./api"
import {
  generateOpenPGPKeyPair,
  lockOpenPGP,
  readOpenPGPPrivateKey,
  restoreOpenPGPKey,
  type OpenPGPAlgorithmOption,
} from "./openpgp"
import { openOpenPGPVault, sealOpenPGPVault } from "./openpgpVault"

let cachedBrowserVaultCheck: Promise<boolean> | null = null

async function checkHasBrowserOpenPGP(): Promise<boolean> {
  const res = await api.getOpenPGPKey()
  if ("hasKeys" in res) return false
  return res.mode === "browser" && res.hasVault
}

export async function hasBrowserOpenPGP(): Promise<boolean> {
  if (!cachedBrowserVaultCheck) {
    cachedBrowserVaultCheck = checkHasBrowserOpenPGP().catch((err: unknown) => {
      cachedBrowserVaultCheck = null
      throw err
    })
  }
  return cachedBrowserVaultCheck
}

export async function generateBrowserOpenPGPIdentity(params: {
  name: string
  email: string
  algorithm: OpenPGPAlgorithmOption
  passphrase: string
  expiryDays?: number
}): Promise<{ info: OpenPGPKeyInfo; revocationCertificate: string }> {
  const pair = await generateOpenPGPKeyPair(params)
  const content = {
    publicKeyArmor: pair.publicKey,
    privateKeyArmor: pair.privateKey,
    revocationArmor: pair.revocationCertificate,
  }
  const vault = await sealOpenPGPVault(content, params.passphrase)
  const res = await api.uploadBrowserOpenPGP(pair.publicKey, vault, pair.revocationCertificate)
  cachedBrowserVaultCheck = null
  await restoreOpenPGPKey(content, params.passphrase)
  return { info: res, revocationCertificate: pair.revocationCertificate }
}

export async function importBrowserOpenPGPIdentity(armoredPrivateKey: string, passphrase: string): Promise<OpenPGPKeyInfo> {
  const { content } = await readOpenPGPPrivateKey(armoredPrivateKey, passphrase)
  const vault = await sealOpenPGPVault(content, passphrase)
  const res = await api.uploadBrowserOpenPGP(content.publicKeyArmor, vault)
  cachedBrowserVaultCheck = null
  await restoreOpenPGPKey(content, passphrase)
  return res
}

export async function unlockBrowserOpenPGP(passphrase: string): Promise<void> {
  const env = await api.getOpenPGPVault()
  const content = await openOpenPGPVault(env, passphrase)
  await restoreOpenPGPKey(content, passphrase)
}

export async function removeOpenPGPIdentity(): Promise<void> {
  await api.deleteOpenPGPKey()
  cachedBrowserVaultCheck = null
  lockOpenPGP()
}

export function forgetOpenPGPIdentity(): void {
  cachedBrowserVaultCheck = null
  lockOpenPGP()
}
