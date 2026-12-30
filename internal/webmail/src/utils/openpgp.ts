/**
 * Client-side OpenPGP operations backed by OpenPGP.js.
 *
 * Private keys stay strictly in page memory when unlocked and are never
 * persisted in browser storage.
 */
import type * as OpenPGPModule from "openpgp"
import { extractMimeBody } from "./smime"
import type { OpenPGPVaultContent } from "./openpgpVault"

let openpgpPromise: Promise<typeof OpenPGPModule> | null = null

function getOpenPGP(): Promise<typeof OpenPGPModule> {
  return (openpgpPromise ??= import("openpgp"))
}

export type OpenPGPAlgorithmOption = "curve25519" | "rsa4096"

export interface OpenPGPKeyMeta {
  fingerprint: string
  keyId: string
  algorithm: string
  bits: number
  userIds: string[]
  emails: string[]
  createdAt: string
  expiresAt?: string
  revoked: boolean
}

let unlockedPrivateKey: OpenPGPModule.PrivateKey | null = null
let unlockedPublicArmor: string | null = null

const utf8Encoder = new TextEncoder()
const utf8Decoder = new TextDecoder()

function crlf(s: string): string {
  return s.replace(/\r\n/g, "\n").replace(/\n/g, "\r\n")
}

function headerKind(line: string): "id" | "content" | null {
  const idx = line.indexOf(":")
  if (idx < 0) return null
  const name = line.slice(0, idx).toLowerCase().trim()
  if (name === "mime-version") return null
  return name.startsWith("content-") ? "content" : "id"
}

function splitIdentity(raw: string): { identity: string; inner: string } {
  const norm = crlf(raw)
  const cut = norm.indexOf("\r\n\r\n")
  if (cut < 0) return { identity: norm, inner: "" }
  const head = norm.slice(0, cut)
  const body = norm.slice(cut + 4)
  const idLines: string[] = []
  const contentLines: string[] = []
  let cur: "id" | "content" | null = null
  for (const line of head.split("\r\n")) {
    if (!(/^[ \t]/.test(line) && cur)) cur = headerKind(line)
    if (cur === "id") idLines.push(line)
    else if (cur === "content") contentLines.push(line)
  }
  const identity = idLines.length ? idLines.join("\r\n") + "\r\n" : ""
  const inner = (contentLines.length ? contentLines.join("\r\n") + "\r\n" : "") + "\r\n" + body
  return { identity, inner }
}

function randomBoundary(): string {
  const a = new Uint8Array(16)
  crypto.getRandomValues(a)
  return "hermex-pgp-" + Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("")
}

function extractEmailsFromUserIDs(uids: string[]): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const uid of uids) {
    const m = uid.match(/<([^>]+)>/)
    const raw = (m ? m[1] : uid).trim().toLowerCase()
    if (raw.includes("@") && !seen.has(raw)) {
      seen.add(raw)
      out.push(raw)
    }
  }
  return out
}

async function keyMeta(key: OpenPGPModule.Key): Promise<OpenPGPKeyMeta> {
  const info = key.getAlgorithmInfo()
  const exp = await key.getExpirationTime()
  const revoked = await key.isRevoked()
  const uids = key.getUserIDs()
  return {
    fingerprint: key.getFingerprint().toUpperCase(),
    keyId: key.getKeyID().toHex().toUpperCase(),
    algorithm: String(info.algorithm),
    bits: info.bits ?? (info.curve ? 256 : 0),
    userIds: uids,
    emails: extractEmailsFromUserIDs(uids),
    createdAt: key.getCreationTime().toISOString(),
    expiresAt: exp instanceof Date ? exp.toISOString() : undefined,
    revoked,
  }
}

export async function generateOpenPGPKeyPair(params: {
  name: string
  email: string
  algorithm: OpenPGPAlgorithmOption
  passphrase: string
  expiryDays?: number
}): Promise<{ publicKey: string; privateKey: string; revocationCertificate: string; info: OpenPGPKeyMeta }> {
  const openpgp = await getOpenPGP()
  const expSecs = params.expiryDays && params.expiryDays > 0 ? params.expiryDays * 86400 : 0
  const opts: OpenPGPModule.KeyOptions =
    params.algorithm === "rsa4096"
      ? { type: "rsa", rsaBits: 4096, userIDs: [{ name: params.name, email: params.email }], passphrase: params.passphrase, keyExpirationTime: expSecs }
      : { type: "ecc", curve: "curve25519Legacy", userIDs: [{ name: params.name, email: params.email }], passphrase: params.passphrase, keyExpirationTime: expSecs }
  const generated = await openpgp.generateKey({ ...opts, format: "armored" })
  const pubKey = await openpgp.readKey({ armoredKey: generated.publicKey })
  return {
    publicKey: generated.publicKey,
    privateKey: generated.privateKey,
    revocationCertificate: generated.revocationCertificate,
    info: await keyMeta(pubKey),
  }
}

export async function readOpenPGPPrivateKey(
  armoredKey: string,
  passphrase: string,
): Promise<{ content: OpenPGPVaultContent; info: OpenPGPKeyMeta }> {
  const openpgp = await getOpenPGP()
  const parsed = await openpgp.readPrivateKey({ armoredKey })
  const decrypted = parsed.isDecrypted() ? parsed : await openpgp.decryptKey({ privateKey: parsed, passphrase })
  const publicKeyArmor = decrypted.toPublic().armor()
  return {
    content: { publicKeyArmor, privateKeyArmor: armoredKey },
    info: await keyMeta(decrypted),
  }
}

export async function inspectOpenPGPPublicKey(armoredKey: string): Promise<OpenPGPKeyMeta> {
  const openpgp = await getOpenPGP()
  const key = await openpgp.readKey({ armoredKey })
  if (key.isPrivate()) throw new Error("expected a public OpenPGP key block")
  return keyMeta(key)
}

export async function restoreOpenPGPKey(content: OpenPGPVaultContent, passphrase: string): Promise<void> {
  const openpgp = await getOpenPGP()
  const parsed = await openpgp.readPrivateKey({ armoredKey: content.privateKeyArmor })
  const decrypted = parsed.isDecrypted() ? parsed : await openpgp.decryptKey({ privateKey: parsed, passphrase })
  await openpgp.readKey({ armoredKey: content.publicKeyArmor })
  unlockedPrivateKey = decrypted
  unlockedPublicArmor = content.publicKeyArmor
}

export function isOpenPGPUnlocked(): boolean {
  return unlockedPrivateKey !== null
}

export function getUnlockedPublicKeyArmor(): string | null {
  return unlockedPublicArmor
}

export function lockOpenPGP(): void {
  unlockedPrivateKey = null
  unlockedPublicArmor = null
}

function requireUnlockedPrivateKey(): OpenPGPModule.PrivateKey {
  if (!unlockedPrivateKey) throw new Error("unlock your OpenPGP key first")
  return unlockedPrivateKey
}

export async function signMimeOpenPGP(raw: string): Promise<string> {
  const openpgp = await getOpenPGP()
  const privKey = requireUnlockedPrivateKey()
  const { identity, inner } = splitIdentity(raw)
  const canonInner = crlf(inner)
  const msg = await openpgp.createMessage({ binary: utf8Encoder.encode(canonInner) })
  const sigArmor = await openpgp.sign({ message: msg, signingKeys: privKey, detached: true, format: "armored" })
  const b = randomBoundary()
  return (
    identity +
    "MIME-Version: 1.0\r\n" +
    `Content-Type: multipart/signed; micalg="pgp-sha256"; protocol="application/pgp-signature"; boundary="${b}"\r\n\r\n` +
    "This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\r\n\r\n" +
    `--${b}\r\n` +
    canonInner +
    `\r\n--${b}\r\n` +
    `Content-Type: application/pgp-signature; name="signature.asc"\r\n` +
    "Content-Description: OpenPGP digital signature\r\n" +
    `Content-Disposition: attachment; filename="signature.asc"\r\n\r\n` +
    crlf(sigArmor) +
    `\r\n--${b}--\r\n`
  )
}

export async function encryptMimeOpenPGP(raw: string, recipientPublicArmors: string[]): Promise<string> {
  if (recipientPublicArmors.length === 0) throw new Error("no OpenPGP recipient public keys")
  const openpgp = await getOpenPGP()
  const { identity, inner } = splitIdentity(raw)
  const encryptionKeys = await Promise.all(recipientPublicArmors.map((armoredKey) => openpgp.readKey({ armoredKey })))
  const msg = await openpgp.createMessage({ binary: utf8Encoder.encode(crlf(inner)) })
  const cipherArmor = await openpgp.encrypt({ message: msg, encryptionKeys, format: "armored" })
  const b = randomBoundary()
  return (
    identity +
    "MIME-Version: 1.0\r\n" +
    `Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${b}"\r\n\r\n` +
    "This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n\r\n" +
    `--${b}\r\n` +
    "Content-Type: application/pgp-encrypted\r\n" +
    "Content-Description: PGP/MIME version identification\r\n\r\n" +
    "Version: 1\r\n\r\n" +
    `--${b}\r\n` +
    `Content-Type: application/octet-stream; name="encrypted.asc"\r\n` +
    "Content-Description: OpenPGP encrypted message\r\n" +
    `Content-Disposition: inline; filename="encrypted.asc"\r\n\r\n` +
    crlf(cipherArmor) +
    `\r\n--${b}--\r\n`
  )
}

function parseTopContentType(raw: string): string {
  const norm = crlf(raw)
  const cut = norm.indexOf("\r\n\r\n")
  const head = cut >= 0 ? norm.slice(0, cut) : norm
  const lines = head.split("\r\n")
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].toLowerCase().startsWith("content-type:")) continue
    let val = lines[i].slice("content-type:".length).trim()
    while (i + 1 < lines.length && /^[ \t]/.test(lines[i + 1])) {
      i++
      val += " " + lines[i].trim()
    }
    return val
  }
  return ""
}

function splitMultipartSignedParts(raw: string): { signedContent: string; signatureArmor: string } | null {
  const norm = crlf(raw)
  const ct = parseTopContentType(norm)
  if (!ct.toLowerCase().startsWith("multipart/signed") || !ct.toLowerCase().includes("application/pgp-signature")) return null
  const m = ct.match(/boundary="?([^";]+)"?/i)
  if (!m) return null
  const dashB = "--" + m[1]
  const cut = norm.indexOf("\r\n\r\n")
  const body = cut >= 0 ? norm.slice(cut + 4) : norm
  const i1 = body.indexOf(dashB + "\r\n")
  if (i1 < 0) return null
  const contentStart = i1 + dashB.length + 2
  const i2 = body.indexOf("\r\n" + dashB, contentStart)
  if (i2 < 0) return null
  const signedContent = body.slice(contentStart, i2)
  const sigStart = i2 + dashB.length + 4
  const i3 = body.indexOf("\r\n" + dashB, sigStart)
  const sigPart = body.slice(sigStart, i3 < 0 ? undefined : i3)
  const sigCut = sigPart.indexOf("\r\n\r\n")
  const signatureArmor = sigCut >= 0 ? sigPart.slice(sigCut + 4).trim() : sigPart.trim()
  return { signedContent, signatureArmor }
}

function extractInlineArmorBlock(raw: string, beginMarker: string, endMarker: string): string | null {
  const start = raw.indexOf(beginMarker)
  if (start < 0) return null
  const end = raw.indexOf(endMarker, start)
  if (end < 0) return null
  return raw.slice(start, end + endMarker.length)
}

async function resolveVerificationResult(
  sigs: { keyID: OpenPGPModule.KeyID; verified: Promise<true> }[],
  verificationKeys: OpenPGPModule.PublicKey[],
): Promise<{ verified: boolean; signerFingerprint: string }> {
  for (const s of sigs) {
    try {
      await s.verified
      const matchingKey = verificationKeys.find((k) => k.getKeys(s.keyID).length > 0)
      return {
        verified: true,
        signerFingerprint: matchingKey ? matchingKey.getFingerprint().toUpperCase() : s.keyID.toHex().toUpperCase(),
      }
    } catch {
      // Try next signature or return unverified below.
    }
  }
  return { verified: false, signerFingerprint: sigs[0]?.keyID.toHex().toUpperCase() ?? "" }
}

export async function verifyMimeOpenPGP(
  raw: string,
  verificationKeyArmors: string[],
): Promise<{ signed: boolean; verified: boolean; signerFingerprint: string; inline: boolean; content?: string } | null> {
  const openpgp = await getOpenPGP()
  const verificationKeys = await Promise.all(verificationKeyArmors.map((armoredKey) => openpgp.readKey({ armoredKey })))
  const mimeParts = splitMultipartSignedParts(raw)
  if (mimeParts) {
    try {
      const msg = await openpgp.createMessage({ binary: utf8Encoder.encode(mimeParts.signedContent) })
      const signature = await openpgp.readSignature({ armoredSignature: mimeParts.signatureArmor })
      const res = await openpgp.verify({ message: msg, signature, verificationKeys })
      const verdict = await resolveVerificationResult(res.signatures, verificationKeys)
      return { signed: true, ...verdict, inline: false }
    } catch {
      return { signed: true, verified: false, signerFingerprint: "", inline: false }
    }
  }
  const clearBlock = extractInlineArmorBlock(raw, "-----BEGIN PGP SIGNED MESSAGE-----", "-----END PGP SIGNATURE-----")
  if (!clearBlock) return null
  try {
    const cleartextMessage = await openpgp.readCleartextMessage({ cleartextMessage: clearBlock })
    const res = await openpgp.verify({ message: cleartextMessage, verificationKeys })
    const verdict = await resolveVerificationResult(res.signatures, verificationKeys)
    return { signed: true, ...verdict, inline: true, content: cleartextMessage.getText() }
  } catch {
    return { signed: true, verified: false, signerFingerprint: "", inline: true }
  }
}

function signatureSummary(
  verdict: { signed?: boolean; verified?: boolean; signerFingerprint?: string } | null,
  inline: boolean,
) {
  return {
    signed: verdict?.signed ?? verdict !== null,
    verified: verdict?.verified ?? false,
    signerFingerprint: verdict?.signerFingerprint ?? "",
    inline,
  }
}

async function resolveDecryptedBody(
  inner: string,
  inline: boolean,
  signatures: OpenPGPModule.DecryptMessageResult["signatures"],
  verificationKeys: OpenPGPModule.Key[],
  verificationKeyArmors: string[],
): Promise<{ plaintext: string; isHtml: boolean; signed: boolean; verified: boolean; signerFingerprint: string; inline: boolean }> {
  if (!inline && splitMultipartSignedParts(inner)) {
    const innerVerify = await verifyMimeOpenPGP(inner, verificationKeyArmors)
    const body = extractMimeBody(inner)
    return { plaintext: body.body, isHtml: body.html, ...signatureSummary(innerVerify, false) }
  }
  const combined = signatures.length > 0 ? await resolveVerificationResult(signatures, verificationKeys) : null
  const summary = signatureSummary(combined, inline)
  if (inline) return { plaintext: inner, isHtml: false, ...summary }
  const body = extractMimeBody(inner)
  return { plaintext: body.body, isHtml: body.html, ...summary }
}

export async function decryptMimeOpenPGP(
  raw: string,
  verificationKeyArmors: string[],
): Promise<{ plaintext: string; isHtml: boolean; signed: boolean; verified: boolean; signerFingerprint: string; inline: boolean }> {
  const openpgp = await getOpenPGP()
  const privKey = requireUnlockedPrivateKey()
  const armorMsg = extractInlineArmorBlock(raw, "-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----")
  if (!armorMsg) throw new Error("no OpenPGP encrypted payload found")
  const inline = !parseTopContentType(raw).toLowerCase().includes("multipart/encrypted")
  const verificationKeys = await Promise.all(verificationKeyArmors.map((armoredKey) => openpgp.readKey({ armoredKey })))
  const message = await openpgp.readMessage({ armoredMessage: armorMsg })
  const dec = await openpgp.decrypt({ message, decryptionKeys: privKey, verificationKeys, format: "binary" })
  const inner = utf8Decoder.decode(dec.data)
  return resolveDecryptedBody(inner, inline, dec.signatures, verificationKeys, verificationKeyArmors)
}
