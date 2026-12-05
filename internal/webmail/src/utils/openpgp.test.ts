// @vitest-environment node
import { describe, expect, it } from "vitest"
import {
  decryptMimeOpenPGP,
  encryptMimeOpenPGP,
  generateOpenPGPKeyPair,
  inspectOpenPGPPublicKey,
  isOpenPGPUnlocked,
  lockOpenPGP,
  readOpenPGPPrivateKey,
  restoreOpenPGPKey,
  signMimeOpenPGP,
  verifyMimeOpenPGP,
} from "./openpgp"

describe("openpgp client utilities", () => {
  it("generates Curve25519 keys, signs, encrypts, decrypts, and verifies PGP/MIME", async () => {
    const alice = await generateOpenPGPKeyPair({
      name: "Alice",
      email: "alice@hermex.test",
      algorithm: "curve25519",
      passphrase: "alice-strong-password",
    })
    const bob = await generateOpenPGPKeyPair({
      name: "Bob",
      email: "bob@hermex.test",
      algorithm: "curve25519",
      passphrase: "bob-strong-password",
    })
    expect(alice.info.fingerprint).toHaveLength(40)
    expect(alice.revocationCertificate).toContain("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    await expect(inspectOpenPGPPublicKey(alice.privateKey)).rejects.toThrow()

    const aliceParsed = await readOpenPGPPrivateKey(alice.privateKey, "alice-strong-password")
    await restoreOpenPGPKey(aliceParsed.content, "alice-strong-password")
    expect(isOpenPGPUnlocked()).toBe(true)

    const raw =
      "From: alice@hermex.test\r\n" +
      "To: bob@hermex.test\r\n" +
      "Subject: PGP Test\r\n" +
      "Content-Type: text/plain; charset=utf-8\r\n\r\n" +
      "Hello OpenPGP!\r\n"

    const signed = await signMimeOpenPGP(raw)
    expect(signed).toContain('protocol="application/pgp-signature"')
    const verifyRes = await verifyMimeOpenPGP(signed, [alice.publicKey])
    expect(verifyRes?.verified).toBe(true)
    expect(verifyRes?.signerFingerprint).toBe(alice.info.fingerprint)

    const encrypted = await encryptMimeOpenPGP(signed, [bob.publicKey, alice.publicKey])
    expect(encrypted).toContain('protocol="application/pgp-encrypted"')

    const bobParsed = await readOpenPGPPrivateKey(bob.privateKey, "bob-strong-password")
    await restoreOpenPGPKey(bobParsed.content, "bob-strong-password")
    const dec = await decryptMimeOpenPGP(encrypted, [alice.publicKey])
    expect(dec.signed).toBe(true)
    expect(dec.verified).toBe(true)
    expect(dec.plaintext).toContain("Hello OpenPGP!")

    lockOpenPGP()
    expect(isOpenPGPUnlocked()).toBe(false)
  })
})
