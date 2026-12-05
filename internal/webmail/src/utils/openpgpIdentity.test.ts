// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest"
import api from "./api"
import { isOpenPGPUnlocked } from "./openpgp"
import {
  forgetOpenPGPIdentity,
  generateBrowserOpenPGPIdentity,
  hasBrowserOpenPGP,
  unlockBrowserOpenPGP,
} from "./openpgpIdentity"

describe("openpgpIdentity", () => {
  afterEach(() => {
    forgetOpenPGPIdentity()
    vi.restoreAllMocks()
  })

  it("generates browser identity with sealed vault and unlocks without browser storage", async () => {
    let savedVault: unknown = null
    vi.spyOn(api, "uploadBrowserOpenPGP").mockImplementation(async (publicKey, vault, revocation) => {
      savedVault = vault
      return {
        fingerprint: "AABB",
        keyId: "1234",
        algorithm: "curve25519",
        bits: 256,
        userIds: ["Alice <alice@hermex.test>"],
        emails: ["alice@hermex.test"],
        createdAt: "2026-01-01T00:00:00Z",
        revoked: false,
        mode: "browser",
        hasVault: true,
        hasRevocation: !!revocation,
        publicKey,
      }
    })
    vi.spyOn(api, "getOpenPGPKey").mockResolvedValue({
      fingerprint: "AABB",
      keyId: "1234",
      algorithm: "curve25519",
      bits: 256,
      userIds: ["Alice <alice@hermex.test>"],
      emails: ["alice@hermex.test"],
      createdAt: "2026-01-01T00:00:00Z",
      revoked: false,
      mode: "browser",
      hasVault: true,
      hasRevocation: true,
      publicKey: "pub",
    })
    vi.spyOn(api, "getOpenPGPVault").mockImplementation(async () => savedVault as ReturnType<typeof api.getOpenPGPVault>)

    await generateBrowserOpenPGPIdentity({
      name: "Alice",
      email: "alice@hermex.test",
      algorithm: "curve25519",
      passphrase: "secret-password",
    })
    expect(isOpenPGPUnlocked()).toBe(true)
    expect(await hasBrowserOpenPGP()).toBe(true)

    forgetOpenPGPIdentity()
    expect(isOpenPGPUnlocked()).toBe(false)

    await unlockBrowserOpenPGP("secret-password")
    expect(isOpenPGPUnlocked()).toBe(true)
  })
})
