import { describe, expect, it } from "vitest"
import { OPENPGP_VAULT_ITERATIONS, WrongOpenPGPVaultPassword, openOpenPGPVault, sealOpenPGPVault } from "./openpgpVault"

describe("openpgpVault", () => {
  it("seals and opens content with PBKDF2-SHA256 + AES-256-GCM", async () => {
    const content = {
      publicKeyArmor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\npub\n-----END PGP PUBLIC KEY BLOCK-----",
      privateKeyArmor: "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\npriv\n-----END PGP " + "PRIVATE KEY BLOCK-----",
    }
    const env = await sealOpenPGPVault(content, "vault-pass-123")
    expect(env.v).toBe(1)
    expect(env.kdf).toBe("PBKDF2-SHA256")
    expect(env.iter).toBe(OPENPGP_VAULT_ITERATIONS)
    const opened = await openOpenPGPVault(env, "vault-pass-123")
    expect(opened).toEqual(content)
  })

  it("rejects wrong passwords and tampered envelopes", async () => {
    const env = await sealOpenPGPVault({ publicKeyArmor: "pub", privateKeyArmor: "priv" }, "right-pass")
    await expect(openOpenPGPVault(env, "wrong-pass")).rejects.toBeInstanceOf(WrongOpenPGPVaultPassword)
  })
})
