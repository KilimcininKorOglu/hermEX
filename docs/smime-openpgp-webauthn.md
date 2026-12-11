---
id: smime-openpgp-webauthn
title: End-to-End Encryption & Strong Auth (S/MIME, OpenPGP, 2FA & WebAuthn)
sidebar_label: S/MIME, OpenPGP & WebAuthn
sidebar_position: 16
description: Configure S/MIME 4.0 signing/encryption with CRL/OCSP verification, OpenPGP RFC 9580 and WKD key publishing, TOTP 2FA with app passwords, and FIDO2 WebAuthn passkeys across Webmail and Admin Panel.
keywords: [hermEX SMIME, SMIME 4.0, OpenPGP, RFC 9580, WKD, TOTP 2FA, app passwords, WebAuthn, FIDO2 passkey, Admin passkey]
---

# End-to-End Encryption & Strong Auth (S/MIME, OpenPGP, 2FA & WebAuthn)

hermEX provides end-to-end message cryptography (**S/MIME 4.0** and **OpenPGP + WKD**) in Webmail alongside hardware-backed multi-factor authentication (**TOTP 2FA**, per-protocol **App Passwords**, and **FIDO2/WebAuthn Passkeys**) with independent Relying Party handling across Webmail and Admin Panel hostnames.

---

## 1. S/MIME 4.0 Signing & Encryption (`RFC 8551`, `[MS-OXOSMIME]`)

Webmail supports both detached (`multipart/signed`) and opaque (`application/pkcs7-mime`) S/MIME messages, encrypting payloads with **AES-256-GCM** (S/MIME 4.0) or legacy **AES-256-CBC**:

- **Encrypted Key Vault**: Users upload PKCS#12/PEM certificates (`POST /api/v1/smime/certificate`) stored in an encrypted server vault (`GET /api/v1/smime/vault`) protected with their Webmail credentials, or manage local browser keys.
- **Recipient Discovery**: `GET /api/v1/smime/recipient` resolves public S/MIME certificates from published user certificates and prior signed correspondence.
- **Live Revocation Checking (CRL / OCSP)**: `POST /api/v1/smime/verify-signer` validates certificate chains, signature digests, Authority Information Access (OCSP), and CRL Distribution Points before marking a sender trusted.
- **Cipher Policy**: Administrators can toggle `SMIMECipher` (`aes-256-gcm` default vs `aes-256-cbc` for legacy Outlook interoperability) via **Admin -> Settings / TLS** or MCP `set_tls_mode`.
- **Verifiable Originals**: Mail stores preserve signed payloads verbatim (`PrSmimeOriginal`) so MIME normalization never breaks incoming S/MIME signatures across ActiveSync, EWS, MAPI/HTTP, IMAP, or Webmail.

---

## 2. OpenPGP (`RFC 9580`) & Web Key Directory (WKD)

- **Key Lifecycle**: Generate keys in-browser or server-assisted (`POST /api/v1/openpgp/generate`), upload armored keypairs (`POST /api/v1/openpgp/key`), download/store revocation certificates (`GET /api/v1/openpgp/revocation`), and manage external trusted public keys (`GET`/`POST`/`DELETE /api/v1/openpgp/keyring`).
- **Web Key Directory (`GET /.well-known/openpgpkey/`)**: When enabled on a domain (`openpgp_wkd` DNS CNAME / domain flag), hermEX serves users' public keys automatically over HTTPS WKD (`direct` and `advanced` methods) so Thunderbird, GPG, and external peers encrypt mail without manual key exchange.
- **Admin Recovery**: Administrators can inspect PGP enrollment metadata without touching private keys or clear a locked keypair when an employee loses their passphrase:

```bash
hermex-admin show-user-openpgp alice@example.com
hermex-admin clear-user-openpgp alice@example.com
```

---

## 3. TOTP 2FA, Recovery Codes & Client App Passwords (`RFC 6238`)

### Browser Sessions (Webmail & Admin Panel)

1. Users enroll Time-based One-Time Passwords (`RFC 6238`) under **Webmail Settings -> Security -> Two-Factor Authentication** (`/api/v1/account/2fa/begin`, `activate`, `disable`) and receive single-use recovery codes (`/api/v1/account/2fa/recovery-codes`).
2. Both **Webmail** (`/api/v1/auth/login` -> `/api/v1/auth/2fa/verify`) and **Admin Panel** (`/admin/login` -> `/admin/2fa/verify`) enforce 2FA fail-closed via pending HTTP-only sessions before granting access to mailboxes or administrative routes.

### Native Client Protocols (`AuthenticateClient`)

When 2FA is active on an account:
- All legacy password protocols (`IMAP`, `POP3`, `SMTP Submission`, `ManageSieve`, `CalDAV`/`CardDAV`, `JMAP`, `EWS`, `ActiveSync`, `MAPI/HTTP`, `RPC/HTTP`) reject the user's primary login password fail-closed (`directory.AuthenticateClient`).
- Users generate revocable protocol **App Passwords** in Webmail or authenticate via **OAuth2 / OIDC** (`XOAUTH2` / `OAUTHBEARER` / HTTP Bearer).
- Operators can reset a locked-out user's 2FA via Admin Panel (`/admin/ui/users/{email}`), REST (`DELETE /admin/users/{email}/2fa`), CLI (`hermex-admin clear-user-2fa alice@example.com`), or MCP (`clear_user_2fa`).

---

## 4. WebAuthn / FIDO2 Passkeys (Webmail & Admin Panel)

hermEX implements W3C WebAuthn Level 2/3 registration (`ES256`/`RS256` attestation), passwordless login (`UserVerification: required`), and 2FA assertion verification (`signCount` clone/rollback detection).

### Separate Relying Party IDs (`mail_hostname` vs `admin_hostname`)

Because WebAuthn binds passkey credentials to the browser's effective **Relying Party ID (`rpId`)**, a credential registered on `mail.example.com` cannot sign challenges for an isolated `admin.example.com` origin (unless both share a registrable domain suffix where `rpId` matches). To eliminate RP mismatches, hermEX runs independent self-enrollment flows on both surfaces:

| Surface | Registration Endpoints | Login & 2FA Endpoints | Status & Management |
|---|---|---|---|
| **Webmail** | `POST /api/v1/account/webauthn/register/begin`, `finish` | `POST /api/v1/auth/webauthn/login/begin\|finish`, `2fa/begin\|finish` | `GET /api/v1/account/webauthn`, `PATCH`/`DELETE /api/v1/account/webauthn/{id}` |
| **Admin Panel** | `POST /admin/webauthn/register/begin`, `finish` | `POST /admin/webauthn/login/begin\|finish`, `2fa/begin\|finish` | `GET /admin/webauthn/credentials`, `PATCH`/`DELETE /admin/webauthn/credentials/{id}`, `POST /admin/webauthn/recovery-codes` |

### Admin Panel Self-Enrollment Security Model

Open **Admin Panel -> Change Password & Passkeys** (`/admin/ui/change-password`) while signed in:

1. **CSRF + Password Step-Up**: Calling `/admin/webauthn/register/begin`, `DELETE /admin/webauthn/credentials/{id}`, or `POST /admin/webauthn/recovery-codes` requires an active admin session, a valid `X-CSRF-Token` header, and re-verification of the admin's current password (returning `401` on wrong password, `403` without CSRF).
2. **RP ID Awareness (`matchesCurrentRp`)**: `GET /admin/webauthn/credentials` returns `currentRpId` alongside each enrolled key's `rpId` and `matchesCurrentRp` boolean, clearly flagging credentials enrolled from a separate `mail.` origin versus the active `admin.` origin.
3. **Passwordless & Replay Protection**: Passwordless logins (`/admin/webauthn/login/finish` and `/api/v1/auth/webauthn/login/finish`) enforce the Authenticator Data `UV` (User Verified) bit (`UV=0` returns `401`) and strictly validate monotonic authenticator `signCount` (`cloned/rollback` counters are rejected with `401`).
4. **Admin Credential Recovery**: High-privilege admins can audit or revoke lost hardware keys for an account via `/admin/users/{email}/webauthn`, CLI (`list-user-webauthn`, `delete-user-webauthn`), or MCP (`list_user_webauthn`, `delete_user_webauthn`).
