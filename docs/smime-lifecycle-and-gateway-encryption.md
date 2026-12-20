---
id: smime-lifecycle-and-gateway-encryption
title: Automated S/MIME Lifecycle & Gateway Encryption
sidebar_label: S/MIME Lifecycle & Gateway
description: Automate user S/MIME certificate enrollment and renewal (RFC 8823 ACME email-reply-00, RFC 7030 EST, RFC 8894 SCEP) and enforce rule-based outbound gateway encryption with S/MIME and OpenPGP.
keywords: [S/MIME, RFC 8823, ACME email-reply-00, EST, RFC 7030, SCEP, RFC 8894, SMIMEA, OPENPGPKEY, WKD, gateway encryption]
---

# Automated S/MIME Lifecycle & Gateway Encryption

hermEX automates user S/MIME certificate issuance and renewal and encrypts outbound mail to selected partner domains or addresses at the server layer.

## Supported Certificate Enrollment Protocols

| Protocol     | RFC                         | Authentication & Flow                                                                                                                                                                                                                                                                                                                        |
|--------------|-----------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `acme_email` | RFC 8823 (`email-reply-00`) | Creates an ACME order with ECDSA P-256 JWS (optional External Account Binding), intercepts the inbound `Subject: ACME: <token-part1>` + `Auto-Submitted: auto-generated` message at the MTA without cluttering the user's inbox, sends a DKIM-signed `-----BEGIN ACME RESPONSE-----` reply, finalizes the CSR, and installs the certificate. |
| `est`        | RFC 7030                    | Sends PKCS#10 CSRs to `/simpleenroll` or `/simplereenroll` using `none`, HTTP `basic`, or `mtls` client certificates and parses PKCS#7 CertsOnly responses.                                                                                                                                                                                  |
| `scep`       | RFC 8894                    | Fetches the CA certificate via `?operation=GetCACert`, wraps an RSA-2048 CSR and optional `challengePassword` inside a signed enveloped `PKIOperation` PKCSReq, and processes issued or pending `CertRep` replies.                                                                                                                           |

Server-mode certificates are stored inside `PrSmimeIdentity` encrypted with the per-mailbox `smime-p12-at-rest-v2` key derivation (`HMAC-SHA256(webmail_secret, "smime-p12-at-rest-v2" || mailboxGUID)`), matching Webmail directly. Existing browser-vault identities (`Mode: "browser"`) are preserved unless `force=true` is explicitly requested (`status: "skipped_browser"`).

All private keys, EAB HMAC keys, EST passwords, SCEP challenge passwords, and pending enrollment private keys are wrapped at rest with AES-GCM via `key_secret` and redacted from API, CLI, and MCP responses.

## Gateway Automatic Outbound Encryption

Administrators define `gateway_encryption_rules` scoped globally (`domain_id: 0`) or per sender domain, matching either `partner_domain` or an exact `partner_email`:

- **Mode**: `smime`, `openpgp`, or `auto` (tries S/MIME first, then OpenPGP).
- **Policy**: `require` (fail-closed `5.7.1` when no usable key is found) or `opportunistic` (falls back to plaintext and logs the event).
- **Optional Flags**: `auto_sign` (signs with the sender's unlocked server-mode identity before encrypting), `encrypt_sent_copy` (adds the sender's own public key so Sent Items remain readable), and cipher selection (`aes-256-gcm` or `aes-256-cbc`).

### Key Discovery Order

1. Administrator-pinned keys in `gateway_partner_keys` (`partner_store`).
2. Local user published S/MIME certificates or OpenPGP public keys (`local_user`).
3. DNS `SMIMEA` (RFC 8162, `._smimecert.<domain>`) or `OPENPGPKEY` (RFC 7929, `._openpgpkey.<domain>`) records (`dns_smimea`, `dns_openpgpkey`).
4. OpenPGP Web Key Directory (`wkd`) fetched through `ssrfguard.Client(false)` (advanced URL first, then direct URL).

## Administration Surfaces

- **Admin Panel**: `/admin/ui/smime-gateway` manages issuer profiles, manual enrollments, gateway rules, pinned partner keys, and encryption audit events.
- **Webmail Settings**: `GET /api/v1/smime/lifecycle` and `POST /api/v1/smime/lifecycle/renew` show the active issuer status and trigger renewal without storing credentials in `localStorage`.
- **CLI**: `hermex-admin` exposes `list-smime-issuers`, `create-smime-issuer`, `update-smime-issuer`, `delete-smime-issuer`, `list-smime-user-certs`, `enroll-smime-user`, `list-gateway-encryption-rules`, `create-gateway-encryption-rule`, `update-gateway-encryption-rule`, `delete-gateway-encryption-rule`, `list-gateway-partner-keys`, `upsert-gateway-partner-key`, `delete-gateway-partner-key`, and `list-gateway-encryption-events`.
- **MCP**: Matching tools (`list_smime_issuers`, `create_smime_issuer`, `update_smime_issuer`, `delete_smime_issuer`, `list_smime_user_certs`, `enroll_smime_user`, `list_gateway_encryption_rules`, `create_gateway_encryption_rule`, `update_gateway_encryption_rule`, `delete_gateway_encryption_rule`, `list_gateway_partner_keys`, `upsert_gateway_partner_key`, `delete_gateway_partner_key`, `list_gateway_encryption_events`) are available on `/admin/mcp`.

## Observability

- `hermex_smime_enrollments_total{protocol,outcome}`
- `hermex_gateway_encryptions_total{protocol,outcome}`
- `hermex_smime_expiring_certs`

The background renewal worker inside `hermex-admin` runs hourly under the `hermex_smime_lifecycle` distributed lock and renews active certificates inside each profile's `renew_before_days` window.
