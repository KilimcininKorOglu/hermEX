---
title: security.txt (RFC 9116)
sidebar_label: security.txt (RFC 9116)
---

# `security.txt` (RFC 9116)

hermEX publishes RFC 9116 vulnerability disclosure files directly at the `hermex-gateway` TLS front door, with global defaults (`domain_id = 0`), optional per-domain overrides (`domain_id > 0`), and OpenPGP cleartext signature support.

## Served Endpoints

- `GET/HEAD /.well-known/security.txt`: returns `text/plain; charset=utf-8` with `Cache-Control: no-cache` and `X-Content-Type-Options: nosniff`. Returns `404` when disabled, expired, or requested for an unknown `Host`. Other HTTP methods return `405`.
- `GET/HEAD /security.txt`: returns `301 Moved Permanently` redirecting to `/.well-known/security.txt` when enabled (RFC 9116 Section 3), or `404` when disabled.
- `GET/HEAD /.well-known/security-pgp-key.asc`: serves the ASCII-armored public signing key (`application/pgp-keys; charset=utf-8`) when present and enabled. Private keys are never served.

## Signing Modes (RFC 9116 Section 2.3)

- `unsigned` (default): serves the rendered RFC 9116 plain-text fields.
- `managed`: generates (`curve25519` or `rsa4096`) or imports a passphrase-protected OpenPGP signing keypair encrypted at rest with `key_secret`, clearsigns the rendered document (`Hash: SHA256`, CRLF), and optionally emits `Encryption: https://<host>/.well-known/security-pgp-key.asc`.
- `presigned`: stores and serves an offline air-gapped OpenPGP cleartext signature block verbatim after enforcing RFC 9116 Section 5.4 limits (32 KB, 1000 lines, 2048 bytes per line), required `Contact:` and single future RFC 3339 `Expires:` fields, and optional cryptographic verification when a matching public key is supplied.

## Host Resolution & Validation Rules

- Hosted domains (and active domain aliases) match their per-domain override when present, even when `enabled` is `false`; otherwise they fall back to the global policy.
- `cfg.Hostname` and `cfg.AdminHostname` serve the global policy with `Canonical: https://<host>/.well-known/security.txt` when `auto_canonical` is enabled.
- `Contact` requires `mailto:`, `tel:`, or `https://`. Web URIs in `Canonical`, `Encryption`, `Policy`, `Acknowledgments`, and `Hiring` must use `https://` (`Encryption` also allows `openpgp4fpr:` and `dns:`). Inline PGP keys inside `Encryption` are rejected.
- `Expires` must be a future RFC 3339 timestamp within `366` days. Expired files automatically stop serving (`404`).

## Management (UI, REST, CLI, MCP)

- **Admin Panel**: Open **Security Center** (`/admin/ui/security-center`) to manage global settings, domain overrides, signing keys, and rendered previews. (Read-only system admins can inspect; full system admins can modify.)
- **REST API** (system scope for `domain_id=0`; domain scope allowed for `domain_id>0`):
  - `GET /admin/security-txt?domain_id=0|N`, `PUT /admin/security-txt`, `DELETE /admin/security-txt?domain_id=N`
  - `GET /admin/security-txt/overrides`
  - `POST /admin/security-txt/key/generate`, `POST /admin/security-txt/key/import`, `DELETE /admin/security-txt/key?domain_id=0|N`
  - `GET /admin/security-txt/preview?domain_id=0|N&host=<fqdn>`
- **CLI (`hermex-admin`)**: `show-security-txt`, `list-security-txt-overrides`, `set-security-txt`, `delete-security-txt-override`, `generate-security-txt-key`, `import-security-txt-key`, `delete-security-txt-key`, `preview-security-txt`.
- **MCP**: `show_security_txt`, `list_security_txt_overrides`, `set_security_txt`, `delete_security_txt_override`, `generate_security_txt_key`, `import_security_txt_key`, `delete_security_txt_key`, `preview_security_txt`.
