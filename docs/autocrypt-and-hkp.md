---
title: Autocrypt v1.1 and HKP Keyserver
---

# Autocrypt v1.1 and Read-Only HKP OpenPGP Keyserver

hermEX supports automatic OpenPGP key exchange using `Autocrypt` and `Autocrypt-Gossip` headers (Autocrypt Level 1.1) for Thunderbird, Delta Chat, and K-9 Mail compatibility, plus a read-only local HKP keyserver (`draft-shaw-openpgp-hkp-00`).

## Per-Domain and Per-User Controls

Both features are disabled per domain by default (`autocrypt_enabled = 0`, `hkp_enabled = 0`), matching WKD behavior:

- **Outbound `Autocrypt` header**: emitted on authenticated submissions when the sender's domain has `autocrypt_enabled = true` and the user has an OpenPGP identity with `autocryptEnabled` enabled (default `true` when an identity exists).
- **`prefer-encrypt`**: defaults to `nopreference` and can be switched to `mutual`.
- **`Autocrypt-Gossip`**: injected only inside encrypted `multipart/encrypted` payloads for `To`, `Cc`, and `Reply-To` recipients (never `Bcc`, never plaintext).

## Inbound Peer State Precedence

Inbound processing stores peer keys in the mailbox root property `PrAutocryptPeers` (`0x678B001F`), enforcing Autocrypt Level 1.1 rules:

- Skips `multipart/report`, multi-`From`, and spam/Junk deliveries.
- Discards all `Autocrypt` headers if more than one valid header appears.
- Enforces 10 KiB size cap, UTC future-date clamping, and effective-date monotonicity.
- Keeps `gossip_key` / `gossip_timestamp` separate from direct `Autocrypt` state.

Recipient key lookup order:

1. Explicit personal keyring (`PrOpenPGPKeyStore`).
2. Local published keys (`publishedOpenPGPKey`).
3. `PrAutocryptPeers` (direct key, then gossip key).

## Read-Only HKP Keyserver

The gateway routes `/.well-known/pks/` and `/pks/` to Webmail:

- `POST /pks/add` is refused with `403 Forbidden` (read-only).
- `GET /pks/lookup` and `GET /.well-known/pks/lookup` serve only keys in domains where `hkp_enabled = true`.
- Supports `op=get`, `op=index`, `op=vindex`, `options=mr` (`application/pgp-keys` / `text/plain`), `fingerprint=on|off`, and `exact=on|off`; unknown `op` returns `501 Not Implemented`.

Optional DNS discovery publishes the `_hkp._tcp.<domain>` SRV record (`0 1 443 <hostname>`) under the opt-in DNS sync group `hkp` (`DNSSyncGroupHKP`).

## Administration, Webmail, and Verification

- **Admin Panel / CLI / MCP / GitOps**: toggle via domain settings, `update-domain <domain> --autocrypt=on|off --hkp=on|off`, domain MCP tools, and GitOps domain YAML.
- **Webmail API & UI**: `PUT /api/v1/openpgp/autocrypt/settings`, `GET /api/v1/openpgp/autocrypt/peers`, `DELETE /api/v1/openpgp/autocrypt/peers`, `POST /api/v1/openpgp/autocrypt/recommend`; Settings exposes toggles and peer list, Compose displays recommendation status (`encrypt`, `available`, `discourage`, `disable`).
- **Live E2E**: `scripts/e2e/autocrypt_hkp_test.py`.
