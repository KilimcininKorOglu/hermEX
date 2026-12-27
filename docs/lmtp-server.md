---
title: LMTP Server (RFC 2033)
sidebar_label: LMTP Server
---

# LMTP Server (RFC 2033)

`hermex-mta` includes an RFC 2033 LMTP listener for synchronous local and cluster mailbox delivery from Postfix, Exim, or internal cluster pods.

## Protocol Semantics

- **Port restriction**: Startup rejects TCP port `25` per RFC 2033 section 5. The default listener in `install.sh` binds loopback only (`127.0.0.1:24`).
- **LHLO only**: Connections receive `220 <hostname> LMTP hermEX`. `HELO` and `EHLO` return `500 5.5.1 command not allowed in LMTP; use LHLO`.
- **Advertised capabilities**: `PIPELINING`, `ENHANCEDSTATUSCODES`, `8BITMIME`, `SMTPUTF8`, `CHUNKING`, `BINARYMIME`, `MT-PRIORITY`, `DSN`, `DELIVERBY`, `LIMITS`, `SIZE`, `STARTTLS`, `REQUIRETLS`, and `AUTH` (after TLS). `FUTURERELEASE` is not advertised on LMTP.
- **Per-recipient replies**: After `DATA` `.` or `BDAT <n> LAST`, the server emits and flushes one RFC 3463 enhanced status line per accepted `RCPT` in exact `RCPT` order, including duplicate recipients.
- **No external relay**: External recipients outside hosted domains are rejected with `550 5.7.1 relay denied`, even after successful `AUTH`.
- **Full delivery pipeline**: Accepted LMTP messages run antispam, ClamAV, auto-labeling, DLP, Anti-BEC, transport rules, central signatures, Sieve, quotas, public folders, message trace, journaling, VERP/reports, and Autocrypt processing.

## Configuration and Dynamic Policy

Infrastructure listen addresses live in `config.json`:

- `lmtp_addr`: Plaintext + `STARTTLS` TCP listen address (default `127.0.0.1:24` from `install.sh`; empty disables the listener).
- `lmtps_addr`: Optional implicit-TLS TCP listen address (empty disables the listener; requires TLS cert and key).

Runtime policy is stored in MariaDB (`lmtp_settings`) and polled by `hermex-mta` every minute without restart. Defaults are fail-closed:

- `enabled`: `false` (returns `421 4.3.2 LMTP service disabled` on connect).
- `auth_required`: `true` (accepts `AUTH PLAIN`/`LOGIN` with either a directory account holding SMTP privilege or username `hermex-lmtp` / `lmtp` with `internal_pod_secret`).
- `require_tls`: `true` (requires `STARTTLS` or implicit TLS before `MAIL FROM`).
- `allowed_cidrs`: `[]` (empty allows any client reaching the bound socket; non-empty restricts connections with `421 4.7.1 client not allowed`).

## Cross-Pod Delivery

When delivering to a remote cluster pod recipient, `hermex-mta` attempts the target pod's `servers.internal_lmtp_addr` over RFC 2033 LMTP (with `STARTTLS` and `AUTH PLAIN hermex-lmtp`) before falling back to `POST /_internal/cluster/deliver`. HTTP fallback runs only when `internal_lmtp_addr` is empty or the LMTP attempt fails before message body transfer completes.

## Management (UI, REST, CLI, MCP)

- **Admin Panel**: Open **Settings** (`/admin/ui/settings`), **Delivery** tab, **LMTP server** card.
- **REST API**: `GET /admin/lmtp/settings` and `PUT /admin/lmtp/settings` (system administrator only).
- **CLI**: `show-lmtp-settings` and `set-lmtp-settings --enabled=on|off --auth-required=on|off --require-tls=on|off --allowed-cidrs=127.0.0.1/32`.
- **MCP**: `show_lmtp_settings` and `set_lmtp_settings`.

## Postfix and Exim Examples

Postfix `main.cf`:

```text
virtual_transport = lmtp:inet:127.0.0.1:24
```

Exim router and transport:

```text
hermex_lmtp:
  driver = smtp
  protocol = lmtp
  hosts = 127.0.0.1
  port = 24
  allow_localhost = true
```
