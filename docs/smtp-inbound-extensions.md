# SMTP RRVS, NO-SOLICITING, XCLIENT, and greet_pause

hermEX supports four dynamic SMTP intake controls configured through `relay_settings` (Admin Panel, CLI, and MCP) and reloaded without restarting `hermex-mta`.

## RRVS (RFC 7293)

`RRVS` protects transactional senders from misdelivery to recycled mailboxes or aliases.

- `users.valid_since` and `aliases.valid_since` store Unix timestamps (seconds) set when accounts or aliases are created. Updating unrelated aliases preserves `valid_since` on kept aliases.
- Existing rows created before migration `0182` carry `valid_since = 0` (unknown).
- Standard RFC 2142 role accounts (`postmaster`, `abuse`, `hostmaster`, `webmaster`, `noc`, `security`, `usenet`, `news`, `uucp`, `ftp`, `mailer-daemon`) are exempt.
- Rejects malformed timestamps (including fractional seconds forbidden by RFC 7293 section 3.1) or invalid no-support actions with `501 5.5.4`.
- Rejects addresses assigned after the sender's timestamp with `550 5.7.17 mailbox owner has changed`.
- Unknown timestamps (`valid_since = 0`) are accepted by default, or rejected with `550 5.7.19` when `rrvs_reject_unknown` is enabled.
- Inspects both `RCPT TO ... RRVS=` and the `Require-Recipient-Valid-Since:` message header (ignoring the header for recipients that already passed the SMTP extension).

## NO-SOLICITING (RFC 3865)

- Default `no_soliciting_enabled` is `false` and `no_soliciting_keywords` is `[]` (no default filtering class per RFC 3865 section 2.8).
- When enabled, `EHLO` advertises `NO-SOLICITING` (with comma-separated keywords when configured).
- Validates `MAIL FROM ... SOLICIT=` against RFC 3865 section 2.2 ABNF (`<= 1000` characters, no whitespace).
- Rejects matching `SOLICIT=` parameters on `RCPT TO` and matching `Solicitation:` headers on `DATA`/`BDAT` with `550 5.7.1 SOLICIT=<matched>`.
- Records non-matching `SOLICIT=` keywords inside the `Received:` trace field comment per RFC 3865 section 2.6.

## XCLIENT (Postfix Protocol)

- Disabled by default (`xclient_trusted_cidrs: []`, `xclient_allow_login: false`).
- Advertised in `EHLO` only to peers matching `xclient_trusted_cidrs` (never on LMTP). Untrusted peers receive `550 5.7.1`.
- Supports `NAME`, `ADDR` (IPv4 or `IPV6:<addr>`), `PORT`, `PROTO` (`SMTP`/`ESMTP`), `HELO`, `DESTADDR`, `DESTPORT`, and `LOGIN` (RFC 1891 xtext decoding).
- `LOGIN` is rejected with `550 5.7.1` unless `xclient_allow_login` is `true`.
- Once `ADDR` overrides the peer IP, subsequent `XCLIENT` commands are rejected with `550 5.7.1`.
- Valid `XCLIENT` resets prior transaction state and returns `220 <hostname> ESMTP hermEX`.

## greet_pause (Sendmail Style)

- Disabled by default (`greet_pause_ms: 0`, valid range `0..15000`).
- Applies to plaintext port 25 sessions only; submission (587), LMTP, implicit TLS, and peers matching `greet_pause_exempt_cidrs` are exempt.
- Waits up to `greet_pause_ms` before emitting `220`. Any pre-greeting byte is rejected immediately with `554 5.7.1 pre-greeting traffic rejected` and recorded in `ipdefense`.

## Admin Panel, CLI, and MCP

- **Admin Panel**: Anti-spam and relay settings (`/admin/ui/antispam`, Relay section).
- **CLI**:

```bash
hermex-admin -config /etc/hermex/config.json set-relay-settings \
  --rrvs=on --rrvs-reject-unknown=off \
  --no-soliciting=on --no-soliciting-keywords=com.example:ADV \
  --xclient-trusted-cidrs=127.0.0.1/32 --xclient-allow-login=off \
  --greet-pause-ms=2000 --greet-pause-exempt-cidrs=127.0.0.1/32
```

- **MCP**: `set_relay_settings` (and `show_system_settings` under `relay`).
- Webmail and DNS settings are not changed by these controls.
