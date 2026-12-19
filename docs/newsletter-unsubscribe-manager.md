---
id: newsletter-unsubscribe-manager
title: Newsletter & One-Click Unsubscribe Manager (RFC 8058)
sidebar_label: Unsubscribe Manager
description: Manage mailing lists and newsletters in Webmail with strict RFC 8058 one-click HTTPS POST, RFC 2369/6068 mailto fallback, SSRF protection, and operator policies.
keywords: [RFC 8058, RFC 2369, RFC 2919, List-Unsubscribe, List-Unsubscribe-Post, newsletter manager, webmail]
---

# Newsletter & One-Click Unsubscribe Manager (RFC 8058)

hermEX includes a full-stack newsletter and mailing-list manager compliant with RFC 8058, RFC 2369, RFC 2919, and RFC 6068. Users can inspect every bulk sender grouped by `List-Id` or sender address, see message volume and weekly frequency, unsubscribe in one click, and archive, delete, or block existing traffic without leaving Webmail.

## How It Works

### Header Parsing and Grouping

The mailbox scanner inspects only `PR_TRANSPORT_MESSAGE_HEADERS` across the user's Inbox and custom folders (optionally including Archive and Spam). Raw message bodies are never opened during scanning.

- **RFC 2369 Section 2:** Parses comma-separated angle-bracket URIs (`<...>`), strips whitespace inside brackets and nested RFC 5322 comments, ignores fields that do not begin with `<`, stops parsing after malformed entries, and admits only `https`, `http`, and `mailto` schemes up to 4096 bytes.
- **RFC 2919:** Groups messages by normalized `List-Id` (`list:<id>`). Messages without `List-Id` fall back to normalized sender address (`sender:<email>`).
- **RFC 6068:** Validates `mailto:` targets to allow a single valid recipient email address and rejects CR/LF or null-byte header injection in `to`, `subject`, and `body`.

### Strict RFC 8058 DKIM Verification and Fallback Order

To prevent spoofed senders from triggering arbitrary POST requests, RFC 8058 Section 4 verification is enforced by default:

1. **One-Click HTTPS POST (`one_click`):** Available only when `List-Unsubscribe` carries an `https://` URI, `List-Unsubscribe-Post` equals `List-Unsubscribe=One-Click`, the server's own `Authentication-Results` header (matching the mail hostname `authserv-id`) reports `dkim=pass` for a domain `d`, and a `DKIM-Signature` header for that same domain covers both `list-unsubscribe` and `list-unsubscribe-post` in its `h=` tag. Foreign `Authentication-Results` headers are ignored.
2. **Email Fallback (`mailto`):** When strict one-click is unavailable or disabled by policy, hermEX falls back to sending an RFC 2369/6068 unsubscribe message through the standard outbound delivery pipeline.
3. **Web Link Fallback (`http_link`):** When neither one-click POST nor `mailto:` is permitted or present, Webmail displays a browser link using only `https://` or `http://` schemes with `noopener,noreferrer`.

### SSRF and Context-Isolation Guardrails

- The server never accepts an unsubscribe URL or `mailto:` destination from the browser request. Every unsubscribe call re-resolves the target from the stored message headers inside the authenticated user's own mailbox.
- Outbound RFC 8058 POST requests carry `Content-Type: application/x-www-form-urlencoded` and the exact body `List-Unsubscribe=One-Click`.
- Cookies, `Authorization`, and `Referer` headers are stripped.
- HTTP redirects (`3xx`) are refused.
- Dial-time IP validation blocks loopback, link-local, RFC 1918 private, RFC 6598 shared, multicast, and non-global address space unless an operator explicitly enables `allow_internal_http`.
- Shared mailbox access (`?owner=other`) is rejected with HTTP 403.

## Webmail Usage

### Subscriptions Page (`/subscriptions`)

Open **Subscriptions** in the Webmail sidebar to:

- View summary totals: senders, messages, one-click ready lists, and unsubscribed lists.
- Filter by sender name, email address, `List-Id`, status (`active`, `unsubscribed`, `manual_required`, `failed`, `blocked`), or folder scope (include Archive or Spam).
- Sort by message count, weekly frequency, most recent message, or display name.
- Click **Unsubscribe** on any row to confirm and optionally archive existing messages, move them to Trash, or block future mail from that sender.
- Select multiple rows to run bulk **Archive mail**, **Delete mail**, or **Block senders** actions.

### Email Reading View Banner

When opening a message with `List-Unsubscribe` headers in your own mailbox, a compact banner appears above the message body showing the available method, a DKIM verification badge when verified, and a confirmation dialog supporting archive, delete, and block cleanup options.

All unsubscribe status records (`active`, `unsubscribed`, `manual_required`, `failed`) are persisted per mailbox in SQLite (`subscription_actions`). No state is stored in `localStorage`.

## Operator Policy (Admin Panel, CLI, MCP)

System administrators manage global policy dynamically without restarting daemons.

| Setting                | Default | Range / Description                                                 |
|------------------------|---------|---------------------------------------------------------------------|
| `enabled`              | `true`  | Enables or disables Webmail unsubscribe endpoints and banners       |
| `allow_one_click_http` | `true`  | Allows outbound RFC 8058 HTTPS POST requests                        |
| `allow_mailto`         | `true`  | Allows RFC 2369 `mailto:` fallback delivery                         |
| `require_dkim`         | `true`  | Requires own `Authentication-Results` `dkim=pass` and `h=` coverage |
| `http_timeout_sec`     | `10`    | `2` to `30` seconds per outbound POST                               |
| `max_scan_messages`    | `2000`  | `100` to `10000` recent messages scanned per mailbox                |
| `allow_internal_http`  | `false` | Disables private-IP SSRF blocking (development/lab only)            |

### Admin Panel & REST API

- Web UI: **Settings -> Limits** (and **Limits**) contains the **Newsletter one-click unsubscribe (RFC 8058)** card (CSRF-protected, system administrators only).
- REST API:
  - `GET /admin/unsubscribe-settings`
  - `PUT /admin/unsubscribe-settings`

### CLI (`hermex-admin`)

```bash
hermex-admin -config /etc/hermex/config.json unsubscribe-settings
hermex-admin -config /etc/hermex/config.json unsubscribe-settings \
  --enabled=on --require-dkim=on --http-timeout=10 --max-scan=2000
```

### MCP Tools

- `show_unsubscribe_settings` (system read)
- `set_unsubscribe_settings` (system write)
- Included in `show_system_settings` under `unsubscribe_settings`.

## Horizontal Parity

Bulk archiving moves messages to the mailbox Archive folder, bulk deletion moves messages to Deleted Items, and sender blocking updates the user's directory recipient rules. IMAP, JMAP, EWS, ActiveSync, MAPI/HTTP, and SMTP delivery observe every change immediately with no restart required.

## Troubleshooting

- **One-click badge missing:** Confirm the incoming message contains both `List-Unsubscribe: <https://...>` and `List-Unsubscribe-Post: List-Unsubscribe=One-Click`, and that your server's own `Authentication-Results` header reports `dkim=pass` with a matching `DKIM-Signature` covering both headers.
- **HTTP 502 on unsubscribe:** The remote endpoint returned a non-2xx status, attempted a redirect, timed out, or resolved to a non-public IP address. Check `webmail` logs under `unsubscribe-one-click` and fall back to `mailto:` or the web link.
- **HTTP 403 on unsubscribe:** The operator disabled `enabled` in `unsubscribe_settings`, or the request attempted to target another user's mailbox.
