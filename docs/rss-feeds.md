---
id: rss-feeds
title: RSS and Atom Feed Folders
sidebar_label: RSS Feeds
sidebar_position: 38
description: Subscribe to RSS 2.0, RSS 1.0 (RDF), and Atom 1.0 feeds inside read-only mailbox folders behind SSRF protection.
keywords: [hermEX RSS, Atom feeds, read-only mail folder, SSRF protection, release notes feed]
---

# RSS and Atom Feed Folders

Users can subscribe to RSS 2.0, RSS 1.0 (RDF), and Atom 1.0 feeds directly in Webmail. Each subscription maps to a real read-only subfolder under the top-level **RSS Feeds** folder in the mailbox, so entries remain readable from Webmail, IMAP, EWS, MAPI, and JMAP.

## How Feed Folders Work

- Subscriptions live in the mailbox object store alongside ordinary folders.
- The top-level **RSS Feeds** container cannot be deleted through ordinary folder deletion calls.
- All RSS folders reject `AppendMessage`, `CopyMessage`, `MoveMessage`, and `.eml`/`.mbox` import operations with read-only errors (`403 Forbidden` in Webmail API).
- The XML parser rejects custom `<!ENTITY` declarations, strips non-`http(s)` links, and removes CR/LF/NUL characters from MIME headers.
- HTML entry bodies are rendered through the Webmail HTML sanitizer.
- Background sync performs conditional HTTP requests (`If-None-Match` and `If-Modified-Since`) and prunes older entries beyond the configured per-feed cap.

## SSRF Protection

All outbound feed fetches validate the initial URL, every redirect hop (maximum 3 redirects), and resolved DNS addresses through the shared SSRF guard. By default, non-HTTPS URLs, loopback addresses, RFC 1918 private ranges, link-local addresses, CGNAT, NAT64, and 6to4 addresses are rejected.

Operators can enable `allow_internal_http` only for trusted isolated lab environments.

## Webmail Endpoints

| Method   | Path                             | Purpose                                   |
|----------|----------------------------------|-------------------------------------------|
| `GET`    | `/api/v1/rss/settings`           | Return effective feed policy limits       |
| `GET`    | `/api/v1/rss/feeds`              | List subscribed feeds with unread counts  |
| `POST`   | `/api/v1/rss/feeds`              | Subscribe to a feed and run initial fetch |
| `PUT`    | `/api/v1/rss/feeds/{id}`         | Rename a feed or change refresh interval  |
| `DELETE` | `/api/v1/rss/feeds/{id}`         | Delete a subscription and its folder      |
| `POST`   | `/api/v1/rss/feeds/{id}/refresh` | Refresh one feed immediately              |
| `POST`   | `/api/v1/rss/refresh-all`        | Refresh all feeds in the mailbox          |

`GET /api/v1/mailboxes` marks the root container with `readOnly: true, kind: "rss-root"` and each subscribed feed folder with `readOnly: true, kind: "rss"`.

## Admin Panel, CLI, and MCP Parity

System administrators manage global RSS policy from **Admin Panel -> Limits & Policies -> RSS / Atom Feeds**.

### REST API

- `GET /admin/rss-settings`
- `PUT /admin/rss-settings`

### CLI

```bash
hermex-admin -config /etc/hermex/config.json rss-settings show
hermex-admin -config /etc/hermex/config.json rss-settings set \
  --enabled=on \
  --allow-internal-http=off \
  --http-timeout=10 \
  --min-refresh=300 \
  --default-refresh=3600 \
  --max-bytes=5242880 \
  --max-feeds=20 \
  --max-items=50
```

### MCP Tools

- `show_rss_settings`
- `set_rss_settings`
- `show_system_settings` (includes `rss_settings`)
