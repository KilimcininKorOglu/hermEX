---
id: privacy-image-proxy-tracker-blocker
title: Privacy Image Proxy & Tracking Pixel Blocker
sidebar_label: Image Proxy & Tracker Blocker
description: Hide recipient IP and device details with an HMAC-signed Webmail remote image proxy, automatic 1x1 tracking pixel blocking, URL tracking parameter stripping, and operator policies.
keywords: [image proxy, tracking pixel blocker, privacy, utm stripping, SSRF, webmail]
---

# Privacy Image Proxy & Tracking Pixel Blocker

hermEX includes a server-side privacy protection layer for Webmail that hides recipient IP addresses and device fingerprints when viewing HTML email, neutralizes known and heuristic tracking pixels, and strips tracking query parameters from links and image URLs.

## How It Works

### HTML Rewriting and Tracker Blocking

When Webmail opens an HTML message (after S/MIME or OpenPGP decryption when applicable), the server parses the fragment safely and performs four operations:

1. **Tracker neutralization:** Removes `src`, `srcset`, `background`, and CSS `url(...)` references matching built-in tracker domains (such as `sendgrid.net`, `list-manage.com`, `mailgun.net`, `mandrillapp.com`, `awstrack.me`, `hubspotemail.net`, `mailtrack.io`), operator-defined blocked domains, tracker URL paths (`/track/open`, `/wf/open`, `/pixel.gif`, `/beacon`, `/collect`, etc.), explicit `1x1` dimensions, or hidden styles (`display:none`, `visibility:hidden`, `opacity:0`). Operator allowlist entries override built-in tracker rules.
2. **Tracking parameter stripping:** Removes known tracking keys (`utm_*`, `hsa_*`, `trk_*`, `fbclid`, `gclid`, `dclid`, `msclkid`, `yclid`, `twclid`, `ttclid`, `li_fat_id`, `igshid`, `mc_cid`, `mc_eid`, `_hsenc`, `_hsmi`, `mkt_tok`, `oly_anon_id`, `oly_enc_id`, `vero_id`, `rb_clickid`, `s_cid`, `wickedid`, `spm`, `ref_src`, `ref_url`) while preserving functional parameters and URL fragments.
3. **HMAC-signed image proxying:** Rewrites legitimate remote `http://` and `https://` image URLs (leaving `cid:` and `data:` inline images untouched) to `/api/v1/privacy/image-proxy?t=<token>`. Tokens expire after 1 hour and are bound with HMAC-SHA256 to the authenticated caller so one account cannot reuse another account's proxy link.
4. **Privacy banner reporting:** Returns the count of blocked trackers, removed tracking parameters, proxied images, and unique blocked domains so the Webmail reading view displays a concise status bar with expandable domain details.

### Proxy Fetch Security

The `/api/v1/privacy/image-proxy` endpoint never accepts raw `?url=` parameters and enforces strict defenses:

- Requires an active HttpOnly Webmail session (`401` if missing) and verifies token signature, expiry, and user binding (`403` on mismatch).
- Strips `Cookie`, `Authorization`, `Referer`, and `Accept-Language` headers and sends a neutral `User-Agent` (`hermEX-Image-Proxy/1.0`).
- Validates every request and up to `3` HTTP redirects with SSRF checks blocking loopback, link-local, RFC 1918 private, RFC 6598 shared, multicast, and non-global address space (unless `allow_internal_http` is enabled for lab environments).
- Verifies raster image magic bytes (`image/png`, `image/jpeg`, `image/gif`, `image/webp`, `image/avif`, `image/x-icon`) and rejects HTML, JavaScript, SVG, and oversized responses.
- Checks decoded image dimensions for PNG, JPEG, and GIF when `block_1x1_at_fetch` is enabled; `1x1` images return `204 No Content` with `X-Hermex-Tracker-Blocked: 1` and are cached.
- Serves allowed images with `Content-Security-Policy: sandbox; default-src 'none'`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- Uses a bounded in-memory TTL cache (up to 256 entries / 32 MiB) to reduce repeated upstream fetches.

## User Controls in Webmail

Per-user settings are stored in the mailbox (`PrWebmailSettings`, never `localStorage`) under **Settings -> Privacy & Security**:

- **Block tracking pixels and parameters** (default: enabled): Controls tracker pixel and parameter stripping for your mailbox.
- **Always require click to load remote images** (default: disabled): When enabled, even proxied remote images stay hidden until you click **Show images** (except senders on your safe-sender allowlist).

Both the primary reading view and In-Place Online Archive honor the same server-side protection and user preferences.

## Operator Policy (Admin Panel, CLI, MCP)

System administrators manage global defaults dynamically without restarting any daemon.

| Setting                 | Default   | Range / Description                                              |
|-------------------------|-----------|------------------------------------------------------------------|
| `enabled`               | `true`    | Enables or disables the Webmail privacy layer                    |
| `proxy_remote_images`   | `true`    | Rewrites legitimate remote images through the server proxy       |
| `block_trackers`        | `true`    | Blocks tracker domains, paths, `1x1` elements, and hidden images |
| `block_1x1_at_fetch`    | `true`    | Inspects fetched PNG/JPEG/GIF dimensions and blocks `1x1` pixels |
| `strip_tracking_params` | `true`    | Strips tracking query keys from links and image URLs             |
| `max_image_bytes`       | `5242880` | `65536` to `20971520` bytes (1 to 20 MB in Web UI)               |
| `http_timeout_sec`      | `10`      | `2` to `30` seconds per upstream fetch                           |
| `cache_ttl_sec`         | `3600`    | `0` to `86400` seconds (`0` disables caching)                    |
| `allow_internal_http`   | `false`   | Disables private-IP SSRF checks (development/lab only)           |
| `custom_block_domains`  | `[]`      | Up to 200 extra tracker domains (matches subdomains)             |
| `custom_allow_domains`  | `[]`      | Up to 200 domains overriding built-in tracker rules              |

### Admin Panel & REST API

- Web UI: **Settings -> Limits** (and **Limits**) contains the **Privacy image proxy and tracker blocker** card (CSRF-protected, system administrators only).
- REST API:
  - `GET /admin/privacy-proxy-settings`
  - `PUT /admin/privacy-proxy-settings`

### CLI (`hermex-admin`)

```bash
hermex-admin -config /etc/hermex/config.json privacy-proxy-settings
hermex-admin -config /etc/hermex/config.json privacy-proxy-settings \
  --enabled=on --proxy-remote=on --block-1x1=on --strip-params=on \
  --http-timeout=10 --cache-ttl=3600 \
  --block-domains=track.partner.example --allow-domains=cdn.trusted.example
```

### MCP Tools

- `show_privacy_proxy_settings` (system read)
- `set_privacy_proxy_settings` (system write)
- Included in `show_system_settings` under `privacy_proxy_settings`.

## Troubleshooting

- **Remote image fails with HTTP 415:** The upstream server returned HTML, SVG, or another non-raster format instead of PNG/JPEG/GIF/WebP/AVIF/ICO bytes.
- **Remote image returns HTTP 204:** The fetched image decoded as `1x1` (or matched a tracker URL) and was blocked with `X-Hermex-Tracker-Blocked: 1`. Add the domain to `custom_allow_domains` only if you intentionally trust it.
- **HTTP 502 on image fetch:** The upstream server timed out, exceeded `max_image_bytes`, redirected more than 3 times, or resolved to a blocked private/loopback IP address. Check `webmail` logs under `privacy-image-proxy`.
