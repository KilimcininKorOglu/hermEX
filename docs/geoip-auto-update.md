---
id: geoip-auto-update
title: Automatic GeoIP MMDB Updates
sidebar_label: GeoIP Auto-Update
sidebar_position: 45
description: Periodically download MaxMind GeoLite2/GeoIP2 or custom-URL MMDB databases per pod with mandatory SHA-256 verification, encrypted license key storage, SSRF protection, and atomic reload.
keywords: [hermEX GeoIP, MMDB, MaxMind, GeoLite2, SHA-256, SSRF, security center]
---

# Automatic GeoIP MMDB Updates

hermEX keeps its offline MaxMind `.mmdb` reader (`internal/geoip/mmdb.go`) and adds an optional per-pod updater worker inside `hermex-admin serve`. Automatic updates default to `enabled: false`, so no outbound HTTP requests happen until a system administrator configures a source.

## Source Modes and Security Controls

- **MaxMind mode (`source_mode: "maxmind"`):** Supports `GeoLite2-City`, `GeoLite2-Country`, `GeoIP2-City`, `GeoIP2-Country`, and `GeoLite2-ASN`. The updater downloads `download?suffix=tar.gz.sha256` and `download?suffix=tar.gz` using HTTP Basic Auth (`account_id:license_key`). The license key is encrypted at rest with `key_secret` (AES-GCM, `geoip-license-key` context) and is never returned by API, UI, CLI status, or MCP responses.
- **Custom URL mode (`source_mode: "custom_url"`):** Accepts a direct `.mmdb` or `.tar.gz` URL. Fail-closed verification requires either `checksum_url` or a pinned 64-character `expected_sha256` before saving or downloading.
- **SSRF protection and redirects:** Outbound downloads use `ssrfguard.ValidateURL` and `ssrfguard.GuardedDial`. By default, `allow_internal_url` is `false` (HTTPS only, public IPs only). Administrators may explicitly enable `allow_internal_url` for intranet mirrors. Redirects (up to 5 hops, used by MaxMind CDN) are re-validated on every hop and strip the `Authorization` header whenever the host changes.
- **Verification and atomic reload:** Downloaded payloads are bounded to 256 MiB, verified against SHA-256 using constant-time comparison, unpacked safely, validated with `geoip.ValidateMMDB`, written via atomic temp-file + `fsync` + `rename`, and reloaded via `geoip.Reload`. Other daemons observe the new file metadata automatically on the next lookup.

## Multi-Pod Behavior

In multi-pod deployments, each pod's `hermex-admin serve` worker updates its own local target path (configured `geoip_mmdb_path` in Security Center, or `<data_dir>/geoip/<edition>.mmdb` when unset) every 15 minutes once `interval_hours` elapses or the local file is missing. Per-pod outcomes (`last_attempt_at`, `last_success_at`, `last_sha256`, `last_size_bytes`, `last_error`) are stored in `geoip_update_status`.

## Admin Panel, CLI, and MCP Parity

Manage automatic updates under **Admin Panel -> Security Center -> Automatic GeoIP MMDB Updates**.

| Surface  | Command / Endpoint                            | Purpose                                        |
|----------|-----------------------------------------------|------------------------------------------------|
| Admin UI | `POST /admin/ui/security-center/geoip`        | Save updater settings (system admin, CSRF)     |
| Admin UI | `POST /admin/ui/security-center/geoip/update` | Trigger immediate download and reload          |
| REST API | `GET /admin/security-center/geoip`            | Read masked settings and per-pod statuses      |
| REST API | `PUT /admin/security-center/geoip`            | Merge updater settings (blank key keeps saved) |
| REST API | `POST /admin/security-center/geoip/update`    | Run immediate update on this pod               |
| CLI      | `hermex-admin show-geoip-update`              | Print masked settings and per-pod statuses     |
| CLI      | `hermex-admin set-geoip-update [flags...]`    | Update GeoIP updater configuration             |
| CLI      | `hermex-admin update-geoip-now`               | Download, verify, and reload locally           |
| MCP      | `show_geoip_update` / `set_geoip_update`      | Read or update updater settings                |
| MCP      | `run_geoip_update`                            | Trigger immediate local update                 |
