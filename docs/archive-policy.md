---
id: archive-policy
title: Encrypted Archive and Zip-Bomb Policy
sidebar_label: Archive Policy
sidebar_position: 44
description: Inspect .zip, .7z, .rar, .tar, .gz, .bz2, .zst, and Office zip containers for password protection, compression ratio, size, entry count, and nesting depth independently of ClamAV.
keywords: [hermEX archive policy, zip bomb, encrypted zip, 7z, rar, tar, DLP archive scanning]
---

# Encrypted Archive and Zip-Bomb Policy

hermEX inspects compressed attachments and inline archive parts across SMTP intake, LMTP, authenticated submission, fetchmail, milter, and stored-content writes (IMAP `APPEND`, EWS, MAPI, and canned response attachments) independently of ClamAV.

## Supported Formats and Checks

- **Formats:** `.zip` (including OOXML/ODF containers `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`), `.7z` (`bodgit/sevenzip`), `.rar` RAR4/RAR5 (`rardecode/v2`), `.tar`, `.gz`/`.tgz`, `.bz2`/`.tbz2`, and `.zst`/`.tzst`. Detection uses both file magic bytes and extensions/MIME types so renamed archives are still inspected.
- **Encryption detection:** Flags password-protected ZIP entries (bit 0 and WinZip AES method `99`), encrypted 7z headers/entries, and encrypted RAR headers/entries. When `exempt_office_encrypted` is enabled, encrypted Office zip containers skip the encryption check while remaining subject to zip-bomb limits.
- **Zip-bomb limits:** Tracks cumulative decompressed bytes (`max_uncompressed_bytes`), entry counts (`max_entries`), compression ratios above 64 KiB (`max_ratio`), and nested archive recursion depth (`max_depth`) using bounded stream readers so spoofed headers cannot exhaust memory.
- **Actions:** Both `encrypted_action` and `bomb_action` support `allow`, `warn` (adds `X-HermEX-Archive-Warning` after stripping forged inbound copies), `quarantine` (stores in `av_quarantine` with `Archive.Encrypted.*` or `Archive.ZipBomb.*` signature and notifies affected parties and admins), and `reject` (SMTP `550 5.7.1`, submission `ErrArchiveBlocked`).
- **DLP integration:** When a DLP rule sets `scan_attachments: true`, safe (unencrypted, within-limit) archive attachments are extracted up to the DLP budget and scanned for sensitive content.

## Defaults and Scope

Global settings live in `archive_policy_settings` and default to `enabled: true` with `warn` mode for both categories so existing mail flow is never silently blocked:

- `max_ratio`: `100` (allowed `2..10000`)
- `max_uncompressed_bytes`: `104857600` (100 MiB, allowed `65536..2147483648`)
- `max_entries`: `1000` (allowed `1..100000`)
- `max_depth`: `3` (allowed `1..16`)
- `exempt_office_encrypted`: `false`

Per-domain overrides live in `domain_archive_policies`. Removing a domain override restores inheritance of global settings. All daemons evaluate the database policy dynamically without restart.

## Admin Panel, CLI, and MCP Parity

Manage global defaults under **Admin Panel -> Quarantine -> Encrypted archive & zip-bomb policy**, and per-domain overrides under **Admin Panel -> Domains -> Archive policy override**.

| Surface  | Command / Endpoint                                                                         | Purpose                                     |
|----------|--------------------------------------------------------------------------------------------|---------------------------------------------|
| Admin UI | `POST /admin/ui/avquarantine/archive-policy`                                               | Save global archive policy (system admin)   |
| Admin UI | `PUT /admin/ui/domains/{domainID}/archive-policy`                                          | Set or clear domain override (system admin) |
| REST API | `GET/PUT /admin/av-quarantine/archive-policy`                                              | Read or update global archive policy        |
| REST API | `GET/PUT/DELETE /admin/domains/{domainID}/archive-policy`                                  | Read, override, or reset domain policy      |
| CLI      | `hermex-admin show-archive-policy` / `set-archive-policy`                                  | Inspect or update global policy             |
| CLI      | `hermex-admin show-domain-archive-policy <domain>`                                         | Show domain override and effective policy   |
| CLI      | `hermex-admin set-domain-archive-policy <domain> [flags...]`                               | Set domain override                         |
| CLI      | `hermex-admin reset-domain-archive-policy <domain>`                                        | Reset domain override to global inheritance |
| MCP      | `show_archive_policy` / `set_archive_policy`                                               | Read or update global policy                |
| MCP      | `show_domain_archive_policy` / `set_domain_archive_policy` / `reset_domain_archive_policy` | Manage domain overrides                     |

System administrators may modify global and domain policies. Quarantine operators and domain administrators (within their assigned domains) have read-only access to the policy settings.
