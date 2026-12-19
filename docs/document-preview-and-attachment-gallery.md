---
id: document-preview-and-attachment-gallery
title: Sandboxed Document Preview & Attachment Gallery
sidebar_label: Document Preview & Gallery
description: Preview PDF, Office, EML, ICS, VCF, source code, and image attachments inside a strict sandbox with optional ONLYOFFICE Docs integration and a conversation-wide Attachment Gallery.
---

# Sandboxed Document Preview & Attachment Gallery

hermEX provides a pure-Go, zero-dependency sandboxed document preview engine in Webmail together with optional read-only ONLYOFFICE Docs integration and a conversation-wide Attachment Gallery.

## Supported Formats

| Category    | Formats                                                  | Rendering Engine                                                                                                                                                                                                        |
|-------------|----------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Documents   | `.pdf`, `.docx`, `.xlsx`, `.pptx`                        | Native PDF viewer with extracted text toggle; ZIP-budgeted pure-Go OOXML parser for headings, lists, tables, inline raster media, multi-sheet tables, and ordered slides with notes; optional read-only ONLYOFFICE Docs |
| Images      | `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.bmp`, `.ico` | Magic-byte verified inline raster display (SVG and SVGZ blocked)                                                                                                                                                        |
| Code & Text | 40+ extensions plus `Dockerfile` and `Makefile`          | Single-pass HTML syntax highlighter with line cap (`max_code_lines`) and copy-to-clipboard                                                                                                                              |
| Mail & PIM  | `.eml`, `.ics`, `.vcf`                                   | Depth-capped RFC 5322 preview with stripped scripts/styles/frames, iCalendar event cards with one-click calendar import, and vCard contact/group cards with one-click contact import                                    |

## Security Model

- **Strict browser sandbox:** Server-rendered preview HTML ships with a Content Security Policy `<meta>` tag (`default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';`) and renders inside an `<iframe sandbox="">` element with scripts, forms, navigation, and same-origin access disabled.
- **Magic-byte verification & decompression budgets:** Formats are validated by content signatures (PDF `%PDF-`, OOXML ZIP markers, `BEGIN:VCALENDAR`, `BEGIN:VCARD`, raster sniffing, and NUL-free UTF-8). Archive expansion is capped per entry and total bytes, and embedded `.eml` parsing is capped at depth 2.
- **HTML & URI sanitization:** Embedded `.eml` HTML bodies strip active tags (`script`, `style`, `iframe`, `object`, `embed`, `form`, `img`), inline event handlers (`on*`), and `javascript:`/`vbscript:`/`data:` URIs.
- **Optional ONLYOFFICE Docs:** When enabled, the server signs a short-lived HMAC fetch token (5 minutes) for `/api/v1/mail/attachment/signed/{token}` and returns a read-only (`mode: "view"`, `edit: false`) editor configuration optionally signed with an HS256 JWT. The ONLYOFFICE URL is validated against SSRF rules (`onlyoffice_allow_internal` defaults to `false`), and the JWT secret is stored encrypted with AES-256-GCM at rest and never returned in API, CLI, or MCP responses. If ONLYOFFICE fails to load, Webmail falls back automatically to the built-in sandbox viewer.
- **Authorization:** Preview, gallery, and ZIP endpoints enforce mailbox authentication, shared mailbox delegation (`?owner=`, `FrightsReadAny`), private-item filtering, and per-format policy toggles.

## Conversation Attachment Gallery

Open the Attachment Gallery from the toolbar or attachment list inside a message, or directly from the Conversations view. It gathers attachments across readable messages belonging to the same conversation (`Inbox`, `Sent`, `Archive`, `Conversation History`, and custom mail folders) and supports:

- Category filters (`All`, `Documents`, `Images`, `Code`, `Mail & PIM`, `Other`) and filename/subject/sender search.
- Prev/Next lightbox previewing across filtered attachments.
- Single-file downloads and multi-select or full-conversation ZIP download (`POST /api/v1/mail/conversation-attachments/zip`, up to 100 files / 100 MB, automatic duplicate filename numbering).

## Configuration & Management Surfaces

All policy settings live in the MariaDB `document_preview_settings` table and take effect immediately without restarting daemons.

- **Admin Panel:** Limits & Settings pages (`Document preview and Attachment Gallery` card); REST endpoints `GET /admin/document-preview-settings` and `PUT /admin/document-preview-settings` (System Admin only; unknown fields and invalid bounds return `400`).
- **CLI (`hermex-admin`):** `document-preview-settings` with flags `--enabled`, `--allow-pdf`, `--allow-office`, `--allow-eml`, `--allow-calendar-contact`, `--allow-code`, `--allow-images`, `--max-bytes` (`1048576..52428800`), `--max-code-lines` (`50..20000`), `--onlyoffice-enabled`, `--onlyoffice-url`, `--onlyoffice-public-base-url`, `--onlyoffice-allow-internal`, `--onlyoffice-jwt-secret`, and `--clear-onlyoffice-jwt-secret`. Also included (redacted) in `show-system-settings`.
- **MCP:** `show_document_preview_settings`, `set_document_preview_settings`, and `show_system_settings`.
- **Webmail API:** `GET /api/v1/mail/attachment/preview`, `GET /api/v1/mail/attachment/signed/{token}`, `GET /api/v1/mail/conversation-attachments`, and `POST /api/v1/mail/conversation-attachments/zip`.
