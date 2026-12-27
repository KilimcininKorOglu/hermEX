# Outlook `.msg` (`MS-OXMSG`) Import and Export

hermEX includes a pure-Go `[MS-CFB]` Compound File Binary container and `[MS-OXMSG]` codec so single Microsoft Outlook `.msg` files can be imported and exported alongside `.eml`, `.mbox`, and `.pst`.

## Supported Features

- **Read & Write (Unicode)**: `STORE_UNICODE_OK` (`0x00040000`) top-level messages, recipients (`__recip_version1.0_#XXXXXXXX`), file attachments (`__attach_version1.0_#XXXXXXXX`), embedded messages (`ATTACH_EMBEDDED_MSG = 5`), fixed/variable/multivalue properties, and `__nameid_version1.0` named property mappings (with `PS_INTERNET_HEADERS` lowercased CRC-32 hashing).
- **Legacy Read Compatibility**: Non-Unicode ANSI `PT_STRING8` streams and `[MS-OXRTFCP]` compressed/uncompressed RTF body fallback (`\fromhtml` encapsulated HTML and plain-text stripping).
- **Security & Limits**: Bounded CFBF stream reads (128 MiB limit with cycle detection), ClamAV virus scanning and mailbox quota enforcement on Webmail uploads, deduplication via `Message-ID` on store imports, and domain-scoped RBAC checks across Admin, CLI, and MCP.

## Interfaces

- **Webmail API**:
  - `GET /api/v1/mail/export?id=<id>&format=msg` (returns `application/vnd.ms-outlook`, `filename="message.msg"`, enforces IRM `Export` permission and mailbox audit logging).
  - `POST /api/v1/mail/import` (accepts base64 `.eml` or `.msg`, auto-detects the CFBF signature or honors optional `"format": "msg"`, enforces quota and ClamAV scanning).
- **Webmail UI**: Message toolbar button **Export as MSG** next to **Export as EML**, and inbox import picker accepting `.eml,.msg`.
- **Admin REST**:
  - `GET /admin/users/{email}/export-msg?folder=<name>&uid=<uid>` (audited sensitive export).
  - `POST /admin/migrations/import-msg` (multipart `file`, `email`, optional `default_folder`, `dry_run`, `skip_dedup`).
- **Admin UI**: `/admin/ui/migration` provides the **Import MSG** form using the configured migration upload limit.
- **CLI (`hermex-admin`)**:
  - `hermex-admin -config /etc/hermex/config.json export-msg <email> <folder> <uid> <dest-file>`
  - `hermex-admin -config /etc/hermex/config.json import-msg <email> <src-file> [--folder=<name>] [--dry-run] [--skip-dedup]`
- **MCP**: `export_msg` (`email`, `folder`, `uid`) and `import_msg` (`email`, `data_base64`, optional `default_folder`, `dry_run`, `skip_dedup`).
- **Multi-Pod Parity**: Streams seamlessly across pods over the internal podbridge.
