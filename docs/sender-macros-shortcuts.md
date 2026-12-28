---
id: sender-macros-shortcuts
title: Sender Quick Action Macros and Keyboard Shortcut Profiles
sidebar_label: Sender Macros & Shortcuts
sidebar_position: 37
description: Switch between hermEX, Gmail, Outlook, and Vim keyboard shortcut profiles and run one-click sender cleanup macros with dry-run confirmation.
keywords: [hermEX keyboard shortcuts, Vim shortcuts, Gmail shortcuts, Outlook shortcuts, sender cleanup, bulk archive block unsubscribe]
---

# Sender Quick Action Macros and Keyboard Shortcut Profiles

Webmail supports configurable keyboard shortcut profiles alongside the existing shortcut level toggle, plus sender-scoped bulk cleanup macros that archive, delete, block, and unsubscribe in one confirmed step.

## Keyboard Shortcut Profiles

Open **Settings -> Keyboard Shortcuts** to choose both the shortcut level (`off`, `basic`, `extended`) and the keybinding profile (`hermex`, `gmail`, `outlook`, `vim`). Preferences are saved per user in `PrWebmailSettings` via `GET`/`PUT /api/v1/settings/appearance` under `shortcutProfile`.

Omitting `shortcutProfile` in a PUT request preserves the stored profile. Unknown profile values clamp safely to `hermex`.

| Profile   | Navigation                               | Archive / Delete            | Star / Read / Unread      | Select / Open / Back                   |
|-----------|------------------------------------------|-----------------------------|---------------------------|----------------------------------------|
| `hermex`  | `⌘1`–`⌘4`, `j`/`k`, `/`, `⌘K`            | `#` (delete)                | `u` (unread)              | `Enter`                                |
| `gmail`   | `g i`/`s`/`t`/`d`/`a`, `j`/`k`, `/`      | `e` / `#`                   | `s`, `Shift+I`, `Shift+U` | `x` / `o` or `Enter`                   |
| `outlook` | `⌘1`–`⌘4`, `j`/`k` or arrows, `/`        | `e` / `Delete`              | `s`, `q`, `u`             | `x` / `Enter`                          |
| `vim`     | `g i`/`s`/`t`/`d`/`a`, `j`/`k`, `gg`/`G` | `e a` or `E` / `d d` or `x` | `m`, `Shift+I`, `u`       | `v` or `Space` / `o`/`l`/`Enter` / `h` |

Press `?` anywhere outside an input field to view the live keybinding dialog for the active profile. Press `Shift+B` in `extended` mode to open the sender cleanup dialog for the focused or open message.

## Sender Quick Action Macros

Sender cleanup macros are available from:

- **Inbox row menu (`⋯`)**: **Clean up sender**
- **Inbox bulk selection bar**: **Clean up sender** (single button for one sender, dropdown when multiple senders are selected)
- **Message reading view**: **Clean up sender** toolbar menu

Before running any mutation, the dialog calls `POST /api/v1/mail/sender-macro` with `dryRun: true` to show how many messages match and which folders are affected.

### API Contract

Endpoint: `POST /api/v1/mail/sender-macro` (authenticated personal mailbox owner only; returns `401` if unauthenticated and `403` on shared mailboxes).

Request fields:

```json
{
  "senderEmail": "news@example.org",
  "messageId": "inbox:42",
  "action": "archive_block_unsubscribe",
  "dryRun": true
}
```

Supported `action` values:

- `archive_all`: Move matching messages to Archive.
- `archive_block`: Move matching messages to Archive and add a personal sender block rule.
- `archive_unsubscribe`: Move matching messages to Archive and execute RFC 8058 one-click or `mailto:` unsubscribe when policy and headers allow.
- `archive_block_unsubscribe`: Archive, block the sender, and unsubscribe.
- `delete_block`: Move matching messages to Trash and block the sender.

### Scope and Safety Guarantees

- Scans **Inbox** and custom user folders. **Sent**, **Drafts**, **Trash**, **Spam**, **Archive**, and **Snoozed** are excluded.
- Caps each run at `500` matching messages (`capped: true` when more exist).
- `dryRun: true` is strictly read-only: it never moves messages, never writes recipient rules, never sends unsubscribe requests, and never writes `.eml` cache files.
- Invalid JSON, unsupported actions, missing senders, bare domains, wildcards (`*`), and control characters (`CR`/`LF`/`NUL`) return `400`.
