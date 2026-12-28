---
id: followup-board
title: Follow-up Board (Mini Kanban)
sidebar_label: Follow-up Board
sidebar_position: 40
description: Organize flagged and follow-up emails across To do, Waiting, and Done columns backed by mailbox categories and flags.
keywords: [hermEX follow-up board, mini kanban, message categories, follow-up flag]
---

# Follow-up Board (Mini Kanban)

The Follow-up Board organizes actionable emails into three columns (`To do`, `Waiting`, and `Done`) without introducing a separate mailbox database table. Every board move writes standard mailbox category labels (`PidNameKeywords`) and follow-up flags (`MS-OXOFLAG`) so Webmail, IMAP, EWS, MAPI, and ActiveSync stay synchronized.

## Synchronization Behavior

- **Board labels:** Three configurable category labels represent the board columns (defaults: `Board: Todo`, `Board: Waiting`, and `Board: Done`). Moving a card replaces only board labels and preserves every other user category label.
- **Follow-up flags:** When `sync_followup_flag` is enabled:
  - Moving to `To do` or `Waiting` sets `FlagStatusFlagged` (IMAP `\Flagged`) and defaults the color to red (`To do`) or yellow (`Waiting`) when unset.
  - Moving to `Done` sets `FlagStatusComplete` and clears IMAP `\Flagged`.
  - Removing a card (`none`) removes board labels and clears the follow-up flag.
- **Flagged messages:** When `include_flagged` is enabled, messages with an active follow-up flag and no board label appear automatically in `To do`.
- **Scope and permissions:** The board scans Inbox, Archive, Sent, and custom user folders while excluding read-only RSS folders. Moves against read-only RSS folders are rejected (`403 Forbidden`). Shared mailboxes enforce per-folder `FrightsReadAny` for reads and write permissions for moves.

## Webmail Endpoints

| Method | Path                      | Purpose                                                           |
|--------|---------------------------|-------------------------------------------------------------------|
| `GET`  | `/api/v1/kanban/settings` | Return effective follow-up board policy                           |
| `GET`  | `/api/v1/kanban/board`    | Return `todo`, `waiting`, and `done` columns (optional `?owner=`) |
| `POST` | `/api/v1/kanban/move`     | Move a message to `todo`, `waiting`, `done`, or `none`            |

## Admin Panel, CLI, and MCP Parity

System administrators manage global policy from **Admin Panel -> Limits & Policies -> Follow-up board (Mini Kanban)**.

### REST API

- `GET /admin/kanban-settings`
- `PUT /admin/kanban-settings`

Validation enforces non-empty, case-insensitively distinct labels (at most 64 bytes each) and `max_items` between `10` and `500`.

### CLI

```bash
hermex-admin -config /etc/hermex/config.json kanban-settings
hermex-admin -config /etc/hermex/config.json kanban-settings \
  --enabled=on --sync-flag=on --include-flagged=on \
  --todo-label="Board: Todo" --waiting-label="Board: Waiting" --done-label="Board: Done" \
  --max-items=200
```

`show-system-settings` also includes the `kanban_settings` key.

### MCP

- `show_kanban_settings`
- `set_kanban_settings`
- `show_system_settings` (includes `kanban_settings`)
