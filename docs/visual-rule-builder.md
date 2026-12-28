---
id: visual-rule-builder
title: Visual Rule Builder and Dry-Run Preview (Test Rule)
sidebar_label: Visual Rule Builder
sidebar_position: 36
description: Build Inbox and Sieve rules with drag-and-drop condition palettes and preview which of the newest 100 messages match before saving.
keywords: [hermEX inbox rules, Sieve rule builder, drag and drop rules, test rule, dry run]
---

# Visual Rule Builder and Dry-Run Preview (Test Rule)

Webmail includes an integrated drag-and-drop rule builder inside **Filters -> Inbox Rules** and read-only dry-run previews for both Inbox rules and RFC 5228 Sieve scripts.

## Visual Builder

- **Condition and Action Palettes**: Drag chips from the condition or action palette into the **Conditions**, **Exceptions**, or **Actions** drop zones. Clicking a chip appends it immediately for touch and keyboard users.
- **Reordering**: Drag rows by the handle to change evaluation order, or use the keyboard-accessible up and down arrow buttons.
- **Match Operators**: Text conditions evaluate `contains`, `equals`, `startsWith`, `endsWith`, and `matches` (regex up to 1024 bytes) consistently across incoming delivery, manual **Run now**, dry-run previews, and Sieve conversion (`internal/ruleconv`).
- **Sieve Preview and Transfer**: Click **Sieve preview** to inspect the generated RFC 5228 script inline, or **Open in Sieve editor** to load the draft straight into the **Sieve Scripts** tab.

## Dry-Run Preview (Test Rule)

Both unsaved Inbox rule drafts and unsaved Sieve scripts can be tested without modifying any message, flag, folder, or database record:

| Surface              | Endpoint                    | Access                                            |
|----------------------|-----------------------------|---------------------------------------------------|
| Inbox rule dry-run   | `POST /api/v1/filters/test` | Authenticated Webmail user                        |
| Sieve script dry-run | `POST /api/v1/sieve/test`   | Authenticated Webmail user with `Sieve` privilege |

### Request Fields

- Inbox rule test: `{"filter": { ... }, "folder": "inbox", "limit": 100}`
- Sieve script test: `{"script": "require ...", "folder": "inbox", "limit": 100}`

`folder` accepts any built-in slug (`inbox`, `archive`, `sent`, `drafts`, `spam`, `trash`) or custom user folder slug. `limit` defaults to `100` and accepts values `1` through `100`.

### Response Shape

```json
{
  "folder": "inbox",
  "evaluated": 42,
  "matched": 2,
  "skipped": 0,
  "matches": [
    {
      "messageId": 104,
      "subject": "Monthly invoice #2026-12",
      "from": "billing@vendor.example",
      "date": "2026-12-28T10:15:00Z",
      "actions": ["move", "mark_read"],
      "targetFolder": "Archive",
      "wouldDiscard": false
    }
  ]
}
```

### Read-Only Guarantees and Limits

- `POST /api/v1/filters/test` evaluates the draft rule in memory against stored message properties without persisting the rule or modifying messages.
- `POST /api/v1/sieve/test` reads cached or exported RFC 822 wire bytes without writing to the `.eml` cache or SQLite index, and enforces the configured `MaxScriptBytes`, `MaxActions`, and `MaxRedirects` quotas.
- Invalid folder slugs return `404`. Malformed JSON, out-of-range limits, invalid regex patterns, unknown operators, empty scripts, oversized scripts, and Sieve syntax errors return `400`.
