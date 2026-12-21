---
title: Conflict Resolution and Item Versioning
description: Optimistic locking (ETag / ChangeKey) and append-only revision history for shared mailboxes and Public Folders.
---

hermEX protects shared contacts, calendar events, tasks, and Public Folder posts against concurrent overwrites using optimistic locking (`ETag` / `ChangeKey`) and append-only revision history (`item_revisions`).

## Behavior

- Every contact, event, task, and Public Folder post exposes `etag` (strong quoted change number, for example `"42"`) and `changeKey` (`"42"`).
- Updates and deletes accept `If-Match`, `expectedEtag`, or `expectedChangeKey` (query parameter or JSON body field).
- When a supplied lock does not match the live `change_number`, the Webmail API returns **HTTP `409 Conflict`** with `{error, currentEtag, currentChangeKey, currentItem, lastEditor, lastModified, conflicts}`.
- When `require_lock` is enabled in Admin settings, updates and deletes without a lock return **HTTP `428 Precondition Required`**.
- Edit history is stored in the dedicated `item_revisions` SQLite table and never shares or prunes eDiscovery legal-hold copy-on-write snapshots (`message_versions`).
- Restoring a revision is append-only: it verifies the optimistic lock, writes the target snapshot back in place, and appends a new revision with `source="restore"`.

## Protocol Parity

| Protocol          | Optimistic lock                                                                                                  | Revision source                      |
|-------------------|------------------------------------------------------------------------------------------------------------------|--------------------------------------|
| Webmail API & SPA | `If-Match` / `expectedChangeKey`, HTTP `409` / `428`, 3-way field merge dialog                                   | `webmail`, `publicfolder`, `restore` |
| CalDAV / CardDAV  | `If-Match`, HTTP `412`                                                                                           | `caldav`, `carddav`                  |
| EWS               | `ChangeKey`, `AutoResolve` retains higher `Sensitivity` (`[MS-OXWSCORE]` 2.2.4.12) and returns `ConflictResults` | `ews`                                |
| MAPI / ROP        | `RopSaveChangesMessage` returns `ecObjectModified` (`0x80040109`, `[MS-OXCDATA]` 2.4 / `[MS-OXCMSG]` 3.2.5.3)    | `mapi`                               |
| ActiveSync        | Recorded on object edits                                                                                         | `eas`                                |
| JMAP              | Recorded on contact and calendar edits                                                                           | `jmap`                               |

## Operator Controls

- **Admin Panel**: Settings -> Conflict Resolution & Item Versioning (`enabled`, `include_personal`, `require_lock`, `max_revisions_per_item`, `retention_days`, manual prune).
- **REST API**: `GET/PUT /admin/item-version-settings`, `GET /admin/item-versions/revisions`, `POST /admin/item-versions/prune`.
- **CLI**: `show-item-version-settings`, `set-item-version-settings`, `list-item-revisions`, `prune-item-revisions`.
- **MCP**: `show_item_version_settings`, `set_item_version_settings`, `list_item_revisions`, `prune_item_revisions`.
- **Declarative Config**: `item_versioning` section exported, diffed, and applied idempotently.

## Defaults and Bounds

| Setting                  | Default | Bounds      |
|--------------------------|---------|-------------|
| `enabled`                | `true`  | boolean     |
| `include_personal`       | `false` | boolean     |
| `require_lock`           | `false` | boolean     |
| `max_revisions_per_item` | `50`    | `1`..`500`  |
| `retention_days`         | `90`    | `1`..`3650` |
