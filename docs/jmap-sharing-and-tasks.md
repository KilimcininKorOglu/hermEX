---
title: JMAP Sharing, Principals, and Tasks
---

# JMAP Sharing, Principals, and Tasks

hermEX implements **RFC 9670** (JMAP Sharing and Principals) and **`draft-ietf-jmap-tasks-07`** (JMAP for Task Lists) directly against the shared directory, folder ACLs, and `internal/oxtask` MAPI task model.

## Capabilities

- Session `capabilities` advertises:
  - `urn:ietf:params:jmap:principals`
  - `urn:ietf:params:jmap:tasks`
  - `urn:ietf:params:jmap:tasks:parse`
- Per-account `accountCapabilities`:
  - Personal account: `urn:ietf:params:jmap:principals` (`currentUserPrincipalId`), `urn:ietf:params:jmap:principals:owner` (`accountIdForPrincipal`, `principalId`), `urn:ietf:params:jmap:tasks` (`maxTaskListsPerTask: 1`, `minDateTime`, `maxDateTime`, `maxExpandedQueryDuration: "P365D"`, `mayCreateTaskList: true`), and `urn:ietf:params:jmap:tasks:parse`.
  - Shared/delegated accounts: `urn:ietf:params:jmap:principals:owner` (pointing back to the caller's primary account for principal discovery) plus `urn:ietf:params:jmap:tasks` and `urn:ietf:params:jmap:tasks:parse` when the caller has access to at least one task folder.
- `urn:ietf:params:jmap:principals:owner` is omitted from session-level `capabilities` per RFC 9670 section 1.5.2.

## Principals and ShareNotifications (RFC 9670)

- `Principal/get` and `Principal/query` expose only the caller and org/ABP-scoped directory entries (`individual`, `group`, `location`, `resource`).
- `Principal/query` supports filtering on `accountIds`, `email`, `name`, `text`, `type`, and `timeZone`, plus sorting.
- `Principal/changes` and `Principal/queryChanges` return `cannotCalculateChanges` (directory-backed principals, RFC 9670 sections 2.2 and 2.5).
- `Principal/set` rejects all `create`, `update`, and `destroy` calls with `forbidden` (RFC 9670 section 2.3); directory records are managed via Admin Panel, CLI, or MCP.
- `shareWith` is supported on `Mailbox`, `AddressBook`, `Calendar`, and `TaskList`:
  - Maps opaque `principalId` keys to the object's rights map (`null` when unshared; excludes owner, `default`, and `anonymous`).
  - Only principals returned by the caller's scoped GAL can be granted rights; unknown, out-of-org, or self-owner `principalId` values fail with `invalidProperties`.
  - Requires owner permission (`mayAdmin` / `mayShare`).
  - Persists changes directly to folder `permissions` (shared with IMAP, MAPI, EWS, ActiveSync, CalDAV, and CardDAV).
  - Creates a `ShareNotification` in each added, modified, or removed sharee's mailbox store (and on collection destroy).
- `ShareNotification/get`, `ShareNotification/changes`, `ShareNotification/query`, and `ShareNotification/queryChanges` expose notifications for the primary account. `ShareNotification/set` allows `destroy` only and rejects `create`/`update` with `forbidden`.

## TaskLists and Tasks (`draft-ietf-jmap-tasks-07`)

- Backed by `internal/oxtask` and `IPF.Task` folders (`PrivateFIDTasks` plus custom folders), keeping JMAP, MAPI, EWS, ActiveSync, CalDAV (`VTODO`), and Webmail synchronized.
- `TaskList/get`, `TaskList/changes`, and `TaskList/set`:
  - Supports `name`, `description`, `color`, `sortOrder`, `isSubscribed`, `isVisible`, `isDefault`, `timeZone`, `shareWith`, and `myRights`.
  - Supports `onDestroyRemoveTasks` (returning `taskListHasTask` when false and tasks exist) and `onSuccessSetIsDefault`.
  - Protects the default `Tasks` folder from deletion.
- `Task/get`, `Task/changes`, `Task/set`, `Task/copy`, `Task/query`, `Task/queryChanges`, and `Task/parse`:
  - Supports JSCalendar `Task` fields (`title`, `description`, `start`, `due`, `estimatedDuration`, `percentComplete`, `progress`, `progressUpdated`, `priority`, `privacy`, `keywords`, `recurrenceRules`, `recurrenceOverrides`, `alerts`, `locations`, `links`, `sortOrder`, `useDefaultAlerts`, `timeZone`, `showWithoutTime`).
  - Rejects `method` on stored tasks (`Task/set` / `Task/copy`), rejects `timeZone`/`showWithoutTime` without `start`/`due`, and enforces `privacy` (`private` redaction, `secret` hiding, non-owner write/copy restrictions).
  - `Task/query` supports `expandRecurrences` (requires a `FilterCondition` with `after` and `before` within `P365D`, else `invalidArguments` or `expandDurationTooLarge`), filtering (`inTaskList`, `after`, `before`, `progress`, `text`, `title`, `description`, `uid`), and sorting with unset optional values sorted last.
  - `Task/parse` converts uploaded `VTODO` iCalendar blobs into JSCalendar `Task` objects (preserving `method` when present).
- `StateChange` push notifications include `TaskList`, `Task`, and `ShareNotification`.
