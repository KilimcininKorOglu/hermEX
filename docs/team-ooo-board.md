---
id: team-ooo-board
title: Team OOO Overlay Board and Leave Approvals
sidebar_label: Team OOO Board
sidebar_position: 39
description: View approved leave, mailbox out-of-office windows, and calendar OOF events on one horizontal timeline with manager approvals.
keywords: [hermEX Team OOO, leave approval, out of office timeline, holiday board]
---

# Team OOO Overlay Board and Leave Approvals

The Team OOO Overlay Board displays approved leave requests, active mailbox out-of-office windows, and calendar `Out of Office` / `Working Elsewhere` events across a single horizontal timeline.

## Supported Team Sources

Users can switch between three organization-scoped team sources:

- **Departments:** Derived from directory department attributes (`PR_DEPARTMENT_NAME`) and Hierarchical Address Book (HAB) groups.
- **Mailing Lists:** Distribution lists visible inside the caller's domain or organization scope.
- **Team Workspaces:** Active workspaces the caller belongs to.

Every member lookup enforces organization and Address Book Policy reachability checks.

## Leave Approval Workflow and Privacy

- Requesters submit leave (`vacation`, `sick`, `personal`, `remote`, or `holiday`) with inclusive `YYYY-MM-DD` start and end dates and an optional private reason.
- When `require_manager_approval` is enabled, the assigned manager (`GetUserHierarchy`) or a domain/system administrator must approve or reject the request. Self-approval is refused (`403 Forbidden`).
- On approval, when `auto_create_calendar_event` is enabled, hermEX writes an all-day `BusyOOF` event (`BusyWorkingElsewhere` for `remote`) into the user's mailbox calendar so Webmail, IMAP, CalDAV, ActiveSync, EWS, MAPI, JMAP, and Free/Busy all stay synchronized.
- When `auto_enable_oof` is enabled and no scheduled mailbox OOF window is active, hermEX also enables the mailbox auto-reply window for non-`remote` leave.
- Cancelling an approved request soft-deletes the generated calendar event.
- **Privacy:** Peers in the same organization or ABP see date blocks only. Reasons, event subjects, and mailbox OOF reply messages are returned only to the requester, the assigned approver, or callers with `FrightsReadAny` on the target calendar. Pending requests are hidden from peers.

## Webmail Endpoints

| Method | Path                                    | Purpose                                                                    |
|--------|-----------------------------------------|----------------------------------------------------------------------------|
| `GET`  | `/api/v1/team-ooo/settings`             | Return effective Team OOO policy                                           |
| `GET`  | `/api/v1/team-ooo/sources`              | List visible departments, groups, and workspaces                           |
| `GET`  | `/api/v1/team-ooo/board`                | Return horizontal timeline rows (`sourceType`, `sourceId`, `start`, `end`) |
| `GET`  | `/api/v1/team-ooo/requests`             | List requester's requests (`scope=mine`) or approvals (`scope=approvals`)  |
| `POST` | `/api/v1/team-ooo/requests`             | Create a new leave request                                                 |
| `POST` | `/api/v1/team-ooo/requests/{id}/decide` | Approve or reject a pending request                                        |
| `POST` | `/api/v1/team-ooo/requests/{id}/cancel` | Cancel a pending or approved request                                       |

## Admin Panel, CLI, and MCP Parity

System administrators configure global policy from **Admin Panel -> Limits & Policies -> Team OOO board and leave approvals**. Pending requests can be approved or rejected directly from the panel, REST API, CLI, or MCP.

### REST API

- `GET /admin/team-ooo-settings`
- `PUT /admin/team-ooo-settings`
- `GET /admin/leave-requests`
- `POST /admin/leave-requests/{id}/decide`

### CLI

```bash
hermex-admin -config /etc/hermex/config.json team-ooo-settings
hermex-admin -config /etc/hermex/config.json team-ooo-settings \
  --enabled=on \
  --require-approval=on \
  --auto-calendar=on \
  --auto-oof=off \
  --show-working-elsewhere=on \
  --max-window-days=92 \
  --max-members=50 \
  --max-leave-days=60
hermex-admin -config /etc/hermex/config.json leave-requests --status=pending
hermex-admin -config /etc/hermex/config.json leave-decide 42 --decision=approved --note="Approved"
```

### MCP Tools

- `show_team_ooo_settings`
- `set_team_ooo_settings`
- `list_leave_requests`
- `decide_leave_request`
- `show_system_settings` (includes `team_ooo_settings`)
