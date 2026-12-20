---
id: team-workspaces
title: Team Workspace Bundles
sidebar_label: Team Workspaces
---

Team Workspace Bundles group a shared mailbox, shared calendar, shared contacts address book, and shared tasks list under a single `<slug>@<domain>` identity.

## Roles and Permissions

Every workspace assigns one of three roles per member and automatically synchronizes folder ACLs across Inbox, Sent Items, Drafts, Deleted Items, Calendar, Contacts, and Tasks:

| Role     | Folder Rights                            | Store Owner | Send-As                     | Send-On-Behalf / Delegate | Webmail Management |
|----------|------------------------------------------|-------------|-----------------------------|---------------------------|--------------------|
| `owner`  | `RightsAll`                              | Yes         | Yes                         | Yes                       | Yes (while active) |
| `member` | `RightsEditor \| FrightsCreateSubfolder` | No          | Optional (`member_send_as`) | Yes                       | No                 |
| `viewer` | `RightsReviewer` (read-only)             | No          | No                          | No                        | No                 |

When a workspace is archived (`status=archived`), store owners, `Send-As`, `Send-On-Behalf`, delegates, and sent-copy flags are cleared, and all existing members receive read-only `RightsReviewer` permissions across all seven folders.

## Inbound Mail Copy (`copy_to_members`)

By default, inbound mail is stored only in the workspace mailbox. Enabling `copy_to_members` instructs the MTA (both inbound SMTP and authenticated submission) to deliver a single-hop local copy to active workspace members with `copy_inbox=true`, skipping the sender and over-quota mailboxes.

## Surfaces and Parity

| Surface        | Path / Commands                                                                                                                                                                                                             |
|----------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Admin UI       | Directory -> **Workspaces** (`/admin/ui/workspaces`, detail at `/admin/ui/workspaces/{id}`)                                                                                                                                 |
| Admin REST API | `GET/POST /admin/workspaces`, `GET/PUT/DELETE /admin/workspaces/{id}`, `PUT/POST /admin/workspaces/{id}/members`, `DELETE /admin/workspaces/{id}/members/{email}`, `POST /admin/workspaces/{id}/{archive,unarchive,resync}` |
| CLI            | `list-workspaces`, `show-workspace`, `create-workspace`, `update-workspace`, `set-workspace-members`, `archive-workspace`, `unarchive-workspace`, `resync-workspace`, `delete-workspace`                                    |
| MCP            | `list_workspaces`, `show_workspace`, `create_workspace`, `update_workspace`, `set_workspace_members`, `archive_workspace`, `unarchive_workspace`, `resync_workspace`, `delete_workspace`                                    |
| Webmail SPA    | `/workspaces` hub, plus `?owner=` workspace switcher on Calendar, Contacts, and Tasks                                                                                                                                       |
| Protocols      | IMAP (`Other Users`), CalDAV (Calendar and Tasks `VTODO`), CardDAV (Contacts), JMAP shared accounts, EWS, MAPI/HTTP                                                                                                         |

## Archiving and Deletion

- **Archive / Unarchive**: Transitions cleanly between read-only (`archived`) and full access (`active`).
- **Delete**: By default (`delete_mailbox=false`), removes the workspace record and strips explicit member grants (`MemberID > 0`) while preserving the shared mailbox and `Default`/`Anonymous` free/busy entries. Pass `delete_mailbox=true` (or `--delete-mailbox`) to remove the mailbox too (blocked if under Litigation Hold).
