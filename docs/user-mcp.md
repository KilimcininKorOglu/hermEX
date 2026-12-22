---
title: Personal User MCP Server (/mcp/user)
description: Connect personal AI clients to a single mailbox using scoped Bearer tokens or OAuth2 PKCE with full audit logging and admin governance.
---

# Personal User MCP Server (`/mcp/user`)

`hermEX` exposes a personal, user-scoped Model Context Protocol endpoint at `https://<mail-host>/mcp/user` alongside the administrator MCP endpoint (`/admin/mcp`). Users can connect AI clients to their own mailbox, calendar, contacts, tasks, authorized shared mailboxes, and authorized Public Folders without exposing admin privileges or permanent deletion tools.

## Authentication Modes

1. **Personal MCP Tokens (`hxumcp_`)**: Created in Webmail under Settings. Tokens are SHA-256 hashed in MariaDB (`user_mcp_tokens`), bounded by the operator's `max_token_ttl_days`, limited to 25 active tokens per account, and revocable at any time. Admin MCP tokens (`hxmcp_`) are rejected on `/mcp/user`, and user tokens (`hxumcp_`) are rejected on `/admin/mcp`.
2. **OAuth2 Bearer Tokens (PKCE + RFC 9728)**: Protected Resource Metadata is published at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp/user`. Unauthenticated calls return `401` with `WWW-Authenticate: Bearer resource_metadata="..."`. OAuth2 access tokens must carry explicit `mcp:*` scopes; broad `mail` or `full_access` scopes never satisfy `/mcp/user`.

## Scopes

- `mcp:mail.read`: `list_folders`, `list_mail`, `search_mail`, `get_mail`
- `mcp:mail.draft`: `draft_mail`, `reply_draft`
- `mcp:mail.send`: `send_mail` (disabled by default; requires both user scope and admin `allow_send=true`)
- `mcp:mail.organize`: `move_mail`, `flag_mail`, `mark_mail_read`, `delete_mail` (soft-delete only)
- `mcp:calendar.read` / `mcp:calendar.write`: `list_calendars`, `list_events`, `create_event`, `update_event`, `delete_event`
- `mcp:contacts.read` / `mcp:contacts.write`: `list_contacts`, `create_contact`, `update_contact`, `delete_contact`
- `mcp:tasks.read` / `mcp:tasks.write`: `list_tasks`, `create_task`, `update_task`, `delete_task`
- `mcp:shared`: `list_shared_mailboxes` and optional `owner` access on mail/PIM tools (gated by existing ACL checks)
- `mcp:public_folders`: `list_public_folders`, `list_public_messages`, `get_public_message`, `create_public_post`, `update_public_post`, `delete_public_post`

Permanent delete/purge operations are intentionally excluded from `/mcp/user`. Read payloads truncate message bodies at `max_body_bytes` (`body_truncated: true`), and write payloads exceeding `max_body_bytes` are rejected.

## Admin Governance & Audit

Administrators manage global policy from **Settings -> Limits -> Personal User MCP**, REST (`/admin/user-mcp-settings`, `/admin/user-mcp-tokens`), CLI (`show-user-mcp-settings`, `set-user-mcp-settings`, `list-user-mcp-tokens`, `revoke-user-mcp-token`), Admin MCP (`show_user_mcp_settings`, `set_user_mcp_settings`, `list_user_mcp_tokens`, `revoke_user_mcp_token`), and declarative config (`user_mcp`).

Every `/mcp/user` tool invocation emits an immutable hash-chained audit record (`source="user_mcp"`, `category="user_mcp"`) without storing tokens, credentials, or message bodies. Users can inspect their own recent activity inside Webmail Settings.
