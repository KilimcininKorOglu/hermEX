# Employee Offboarding Wizard

The Employee Offboarding Wizard executes employee deprovisioning in one idempotent workflow across the Admin UI, REST API, CLI, and MCP server.

## Steps Executed

By default, running offboarding performs the following steps in order:

1. `revoke_sessions_tokens`: Revokes all Webmail sessions, Admin sessions, OAuth2 grants, app passwords, and personal MCP tokens.
2. `revoke_admin_roles`: Deletes direct `admin_roles`, named `user_roles`, and revokes active or pending JIT privileged access grants.
3. `clear_2fa_push`: Clears TOTP enrollments, WebAuthn/Passkey credentials, recovery codes, and registered mobile push devices.
4. `reset_password`: Replaces the account password with a cryptographically random secret (never logged or returned).
5. `convert_shared_and_disable_protocols`: Converts the mailbox to `Shared` (`status = 4`) and disables all client/login protocol privileges (`POP3/IMAP`, `SMTP`, `Web`, `EAS`, `DAV`, `Sieve`, `JMAP`, `ChgPasswd`).
6. `hide_from_gal`: Applies `HideFromGAL | HideFromResolve` to `PR_ATTR_HIDDEN` and updates `users.hide_mask`.
7. `eas_devices`: Removes registered ActiveSync device records (`delete`, default), triggers `wipe-account`, triggers full `wipe`, or skips (`none`).
8. `grant_manager_access`: When a manager/successor is provided, grants `store_owners` (Full Access), `delegates` (`write`), `send_as`, and `send_on_behalf` (each individually toggleable).
9. `oof`: Optionally enables Out-of-Office auto-reply with internal and/or external messages.
10. `forward`: Optionally configures `cc` or `redirect` mail forwarding.
11. `distribution_lists`: Removes the user from normal list `associations` and `specifieds`, transfers owned lists to the manager (or clears `owner`), and skips LDAP-mastered or computed domain-type lists with warnings.
12. `team_workspaces`: Removes the user from Team Workspaces, promotes or adds the manager as `owner` when `transfer_ownership` is enabled, and syncs mailbox store permissions.
13. `litigation_hold`: Applies an indefinite user Litigation Hold (default enabled; idempotent if already active).
14. `online_archive`: Optionally enables the user's In-Place Online Archive (default disabled).

## Security Rules

- Administrators cannot offboard their own account.
- Only a `SystemAdmin` can offboard another `SystemAdmin` account.
- Domain administrators are strictly scoped to users and managers within their writable domain scope.
- `manager` must be an existing active account in the same organization/domain scope as the departing user.
- Use `dry_run: true` (or `--dry-run` in CLI, or **Preview (dry-run)** in Admin UI) to inspect planned steps before mutating state.
- Partial step failures do not roll back earlier completed steps; the response reports per-step `ok`, `planned`, `skipped`, or `failed` status.

## Surfaces

- **Admin UI:** `/admin/ui/offboarding` (also linked from the user detail page Danger tab).
- **REST API:** `POST /admin/users/{email}/offboard`
- **CLI:** `hermex-admin -config /etc/hermex/config.json offboard-user <email> [--manager=<addr>] [--dry-run] ...`
- **MCP:** `offboard_user`
