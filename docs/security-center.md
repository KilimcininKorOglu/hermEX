# Self-Service Security Center and Login History

The Security Center tracks sign-in attempts across Webmail, Admin Panel, IMAP, POP3, SMTP submission, ActiveSync, EWS, MAPI/HTTP, CalDAV/CardDAV, JMAP, and ManageSieve.

## Capabilities

- **Cross-protocol login history**: Stores IP address, IP prefix (`/24` or `/48`), location label, protocol, auth method, device summary, User-Agent, and outcome (`success` or `failure`).
- **Local GeoIP resolution**: Set `geoip_mmdb_path` to a local MaxMind/DB-IP `.mmdb` file for city/country lookup. When unset or unreadable, hermEX falls back to privacy-safe scope labels (`local`, `private`, `public`, `unknown`) without making external HTTP calls.
- **New-device and suspicious login alerts**: Flags sign-ins from unseen `(ip_prefix, protocol, device_label)` fingerprints (after the user's first recorded success) and sign-ins following `suspicious_fail_threshold` failures inside `suspicious_window_min`. Alerts appear immediately in Webmail and optionally send email notifications via the admin alert worker.
- **One-click revocation**: Users can revoke other Webmail sessions, Admin sessions, OAuth2 grants, app passwords, and personal MCP tokens in one action, with an option to also end the current Webmail session.

## Administration

- **Web UI**: `/admin/ui/security-center`
- **REST API**: `/admin/security-center/settings`, `/admin/security-center/login-history`, `/admin/security-center/sweep`, `/admin/users/{email}/revoke-all-access`
- **CLI**: `show-security-center-settings`, `set-security-center-settings`, `list-login-history`, `revoke-all-access`, `run-login-alert-sweep`
- **MCP**: `show_security_center_settings`, `set_security_center_settings`, `list_login_history`, `revoke_all_user_access`, `run_login_alert_sweep`
- **Declarative config**: `security_center` section
