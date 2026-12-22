# Conditional Access Policies

Conditional Access enforces dynamic login rules across all 11 hermEX authentication surfaces (`webmail`, `admin`, `imap`, `pop3`, `smtp`, `eas`, `ews`, `mapi`, `dav`, `jmap`, `sieve`) without restarting any daemon.

## Scope and Combination

Policies target an organization (`org`), a mail domain (`domain`), or a mailing list/group (`group`). All matching enabled policies apply together using AND (most-restrictive-wins) semantics ordered by `priority ASC, id ASC`.

- **Optional protocol filter (`protocols`):** Empty applies to all 11 surfaces.
- **Exempt SystemAdmin (`exempt_system_admin`):** Off by default (`false`). Enable only on policies where break-glass admin bypass is explicitly desired.

## Controls

- **IP CIDR Allow/Block (`allowed_cidrs`, `blocked_cidrs`):** Supports IPv4 and IPv6 addresses and prefixes. Any matching blocked CIDR denies access immediately.
- **GeoIP Country Allow/Block (`allowed_countries`, `blocked_countries`):** Uses 2-letter ISO country codes and reuses the Security Center local MaxMind DB path (`security_center_settings.geoip_mmdb_path`). Loopback and private IPs bypass country checks; when MMDB is unset or a country code cannot be resolved, GeoIP fails open so logins are not locked out.
- **Legacy Basic Auth Blocking (`block_basic_auth`, `block_basic_protocols`):** Blocks password and app-password logins on client mail protocols (`imap`, `pop3`, `smtp`, `eas`, `ews`, `mapi`, `dav`, `jmap`, `sieve`), forcing OAuth2 Bearer/XOAUTH2.
- **OAuth2 Requirement (`require_oauth2`):** Requires `oauth2` on client mail protocols, or `oauth2`/`sso` on `webmail` and `admin`.
- **2FA Requirement (`require_2fa`):** Requires enrolled TOTP or Passkey on `webmail` and `admin` (enforced during login step-up). On mail client protocols, accepts app password or OAuth2 and rejects raw account passwords.
- **Passkey Requirement (`require_passkey`):** Requires WebAuthn passkey authentication on `webmail` and `admin` (blocks TOTP fallback). On mail client protocols, requires OAuth2.

Scoped transactional mail API keys (`apikey` / `hxtx_...`) remain governed by their own sender allowlist and hourly quota instead of user Conditional Access policies.

## Administration

- **Admin UI:** `/admin/ui/conditional-access` (includes a dry-run Policy Simulator)
- **REST API:** `GET/POST /admin/conditional-access`, `GET/PUT/DELETE /admin/conditional-access/{id}`, `POST /admin/conditional-access/{id}/toggle`, `POST /admin/conditional-access/evaluate`
- **CLI (`hermex-admin`):** `list-conditional-access`, `create-conditional-access`, `show-conditional-access`, `update-conditional-access`, `set-conditional-access-status`, `delete-conditional-access`, `eval-conditional-access`
- **MCP Tools:** `list_conditional_access_policies`, `create_conditional_access_policy`, `show_conditional_access_policy`, `update_conditional_access_policy`, `set_conditional_access_status`, `delete_conditional_access_policy`, `evaluate_conditional_access`
