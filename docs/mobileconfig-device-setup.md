# Apple `.mobileconfig` and Device Setup Wizard

hermEX generates signed Apple Configuration Profiles (`.mobileconfig`) for iOS, iPadOS, and macOS alongside existing Thunderbird Autoconfig (`/.well-known/autoconfig/mail/config-v1.1.xml`) and Outlook Autodiscover (`/autodiscover/autodiscover.xml`).

## Profile Modes

To avoid duplicate mail, calendar, and contact synchronization on iOS and unsupported ActiveSync payloads on macOS, profiles use two distinct modes:

| Mode              | Query Parameter                                    | Included Payloads                                                                                                                                                                    | Supported Platforms   |
|-------------------|----------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------|
| `suite` (default) | `mode=suite` (or `components=imap,caldav,carddav`) | `com.apple.mail.managed` (IMAPS `993`, SMTPS `465`), `com.apple.caldav.account` (`443`, `/dav/principals/<email>/`), `com.apple.carddav.account` (`443`, `/dav/principals/<email>/`) | iOS, iPadOS, macOS    |
| `eas`             | `mode=eas` (or `components=eas`)                   | `com.apple.eas.account` (`443`, SSL, optional `OAuth` / `OAuthSignInURL` / `OAuthTokenRequestURL`)                                                                                   | iOS, iPadOS, visionOS |

Combining `eas` with `imap`, `caldav`, or `carddav` in one profile is rejected with HTTP `400`. Requesting `mode=eas&platform=macos` is also rejected with HTTP `400`.

Plaintext passwords are never embedded in generated profiles. Users enter their password, app password (when 2FA is active), or complete OAuth2 sign-in interactively during installation.

## PKCS#7 / CMS Signing

Profiles are signed in DER-encoded CMS/PKCS#7 `SignedData` format (SHA-256) using the server's active TLS certificate:

1. Matches stored certificates in `tls_certs` (exact hostname, single-label wildcard `*.parent`, then default `""`).
2. Falls back to `tls_cert` and `tls_key` from `config.json`.
3. When no certificate is available, endpoints fail closed with HTTP `503` unless `allow_unsigned` is enabled globally in Admin Panel (**Settings > Limits > Apple .mobileconfig Profiles**), CLI, or MCP.

Verify a downloaded profile locally with OpenSSL:

```bash
openssl smime -verify -in example.com-suite.mobileconfig -inform der -noverify
```

## Endpoints

### Authenticated Webmail Endpoints

- `GET /api/v1/device-setup`: returns account setup metadata, protocol table, 2FA/app-password counts, OAuth status, signing readiness, and discovery URLs.
- `GET /api/v1/device-setup/mobileconfig?mode=suite|eas&components=...&auth=auto|password|oauth2&platform=ios|macos`: downloads the signed profile for the authenticated user. Returns `403` when `mobileconfig_enabled` is turned off for the domain.

### Public Gateway Discovery Endpoints

- `GET /mail/mobileconfig?emailaddress=<email>&mode=suite|eas`
- `GET /.well-known/apple/mobileconfig?emailaddress=<email>&mode=suite|eas`

Public discovery endpoints answer only for active hosted domains (and active domain aliases) where `mobileconfig_enabled` is `true`, and return `404` otherwise.

## Administration, CLI, MCP, and GitOps

- **Per-domain toggle:** `mobileconfig_enabled` defaults to `true` (Admin Panel **Domains > Details**, REST `PUT /admin/domains/{id}` `mobileconfigEnabled`, CLI `update-domain --mobileconfig=on|off`, MCP `update_domain`, and declarative GitOps `mobileconfig_enabled`).
- **Global signing fallback:**
  - Admin REST: `GET /admin/mobileconfig/settings`, `PUT /admin/mobileconfig/settings` (`{"allow_unsigned": false}`)
  - CLI: `hermex-admin mobileconfig-settings`, `hermex-admin set-mobileconfig-settings --allow-unsigned=on|off`, `hermex-admin generate-mobileconfig <email> [--mode=suite|eas] [--components=...] [--auth=auto|password|oauth2] [--platform=ios|macos] [--out=PATH]`
  - MCP: `show_mobileconfig_settings`, `set_mobileconfig_settings`, `preview_mobileconfig`

## DNS Records

`.mobileconfig` provisioning reuses existing mail and DAV DNS records (`mail.<domain>`, `_imaps._tcp`, `_submission._tcp`, `_caldavs._tcp`, `_carddavs._tcp`, `autodiscover.<domain>`, `autoconfig.<domain>`). No additional DNS record is required.
