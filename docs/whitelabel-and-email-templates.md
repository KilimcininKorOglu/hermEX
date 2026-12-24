# Multi-Tenant White-Label Theme and System Email Templates

This guide explains how hermEX resolves white-label branding across organizations and domains, serves uploaded image assets safely, and renders HTML/text system email templates.

## Inheritance Order

Both white-label branding fields and system email templates follow field-by-field inheritance:

1. Domain alias (`domain_aliases`) resolves to its canonical domain.
2. Canonical domain (`domains.branding_json` and `system_email_templates` with `scope_type='domain'`).
3. Organization (`orgs.branding_json` and `system_email_templates` with `scope_type='org'`).
4. Global override (`system_email_templates` with `scope_type='global'`, `scope_id=0`).
5. Built-in defaults.

## White-Label Theme Fields

Domains and organizations configure light and dark CSS color tokens (`primary_color`, `accent_color`, `background_color`, `surface_color`, `text_color`, `sidebar_color`, `dark_primary_color`, `dark_background_color`, `dark_surface_color`, `dark_text_color`), sign-in panel styling (`login_bg_color`, `login_bg_url`), icons (`logo_url`, `favicon_url`), footer text, and legal links (`privacy_url`, `terms_url`, `support_url`, `legal_notice`).

All external URLs require `https://` without userinfo. Uploaded assets are stored in `branding_assets` after magic-byte inspection (PNG, JPEG, GIF, WebP, ICO) or strict SVG safety checks rejecting `<script>`, event handlers, `<!DOCTYPE>`/`<!ENTITY>`, and external references. Public serving at `/api/v1/branding/assets/{scope}/{id}/{kind}` sets `X-Content-Type-Options: nosniff`, `ETag`/`304`, and a `sandbox` Content-Security-Policy for SVGs.

## System Email Template Engine

The template engine (`internal/systpl`) compiles Go `html/template` (auto-escaped HTML body) and `text/template` (subject and plain-text part) for five system email kinds:

- `oof`: Out-of-office automatic replies (`Auto-Submitted: auto-replied`).
- `quarantine`: Periodic quarantine digest summaries (`Auto-Submitted: auto-generated`).
- `welcome`: Sent on mailbox creation when `welcome_auto_send` is enabled (`false` by default).
- `quota_warning`: Sent periodically by `cmd/mta` under an advisory lock when mailbox usage crosses the configured threshold percentage (`StorageKB`, or `ReceiveKB` when `StorageKB` is zero), with cooldown deduplication and automatic state reset once usage drops below threshold.
- `security_alert`: Login security notifications (for example `new_device` or `after_failures`) sent from `notifications@<hosted-domain>` using localized subject and body defaults.

Each template override also accepts a language tag (`default`, `en`, or `tr`) so organizations and domains can maintain separate English and Turkish versions. Resolution checks the exact requested language first across the scope inheritance chain, then falls back to `default`, then to the built-in template for the resolved language (including full built-in Turkish defaults for all five kinds).

Save and preview operations reject disallowed active HTML tags, inline event handlers, unsafe URL schemes, newline characters in subjects, and invalid template syntax.

## Admin UI, CLI, and MCP

- Admin UI: **Domains -> Branding**, **Organizations -> White-label theme**, and **System Email Templates** (`/admin/ui/email-templates`) with a language selector (`default`/`en`/`tr`).
- CLI: `set-domain-branding`, `set-org-branding`, `upload-branding-asset`, `delete-branding-asset`, `show-system-email-settings`, `set-system-email-settings`, `list-system-email-templates [--lang=default|en|tr]`, `show-system-email-template ... [--lang=default|en|tr]`, `set-system-email-template ... [--lang=default|en|tr]`, `delete-system-email-template ... [--lang=default|en|tr]`, `preview-system-email-template ... [--lang=default|en|tr]`.
- MCP: `set_domain_branding`, `show_org_branding`, `set_org_branding`, `upload_branding_asset`, `list_branding_assets`, `delete_branding_asset`, `show_system_email_settings`, `set_system_email_settings`, `list_system_email_templates`, `show_system_email_template`, `set_system_email_template`, `delete_system_email_template`, `preview_system_email_template` (accept optional `lang`).
