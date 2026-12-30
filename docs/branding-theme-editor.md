# White-Label CSS Theme Editor and Live Preview

The Admin Panel includes a side-by-side white-label theme editor for domains and organizations. Operators can adjust light and dark color tokens, logo placement, and structured CSS tokens, check WCAG 2.1 AA contrast ratios, save drafts, preview changes live, publish, and roll back to the previous published theme.

## Safe CSS Token Allowlist

To prevent CSS injection and external data exfiltration, arbitrary stylesheets are not accepted. All theme fields use strict allowlists:

- **Colors (`#rgb` or `#rrggbb`)**: `primary_color`, `button_text_color`, `accent_color`, `background_color`, `surface_color`, `text_color`, `sidebar_color`, `sidebar_text_color`, `border_color`, `muted_color`, `input_color`, `ring_color`, `login_bg_color`, `login_card_color`, plus matching `dark_*` overrides.
- **Corner radius (`border_radius`, `login_card_radius`)**: `none`, `sm`, `md`, `lg`, `xl`.
- **Font family (`font_family`)**: `system`, `inter`, `ibm-plex-sans`, `source-sans`, `georgia`, `mono`.
- **Login card shadow (`login_card_shadow`)**: `none`, `flat`, `soft`, `elevated`.
- **Button style (`button_style`)**: `solid`, `outline`.
- **Logo placement**: `login_layout` (`split`, `centered`), `logo_align` (`left`, `center`, `right`), `logo_size` (`sm`, `md`, `lg`), `sidebar_logo_mode` (`logo-and-name`, `logo-only`, `name-only`).

## Draft, Publish, and Rollback Workflow

1. Open **Theme editor** in the Admin Panel (`/admin/ui/branding/editor?scope=domain&id=<id>` or `scope=org&id=<id>`).
2. Switch between **Login** and **Webmail** previews and between **Light** and **Dark** themes while editing.
3. Review the **Contrast check (WCAG 2.1 AA)** table for all light and dark foreground/background pairs.
4. Select **Save draft** to store changes in `branding_draft_json` without affecting live users. Public `/api/v1/branding` serves only the published `branding_json` column.
5. Select **Publish theme** to promote the draft to live and preserve the prior published configuration in `branding_prev_json`.
6. Select **Rollback previous** at any time to swap back to the previous published snapshot, or **Discard draft** to clear an unpublished draft.

## CLI Parity

- `hermex-admin branding-theme <domain|org> <name-or-id>`
- `hermex-admin set-branding-draft <domain|org> <name-or-id> [flags...]`
- `hermex-admin publish-branding <domain|org> <name-or-id>`
- `hermex-admin discard-branding-draft <domain|org> <name-or-id>`
- `hermex-admin rollback-branding <domain|org> <name-or-id>`

Existing `set-domain-branding` and `set-org-branding` commands also accept all new token and layout flags (`--border-color=`, `--muted-color=`, `--sidebar-text=`, `--input-color=`, `--button-text=`, `--ring-color=`, `--login-card-color=`, `--dark-*`, `--radius=`, `--font=`, `--login-card-radius=`, `--login-card-shadow=`, `--button-style=`, `--logo-align=`, `--login-layout=`, `--logo-size=`, `--sidebar-logo-mode=`).

## MCP Parity

- `show_branding_theme`
- `set_branding_draft`
- `publish_branding`
- `discard_branding_draft`
- `rollback_branding`

All MCP tools enforce scope-level RBAC (`domain` write access or `org` scope).

## Inheritance

Published themes continue resolving field-by-field as `domain alias -> canonical domain -> organization -> global default`. Drafts are stored separately per scope and never leak through `/api/v1/branding`.
