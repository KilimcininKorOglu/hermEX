# IRM Enforcement and Dynamic Watermarking

hermEX enforces Information Rights Management (IRM) templates across Webmail, Exchange ActiveSync (EAS), Exchange Web Services (EWS), MAPI/HTTP (ROP), and classic mail protocols (IMAP, POP3, and JMAP), paired with dynamic recipient-attributed watermarking in Webmail and sandboxed document previews.

## Architecture and Standards

- **[MS-ASRM] Section 3.2.5.1**: ActiveSync `SendMail`, `SmartReply`, and `SmartForward` validate `TemplateID` and source-message recipient rules (`Status` `168` when IRM is disabled, `171` for invalid or disabled templates, and `172` when an action is prohibited). `RemoveRightsManagementProtection` requires owner status or `ExportAllowed`.
- **[MS-OXWSCORE] Section 2.2.4.42**: EWS exposes read-only `<t:RightsManagementLicenseData>` on `GetItem` (`AllProperties` or `item:RightsManagementLicenseData`). Writes via `CreateItem` or `UpdateItem` return `ErrorInvalidPropertySet`. `ReplyToItem`, `ReplyAllToItem`, `ForwardItem`, `GetAttachment`, `ExportItems`, and `IncludeMimeContent` enforce the effective license.
- **[MS-OXORMMS] Section 2.2.1.1 & [MS-OXPROPS] Section 2.474**: MAPI/ROP synthesizes `PidNameRightsManagementLicense` (`PS_PUBLIC_STRINGS` / `DRMLicense`, `PtypMultipleBinary`) containing an RFC 1950 zlib-compressed, UTF-16LE length-prefixed Use License XML payload. `RopSubmitMessage`, `RopOpenAttachment`, and `RopSaveChangesMessage` enforce effective rights and inherit protection on replies when `ExportAllowed` is disabled.

## Built-in "Do Not Forward" Template

Migration `0150_irm_enforcement_watermark.sql` seeds the built-in template using the standard Exchange identifier `00000000-0000-0000-0000-000000000000` (`is_builtin = 1`). It permits `Reply` and `ReplyAll` while blocking `Forward`, `Edit`, `ModifyRecipients`, `Extract`, `Print`, `Export`, and `ProgrammaticAccess`. Built-in templates cannot be deleted and their UUID cannot be changed.

## Global Policy Settings

| Setting                  | Default                                                                 | Description                                                                                                                                                                                                   |
|--------------------------|-------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `enabled`                | `false`                                                                 | Enables IRM template advertisement and enforcement globally.                                                                                                                                                  |
| `external_policy`        | `allow_with_headers`                                                    | `allow_with_headers` attaches verified `X-Hermex-IRM-*` headers; `block_external` rejects external recipients.                                                                                                |
| `enforce_imap_pop3_jmap` | `true`                                                                  | Serves a safe placeholder notice on IMAP, POP3, and JMAP when a non-owner lacks `ExportAllowed` or `ProgrammaticAccessAllowed`, or when the message has expired. JMAP attachment blob downloads return `403`. |
| `watermark_enabled`      | `true`                                                                  | Enables dynamic SVG background watermarking in Webmail message reading, sandboxed document preview, and print media.                                                                                          |
| `watermark_text`         | `&#123;email&#125; &#124; &#123;template&#125; &#124; &#123;date&#125;` | Token pattern expanded per viewer; control characters are stripped and XML characters are escaped.                                                                                                            |
| `watermark_opacity`      | `14`                                                                    | Opacity percentage (`5` to `50`).                                                                                                                                                                             |

## Spoofing Protection and Inheritance

The MTA strips client-supplied `X-Hermex-IRM-*` headers before validating any requested template UUID and stamping authoritative `X-Hermex-IRM-Template`, `X-Hermex-IRM-Owner`, `X-Hermex-IRM-Expires`, and `X-Hermex-IRM-Policy` headers. Transport rules support `actions.apply_irm_template` to enforce IRM automatically based on mail flow conditions. When a non-owner replies to a protected message whose `ExportAllowed` flag is false, ActiveSync, EWS, MAPI, and Webmail inherit the source template UUID onto the outgoing message.

## Management Interfaces

- **Admin Panel**: Configure global policy, watermark pattern, opacity, and templates under System Settings > IRM. Assign automatic IRM templates in Transport Rules (`apply_irm_template`).
- **CLI (`hermex-admin`)**:
  - `show-irm-settings`
  - `set-irm-settings [--enabled=true|false] [--external-policy=allow_with_headers|block_external] [--enforce-imap-pop3-jmap=true|false] [--watermark-enabled=true|false] [--watermark-text=...] [--watermark-opacity=5..50]`
  - `list-irm-templates`, `create-irm-template`, `update-irm-template`, `delete-irm-template` (supports `--watermark-enabled=` and `--watermark-text=`)
  - `create-transport-rule` / `update-transport-rule` accept `actions.apply_irm_template`.
- **MCP**: `show_irm_settings`, `set_irm_settings`, `list_irm_templates`, `create_irm_template`, `update_irm_template`, `delete_irm_template`.
- **Declarative Config (`gitops`)**: Section `irm` exports, diffs, and reconciles global IRM settings and templates by UUID while protecting built-in templates from pruning.
