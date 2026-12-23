# Enterprise Sensitivity Labels (Data Classification)

hermEX provides enterprise sensitivity labels (`Public`, `Internal`, `Confidential`, `Strictly Confidential`, plus custom labels) synchronized across Webmail, EWS, MAPI, DLP rules, Transport Rules, dynamic watermarks, and automated S/MIME or OpenPGP gateway encryption.

## Data Model & Built-In Labels

- Tables: `sensitivity_label_settings` (singleton policy) and `sensitivity_labels`.
- Built-in labels (cannot be deleted, can be tuned or disabled):
  - `Public` (level `0`, external `allow`, auto-encrypt `none`)
  - `Internal` (level `1`, external `allow`, auto-encrypt `none`)
  - `Confidential` (level `2`, external `warn`, auto-encrypt `preferred`, watermark enabled)
  - `Strictly Confidential` (level `3`, external `block`, auto-encrypt `required`, watermark enabled)

## Header & Property Synchronization

- Canonical MIME headers: `X-Hermex-Sensitivity-Label`, `X-Hermex-Sensitivity-Name`, `X-Hermex-Sensitivity-Level`, and `X-Hermex-Sensitivity-Warning`.
- Standards-compatible headers: `[MS-OXCMAIL]` `Sensitivity` (`Normal`, `Personal`, `Private`, `Company-Confidential`) and `MSIP_Label_<guid>_Enabled` / `MSIP_Label_<guid>_Name` / `MSIP_Label_<guid>_SetDate`.
- MAPI named properties (`PS_PUBLIC_STRINGS`): `HermexSensitivityLabelID`, `HermexSensitivityLabelName`, and `HermexSensitivityLevel` round-trip across mail and calendar items.
- Untrusted inbound `X-Hermex-Sensitivity-*` and `MSIP_Label_*` headers are stripped on unauthenticated SMTP intake to prevent spoofing.
- Attachments inherit the parent message classification via `X-Hermex-Sensitivity-*` download/preview headers and preview watermark overlays without altering original attachment bytes.

## Policy Enforcement

- **DLP & Transport Rules**: Both rule engines accept `min_sensitivity_level` and `sensitivity_labels` predicates as well as `apply_sensitivity_label` and `require_encryption` actions.
- **Highest-Level Precedence**: Combining message, attachment, DLP, or transport rule labels always selects the highest classification level.
- **External Delivery & Auto-Encryption**: `external_policy` supports `allow`, `warn`, `require_encrypt`, and `block`. `auto_encrypt_mode` supports `none`, `preferred`, and `required` using existing S/MIME and OpenPGP gateway encryption keys.
- **Optional Mandatory Labeling**: `require_label` defaults to `false` and can be enabled by a system administrator to require a label before sending.

## Management Surfaces

- **Admin UI**: `/admin/ui/sensitivity-labels`
- **Admin REST API**: `/admin/sensitivity-labels/settings`, `/admin/sensitivity-labels`, `/admin/sensitivity-labels/{id}`
- **Webmail API & SPA**: `GET /api/v1/sensitivity-labels`, compose label selector, reader classification banner and watermark overlay, document preview watermark, and calendar event label sync.
- **CLI (`hermex-admin`)**: `show-sensitivity-settings`, `set-sensitivity-settings`, `list-sensitivity-labels`, `create-sensitivity-label`, `update-sensitivity-label`, `delete-sensitivity-label`.
- **MCP Tools**: `show_sensitivity_settings`, `set_sensitivity_settings`, `list_sensitivity_labels`, `create_sensitivity_label`, `update_sensitivity_label`, `delete_sensitivity_label`.
