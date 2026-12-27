# ActiveSync SMS Synchronization and MDM Device Inventory

This document describes hermEX support for Exchange ActiveSync SMS synchronization (`[MS-ASMS]`) and MDM-compliant device inventory export.

## Overview

- **EAS SMS Sync (`[MS-ASMS]`, `[MS-ASCMD]` 2.2.3.27.6):** Mobile devices synchronize SMS messages inside mail folders using `airsync:Class` set to `SMS`. SMS items are stored as `IPM.Note.Mobile.SMS` messages with lossless wire preservation for `"Name" [MOBILE:number]` addresses.
- **Outbound SMS Provisioning (`[MS-ASMS]` 3.1.4.3):** Devices announce relay capability via `Settings > DeviceInformation > Set` (`EnableOutboundSMS` and `PhoneNumber`). hermEX validates `EnableOutboundSMS` (`0` or `1`) and `PhoneNumber` length (`<= 1024` bytes) and does not integrate an external GSM/SMS carrier gateway.
- **Policy Enforcement (`[MS-ASPROV]` 2.2.2.16):** When the resolved EAS policy (global default, domain override, mailbox override) sets `AllowTextMessaging = 0`, SMS `Sync` and `GetItemEstimate` requests return status `4`, and `Settings` `EnableOutboundSMS=1` returns status `7`.
- **MDM Device Inventory Export:** Administrators can inspect and export persistent ActiveSync device metadata (user, domain, OS, OS language, model, IMEI, phone number, operator, outbound SMS flag, EAS version, sync timestamps, remote-wipe status, acknowledged/expected policy key, and compliance status) as JSON or RFC 4180 CSV with CWE-1236 formula neutralization.

## Protocol Behavior

### Sync and GetItemEstimate

- Clients select SMS per collection by sending `<Options><Class>SMS</Class></Options>`. Up to two `<Options>` blocks are allowed per mail collection (`Email` and `SMS`).
- Servers never return SMS items unless the client requested `Class=SMS`.
- Protocol `14.0` permits SMS only in `Inbox`, `Outbox`, and `Sent Items`. Protocols `14.1`, `16.0`, and `16.1` permit SMS in any mail folder.
- More than two `<Options>` blocks, duplicate classes, unknown classes, `Email`/`SMS` on object folders, or invalid `FilterType` values (`> 5`) return status `4`.
- Sticky options follow `[MS-ASMS]` 3.1.4.1.1.1: omitting a previously active class emits `<SoftDelete>` (with `<Class>SMS</Class>` on `14.1+`, omitted on `14.0`).

### Add, Change, Delete, ItemOperations, Search, and Find

- **Add (`Class=SMS`):** Rejects client-supplied `email2:ConversationId` or `email2:ConversationIndex` with item status `6`. Validates `Importance` (`0..2`), `Read` (`0`/`1`), `InternetCPID`, `Flag`, and `From`/`To` length (`<= 32768`). Returns `ServerId`, `email2:ConversationId`, and `email2:ConversationIndex`.
- **Change:** Only `email:Read` and `email:Flag` may be modified on an SMS item. Any other field returns item status `6`.
- **Delete:** Soft-deletes the message and emits `<Class>SMS</Class>` on `14.1+` responses.
- **ItemOperations / Search / Find:** `Fetch`, `Search` (including `<Class>SMS</Class>` filters inside `<And>`), and `Find` return `<Class>SMS</Class>` and `[MS-ASMS]` properties for SMS messages.

### Policy Compliance States

Each device record exposes `ackedPolicyKey`, `expectedPolicyKey`, and `policyCompliance`:

| State                | Meaning                                                                              |
|----------------------|--------------------------------------------------------------------------------------|
| `no_policy`          | Effective policy resolves to baseline key `1`.                                       |
| `compliant`          | Device acknowledged the current `expectedPolicyKey`.                                 |
| `pending`            | Effective policy requires provisioning; device has not acknowledged the current key. |
| `not_compliant`      | Device reported partial or failed policy application (`Provision` status `139`).     |
| `externally_managed` | Device reported external MDM management (`Provision` status `145`).                  |
| `wipe_pending`       | Remote wipe or account-only wipe is queued or awaiting acknowledgement.              |
| `wiped`              | Device acknowledged a completed full or account-only wipe.                           |

## Admin Panel, API, CLI, and MCP

Live ActiveSync sessions (`/admin/mobile-devices`, `/admin/ui/mobile-devices`) remain system-administrator only. Persistent MDM device inventory is available to system administrators (all domains) and domain administrators (own managed domains only, fail-closed):

- **Web UI:** `/admin/ui/mobile-devices/inventory` (filters by domain, user, OS, compliance; CSV/JSON export links).
- **REST API:**
  - `GET /admin/mobile-devices/inventory?domain=&user=&compliance=&os=&format=json|csv`
  - `GET /admin/mobile-devices/export?format=csv|json&domain=&user=&compliance=&os=`
- **CLI:**
  ```sh
  hermex-admin -config /etc/hermex/config.json device-inventory --domain=example.com --format=csv --output=devices.csv
  ```
- **MCP:** `list_device_inventory` and `export_device_inventory` (`domain`, `user`, `compliance`, `os`, `format`).

All CSV exports use CRLF line endings and prefix cells starting with `=`, `+`, `-`, `@`, tab, or CR with `'` to mitigate spreadsheet formula injection (CWE-1236). Empty JSON lists return `"devices": []`.
