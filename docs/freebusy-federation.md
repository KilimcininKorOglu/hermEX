---
id: freebusy-federation
title: Cross-Org Free/Busy Federation
sidebar_label: Free/Busy Federation
description: Share calendar availability safely across organizations, remote hermEX peers, and Microsoft Exchange servers using signed JWT tokens or EWS SOAP.
---

# Cross-Org Free/Busy Federation

Cross-org Free/Busy Federation lets users view availability across trusted partner domains without merging organizations or exposing private appointments. It enforces mutual trust, signed short-lived tokens, replay protection, calendar ACL checks, and fail-closed privacy across EWS, Webmail, CalDAV, and ActiveSync.

## Supported Topologies

| Target Type    | Description                                                                                    | Auth Mode                                      |
|----------------|------------------------------------------------------------------------------------------------|------------------------------------------------|
| `local`        | Cross-org domains hosted in the same hermEX cluster (mutual outbound + inbound trust required) | `hmac` or `ed25519`                            |
| `hermex`       | Remote hermEX server (`/.well-known/hermex-federation` + `/ews/federation/freebusy`)           | `hmac` (HS256) or `ed25519` (EdDSA JWT + JWKS) |
| `exchange_ews` | External Exchange server (`[MS-OXWAVLS]` SOAP `GetUserAvailability`)                           | `ews_bearer` or `ews_basic`                    |

## Detail Levels and Privacy

- `none`: Denies all cross-org queries.
- `availability_only`: Returns busy/tentative/OOF intervals and working hours only.
- `limited_details`: Returns non-private `Subject` and `Location` when the target calendar's ACL grants detailed rights (`FrightsFreeBusyDetailed` or `FrightsReadAny`). Events marked Private (`PrSensitivity >= 2`) never expose `Subject` or `Location` across organizations.

For `local` cross-org trusts, the effective detail level is `min(outbound_detail, inbound_detail)`. Both domains must enable a trust relationship pointing at each other.

## Discovery and Inbound Endpoints

- `GET /.well-known/hermex-federation`: Publishes `enabled`, the inbound endpoint path (`/ews/federation/freebusy`), and the public Ed25519 JWK (`keys` / `jwks.keys`). Private keys are encrypted at rest with `key_secret`.
- `POST /ews/federation/freebusy`: Requires a Bearer JWT signed with the algorithm matching the relationship (`HS256` for `hmac`, `EdDSA` for `ed25519`). Rejects expired tokens, mismatched `iss`/`aud`/`sub`/`tgt`, replayed `jti` values, and windows exceeding `max_window_days`.

All outbound HTTP calls pass through `ssrfguard`. Plain HTTP and internal addresses are rejected unless global `allow_internal` is enabled.

## Administration

### Admin Panel

Open **Directory -> Free/Busy Federation** (`/admin/ui/federation`) to manage global settings, rotate the Ed25519 signing key, add/toggle/test/delete partner relationships, rotate HMAC secrets (keeping `prev_shared_secret` active during rollover), and inspect recent audit logs.

### CLI (`hermex-admin`)

```bash
hermex-admin show-federation-settings
hermex-admin set-federation-settings --enabled=true --token-ttl=120 --max-window-days=42
hermex-admin rotate-federation-key
hermex-admin create-federation-relationship "Partner" a.example b.example --target-type=local --auth-mode=hmac --outbound-detail=availability_only --inbound-detail=availability_only
hermex-admin list-federation-relationships
hermex-admin rotate-federation-secret 1
hermex-admin test-federation-relationship 1
hermex-admin list-federation-logs --limit=50
```

### MCP Tools

- `show_federation_settings`, `set_federation_settings`, `rotate_federation_key`
- `list_federation_relationships`, `create_federation_relationship`, `update_federation_relationship`, `delete_federation_relationship`
- `rotate_federation_secret`, `test_federation_relationship`, `list_federation_logs`

## Protocol Integration

- **EWS**: `GetUserAvailability` and `GetMeetingSuggestions` query federation when a recipient is unresolved or outside `MayReach`.
- **Webmail**: `/api/v1/calendar/freebusy` sets `federated: true` and includes non-private `subject`/`location` when permitted; Scheduling Assistant shows a **Federated** badge. `/api/v1/calendar/find-meeting-time` incorporates federated busy intervals.
- **CalDAV**: RFC 6638 scheduling outbox `VFREEBUSY` requests return `FREEBUSY;FBTYPE=...` blocks for federated attendees.
- **ActiveSync**: `ResolveRecipients` with `Options>Availability` resolves cross-org email addresses and returns quantized `MergedFreeBusy` digits.
