---
title: Just-In-Time (JIT) Privileged Access
description: Temporarily elevate SystemAdmin, ComplianceAdmin, or DiscoveryManagement roles with mandatory justification, dual-control approval, automatic expiration, and audit tagging.
---

# Just-In-Time (JIT) Privileged Access

`hermEX` supports temporary privilege elevation so operators do not need standing `SystemAdmin`, `ComplianceAdmin`, or `DiscoveryManagement` assignments. Active JIT grants are unioned dynamically inside `EffectivePermissions` and take effect immediately without restart. The moment `expires_at` passes, the privilege stops applying even before the background sweeper runs.

## Workflows

1. **Direct Temporary Grant**: A `SystemAdmin` grants an allowed permission for a bounded window (default 60 min, max 240 min, configurable 5 to 1440 min) with a mandatory justification note.
2. **Standing Eligibility + Self-Activation / Approval**: A `SystemAdmin` assigns a standing `jit_eligibilities` row to a user. Eligible users can sign in to `/admin/ui/jit` to activate immediately (or submit a pending request when dual-control approval is required). Self-approval is always forbidden.

## Surfaces & Governance

- **Admin Panel**: `/admin/ui/jit` and `/admin/jit/{settings,me,eligibilities,grants,requests,sweep}`
- **CLI**: `show-jit-settings`, `set-jit-settings`, `list-jit-eligibilities`, `add-jit-eligibility`, `delete-jit-eligibility`, `list-jit-grants`, `grant-jit-access`, `approve-jit-grant`, `deny-jit-grant`, `revoke-jit-grant`, `run-jit-sweep`
- **Admin MCP**: `show_jit_settings`, `set_jit_settings`, `list_jit_eligibilities`, `create_jit_eligibility`, `delete_jit_eligibility`, `list_jit_grants`, `show_jit_grant`, `grant_jit_access`, `approve_jit_grant`, `deny_jit_grant`, `revoke_jit_grant`, `run_jit_sweep`
- **Declarative Config**: `jit_access` section

## Expiration, Notifications & Audit

A 60-second background worker (`LockJITGrants`) transitions overdue active grants to `expired`, emits `jit_grant.expire` audit events, and optionally sends email notifications. Every admin audit event emitted while an operator holds active JIT grants includes `jit_grant_ids` in `details_json`.
