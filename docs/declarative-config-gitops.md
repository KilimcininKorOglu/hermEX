---
id: declarative-config-gitops
title: Declarative Configuration & Drift Detection (GitOps)
sidebar_label: Declarative Config (GitOps)
description: Export domains, transport rules, DLP, MRM, RBAC roles, webhooks, egress pools, and antispam settings as deterministic YAML or JSON, inspect drift, and apply idempotently.
keywords: [GitOps, declarative config, Config-as-Code, drift detection, YAML, JSON, CI]
---

# Declarative Configuration & Drift Detection (GitOps)

hermEX supports deterministic Config-as-Code workflows over eight directory domains: `antispam`, `domains`, `transport_rules`, `dlp_rules`, `mrm` (settings, tags, and policies), `rbac_roles`, `webhooks`, and `egress_pools`. Repeated exports produce identical byte output, resources match by natural keys rather than auto-increment IDs, and re-applying an unchanged manifest produces zero drift.

## Safety Model

- **Additive Default & Safe Prune**: By default, `apply` only creates and updates resources listed in the manifest. Passing `--prune` (`prune: true`) deletes unmanaged `transport_rules`, `dlp_rules`, non-system `mrm.tags`, `mrm.policies`, `rbac_roles`, `webhooks`, and `egress_pools` (plus removed IPs inside managed pools). **Domains and system retention tags are never deleted automatically**; they appear as `unmanaged` in diff plans.
- **Secret-Safe Exports**: Webhook signing secrets and custom headers are never exported in plaintext. Exported manifests include `secret_configured: true|false` for visibility only.
- **CI Env Secret Binding**: During CLI/CI `config-apply`, `secret_env` and `custom_headers_env` (restricted to `^[A-Z][A-Z0-9_]{0,63}$`) load secrets from environment variables. Leaving them unset preserves existing database secrets without generating false drift. REST and MCP reject `secret_env` and `custom_headers_env` with HTTP `400` to prevent environment exfiltration.
- **Strict Decoding**: Both YAML (`KnownFields`) and JSON (`DisallowUnknownFields`) reject typos and unknown keys. Manifest size is bounded at 4 MiB.

## CLI / CI Workflows (`hermex-admin`)

```bash
# Export live state to deterministic YAML or JSON
hermex-admin -config /etc/hermex/config.json config-export --format=yaml --out=hermex-config.yaml
hermex-admin -config /etc/hermex/config.json config-export --format=json --sections=domains,transport_rules

# Validate strictly (CI lint gate)
hermex-admin -config /etc/hermex/config.json config-validate --file=hermex-config.yaml

# Drift check with CI exit codes (0 = in sync, 2 = drift detected, 1 = error)
hermex-admin -config /etc/hermex/config.json config-diff --file=hermex-config.yaml --detailed-exitcode

# Dry-run and idempotent apply
hermex-admin -config /etc/hermex/config.json config-apply --file=hermex-config.yaml --dry-run=true
hermex-admin -config /etc/hermex/config.json config-apply --file=hermex-config.yaml --prune=true

# Store baseline for scheduled drift monitoring
hermex-admin -config /etc/hermex/config.json config-baseline-set --file=hermex-config.yaml
hermex-admin -config /etc/hermex/config.json config-baseline-show
hermex-admin -config /etc/hermex/config.json config-runs --limit=20
```

## Admin Panel & REST API

Open **System -> Config-as-Code / GitOps** (`/admin/ui/declarative-config`) to download YAML/JSON exports, preview field-level diffs, apply manifests, save the drift baseline, trigger an immediate baseline check, and inspect run history.

REST endpoints (`SystemAdmin` / `SystemAdminRO`):

- `GET /admin/declarative-config/export?format=yaml|json&sections=...`
- `POST /admin/declarative-config/validate`
- `POST /admin/declarative-config/diff`
- `POST /admin/declarative-config/apply`
- `GET / PUT / DELETE /admin/declarative-config/baseline`
- `POST /admin/declarative-config/baseline/check`
- `GET /admin/declarative-config/runs`, `GET /admin/declarative-config/runs/{id}`

## MCP Tools

- `export_declarative_config`, `validate_declarative_config`, `diff_declarative_config`, `apply_declarative_config`
- `show_declarative_baseline`, `set_declarative_baseline`
- `list_declarative_config_runs`, `show_declarative_config_run`

## Drift Monitoring, Webhooks & Metrics

When a baseline manifest is stored in MariaDB, a background worker acquires the `hermex_declarative_drift` advisory lock every 15 minutes (single-leader across multi-pod clusters), computes live drift, updates `config_drift_changes`, and emits `config.drift.detected` if drift is present. Applying a manifest emits `config.applied`.

- **Prometheus Metrics**: `hermex_config_drift_changes`, `hermex_config_runs_total{action,status}`.
- **Alert Rule Metric**: `config_drift_changes`.
