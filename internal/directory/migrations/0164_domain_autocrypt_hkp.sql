-- Per-domain Autocrypt v1.1 header exchange and read-only HKP keyserver toggles.
-- Both default off (0) to match wkd_enabled; enable per domain via Admin UI, CLI, MCP, or GitOps.

ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS autocrypt_enabled TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS hkp_enabled TINYINT(1) NOT NULL DEFAULT 0;
