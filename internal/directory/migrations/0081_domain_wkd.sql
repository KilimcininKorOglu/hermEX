-- Per-domain OpenPGP Web Key Directory (WKD, draft-koch-openpgp-webkey-service) toggle.
-- wkd_enabled gates serving /.well-known/openpgpkey/ endpoints over HTTPS and
-- prescribes the openpgpkey.<domain> DNS CNAME; defaults off (0).

ALTER TABLE domains ADD COLUMN IF NOT EXISTS wkd_enabled TINYINT(1) NOT NULL DEFAULT 0;
