-- White-label CSS theme editor draft, rollback snapshot, and publish timestamp.
-- Public /api/v1/branding continues serving branding_json only; drafts never leak.
ALTER TABLE domains ADD COLUMN IF NOT EXISTS branding_draft_json TEXT DEFAULT NULL;
ALTER TABLE domains ADD COLUMN IF NOT EXISTS branding_prev_json TEXT DEFAULT NULL;
ALTER TABLE domains ADD COLUMN IF NOT EXISTS branding_published_at BIGINT DEFAULT NULL;

ALTER TABLE orgs ADD COLUMN IF NOT EXISTS branding_draft_json TEXT DEFAULT NULL;
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS branding_prev_json TEXT DEFAULT NULL;
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS branding_published_at BIGINT DEFAULT NULL;
