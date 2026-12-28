-- Additive schema support for RFC 8463 concurrent RSA + Ed25519 DKIM dual-signing.
-- NULL defers to effective rotation policy (dual when key_type='dual', else single).
ALTER TABLE dkim_rotation_policies
	ADD COLUMN IF NOT EXISTS signing_mode VARCHAR(16) CHARACTER SET ascii NULL DEFAULT NULL;
