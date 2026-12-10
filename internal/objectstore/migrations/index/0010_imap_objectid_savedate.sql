-- Persist RFC 8474 EMAILID (email_id) and RFC 8514 SAVEDATE (saved_at) per
-- indexed message row. EMAILID stays stable across COPY/MOVE while saved_at
-- records when the message entered this specific folder. Legacy rows default to
-- empty email_id (derived on demand) and 0 saved_at (NIL on FETCH SAVEDATE).
ALTER TABLE messages ADD COLUMN email_id TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN saved_at INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_messages_email_id ON messages(email_id);
