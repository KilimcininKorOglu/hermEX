-- MTA-STS policy cache (RFC 8461 §3.2). Persists fetched policies across MTA
-- restarts so the worker does not re-probe recipient domains that have already
-- been validated within their max_age.

CREATE TABLE IF NOT EXISTS mtasts_cache (
	domain  TEXT    PRIMARY KEY,
	body    TEXT    NOT NULL,
	expires INTEGER NOT NULL
);
