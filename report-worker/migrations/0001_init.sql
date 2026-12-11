-- Report intake schema for uriva/retype (Cloudflare D1 / SQLite)
-- Raw IP addresses are NEVER stored; rate limiting uses salted SHA-256 hashes only.
-- If PII is detected at any stage, `sentence` is stored as '[REDACTED_PII]' and `recent_decisions_summary` as NULL.

CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  report_count INTEGER NOT NULL DEFAULT 1,
  sentence_hash TEXT NOT NULL UNIQUE,
  sentence TEXT NOT NULL,
  layout TEXT NOT NULL,
  os TEXT NOT NULL,
  app_version TEXT NOT NULL,
  recent_decisions_summary TEXT,
  pii_verified_local INTEGER NOT NULL DEFAULT 0,
  pii_ok INTEGER NOT NULL DEFAULT 0,
  pii_reasons TEXT,
  injection_verdict TEXT NOT NULL,
  injection_reason TEXT,
  screening_meta TEXT,
  github_issue_number INTEGER,
  github_issue_url TEXT,
  status TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reports_status_created
  ON reports (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_reports_github_issue
  ON reports (github_issue_number)
  WHERE github_issue_number IS NOT NULL;

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_expires
  ON rate_limits (expires_at);
