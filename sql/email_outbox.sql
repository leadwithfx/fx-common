-- fx-common mail: Brevo retry outbox. Copy into the app's migrations.
CREATE TABLE IF NOT EXISTS email_outbox (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  to_email     TEXT NOT NULL,
  template     TEXT NOT NULL,
  payload      TEXT NOT NULL,                  -- JSON
  attempts     INTEGER NOT NULL DEFAULT 0,
  next_try_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  last_error   TEXT
);
