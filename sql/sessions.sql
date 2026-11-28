-- fx-common auth: database sessions. Copy into the app's migrations.
CREATE TABLE IF NOT EXISTS sessions (
  id          TEXT PRIMARY KEY,                -- SHA-256 of the session token; the token itself is only in the cookie
  user_id     TEXT NOT NULL,
  expires_at  TEXT NOT NULL
);
