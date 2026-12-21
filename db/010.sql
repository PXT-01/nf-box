ALTER TABLE mailboxes ADD COLUMN portal_status text NOT NULL DEFAULT 'pending'
  CHECK (portal_status IN ('pending', 'ready'));

CREATE TABLE portal_keys (
  mailbox_id uuid PRIMARY KEY REFERENCES mailboxes(id) ON DELETE CASCADE,
  digest text UNIQUE NOT NULL,
  expires_at timestamptz NOT NULL
);

CREATE TABLE portal_sessions (
  digest text PRIMARY KEY,
  key_digest text NOT NULL REFERENCES portal_keys(digest) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL
);

CREATE INDEX portal_sessions_key ON portal_sessions(key_digest);
CREATE INDEX portal_sessions_expiry ON portal_sessions(expires_at);
