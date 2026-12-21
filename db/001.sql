CREATE TABLE IF NOT EXISTS mailboxes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text UNIQUE NOT NULL,
  transport text NOT NULL CHECK (transport IN ('graph','imap')),
  owner text, graph_token text, imap_token text,
  status text NOT NULL DEFAULT 'pending', last_sync timestamptz,
  enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE IF NOT EXISTS customers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text UNIQUE NOT NULL,
  name text NOT NULL, identity text UNIQUE, enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE IF NOT EXISTS sources (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL,
  sender text NOT NULL, public_key text NOT NULL, enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE IF NOT EXISTS profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_id uuid NOT NULL REFERENCES customers, mailbox_id uuid NOT NULL REFERENCES mailboxes,
  source_id uuid NOT NULL REFERENCES sources, account_ref text NOT NULL, profile_ref text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  UNIQUE(mailbox_id, source_id, account_ref, profile_ref)
);
CREATE TABLE IF NOT EXISTS access_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), profile_id uuid NOT NULL REFERENCES profiles,
  digest text UNIQUE NOT NULL, expires_at timestamptz NOT NULL,
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active','locked','revoked')),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sessions (
  digest text PRIMARY KEY, role text NOT NULL CHECK (role IN ('admin','identity','customer')),
  customer_id uuid REFERENCES customers, key_id uuid REFERENCES access_keys,
  expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_flows (
  digest text PRIMARY KEY, binding text, mailbox_id uuid REFERENCES mailboxes,
  purpose text NOT NULL CHECK (purpose IN ('identity','graph','imap')), verifier text, nonce text,
  expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), profile_id uuid NOT NULL REFERENCES profiles,
  event_id uuid NOT NULL, received_at timestamptz NOT NULL, signed_until timestamptz NOT NULL,
  UNIQUE(profile_id, event_id)
);
CREATE INDEX IF NOT EXISTS notifications_recent ON notifications(profile_id, received_at DESC);
CREATE TABLE IF NOT EXISTS settings (
  id boolean PRIMARY KEY CHECK (id), window_seconds int NOT NULL CHECK (window_seconds BETWEEN 30 AND 3600)
);
INSERT INTO settings VALUES (true, 300) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS rate_limits (
  subject text NOT NULL, bucket bigint NOT NULL, hits int NOT NULL, PRIMARY KEY(subject,bucket)
);
CREATE TABLE IF NOT EXISTS audit (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(),
  event text NOT NULL, actor text, target text
);
CREATE INDEX IF NOT EXISTS audit_recent ON audit(at DESC);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS oauth_expiry ON oauth_flows(expires_at);
CREATE INDEX IF NOT EXISTS notifications_expiry ON notifications(received_at);
CREATE INDEX IF NOT EXISTS limits_expiry ON rate_limits(bucket);
