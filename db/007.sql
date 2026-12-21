CREATE TABLE IF NOT EXISTS microsoft_oauth_apps (
  client_id uuid PRIMARY KEY,
  mode text NOT NULL CHECK (mode IN ('public','confidential')),
  secret_ciphertext text,
  enabled boolean NOT NULL DEFAULT true,
  is_default boolean NOT NULL DEFAULT false,
  CHECK ((mode = 'confidential') = (secret_ciphertext IS NOT NULL)),
  CHECK (enabled OR NOT is_default)
);
CREATE UNIQUE INDEX IF NOT EXISTS microsoft_oauth_one_default ON microsoft_oauth_apps(is_default) WHERE is_default;
CREATE INDEX IF NOT EXISTS mailboxes_oauth_client ON mailboxes(oauth_client_id) WHERE oauth_client_id IS NOT NULL;