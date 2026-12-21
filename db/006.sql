ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS oauth_client_id uuid;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS check_reason text;
ALTER TABLE oauth_flows ADD COLUMN IF NOT EXISTS oauth_client_id uuid;
