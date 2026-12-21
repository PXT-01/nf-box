ALTER TABLE mailboxes ADD COLUMN retry_at timestamptz;
ALTER TABLE microsoft_oauth_apps ADD COLUMN tenant_id text;
ALTER TABLE oauth_flows ADD COLUMN tenant_id text;
ALTER TABLE access_keys ADD COLUMN activation_count bigint NOT NULL DEFAULT 0;
ALTER TABLE access_keys ADD COLUMN last_activated_at timestamptz;
-- Existing LIVE records were verified only for metadata. Recheck before advertising content access.
UPDATE mailboxes SET status='checking',check_requested=true,check_reason=NULL,consent_version=gen_random_uuid()
WHERE enabled AND status='connected' AND (CASE transport WHEN 'graph' THEN graph_token ELSE imap_token END IS NOT NULL);
