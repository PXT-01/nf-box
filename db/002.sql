ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS consent_version uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE oauth_flows ADD COLUMN IF NOT EXISTS consent_version uuid;
