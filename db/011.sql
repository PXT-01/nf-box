ALTER TABLE portal_keys DROP CONSTRAINT portal_keys_pkey;
ALTER TABLE portal_keys ADD COLUMN id uuid PRIMARY KEY DEFAULT gen_random_uuid();
ALTER TABLE portal_keys ADD COLUMN suffix text;
ALTER TABLE portal_keys ADD COLUMN window_started_at timestamptz;
ALTER TABLE portal_keys ADD COLUMN remaining_reads smallint NOT NULL DEFAULT 3
  CHECK (remaining_reads BETWEEN 0 AND 3);

CREATE INDEX portal_keys_mailbox_expiry ON portal_keys(mailbox_id, expires_at);
