ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS imported_at timestamptz;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS graph_subject text;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS import_token text;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS checked_at timestamptz;
ALTER TABLE mailboxes ADD COLUMN IF NOT EXISTS check_requested boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS mailbox_check_queue ON mailboxes(id) WHERE check_requested AND enabled;
UPDATE mailboxes SET check_requested=true,status='checking' WHERE enabled AND graph_token IS NOT NULL AND (transport='graph' OR imap_token IS NOT NULL);
