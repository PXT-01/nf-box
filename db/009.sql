ALTER TABLE mailboxes ADD COLUMN auto_transport boolean NOT NULL DEFAULT false;

-- Let a manual recheck try both resources for previously rejected imports.
UPDATE mailboxes SET auto_transport=true
WHERE enabled AND status='reauth' AND check_reason='grant_rejected'
  AND import_token IS NOT NULL AND graph_token IS NULL AND imap_token IS NULL;
