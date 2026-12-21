ALTER TABLE portal_keys RENAME COLUMN remaining_reads TO remaining_logins;

-- Start fresh because the previous counter also included status views.
UPDATE portal_keys SET window_started_at=NULL, remaining_logins=3
WHERE window_started_at IS NOT NULL OR remaining_logins<>3;
