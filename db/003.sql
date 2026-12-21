CREATE TABLE IF NOT EXISTS local_admins (
  username text PRIMARY KEY CHECK (username ~ '^[a-z0-9][a-z0-9_.-]{2,31}$'),
  password_hash text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS local_admin boolean NOT NULL DEFAULT false;
