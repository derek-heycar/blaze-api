ALTER TABLE direct_access_tokens
  ADD COLUMN IF NOT EXISTS scopes TEXT[] NOT NULL DEFAULT '{read,run_pause,write}';
