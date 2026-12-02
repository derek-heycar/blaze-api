ALTER TABLE direct_access_tokens
  ALTER COLUMN scopes SET DEFAULT '{read,run_pause,write}';
