ALTER TABLE direct_access_tokens
  ALTER COLUMN scopes SET DEFAULT '{read,write}';

UPDATE direct_access_tokens
  SET scopes = array_remove(scopes, 'run_pause')
  WHERE 'run_pause' = ANY(scopes);
