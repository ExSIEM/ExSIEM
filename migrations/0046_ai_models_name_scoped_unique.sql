-- An AI model's name is the provider's own id for it ("llama3:8b", "gpt-4o").
-- It was UNIQUE across the whole installation, so the first tenant to register
-- a model owned its name: a second tenant running the same model on its own
-- server could not add it, and one tenant's second server could not offer a
-- model its first already did. Discovery reported such rows as skipped.
--
-- Unique now per (tenant, name, endpoint). coalesce() rather than NULLS NOT
-- DISTINCT because PostgreSQL 14 has no such clause, and a platform-wide row
-- (tenant NULL) must still collide with its own duplicate.
--
-- Safe on existing data: under the old constraint no two rows shared a name at
-- all, so no two can share (tenant, name, endpoint). The new index is built
-- BEFORE the old constraint is dropped, so there is no moment with neither.
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ai_models_tenant_name_endpoint_uniq
  ON ai_models ((coalesce(tenant_id, '')), name, (coalesce(endpoint, '')));

ALTER TABLE ai_models DROP CONSTRAINT IF EXISTS ai_models_name_unique;
