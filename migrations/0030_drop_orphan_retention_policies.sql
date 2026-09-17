-- Remove orphan retention policies (server/routes.ts, PATCH /api/tenants/:id).
--
-- The managed-upgrade path for a DATA defect, not a schema change: nothing here
-- is mirrored in shared/schema.ts or the boot DDL because there is nothing to
-- converge on — the columns are unchanged, only rows go.
--
-- Until 2.1305.0, PATCH /api/tenants/current from a superadmin in the
-- all-tenants view resolved `current` to NULL. Its retentionDays branch looked
-- the policy up with `WHERE tenant_id = NULL` (never true), fell through to its
-- INSERT fallback, and wrote a NEW retention_policies row with tenant_id NULL,
-- name 'Default policy' and is_default FALSE — one more on every call, while
-- the request answered 200. Measured: 1 -> 2 rows for a single request.
--
-- Those rows govern nobody. Both retention engines resolve a tenant's policy by
-- tenant_id and fall back on is_default = TRUE; a NULL-tenant, non-default row
-- matches neither. They are litter in a security-relevant table, and this
-- deletes exactly that signature and nothing else:
--
--   tenant_id IS NULL        — the defect's fingerprint; a real policy has a tenant
--   is_default IS NOT TRUE   — the ONE legitimate NULL-tenant shape is the global
--                              default ('Default Retention Policy', is_default TRUE)
--                              and it must survive
--
-- Idempotent: a second run deletes nothing.
DELETE FROM retention_policies
 WHERE tenant_id IS NULL
   AND COALESCE(is_default, FALSE) = FALSE;
