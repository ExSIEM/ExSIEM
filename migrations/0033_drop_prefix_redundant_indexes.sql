-- Drop the four indexes the 2.1313.0 audit (L-03) found prefix-redundant.
--
-- Each is a plain btree on the leading column(s) of a wider btree on the same
-- table, with no predicate, so the wider index answers every lookup the narrow
-- one did — the planner walks its leading columns the same way — while the
-- narrow one is still written on every INSERT and UPDATE and read by nothing:
--
--   security_audit_events  idx_security_events_created  (created_at)
--                          ⊂ idx_security_events_created_id  (created_at, id)
--                          idx_security_events_tenant   (tenant_id)
--                          ⊂ idx_security_events_tenant_created  (tenant_id, created_at, id)
--   user_tenant_grants     idx_user_tenant_grants_user  (user_id)
--                          ⊂ uq_user_tenant_grant  (user_id, tenant_id)
--   agent_identities       idx_agent_identities_tenant  (tenant_id)
--                          ⊂ idx_agent_identities_status / _type / _instance_uniq  (tenant_id, …)
--
-- The declarations left shared/schema.ts in the same change, so a fresh install
-- never builds them (tests/schema-index-prefix-redundancy.test.ts keeps it that
-- way). This file is the managed-upgrade path for an install that already has
-- them, and it is needed even though drizzle-kit push drops an undeclared index
-- by itself: tools/db-push.cjs re-creates every index a push removed, because
-- a push cannot tell a deliberate removal from the migration-built indexes it
-- would otherwise destroy. So on the one upgrade that carries this change the
-- four are dropped by the push, rebuilt by the restore, and dropped for good
-- here — after the push, where the ledger remembers it. 0016 still creates
-- idx_agent_identities_tenant on a fresh install; it is applied before this
-- file and is left alone (editing it changes its checksum and re-runs it on
-- every existing install).
--
-- CONCURRENTLY: a plain DROP INDEX takes ACCESS EXCLUSIVE on the table — reads
-- AND writes wait — and security_audit_events is written on every
-- administrative action. The applier runs a file that says CONCURRENTLY one
-- statement at a time in autocommit (the lock-free form cannot run inside a
-- transaction), so every statement here is independently re-runnable: IF EXISTS
-- makes a second pass a no-op.
DROP INDEX CONCURRENTLY IF EXISTS idx_security_events_created;
DROP INDEX CONCURRENTLY IF EXISTS idx_security_events_tenant;
DROP INDEX CONCURRENTLY IF EXISTS idx_user_tenant_grants_user;
DROP INDEX CONCURRENTLY IF EXISTS idx_agent_identities_tenant;
