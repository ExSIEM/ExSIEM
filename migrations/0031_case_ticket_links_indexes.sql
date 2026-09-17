-- Indexes for case_ticket_links (server/ticketLinks.ts).
--
-- The managed-upgrade path. The table is boot-created by caseRoutes.ts, which
-- also creates these three indexes with IF NOT EXISTS on every start — so a
-- running install already has them. This file exists for the path that never
-- runs that boot DDL before the ledger is consulted (npm/update and Docker
-- installs apply migrations/*.sql first), and so that the declaration in
-- ticketLinks.ts is created by something the repo's index audit can see.
-- All three carry the same names as the pgTable declaration; a second run is
-- a no-op. Built CONCURRENTLY: the table exists on every install this file
-- reaches, and a plain CREATE INDEX would hold a write lock on it for the
-- length of the build. The applier runs CONCURRENTLY statements outside a
-- transaction and sweeps a half-built (indisvalid = false) index before
-- retrying, so a failed build cannot leave a poisoned name behind.
--
--   uq_case_ticket_links_case_provider — one link per (case, provider): the
--                                         upsert's conflict target
--   idx_case_ticket_links_tenant_key   — webhook/poll lookup by issue KEY
--   idx_case_ticket_links_tenant_ext   — webhook/poll lookup by issue ID
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_case_ticket_links_case_provider ON case_ticket_links (case_id, provider);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_case_ticket_links_tenant_key ON case_ticket_links (tenant_id, provider, external_key);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_case_ticket_links_tenant_ext ON case_ticket_links (tenant_id, provider, external_id);
