-- case_ticket_links (server/ticketLinks.ts): the table and its three indexes,
-- on the managed-upgrade path.
--
-- The table is boot DDL in caseRoutes.ts, not shared/schema.ts — and so is its
-- parent, cases. Both installer paths apply migrations/*.sql after the schema
-- push and BEFORE the first boot (db:migrate and the Compose migrate service),
-- so on a fresh install this file runs against a database that has neither
-- table. The first version indexed case_ticket_links without creating it and
-- failed with "relation does not exist"; the second created it and failed on
-- the foreign key to cases. Neither can be created here on a fresh install:
-- cases is the first boot's to create, and it creates case_ticket_links and
-- these indexes in the same pass.
--
-- So this file does its work on exactly one path: an install that booted an
-- older version (cases exists) and is being upgraded to one with ticket links.
-- There it creates the table and its indexes before the new version boots,
-- which is what puts the declaration in server/ticketLinks.ts on a path the
-- repo's index audit and the migration ledger can see. On a fresh install it
-- records that it ran and leaves everything to the boot; on an install that
-- has already booted the new version, every statement is a no-op.
--
-- Plain CREATE INDEX, not a concurrent build: the only install where this
-- builds an index is one where this same statement block just created the
-- table, so it is empty and nothing else can be writing to it. (A concurrent
-- build cannot run inside the DO block that carries the guard, and the applier
-- refuses a file that names one alongside a dollar-quoted body.)
--
--   uq_case_ticket_links_case_provider — one link per (case, provider): the
--                                         upsert's conflict target
--   idx_case_ticket_links_tenant_key   — webhook/poll lookup by issue KEY
--   idx_case_ticket_links_tenant_ext   — webhook/poll lookup by issue ID
DO $$
BEGIN
  IF to_regclass('public.cases') IS NULL THEN
    RAISE NOTICE '[0031] cases does not exist yet: the first boot creates it, case_ticket_links and these indexes together — nothing to do here';
    RETURN;
  END IF;

  CREATE TABLE IF NOT EXISTS case_ticket_links (
    id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id VARCHAR NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id VARCHAR NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    integration_id VARCHAR REFERENCES integration_connectors(id) ON DELETE SET NULL,
    provider TEXT NOT NULL,
    external_id TEXT NOT NULL,
    external_key TEXT NOT NULL,
    url TEXT,
    last_status TEXT,
    last_case_status TEXT,
    last_synced_at TIMESTAMP,
    last_sync_source TEXT,
    last_error TEXT,
    last_payload JSONB,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
  );
  CREATE UNIQUE INDEX IF NOT EXISTS uq_case_ticket_links_case_provider ON case_ticket_links (case_id, provider);
  CREATE INDEX IF NOT EXISTS idx_case_ticket_links_tenant_key ON case_ticket_links (tenant_id, provider, external_key);
  CREATE INDEX IF NOT EXISTS idx_case_ticket_links_tenant_ext ON case_ticket_links (tenant_id, provider, external_id);
END $$;
