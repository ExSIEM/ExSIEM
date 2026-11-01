-- The tenant hierarchy, phase 2: policy propagation — inherited detection
-- rules, evaluated at run time from the parent's ONE row, never copied.
--
-- Two flags on correlation_rules, both default false, so nothing about an
-- existing rule or an existing install changes until a parent sets them:
--
--   applies_to_children  — the rule is evaluated for every event of every
--                          tenant below its owner whose link path has
--                          policy_propagation_enabled on every link; the alert
--                          lands in the child, with the rule's id and name.
--   child_may_disable    — a child may opt out of this rule (and only then).
--
-- And one table, tenant_content_opt_outs, for a child's opt-out of ONE piece
-- of inherited content. It is keyed by (tenant, content type, content id) so
-- the same table serves every content type that propagates — detection rules
-- today. No foreign key to the content row: the id column is shared across
-- types; the content's delete route removes its opt-outs and the engine
-- ignores one whose content is gone.
--
-- Mirrored in shared/schema.ts (correlationRules, tenantContentOptOuts), which
-- drizzle-kit push creates first on every deployment path; this file is for a
-- database that reaches it without a push, and names its constraints exactly
-- as drizzle does so a later push finds nothing to rename.
--
-- Re-runnable: every statement is IF NOT EXISTS. No index is built on a table
-- this file did not create (so no concurrent build, and the file runs as a
-- single transaction): the engine already loads every enabled rule, and the
-- per-tenant reads of inherited rules are bounded by
-- idx_correlation_rules_tenant_enabled on the owner's tenant id.

ALTER TABLE correlation_rules ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE correlation_rules ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS tenant_content_opt_outs (
  tenant_id VARCHAR NOT NULL,
  content_type TEXT NOT NULL,
  content_id VARCHAR NOT NULL,
  opted_out_by VARCHAR,
  opted_out_at TIMESTAMP NOT NULL DEFAULT now(),
  reason TEXT,
  CONSTRAINT tenant_content_opt_outs_pkey PRIMARY KEY (tenant_id, content_type, content_id),
  CONSTRAINT tenant_content_opt_outs_tenant_id_tenants_id_fk
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_content_opt_outs_content ON tenant_content_opt_outs (content_type, content_id);
