-- The tenant hierarchy, phase 2b: policy propagation of the remaining content
-- types — alert suppression rules, saved searches, SOAR playbooks and custom
-- parsers — on the model 0042 set for detection rules: ONE row owned by the
-- parent, in force for every tenant below it whose link path has
-- policy_propagation_enabled on at every link, never copied; listed in the
-- child read-only only where parent_visible_to_child is on along the whole
-- path; a child's opt-out recorded in tenant_content_opt_outs (0042) under
-- its own content_type and honoured only while the owner allows it.
--
-- The same two flags on each table, both default false, so nothing about an
-- existing row or an existing install changes until a parent sets them:
--
--   applies_to_children  — in force for the tenants below the owner.
--   child_may_disable    — a child may opt out of this item (and only then).
--
-- suppression_rules is not in shared/schema.ts: server/suppressionEngine.ts
-- creates it inline on first use, so on a database that runs this file before
-- the server has ever booted the table does not exist yet. It is created here
-- with the engine's own definition (byte for byte the same columns) and the
-- engine's ensure path adds the same two columns, so both install paths agree
-- whichever runs first. The three drizzle tables are created by drizzle-kit
-- push (shared/schema.ts declares the flags); this file is for a database that
-- reaches it without a push.
--
-- Re-runnable: every statement is IF NOT EXISTS; no index is built (the reads
-- are bounded by each table's existing tenant index on the owner's id) and the
-- file runs as a single transaction.

CREATE TABLE IF NOT EXISTS suppression_rules (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  conditions  JSONB NOT NULL DEFAULT '[]',
  suppress_duration_minutes INTEGER NOT NULL DEFAULT 0,
  reason      TEXT NOT NULL DEFAULT '',
  created_by  TEXT NOT NULL DEFAULT 'system',
  hit_count   INTEGER NOT NULL DEFAULT 0,
  last_hit_at TIMESTAMPTZ,
  expires_at  TIMESTAMPTZ,
  is_active   BOOLEAN NOT NULL DEFAULT true,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_suppression_rules_tenant ON suppression_rules(tenant_id);
ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE saved_searches ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE saved_searches ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE soar_playbooks ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE soar_playbooks ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE custom_parsers ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE custom_parsers ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false;
