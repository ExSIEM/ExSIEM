-- Correlation-rule version history (server/ruleVersioning.ts).
--
-- One immutable row per change to a rule's detection shape: a full snapshot,
-- a field-level diff against the previous version, and who made the change.
-- No foreign key to correlation_rules on purpose — a deleted rule's history is
-- exactly what restores it, so the `deleted` version keeps the final snapshot.
--
-- Every statement is IF NOT EXISTS: a fresh install gets this table from
-- shared/schema.ts via db:push, an upgraded install from this file, and a
-- worker that boots before either has run creates it under the startup-DDL
-- lock. All three converge on the same shape. The indexes are on a table this
-- file creates, so they stay plain (see migrations/README.md).

CREATE TABLE IF NOT EXISTS correlation_rule_versions (
  id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id varchar NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  rule_id varchar NOT NULL,
  version integer NOT NULL,
  action text NOT NULL,
  snapshot jsonb NOT NULL,
  diff jsonb,
  actor_type text NOT NULL DEFAULT 'system',
  actor_id varchar,
  actor_label text,
  note text,
  created_at timestamp NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_correlation_rule_versions_rule_version
  ON correlation_rule_versions (rule_id, version);

CREATE INDEX IF NOT EXISTS idx_correlation_rule_versions_tenant_rule
  ON correlation_rule_versions (tenant_id, rule_id, version DESC);
