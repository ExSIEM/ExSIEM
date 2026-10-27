-- The tenant hierarchy, phase 1: an MSSP parent tenant over its child tenants,
-- at any depth (grandparent → parents → tenants).
--
-- One row per CHILD in tenant_parent_links, describing the child's link to its
-- parent. A tenant with no row is top-level — which is every tenant that exists
-- when this file runs. Nothing about an existing install changes until a
-- superadmin sets a parent: no row is written here, and no existing column is
-- touched.
--
-- Mirrored in shared/schema.ts (tenantParentLinks), which drizzle-kit push
-- creates first on every deployment path; the CREATE below is for a database
-- that reaches this file without a push, and names its constraints exactly as
-- drizzle does so a later push finds nothing to rename.
--
-- What the database guarantees on its own, whoever writes the rows (the API,
-- a psql session, a restore script):
--
--   * No cycle. A tenant cannot become its own ancestor. Checked in a trigger
--     under a transaction-scoped advisory lock, so two concurrent moves cannot
--     each pass the check and together close a loop. There is no cap on depth
--     or on children — the cycle check is the safety, not a limit.
--   * parent_access is 'manage' or 'triage', nothing else.
--   * A parent is never deleted out from under its children. parent_tenant_id
--     is ON DELETE RESTRICT (never CASCADE, and not NO ACTION either, which
--     migrations/0024 would have rewritten to CASCADE), and a BEFORE DELETE
--     trigger on tenants refuses with a message that names the children.
--     Deleting a CHILD drops its link (tenant_id cascades) and nothing else.
--
-- Re-runnable: every statement is IF NOT EXISTS / OR REPLACE / DROP-then-CREATE.
-- The one index is on the table this file creates, so it is built plainly and
-- the file runs as a single transaction (it carries dollar-quoted bodies).

CREATE TABLE IF NOT EXISTS tenant_parent_links (
  tenant_id VARCHAR NOT NULL,
  parent_tenant_id VARCHAR NOT NULL,
  policy_propagation_enabled BOOLEAN NOT NULL DEFAULT true,
  detection_aggregation_enabled BOOLEAN NOT NULL DEFAULT true,
  parent_access TEXT NOT NULL DEFAULT 'manage',
  parent_visible_to_child BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMP DEFAULT now(),
  created_by VARCHAR,
  updated_at TIMESTAMP DEFAULT now(),
  updated_by VARCHAR,
  CONSTRAINT tenant_parent_links_pkey PRIMARY KEY (tenant_id),
  CONSTRAINT tenant_parent_links_tenant_id_tenants_id_fk
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  CONSTRAINT tenant_parent_links_parent_tenant_id_tenants_id_fk
    FOREIGN KEY (parent_tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_tenant_parent_links_parent ON tenant_parent_links (parent_tenant_id);

-- The link guard: value check, self-parent check, and the cycle check.
CREATE OR REPLACE FUNCTION tenant_parent_links_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  loops boolean;
  moved boolean := true;
BEGIN
  IF NEW.parent_access IS NULL OR NEW.parent_access NOT IN ('manage', 'triage') THEN
    RAISE EXCEPTION 'parent_access must be ''manage'' or ''triage'', not %', coalesce(quote_literal(NEW.parent_access), 'NULL')
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.parent_tenant_id = NEW.tenant_id THEN
    RAISE EXCEPTION 'tenant % cannot be its own parent', NEW.tenant_id
      USING ERRCODE = 'check_violation';
  END IF;
  -- A switch flipped on an existing link moves nothing, so it needs no walk.
  IF TG_OP = 'UPDATE' THEN
    moved := NEW.parent_tenant_id IS DISTINCT FROM OLD.parent_tenant_id
          OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id;
  END IF;
  IF moved THEN
    -- One hierarchy writer at a time (server/tenantHierarchy.ts takes the same
    -- key). Held to the end of the transaction; the walk below runs after it
    -- is granted, so it sees whatever the previous writer committed.
    PERFORM pg_advisory_xact_lock(1413828168);
    -- Walk UP from the new parent. Reaching the child means the child is
    -- already one of the new parent's ancestors, so the move would make it its
    -- own ancestor. UNION (not UNION ALL) terminates even on bad data.
    WITH RECURSIVE up(id) AS (
      SELECT NEW.parent_tenant_id
      UNION
      SELECT l.parent_tenant_id FROM tenant_parent_links l JOIN up ON l.tenant_id = up.id
    )
    SELECT EXISTS (SELECT 1 FROM up WHERE id = NEW.tenant_id) INTO loops;
    IF loops THEN
      RAISE EXCEPTION 'tenant % cannot be placed under %: % is already below %, so % would become its own ancestor',
        NEW.tenant_id, NEW.parent_tenant_id, NEW.parent_tenant_id, NEW.tenant_id, NEW.tenant_id
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS tenant_parent_links_guard ON tenant_parent_links;
CREATE TRIGGER tenant_parent_links_guard
  BEFORE INSERT OR UPDATE ON tenant_parent_links
  FOR EACH ROW EXECUTE FUNCTION tenant_parent_links_guard();

-- A parent with children cannot be deleted. The RESTRICT key above already
-- refuses it; this says so in words an operator can act on, before the key
-- check would have said it in constraint names.
CREATE OR REPLACE FUNCTION tenants_refuse_delete_with_children() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  n integer;
  names text;
BEGIN
  SELECT count(*), string_agg(coalesce(t.name, '?') || ' (' || l.tenant_id || ')', ', ' ORDER BY t.name)
    INTO n, names
    FROM tenant_parent_links l
    LEFT JOIN tenants t ON t.id = l.tenant_id
   WHERE l.parent_tenant_id = OLD.id;
  IF n > 0 THEN
    RAISE EXCEPTION 'tenant "%" (%) is the parent of % tenant(s): %. Move them to another parent or make them top-level first (Tenant Overview, or DELETE /api/tenant-hierarchy/<child>/parent) — a parent is never deleted out from under its children.',
      OLD.name, OLD.id, n, left(names, 500)
      USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN OLD;
END
$$;

DROP TRIGGER IF EXISTS tenants_refuse_delete_with_children ON tenants;
CREATE TRIGGER tenants_refuse_delete_with_children
  BEFORE DELETE ON tenants
  FOR EACH ROW EXECUTE FUNCTION tenants_refuse_delete_with_children();
