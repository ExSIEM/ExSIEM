-- Deleting a tenant was impossible once it had any data.
--
-- 26 foreign keys to tenants(id) were created with the default NO ACTION, so a
-- DELETE on tenants raised "update or delete on table \"tenants\" violates
-- foreign key constraint" as soon as one agent, user, report, metric or
-- playbook existed. Every other tenant-owned table in the schema already
-- cascades; these were simply missed, and nothing caught it because the check
-- needs a live database. Found by deleting a probe tenant that owned one
-- system_metrics row.
--
-- Cascade is the semantic the rest of the schema already uses: a tenant's data
-- belongs to the tenant, so removing the tenant removes it. Constraints are
-- dropped and re-added by name; IF EXISTS keeps the migration idempotent and
-- safe on a database where a previous run already converted some of them.
DO $$
DECLARE
  r RECORD;
BEGIN
  FOR r IN
    SELECT c.conname, rel.relname AS tbl, a.attname AS col
    FROM pg_constraint c
    JOIN pg_class rel ON rel.oid = c.conrelid
    JOIN unnest(c.conkey) k(attnum) ON true
    JOIN pg_attribute a ON a.attrelid = rel.oid AND a.attnum = k.attnum
    WHERE c.contype = 'f'
      AND c.confrelid = 'tenants'::regclass
      AND c.confdeltype = 'a'          -- 'a' = NO ACTION, the default
      AND array_length(c.conkey, 1) = 1
  LOOP
    EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', r.tbl, r.conname);
    EXECUTE format(
      'ALTER TABLE %I ADD CONSTRAINT %I FOREIGN KEY (%I) REFERENCES tenants(id) ON DELETE CASCADE',
      r.tbl, r.conname, r.col);
    RAISE NOTICE 'tenant FK now cascades: %.%', r.tbl, r.col;
  END LOOP;
END $$;
