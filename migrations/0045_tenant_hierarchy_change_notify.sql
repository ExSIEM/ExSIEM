-- OPS-13: a change to tenant_parent_links must reach EVERY node's in-memory
-- hierarchy snapshot, not only the workers of the node that served it.
--
-- Each worker LISTENs on exsiem_tenant_hierarchy (server/tenantHierarchy.ts)
-- and drops its snapshot on a notification. The notification is sent by this
-- statement-level trigger, so it is TRANSACTIONAL — delivered when the write
-- commits, never for a write that rolled back — and it covers every writer,
-- including SQL run by hand. A worker that is not listening (connection lost)
-- does not serve hierarchy decisions from its snapshot at all; it re-reads.

CREATE OR REPLACE FUNCTION exsiem_tenant_hierarchy_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('exsiem_tenant_hierarchy', TG_OP);
  RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS tenant_parent_links_notify ON tenant_parent_links;
CREATE TRIGGER tenant_parent_links_notify
  AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON tenant_parent_links
  FOR EACH STATEMENT EXECUTE FUNCTION exsiem_tenant_hierarchy_notify();
