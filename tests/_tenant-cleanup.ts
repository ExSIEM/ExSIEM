/**
 * Catalog-driven tenant teardown for database-backed tests.
 *
 * WHY THIS EXISTS. A leaked test tenant is not inert. `seedOutOfBoxRules` tops
 * EVERY tenant up on boot, so each leaked tenant collects the full out-of-box
 * rule set again on every subsequent server start. docs/LIVE_VERIFICATION.md
 * records the lesson ("a few leaks compound into ~100k correlation_rules") and
 * the verify:live tools were built around it — but the wider suite was not.
 *
 * Measured on a development database after running the DB-backed suites:
 *
 *     43 tenants · 172,678 correlation_rules · 2,236 soar_playbooks · 322 MB
 *
 * with individual leaked tenants carrying 4,000–4,900 rules each. It is not only
 * disk: every boot re-seeds every leaked tenant, so the leak makes the very tests
 * that created it slower and flakier. The ingest-node acceptance gate was failing
 * intermittently at 400/600 events delivered until its own residue was cleared.
 *
 * WHY CATALOG-DRIVEN. 153 public tables carry a `tenant_id`. A hand-written list
 * rots the moment someone adds a table — the first version of this deleted from
 * seven tables and died on a foreign key from `soar_playbooks` it had never heard
 * of. Asking `information_schema` cannot go stale.
 *
 * Usage — one line at the end of a test, and ideally an assertion that it worked,
 * because a cleanup nobody checks is how a leak gets established:
 *
 *     import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
 *     await purgeTenant(client, TENANT);
 *     ok((await tenantResidue(client, TENANT)).total === 0, "no residue");
 *
 * #StumpIndustriesLLC;)
 */

/** Minimal shape of a connected `pg` Client — avoids a hard import here. */
export interface QueryableClient {
  query(text: string, values?: any[]): Promise<{ rows: any[] }>;
}

/**
 * Run one statement, however the caller is connected. Tests reach the database
 * two ways — a raw `pg` Client, or the drizzle `db` — and a helper that only
 * spoke `pg` is a helper the drizzle-based tests could not call, which is a
 * large share of the ones that leak. `purgeTenantVia` takes the statement
 * runner instead of the connection:
 *
 *     import { sql } from "drizzle-orm";
 *     await purgeTenantVia((text) => db.execute(sql.raw(text)), TENANT);
 */
export type ExecuteSql = (text: string) => Promise<unknown>;

/**
 * The catalog-driven delete, as SQL, for a caller that runs its own statements.
 *
 * WHY THE RETRY LOOP. `information_schema` returns the tables in no particular
 * order, and tenant tables reference each other — `alerts.offense_id` points at
 * `offenses.id`. A single pass therefore deletes the parent before the child
 * whenever the catalog happens to list it first, and the whole purge dies on
 * `alerts_offense_id_offenses_id_fk`. This helper's own comment claimed child
 * rows went first; nothing made that true, it was luck, and the luck ran out on
 * the first tenant that owned both an alert and the offense it belonged to.
 *
 * Rather than hard-code an order that rots as tables are added — the same
 * mistake the hand-written table list made — each pass skips the tables that
 * are still blocked and tries them again on the next one. Every pass that
 * survives a foreign-key violation has deleted at least one blocking child, so
 * the blocked set strictly shrinks and the loop terminates; if a pass clears
 * nothing, the constraint is genuinely unsatisfiable and it raises rather than
 * reporting a purge that did not happen.
 */
export function purgeTenantStatements(tenantId: string): string[] {
  const lit = `'${tenantId.replace(/'/g, "''")}'`;
  return [
    `DO $$
     DECLARE
       t text;
       blocked text[] := ARRAY[]::text[];
       pending text[];
       pass int := 0;
     BEGIN
       SELECT array_agg(table_name::text)
         INTO pending
         FROM information_schema.columns
        WHERE table_schema = 'public' AND column_name = 'tenant_id';
       IF pending IS NULL THEN RETURN; END IF;

       WHILE array_length(pending, 1) > 0 LOOP
         pass := pass + 1;
         blocked := ARRAY[]::text[];
         FOREACH t IN ARRAY pending LOOP
           BEGIN
             EXECUTE format('DELETE FROM public.%I WHERE tenant_id = %L', t, ${lit});
           EXCEPTION WHEN foreign_key_violation THEN
             blocked := array_append(blocked, t);
           END;
         END LOOP;
         -- A pass that cleared nothing will clear nothing next time either.
         IF array_length(blocked, 1) = array_length(pending, 1) THEN
           RAISE EXCEPTION 'purgeTenant: % table(s) still blocked by foreign keys after % pass(es): %',
             array_length(blocked, 1), pass, array_to_string(blocked, ', ');
         END IF;
         pending := blocked;
       END LOOP;
     END $$;`,
    `DELETE FROM tenants WHERE id = ${lit}`,
  ];
}

/** `purgeTenant` for a caller that supplies its own statement runner. */
export async function purgeTenantVia(exec: ExecuteSql, tenantId: string): Promise<void> {
  for (const stmt of purgeTenantStatements(tenantId)) await exec(stmt);
}

/**
 * Delete every row belonging to `tenantId`, across every public table that has a
 * `tenant_id` column, then the tenant itself.
 *
 * Foreign keys between tenant tables are resolved by retry, not by a declared
 * order (see purgeTenantStatements). Safe to call when the tenant does not exist.
 */
export async function purgeTenant(client: QueryableClient, tenantId: string): Promise<void> {
  // Identifier and literal are both quoted by format(%I/%L), so a tenant id
  // cannot break out of the statement even though this is dynamic SQL.
  await purgeTenantVia((text) => client.query(text), tenantId);
}

export interface TenantResidue {
  total: number;
  /** Per-table counts for whatever is still present, for a useful failure message. */
  byTable: Record<string, number>;
}

/**
 * Count everything still attributable to `tenantId`. Intended to be ASSERTED
 * zero, not merely logged — the point is that the cleanup is checked.
 *
 * Only reports tables that are non-empty, so a passing run prints `{}` rather
 * than 153 zeroes.
 */
export async function tenantResidue(client: QueryableClient, tenantId: string): Promise<TenantResidue> {
  const tables = await client.query(
    `SELECT table_name FROM information_schema.columns
     WHERE table_schema = 'public' AND column_name = 'tenant_id'
     ORDER BY table_name`,
  );
  const byTable: Record<string, number> = {};
  let total = 0;
  for (const { table_name } of tables.rows) {
    const r = await client.query(
      `SELECT count(*)::int AS c FROM public.${JSON.stringify(table_name).replace(/"/g, '"')} WHERE tenant_id = $1`,
      [tenantId],
    );
    const n = Number(r.rows[0]?.c ?? 0);
    if (n > 0) { byTable[table_name] = n; total += n; }
  }
  const t = await client.query(`SELECT count(*)::int AS c FROM tenants WHERE id = $1`, [tenantId]);
  const tn = Number(t.rows[0]?.c ?? 0);
  if (tn > 0) { byTable.tenants = tn; total += tn; }
  return { total, byTable };
}
