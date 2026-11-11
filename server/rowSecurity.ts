/**
 * Row-level security, the database half: the role and the policies.
 *
 * See server/lib/rowSecurityContext.ts for what this is for and what it leaves
 * alone. This file makes PostgreSQL enforce it:
 *
 *   - a role `exsiem_scoped` (NOLOGIN) that the application's own role may
 *     switch to, with ordinary read/write on every table and no ownership of
 *     any;
 *   - on every table that has a `tenant_id` column, a policy FOR that role:
 *     a row is visible, and may be written, when its tenant is in the
 *     request's scope, or it belongs to no tenant.
 *
 * The policy is written so the scope is read once per statement (a scalar
 * subquery → InitPlan), not once per row. On a 300,000-row scratch table that
 * was the difference between a scan costing the same as without the policy
 * and costing four times as much.
 *
 * The owning role is not subject to the policies (ENABLE, not FORCE): ingest,
 * engines and migrations are unaffected, and COPY keeps working.
 *
 * Installing needs the right to create a role once. If the application's role
 * lacks it, installRowSecurity says exactly what a superuser must run.
 */
import { sql } from "drizzle-orm";
import { ddlDb } from "./db";
import { createChildLogger } from "./logger";
import { SCOPED_ROLE, SCOPE_SETTING } from "./lib/rowSecurityContext";

const log = createChildLogger("row-security");
export const POLICY_NAME = "exsiem_tenant_scope";
const rowsOf = (r: any): any[] => (r?.rows ?? r ?? []) as any[];
const ident = (name: string) => `"${String(name).replace(/"/g, '""')}"`;

const IN_SCOPE = `(tenant_id IS NULL OR (tenant_id)::text = ANY ((SELECT string_to_array(current_setting('${SCOPE_SETTING}', true), ','))::text[]))`;

/**
 * Tenant-id-bearing tables that deliberately carry NO policy, each with the
 * evidence. A table belongs here only when confining it breaks something that
 * is supposed to work — not because confining it is inconvenient.
 */
export const ROW_SECURITY_EXEMPT: Readonly<Record<string, string>> = {
  // Found by running the route suite with enforcement on: a parent tenant's
  // administrator links a child by writing the CHILD's row (tenant_id is the
  // child) from a request scoped to the parent. The row describes a
  // relationship between two tenants, not data owned by one; who may write it
  // is decided by server/tenantHierarchy.ts and a trigger, not by ownership.
  tenant_parent_links: "a relationship between two tenants, written from the parent's scope",
};

export interface RowSecurityReport {
  role: boolean;
  /** Tenant tables carrying the policy. */
  protectedTables: string[];
  /** Tenant tables without it, and why. */
  unprotected: { table: string; reason: string }[];
}

async function tenantTables(): Promise<string[]> {
  // Ordinary and partitioned tables only: a view takes its rows from tables that are themselves covered.
  return rowsOf(await ddlDb.execute(sql`
    SELECT c.table_name FROM information_schema.columns c
    JOIN pg_class k ON k.relname = c.table_name AND k.relnamespace = 'public'::regnamespace AND k.relkind IN ('r', 'p')
    WHERE c.table_schema = 'public' AND c.column_name = 'tenant_id' ORDER BY 1`)).map((r) => r.table_name as string);
}

export async function rowSecurityStatus(): Promise<RowSecurityReport> {
  const role = rowsOf(await ddlDb.execute(sql`SELECT 1 FROM pg_roles WHERE rolname = ${SCOPED_ROLE}`)).length > 0;
  const withPolicy = new Set(rowsOf(await ddlDb.execute(sql`
    SELECT p.tablename FROM pg_policies p JOIN pg_class k ON k.relname = p.tablename AND k.relnamespace = 'public'::regnamespace
    WHERE p.schemaname = 'public' AND p.policyname = ${POLICY_NAME} AND k.relrowsecurity`)).map((r) => r.tablename as string));
  const all = await tenantTables();
  return {
    role,
    protectedTables: all.filter((t) => withPolicy.has(t)),
    unprotected: all.filter((t) => !withPolicy.has(t)).map((table) => ({ table, reason: ROW_SECURITY_EXEMPT[table] ? `exempt: ${ROW_SECURITY_EXEMPT[table]}` : "no policy installed" })),
  };
}

export class RowSecurityInstallError extends Error {
  constructor(message: string) { super(message); this.name = "RowSecurityInstallError"; }
}

/**
 * Create the role, the grants and a policy on every tenant table. Idempotent;
 * run at every boot in enforce mode so a table created since the last one is
 * covered. A table that cannot be locked within a few seconds is skipped and
 * REPORTED — never waited on (it would stall ingest) and never passed over in
 * silence.
 */
export async function installRowSecurity(): Promise<RowSecurityReport> {
  const me = rowsOf(await ddlDb.execute(sql`SELECT current_user AS u`))[0].u as string;
  const hasRole = rowsOf(await ddlDb.execute(sql`SELECT 1 FROM pg_roles WHERE rolname = ${SCOPED_ROLE}`)).length > 0;
  const manual =
    `As a PostgreSQL superuser, run:\n` +
    `  CREATE ROLE ${SCOPED_ROLE} NOLOGIN;\n` +
    `  GRANT ${SCOPED_ROLE} TO ${ident(me)};\n` +
    `then start ExSIEM again.`;
  if (!hasRole) {
    try { await ddlDb.execute(sql.raw(`CREATE ROLE ${SCOPED_ROLE} NOLOGIN`)); }
    catch (e: any) { throw new RowSecurityInstallError(`EXSIEM_ROW_SECURITY=enforce needs a database role this account may not create (${e?.message ?? e}).\n${manual}`); }
  }
  // Membership with the right to SET ROLE to it. A superuser needs neither; a
  // role that created it holds ADMIN on it and can grant itself SET.
  const canSet = rowsOf(await ddlDb.execute(sql`SELECT pg_has_role(current_user, ${SCOPED_ROLE}, 'SET') AS ok`))[0]?.ok === true;
  if (!canSet) {
    try { await ddlDb.execute(sql.raw(`GRANT ${SCOPED_ROLE} TO ${ident(me)}`)); }
    catch (e: any) { throw new RowSecurityInstallError(`This account cannot switch to the ${SCOPED_ROLE} role (${e?.message ?? e}).\n${manual}`); }
  }

  for (const stmt of [
    `GRANT USAGE ON SCHEMA public TO ${SCOPED_ROLE}`,
    `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${SCOPED_ROLE}`,
    `GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO ${SCOPED_ROLE}`,
    `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${SCOPED_ROLE}`,
    `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO ${SCOPED_ROLE}`,
  ]) await ddlDb.execute(sql.raw(stmt));

  // Only the tables that do not carry the policy yet. Enabling row security
  // takes a brief exclusive lock; on a steady-state boot there is nothing to
  // do, so a restart never queues behind — or in front of — ingest.
  const already = new Set((await rowSecurityStatus()).protectedTables);
  const skipped: { table: string; reason: string }[] = [];
  for (const table of await tenantTables()) {
    const t = ident(table);
    if (ROW_SECURITY_EXEMPT[table]) {
      // An exemption added after the policy was installed has to take it off again.
      if (already.has(table)) {
        await ddlDb.execute(sql.raw(`DROP POLICY IF EXISTS ${POLICY_NAME} ON ${t}`));
        await ddlDb.execute(sql.raw(`ALTER TABLE ${t} DISABLE ROW LEVEL SECURITY`));
      }
      continue;
    }
    if (already.has(table)) continue;
    try {
      await ddlDb.transaction(async (tx: typeof ddlDb) => {
        await tx.execute(sql.raw(`SET LOCAL lock_timeout = '4s'`));
        await tx.execute(sql.raw(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`));
        await tx.execute(sql.raw(`DROP POLICY IF EXISTS ${POLICY_NAME} ON ${t}`));
        await tx.execute(sql.raw(`CREATE POLICY ${POLICY_NAME} ON ${t} TO ${SCOPED_ROLE} USING ${IN_SCOPE} WITH CHECK ${IN_SCOPE}`));
      });
    } catch (e: any) {
      skipped.push({ table, reason: String(e?.message ?? e).slice(0, 200) });
    }
  }
  const report = await rowSecurityStatus();
  for (const s of skipped) {
    const u = report.unprotected.find((x) => x.table === s.table);
    if (u) u.reason = s.reason;
  }
  const missing = report.unprotected.filter((u) => !ROW_SECURITY_EXEMPT[u.table]);
  if (missing.length) log.warn(`row security: ${missing.length} tenant table(s) NOT protected: ${missing.map((u) => `${u.table} (${u.reason})`).join("; ").slice(0, 1500)}`);
  log.info(`row security: ${report.protectedTables.length} tenant table(s) carry the tenant policy`);
  return report;
}

/** Remove every policy this module installed and switch row security off on those tables. The role is left in place. */
export async function uninstallRowSecurity(): Promise<number> {
  let n = 0;
  for (const table of await tenantTables()) {
    const t = ident(table);
    await ddlDb.execute(sql.raw(`DROP POLICY IF EXISTS ${POLICY_NAME} ON ${t}`));
    const others = rowsOf(await ddlDb.execute(sql`SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = ${table}`)).length;
    if (!others) { await ddlDb.execute(sql.raw(`ALTER TABLE ${t} DISABLE ROW LEVEL SECURITY`)); n++; }
  }
  return n;
}
