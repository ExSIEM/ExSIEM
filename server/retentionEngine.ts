import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { createChildLogger } from "./logger";
const rlog = createChildLogger("retention");
/**
 * ExSIEM Retention Enforcement Engine v0.1.0
 *
 * Periodically checks retention policies and deletes expired data.
 * Runs every hour, deletes in batches to avoid locking.
 *
 * Enforces:
 *   - security_logs: Delete logs older than retentionDays
 *   - alerts: Delete resolved/closed alerts past retention
 *   - ai_insights: Delete old AI analysis results
 *   - login_events: Delete old login history
 *   - ueba_anomalies: Delete old resolved anomalies
 *   - soar_playbook_executions: Delete old execution logs
 */

import { db } from "./db";
import { clickhouse, CH_RAW_TTL_DAYS } from "./clickhouseClient";
import {
  retentionPolicies, securityLogs, alerts, aiInsights,
  loginEvents, uebaAnomalies, soarPlaybookExecutions, tenants,
} from "@shared/schema";
import { eq, and, sql, lte, inArray } from "drizzle-orm";
// ONE precedence rule for "which policy governs this tenant" — see the module
// header. A tenant may hold several policy rows; picking whichever one Postgres
// returned last meant the engine could enforce a policy the admin's console
// never showed, including purging a tenant the UI reported as under legal hold.
import { POLICY_PRECEDENCE_SQL, pickPolicyPerTenant } from "./retentionPolicyResolution";
import { probe, takeCapped } from "./sweepCoverage";

// Backstop against an unbounded fan-out inside a setInterval, not an expected
// limit. Crossing it means tenants go unenforced, so it is env-tunable and — via
// takeCapped — loud when it is reached, rather than silently dropping them.
const TENANT_SWEEP_CAP = Math.max(100, parseInt(process.env.RETENTION_TENANT_CAP ?? "5000", 10) || 5000);

const BATCH_SIZE = 5000; // Delete in batches to avoid long locks

// Tables the batched purge may touch. The name is spliced in with sql.raw, so it
// is confined to this constant set — never a caller-supplied string.
const BATCHED_PURGE_TABLES = new Set([
  "alerts", "ai_insights", "login_events", "ueba_anomalies", "soar_playbook_executions", "agent_activity",
]);

/**
 * Delete matching rows from `table` BATCH_SIZE ids at a time, so no single
 * statement runs long enough to hit the pool's statement_timeout or hold a
 * lock across a large backlog. Returns the total deleted. Exported for tests.
 */
export async function batchedDelete(table: string, predicate: ReturnType<typeof sql>): Promise<number> {
  if (!BATCHED_PURGE_TABLES.has(table)) throw new Error(`batchedDelete: table not allow-listed: ${table}`);
  let total = 0;
  let batch = BATCH_SIZE;
  while (batch >= BATCH_SIZE) {
    const result = await db.execute(sql`
      DELETE FROM ${sql.raw(table)}
      WHERE id IN (
        SELECT id FROM ${sql.raw(table)}
        WHERE ${predicate}
        LIMIT ${BATCH_SIZE}
      )
    `);
    batch = Number((result as any).rowCount ?? 0);
    total += batch;
  }
  return total;
}

interface RetentionResult {
  table: string;
  deletedCount: number;
}

interface ResolvedRetention {
  logDays: number;
  alertDays: number;
  aiInsightDays: number;
  offenseDays: number;
  iocDays: number;
  reportDays: number;
  warmDays: number;
  autoDelete: boolean;
  legalHold: boolean;
}

// Map a retention_policies row to per-table day counts. The engine previously
// read a non-existent `retentionDays` column, so every lookup returned
// undefined and silently fell back to a hardcoded 90 days — ignoring the
// tenant's configured policy (logs deleted at 90d even when set to 365, a
// compliance hazard). Read the real columns the schema actually defines.
/**
 * Raise the ClickHouse raw-log horizon to cover every tenant that needs longer,
 * and shout when it cannot.
 *
 * WHY THIS IS NOT OPTIONAL. ClickHouse's table TTL is ONE global expression
 * built from CH_RAW_TTL_DAYS (default 90). It is tenant-blind, policy-blind and
 * hold-blind. Meanwhile batchLogWriter NULLs Postgres's `rawPayload` as soon as
 * the ClickHouse insert succeeds — "CH becomes the store of record" — and the
 * cold NDJSON/Parquet export never carried rawPayload at all. So after the warm
 * window the raw log line exists in exactly one place: ClickHouse.
 *
 * That made two things this product tells operators untrue:
 *   • A tenant with logRetentionDays = 365 or 730 had its raw lines destroyed at
 *     90 days, while the retention console showed the longer window.
 *   • A tenant under legal_hold / WORM was told "data retained regardless of
 *     window" while the TTL merge deleted the held evidence on schedule, with
 *     nothing logged to say it had happened.
 *
 * The per-tenant DELETE path (clickhouse.deleteLogsOlderThan, called from this
 * engine) already handles deleting EARLY for short-retention tenants. So the
 * table TTL is a safety net, and a safety net must be at least as long as the
 * longest thing it is catching. This raises it to that length.
 *
 * A hold is unbounded by nature, so it cannot be expressed as a day count. When
 * one exists this logs an ERROR and writes a security audit event naming the
 * tenants: an operator must extend CH_RAW_TTL_DAYS (or archive) deliberately.
 * Silently deleting evidence under a preservation order is the one outcome
 * worth being loud about.
 */
export async function reconcileClickHouseHorizon(): Promise<{
  requiredDays: number; configuredDays: number; raised: boolean; holds: string[]; holdsEnforced?: boolean;
}> {
  const configuredDays = CH_RAW_TTL_DAYS;
  const result: { requiredDays: number; configuredDays: number; raised: boolean; holds: string[]; holdsEnforced?: boolean } =
    { requiredDays: configuredDays, configuredDays, raised: false, holds: [] as string[] };
  if (!clickhouse.isEnabled) return result;

  try {
    const policies = await db.select().from(retentionPolicies);
    let maxDays = configuredDays;
    const heldTenantIds: string[] = [];
    for (const p of policies as any[]) {
      const ret = resolveRetention(p);
      if (ret.legalHold) {
        result.holds.push(String(p.tenantId ?? p.name ?? "unknown"));
        // A hold on a policy with no tenant is platform-wide: suspend TTL
        // deletion for everyone rather than guess whom it covers.
        heldTenantIds.push(p.tenantId ? String(p.tenantId) : "*");
      }
      // Only policies that actually govern raw logs matter here.
      if (ret.logDays > maxDays) maxDays = ret.logDays;
    }
    result.requiredDays = maxDays;

    // OPS-22: ENFORCE the hold on the raw-log TTL — held tenants' rows are
    // exempt from TTL deletion — instead of only warning that it will delete
    // them. Reported as at-risk only when the exemption could not be applied.
    const holdsApplied = await clickhouse.setRawRetentionHolds(heldTenantIds);
    result.holdsEnforced = holdsApplied;
    if (result.holds.length && holdsApplied) {
      rlog.info(`ClickHouse raw-log TTL exempts ${result.holds.length} legal-hold/WORM tenant(s) from deletion`, { tenants: result.holds });
    }
    if (result.holds.length && !holdsApplied) {
      rlog.error(
        `ClickHouse raw-log horizon is ${configuredDays}d but ${result.holds.length} tenant(s) are under legal-hold/WORM. ` +
        `The TTL exemption for them could NOT be applied to ClickHouse, so until it is the TTL WILL delete held ` +
        `evidence, and ClickHouse is its only copy. Fix ClickHouse access, or raise CH_RAW_TTL_DAYS / archive the held tenants' raw logs.`,
        { tenants: result.holds },
      );
      // Lazy import, matching the pattern used further down: a top-level storage
      // import would create a storage <-> engine cycle.
      const { storage } = await import("./storage");
      await storage.createSecurityAuditEvent({
        eventType: "retention_hold_exceeds_raw_horizon",
        severity: "critical",
        source: "retention-engine",
        description:
          `Legal-hold/WORM tenants (${result.holds.length}) require raw-log preservation beyond the ClickHouse ` +
          `horizon of ${configuredDays} days. ClickHouse holds the only copy of the raw log line after the warm window.`,
        details: { tenants: result.holds, configuredDays },
        userId: "system",
        tenantId: null,
        ipAddress: "internal",
        userAgent: "retention-engine",
        outcome: "blocked",
      } as any).catch((e: any) => rlog.error(`hold-horizon audit write failed: ${e?.message ?? String(e)}`));
    }

    if (maxDays > configuredDays) {
      await clickhouse.setRawRetentionDays(maxDays);
      result.raised = true;
      rlog.info(
        `ClickHouse raw-log horizon raised ${configuredDays}d -> ${maxDays}d to cover the longest tenant ` +
        `logRetentionDays. Per-tenant early deletion still runs, so short-retention tenants are unaffected.`,
      );
    }
  } catch (err: any) {
    // Never let this fail a retention cycle: the cycle's own purges are still
    // correct, and a horizon that could not be reconciled is reported rather
    // than silently assumed fine.
    rlog.error(`ClickHouse horizon reconcile failed: ${err?.message ?? String(err)}`);
  }
  return result;
}

function resolveRetention(policy: any): ResolvedRetention {
  // Clamp to >= 1 day. A negative value is truthy, so a bare `Number(x) || def`
  // let `-5` through → cutoff lands in the FUTURE → `timestamp < cutoff` matches
  // every row → total per-tenant data loss every cycle. Non-positive/NaN → default.
  const posDays = (v: any, def: number) => { const n = Number(v); return Number.isFinite(n) && n >= 1 ? n : def; };
  return {
    logDays: posDays(policy?.logRetentionDays, 90),
    alertDays: posDays(policy?.alertRetentionDays, 180),
    aiInsightDays: posDays(policy?.aiInsightRetentionDays, 365),
    // offense/ioc/report retention are configurable in the schema + settable via the
    // retention-policy API, but no engine read them — so a tenant that lowered
    // offenseRetentionDays for GDPR still kept offense/IOC/report PII forever. Read
    // them here (defaults match the schema column defaults) and enforce below.
    offenseDays: posDays(policy?.offenseRetentionDays, 365),
    iocDays: posDays(policy?.iocRetentionDays, 90),
    reportDays: posDays(policy?.reportRetentionDays, 730),
    // The warm→cold archival boundary (storageTieringEngine). Used to CLAMP the
    // security_logs delete so retention never hard-deletes a row younger than this
    // (it hasn't been archived to cold yet → deleting it would be permanent loss
    // when a misconfigured policy has logRetentionDays < warmRetentionDays).
    warmDays: posDays(policy?.warmRetentionDays, 7),
    // auto_delete_enabled is the master purge opt-in (default false). Missing
    // policy → false. The engine must PURGE NOTHING unless this is explicitly
    // true (see the gate in runRetentionEnforcement).
    autoDelete: policy?.autoDeleteEnabled === true,
    // compliance_mode is a legal-hold / WORM switch. When set to a hold value the
    // tenant's data is RETAINED regardless of the retention windows OR auto-delete —
    // the engine skips ALL destructive purge for that tenant. Previously this column
    // was read nowhere, so a tenant under litigation/regulatory hold had no protection
    // and the field gave false assurance one existed. Tolerant of hyphen/underscore/case.
    legalHold: (() => {
      const cm = String(policy?.complianceMode ?? "").trim().toLowerCase().replace(/-/g, "_");
      return cm === "legal_hold" || cm === "worm" || cm === "hold";
    })(),
  };
}

/**
 * The platform-wide destructive-purge gate, in ONE place so every engine agrees:
 * purge only when auto-delete is explicitly opted into AND no legal-hold/WORM
 * mode is active. Mirrors `shouldPurgeFrozen` in storageTieringEngine.
 *
 * `artifactLifecycle` used to bypass this entirely — it deleted offense_artifacts
 * (the IPs, domains, URLs, hashes and email addresses attached to each offense,
 * i.e. the forensic evidence) with no tenant lookup at all. So a tenant under
 * litigation hold saw `runRetentionEnforcement` log "purge SKIPPED — legal-hold
 * active" and `runTieringCycle` log "frozen purge SKIPPED", while the artifact
 * job silently destroyed that same tenant's evidence in the same hour.
 */
export function purgeAllowedForPolicy(policy: any): boolean {
  const ret = resolveRetention(policy);
  return ret.autoDelete === true && ret.legalHold !== true;
}

/**
 * Tenant ids whose data MAY be destructively purged this cycle, resolved with the
 * same tenant-policy-else-default precedence `runRetentionEnforcement` uses.
 * Shared so a purge in another engine cannot drift out of agreement with this one.
 */
export async function purgeableTenantIds(): Promise<string[]> {
  const allTenants = takeCapped(
    await db.select({ id: tenants.id }).from(tenants).limit(probe(TENANT_SWEEP_CAP)),
    TENANT_SWEEP_CAP, "retention:purgeable-tenants", "tenant",
  );
  const ids = allTenants.map((t: { id: string }) => t.id).filter(Boolean) as string[];
  if (ids.length === 0) return [];

  const [defaultPolicy] = await db.select().from(retentionPolicies)
    .where(eq(retentionPolicies.isDefault, true))
    .orderBy(POLICY_PRECEDENCE_SQL)
    .limit(1);
  const defaultAllowed = purgeAllowedForPolicy(defaultPolicy);

  const rows = await db.select().from(retentionPolicies).where(inArray(retentionPolicies.tenantId, ids));
  const byTenant = pickPolicyPerTenant(rows);

  return ids.filter((id) => (byTenant.has(id) ? purgeAllowedForPolicy(byTenant.get(id)) : defaultAllowed));
}

// ── DROP PARTITION retention (docs/POSTGRES_PERFORMANCE.md roadmap item 5) ───
//
// On a time-partitioned security_logs, a whole day that every tenant has
// expired is dropped as a partition — an instant catalog operation that
// creates no dead tuples — instead of being deleted 5000 rows at a time. The
// per-tenant batched delete below still runs afterwards and picks up whatever
// a drop could not: the boundary day, days holding a non-purgeable tenant's
// rows, and the DEFAULT partition (late or far-future timestamps land there).
//
// A partition is dropped only when ALL of these hold — a drop is tenant-blind
// and irreversible, so every rule the row delete applies per row is applied
// here per partition:
//   1. its upper bound is at or before the security_logs cutoff of every
//      purgeable tenant that has rows in it (auto-delete ON, no legal hold,
//      cutoff = the OLDER of logRetentionDays / warmRetentionDays — the same
//      clamp enforceRetentionForTenant uses);
//   2. it holds no row of any other tenant — a held tenant, an opted-out
//      tenant, an unknown tenant id, or a NULL tenant_id (checked by an
//      indexed probe per ineligible tenant, never by scanning the day);
//   3. it holds no row that is evidence of a still-open offense (the same
//      exclusion the row delete has).
// log_offense_mapping rows for the dropped day are removed first — the FK
// cascade the plain table had cannot exist on a partitioned one.
//
// `table` exists so the live gate can drive this against a partitioned fixture
// while the real security_logs stays untouched; production always calls it
// with the default. Never throws for "not partitioned" — that is a result.
export interface PartitionDropResult {
  partitioned: boolean;
  dropped: Array<{ name: string; from: string; to: string; estimatedRows: number }>;
  skipped: Array<{ name: string; reason: string }>;
}

export async function dropExpiredLogPartitions(opts: { table?: string; now?: Date } = {}): Promise<PartitionDropResult> {
  const table = opts.table ?? "security_logs";
  const { isPartitionedTable } = await import("./dbOptimize");
  const out: PartitionDropResult = { partitioned: false, dropped: [], skipped: [] };
  if (!/^[a-z_][a-z0-9_]{0,62}$/.test(table)) return out;
  if (!(await isPartitionedTable(table))) return out;
  out.partitioned = true;
  const nowMs = (opts.now ?? new Date()).getTime();
  const DAY_MS = 24 * 60 * 60 * 1000;

  // Per-tenant purge eligibility, resolved exactly as runRetentionEnforcement does.
  const allTenants = takeCapped(
    await db.select({ id: tenants.id }).from(tenants).limit(probe(TENANT_SWEEP_CAP)),
    TENANT_SWEEP_CAP, "retention:partition-tenants", "tenant",
  );
  const tenantIds = allTenants.map((t: { id: string }) => t.id).filter(Boolean) as string[];
  const [defaultPolicy] = await db.select().from(retentionPolicies)
    .where(eq(retentionPolicies.isDefault, true)).orderBy(POLICY_PRECEDENCE_SQL).limit(1);
  const defaultRet = resolveRetention(defaultPolicy);
  const policyRows = tenantIds.length > 0
    ? await db.select().from(retentionPolicies).where(inArray(retentionPolicies.tenantId, tenantIds))
    : [];
  const byTenant = pickPolicyPerTenant(policyRows as any[]);
  const cutoffOf = new Map<string, number>(); // purgeable tenants only
  for (const id of tenantIds) {
    const ret = byTenant.has(id) ? resolveRetention(byTenant.get(id)) : defaultRet;
    if (!ret.autoDelete || ret.legalHold) continue;
    cutoffOf.set(id, Math.min(nowMs - ret.logDays * DAY_MS, nowMs - ret.warmDays * DAY_MS));
  }
  if (cutoffOf.size === 0) return out; // nobody may be purged → nothing may be dropped

  // Child partitions with their bounds. Only range children with a parseable
  // FROM/TO are candidates; DEFAULT (and anything odd) is left to the row delete.
  const parts: any = await db.execute(sql`
    SELECT c.relname AS name, pg_get_expr(c.relpartbound, c.oid) AS bound, c.reltuples::float8 AS est
    FROM pg_inherits i
    JOIN pg_class c ON c.oid = i.inhrelid
    JOIN pg_class p ON p.oid = i.inhparent
    JOIN pg_namespace n ON n.oid = p.relnamespace
    WHERE p.relname = ${table} AND n.nspname = 'public'
    ORDER BY c.relname
  `);
  const partitionRows: Array<{ name: string; bound: string; est: number }> = (parts.rows ?? parts) as any[];
  const NAME_RE = new RegExp(`^${table}_\\d{4}_\\d{2}_\\d{2}$`);

  for (const p of partitionRows) {
    const m = /FROM \('([^']+)'\) TO \('([^']+)'\)/.exec(String(p.bound ?? ""));
    if (!m || !NAME_RE.test(p.name)) { out.skipped.push({ name: p.name, reason: "not a daily range partition (DEFAULT or unrecognised bound)" }); continue; }
    const from = m[1], to = m[2];
    const toMs = Date.parse(to.includes("T") || /[zZ]|[+-]\d\d(:?\d\d)?$/.test(to) ? to : to.replace(" ", "T") + "Z");
    if (!Number.isFinite(toMs)) { out.skipped.push({ name: p.name, reason: `unparseable upper bound ${to}` }); continue; }
    // Rule 1 — expired for every purgeable tenant (the min cutoff is the strictest).
    const strictest = Math.min(...cutoffOf.values());
    if (toMs > strictest) {
      // Not expired for every purgeable tenant. It may still be droppable if the
      // tenants for whom it is NOT expired have no rows in it — that is rule 2's
      // probe, run with those tenants counted as ineligible.
    }
    const ineligible = tenantIds.filter((id) => !cutoffOf.has(id) || cutoffOf.get(id)! < toMs);
    if (ineligible.length === tenantIds.length && tenantIds.length > 0) {
      out.skipped.push({ name: p.name, reason: "not yet expired for any purgeable tenant" });
      continue;
    }
    const partition = sql.raw(p.name); // validated by NAME_RE above and read from the catalog
    // Rule 2 — no row of an ineligible / unknown / NULL tenant. Indexed probe.
    const eligible = tenantIds.filter((id) => !ineligible.includes(id));
    // Drizzle's sql template does NOT serialize a JS array as a PG array — it
    // expands to a record `($1, $2, …)`, which `::text[]` cannot cast, so this
    // probe threw `cannot cast type record to text[]` and took the whole drop
    // pass down with it. Build the array literal and cast, the same way
    // aiSecurityRules.ts and assetRiskEngine.ts already do. The values are
    // tenant ids read from our own table, and they are quoted and escaped here
    // rather than concatenated raw.
    const eligibleLit = "{" + eligible.map((t) => `"${String(t).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`).join(",") + "}";
    const foreign: any = await db.execute(sql`
      SELECT tenant_id FROM ${partition}
      WHERE tenant_id IS NULL OR tenant_id <> ALL(${eligibleLit}::text[])
      LIMIT 1
    `);
    if (((foreign.rows ?? foreign) as any[]).length > 0) {
      out.skipped.push({ name: p.name, reason: "holds rows of a tenant that may not be purged yet (hold, auto-delete off, unexpired, or unknown tenant)" });
      continue;
    }
    // Rule 3 — no evidence of a still-open offense.
    const evidence: any = await db.execute(sql`
      SELECT 1 FROM log_offense_mapping m
      JOIN offenses o ON o.id = m.offense_id
      WHERE o.status IN ('open', 'investigating', 'escalated')
        AND EXISTS (SELECT 1 FROM ${partition} l WHERE l.id = m.log_id)
      LIMIT 1
    `);
    if (((evidence.rows ?? evidence) as any[]).length > 0) {
      out.skipped.push({ name: p.name, reason: "holds evidence of a still-open offense" });
      continue;
    }
    // The cascade the plain table's FK provided, then the drop itself.
    await db.execute(sql`DELETE FROM log_offense_mapping WHERE log_id IN (SELECT id FROM ${partition})`);
    await db.execute(sql`DROP TABLE ${partition}`);
    out.dropped.push({ name: p.name, from, to, estimatedRows: Math.max(0, Math.round(Number(p.est) || 0)) });
  }
  return out;
}

async function enforceRetentionForTenant(tenantId: string, ret: ResolvedRetention): Promise<RetentionResult[]> {
  if (!tenantId || typeof tenantId !== 'string') {
    throw new Error(`enforceRetentionForTenant: invalid tenantId: ${tenantId}`);
  }

  const results: RetentionResult[] = [];
  const DAY_MS = 24 * 60 * 60 * 1000;
  const cutoff = new Date(Date.now() - ret.logDays * DAY_MS);       // ueba / soar (not tiered)
  const alertCutoff = new Date(Date.now() - ret.alertDays * DAY_MS);
  const aiCutoff = new Date(Date.now() - ret.aiInsightDays * DAY_MS);

  // security_logs is TIERED: rows younger than warmRetentionDays haven't been
  // archived to cold yet. Clamp the delete cutoff to the OLDER of {logRetentionDays,
  // warmRetentionDays} so a misconfigured policy (logDays < warmDays) can never
  // hard-delete an un-archived row (permanent loss). When well-ordered
  // (logDays >= warmDays) this is a no-op. The remaining [logDays, warmDays] rows
  // get archived by tiering at warmDays, then purged from cold by the object-purge
  // below (they're already past logRetentionDays). Strictly deletes FEWER rows.
  const warmCutoff = new Date(Date.now() - ret.warmDays * DAY_MS);
  const securityLogsCutoff = new Date(Math.min(cutoff.getTime(), warmCutoff.getTime()));

  // security_logs — the big one, delete in batches
  // rowCount may be undefined on some driver versions; treat that as 0 (no more to delete).
  let totalDeleted = 0;
  let batchDeleted = BATCH_SIZE;
  while (batchDeleted >= BATCH_SIZE) {
    // Rows that are evidence of a still-open offense are kept: log_offense_mapping
    // cascades on log delete, so an age-only purge hollowed out any investigation
    // open longer than logRetentionDays (90 by default, against a 365-day offense
    // retention). They fall out once the offense closes.
    const result = await db.execute(sql`
      DELETE FROM security_logs
      WHERE id IN (
        SELECT l.id FROM security_logs l
        WHERE l.tenant_id = ${tenantId} AND l.timestamp < ${securityLogsCutoff}
          AND NOT EXISTS (
            SELECT 1 FROM log_offense_mapping m
            JOIN offenses o ON o.id = m.offense_id
            WHERE m.log_id = l.id AND o.status IN ('open', 'investigating', 'escalated')
          )
        LIMIT ${BATCH_SIZE}
      )
    `);
    batchDeleted = Number((result as any).rowCount ?? 0);
    totalDeleted += batchDeleted;
  }
  if (totalDeleted > 0) results.push({ table: "security_logs", deletedCount: totalDeleted });

  // ClickHouse mirror — every log is dual-written to ClickHouse security_logs at
  // ingest (batchLogWriter) and read back for long-range queries (exqlEngine
  // fan-out). Deleting only the Postgres rows above left that copy queryable
  // until its fixed 90-day TTL, so a tenant told "retention purged N logs" (or a
  // GDPR erasure) still had the data. Delete the same tenant+cutoff window here
  // so erasure is complete across every tier. Best-effort: a ClickHouse outage
  // must not abort the rest of the tenant's purge.
  try {
    const { clickhouse } = await import("./clickhouseClient");
    if (clickhouse.isEnabled) {
      await clickhouse.deleteLogsOlderThan(tenantId, securityLogsCutoff);
    }
  } catch (err: any) {
    rlog.error(`ClickHouse retention delete failed for tenant ${tenantId}: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }

  // Archived logs (cold/frozen object storage) — enforce logRetentionDays here too.
  // After warm→cold export the rows are DELETEd from security_logs and live only in
  // log_object_references, which the live-table deletes above never touch — so an
  // archived log outlived the configured window forever (a compliance/GDPR gap;
  // frozenRetentionDays defaults to 0 = never). This purge is gated by the same
  // auto_delete opt-in as everything else (the caller skips this whole function when
  // autoDelete is off), and erases bytes-then-ref via the audited tiering helper.
  try {
    const { purgeObjectReferencesOlderThan } = await import("./storageTieringEngine");
    const archivedPurged = await purgeObjectReferencesOlderThan(tenantId, cutoff, ["cold", "frozen"]);
    if (archivedPurged > 0) results.push({ table: "log_object_references", deletedCount: archivedPurged });
  } catch (err: any) {
    rlog.error(`Archived-object retention purge failed for tenant ${tenantId}: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }

  // The five secondary tables below used to be single-statement DELETEs on the
  // main pool, whose statement_timeout is 30 s. A tenant that enabled
  // autoDelete with a year of closed alerts had that DELETE cancelled after
  // 30 s on every hourly run, and because the throw is caught per tenant,
  // nothing after it — ai_insights, login_events, the purge audit event — ever
  // ran for that tenant again. Same id-batched loop security_logs and offenses
  // already use; each statement is small enough to finish inside the timeout.

  // alerts — only delete resolved/closed/false_positive
  // …and only alerts whose offense (if any) is itself closed.
  const alertCount = await batchedDelete("alerts",
    sql`tenant_id = ${tenantId} AND created_at < ${alertCutoff} AND status IN ('resolved', 'closed', 'false_positive')
        AND NOT EXISTS (SELECT 1 FROM offenses o WHERE o.id = alerts.offense_id AND o.status IN ('open', 'investigating', 'escalated'))`);
  if (alertCount > 0) results.push({ table: "alerts", deletedCount: alertCount });

  // ai_insights
  const aiCount = await batchedDelete("ai_insights", sql`tenant_id = ${tenantId} AND created_at < ${aiCutoff}`);
  if (aiCount > 0) results.push({ table: "ai_insights", deletedCount: aiCount });

  // login_events — keep shorter (retentionDays / 2, min 30 days)
  const loginCutoff = new Date(Date.now() - Math.max(30, ret.logDays / 2) * DAY_MS);
  const loginCount = await batchedDelete("login_events", sql`tenant_id = ${tenantId} AND created_at < ${loginCutoff}`);
  if (loginCount > 0) results.push({ table: "login_events", deletedCount: loginCount });

  // ueba_anomalies — only delete resolved
  const uebaCount = await batchedDelete("ueba_anomalies",
    sql`tenant_id = ${tenantId} AND created_at < ${cutoff} AND status IN ('resolved', 'false_positive')
        AND NOT EXISTS (SELECT 1 FROM offenses o WHERE o.id = ueba_anomalies.linked_offense_id AND o.status IN ('open', 'investigating', 'escalated'))`);
  if (uebaCount > 0) results.push({ table: "ueba_anomalies", deletedCount: uebaCount });

  // soar_playbook_executions — delete completed/failed
  const soarCount = await batchedDelete("soar_playbook_executions",
    sql`tenant_id = ${tenantId} AND created_at < ${cutoff} AND status IN ('completed', 'completed_with_errors', 'failed', 'cancelled', 'rejected', 'expired')`);
  if (soarCount > 0) results.push({ table: "soar_playbook_executions", deletedCount: soarCount });

  // offenses — only CLOSED-out offenses (resolved/closed/false_positive), never an
  // open/investigating one (that would destroy an active investigation). Three tables
  // reference offenses WITHOUT onDelete cascade — alerts, ueba_anomalies (via
  // linked_offense_id) and cases — so a bare DELETE FK-violates when a correlated
  // alert/anomaly/case still points at the offense. Detach those first (preserving the
  // independent records) via a subquery on the same predicate, then delete in batches;
  // the cascade children (notes, activities, artifacts, log mappings) clean themselves.
  const offenseCutoff = new Date(Date.now() - ret.offenseDays * DAY_MS);
  const doomedOffenses = sql`
    SELECT id FROM offenses
    WHERE tenant_id = ${tenantId} AND created_at < ${offenseCutoff}
      AND status IN ('resolved', 'closed', 'false_positive')`;
  // Detach the non-cascade references first (bounded: only rows pointing at a doomed
  // offense). Preserves the alert/anomaly/case as independent records.
  await db.execute(sql`UPDATE alerts SET offense_id = NULL WHERE offense_id IN (${doomedOffenses})`);
  await db.execute(sql`UPDATE ueba_anomalies SET linked_offense_id = NULL WHERE linked_offense_id IN (${doomedOffenses})`);
  await db.execute(sql`UPDATE cases SET offense_id = NULL WHERE offense_id IN (${doomedOffenses})`);
  // Batched delete (same self-subquery-with-LIMIT shape as security_logs above).
  let offenseTotal = 0;
  let offenseBatch = BATCH_SIZE;
  while (offenseBatch >= BATCH_SIZE) {
    const del = await db.execute(sql`
      DELETE FROM offenses WHERE id IN (
        SELECT id FROM offenses
        WHERE tenant_id = ${tenantId} AND created_at < ${offenseCutoff}
          AND status IN ('resolved', 'closed', 'false_positive')
        LIMIT ${BATCH_SIZE}
      )
    `);
    offenseBatch = Number((del as any).rowCount ?? 0);
    offenseTotal += offenseBatch;
  }
  if (offenseTotal > 0) results.push({ table: "offenses", deletedCount: offenseTotal });

  // ioc_entries — only INACTIVE indicators past retention. An is_active IOC is live
  // threat intel; deleting it would silently drop detection coverage, so retention
  // never touches active indicators (mirrors "only resolved alerts"). Age by last_seen
  // (most recent observation), not created_at, so a long-lived indicator that's still
  // being seen is kept. The one cascade child (ioc_referenceset_mapping) auto-cleans.
  const iocCutoff = new Date(Date.now() - ret.iocDays * DAY_MS);
  const iocResult = await db.execute(sql`
    DELETE FROM ioc_entries
    WHERE tenant_id = ${tenantId} AND is_active = false AND last_seen < ${iocCutoff}
  `);
  const iocCount = (iocResult as any).rowCount || 0;
  if (iocCount > 0) results.push({ table: "ioc_entries", deletedCount: iocCount });

  // reports — generated report artifacts past retention (no FK children). Keyed on
  // generated_at (the reports table has no created_at column).
  const reportCutoff = new Date(Date.now() - ret.reportDays * DAY_MS);
  const reportResult = await db.execute(sql`
    DELETE FROM reports
    WHERE tenant_id = ${tenantId} AND generated_at < ${reportCutoff}
  `);
  const reportCount = (reportResult as any).rowCount || 0;
  if (reportCount > 0) results.push({ table: "reports", deletedCount: reportCount });

  return results;
}

// Harness telemetry (ai_inference_events / ai_health_events) is operational
// audit data, not tenant log data, so it isn't covered by retention_policies.
// Every aiModelProvider.chat() call now writes an inference row — including the
// per-log LLM-parse fallback — so at high ingest these tables can grow without
// bound. Prune globally on a fixed window (default 30d, override with
// EXSIEM_AI_TELEMETRY_RETENTION_DAYS). Recent data stays fully intact, so the
// AI-health probe (15-min window) and harness dashboard (24h) are unaffected.
async function pruneHarnessTelemetry(): Promise<void> {
  const days = Math.max(1, Number(process.env.EXSIEM_AI_TELEMETRY_RETENTION_DAYS) || 30);
  const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
  try {
    let totalInf = 0, batch = BATCH_SIZE;
    while (batch >= BATCH_SIZE) {
      const r = await db.execute(sql`
        DELETE FROM ai_inference_events
        WHERE id IN (SELECT id FROM ai_inference_events WHERE created_at < ${cutoff} LIMIT ${BATCH_SIZE})
      `);
      batch = Number((r as any).rowCount ?? 0);
      totalInf += batch;
    }

    let totalHealth = 0; batch = BATCH_SIZE;
    while (batch >= BATCH_SIZE) {
      const r = await db.execute(sql`
        DELETE FROM ai_health_events
        WHERE id IN (SELECT id FROM ai_health_events WHERE created_at < ${cutoff} LIMIT ${BATCH_SIZE})
      `);
      batch = Number((r as any).rowCount ?? 0);
      totalHealth += batch;
    }

    if (totalInf > 0 || totalHealth > 0) {
      rlog.info(`Harness telemetry pruned (>${days}d): ai_inference_events=${totalInf}, ai_health_events=${totalHealth}`);
    }
  } catch (err: any) {
    rlog.error(`Harness telemetry prune error: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

let retentionRunning = false;

/**
 * The recycle bins (`offense_deletions`, `case_deletions`) kept every deleted
 * record and its attachment objects forever: restore needs the objects, but
 * nothing ever decided the restore window had closed. Purge archive rows older
 * than DELETION_ARCHIVE_RETENTION_DAYS (default 90) and delete the objects the
 * snapshot's attachment metadata points at, so "deleted" evidence is actually
 * gone once the window passes.
 */
/** agent_activity rows older than this are pruned each cycle (env AGENT_ACTIVITY_RETENTION_DAYS, default 30). */
export const AGENT_ACTIVITY_RETENTION_DAYS = Math.max(1, Number(process.env.AGENT_ACTIVITY_RETENTION_DAYS) || 30);
export async function pruneAgentActivity(): Promise<number> {
  // "created_at" does not exist on agent_activity — the column is "timestamp"
  // (shared/schema.ts). The allow-list rejection below always fired first, so
  // this was never reached against a real database until both were fixed together.
  //
  // H-102-01 (Differential Hotfix Assessment, 2026-10-01): agent_activity has no
  // tenant_id of its own — it reaches a tenant only transitively, via agent_id ->
  // agents.id -> agents.tenant_id — and this ran as one unconditional global
  // delete with no policy check at all, ahead of (and independent from)
  // runRetentionEnforcement's own per-tenant legal-hold / auto-delete gate
  // below. A tenant under legal hold, or one that never opted into auto-delete,
  // still had its agents' activity rows deleted every cycle regardless. Scope
  // the delete to agents owned by a tenant purgeableTenantIds() currently
  // allows — the same shared gate purgeAllowedForPolicy() backs for every other
  // engine — so a held or opted-out tenant's rows are left alone exactly like
  // every other table this engine touches.
  const allowedTenants = await purgeableTenantIds();
  if (allowedTenants.length === 0) return 0;
  return batchedDelete("agent_activity", sql`
    "timestamp" < NOW() - make_interval(days => ${AGENT_ACTIVITY_RETENTION_DAYS})
    AND agent_id IN (
      SELECT id FROM agents
      WHERE tenant_id IN (SELECT value FROM json_array_elements_text(${JSON.stringify(allowedTenants)}::json))
    )
  `);
}

export const DELETION_ARCHIVE_RETENTION_DAYS = Math.max(1, Number(process.env.DELETION_ARCHIVE_RETENTION_DAYS) || 90);
export async function purgeDeletionArchives(): Promise<{ offenses: number; cases: number; objects: number }> {
  const out = { offenses: 0, cases: 0, objects: 0 };
  const { deleteStoredObjects } = await import("./objectStorage");
  for (const table of ["offense_deletions", "case_deletions"] as const) {
    for (let pass = 0; pass < 20; pass++) {
      const res: any = await db.execute(sql`
        DELETE FROM ${sql.raw(table)} WHERE id IN (
          SELECT id FROM ${sql.raw(table)}
          WHERE deleted_at < NOW() - make_interval(days => ${DELETION_ARCHIVE_RETENTION_DAYS})
          ORDER BY deleted_at LIMIT 200
        ) RETURNING snapshot`);
      const rows: any[] = res.rows ?? [];
      if (rows.length === 0) break;
      const paths = rows.flatMap((r) => ((r.snapshot?.attachments ?? []) as any[]).map((a) => a?.storage_path ?? a?.storagePath));
      out.objects += await deleteStoredObjects(paths, rlog);
      if (table === "offense_deletions") out.offenses += rows.length; else out.cases += rows.length;
      if (rows.length < 200) break;
    }
  }
  if (out.offenses || out.cases) rlog.info(`Deletion archive purge: ${out.offenses} offense(s), ${out.cases} case(s), ${out.objects} object(s) older than ${DELETION_ARCHIVE_RETENTION_DAYS}d`);
  return out;
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_retention = cycleWatch("retention", { limitMs: 3 * LONG_CYCLE_LIMIT_MS });
async function runRetentionEnforcement(): Promise<void> {
  // Same-process overlap guard (every sibling periodic job has one). A tenant
  // with hundreds of millions of expired rows deleted in 5000-row batches can
  // push one cycle past the 1h interval, at which point setInterval fires a
  // second concurrent run that re-scans all tenants and issues overlapping
  // DELETEs — wasted work and lock contention. Skip if a cycle is still running.
  if (_watch_retention.busy(retentionRunning)) {
    rlog.warn("Retention cycle still running — skipping overlapping tick");
    return;
  }
  retentionRunning = true;
  try {
    // Operational AI telemetry — global, not per-tenant.
    await pruneHarnessTelemetry();
    try { await purgeDeletionArchives(); } catch (err: any) { rlog.error(`Deletion archive purge failed: ${err?.message ?? String(err)}`, { stack: err?.stack }); }
    try { const n = await pruneAgentActivity(); if (n > 0) rlog.info(`Pruned ${n} agent_activity row(s) older than ${AGENT_ACTIVITY_RETENTION_DAYS}d`); } catch (err: any) { rlog.error(`agent_activity prune failed: ${err?.message ?? String(err)}`); }

    // Get all tenants
    const allTenants = takeCapped(
      await db.select({ id: tenants.id, name: tenants.name }).from(tenants).limit(probe(TENANT_SWEEP_CAP)),
      TENANT_SWEEP_CAP, "retention:enforcement-tenants", "tenant",
    );

    // Pre-fetch default policy once (avoid redundant query per tenant)
    const [defaultPolicy] = await db.select().from(retentionPolicies)
      .where(eq(retentionPolicies.isDefault, true))
      .orderBy(POLICY_PRECEDENCE_SQL)
      .limit(1);
    const defaultRet = resolveRetention(defaultPolicy);

    // Pre-fetch every tenant-specific policy in one query instead of
    // SELECT-ing per tenant inside the loop. Drops the per-cycle round-
    // trips from N to 1; the enforceRetentionForTenant call below is
    // still per-tenant (it issues DELETE statements scoped to the row's
    // tenant_id) but no longer waits on a sequential SELECT first.
    const tenantIds = (allTenants as Array<{ id: string; name?: string }>).map(t => t.id);
    const tenantPolicyRows = tenantIds.length > 0
      ? await db.select().from(retentionPolicies)
          .where(inArray(retentionPolicies.tenantId, tenantIds))
      : [];
    // Collapse to the ONE governing policy per tenant (newest wins). The old
    // last-row-wins loop resolved to heap order, so `purgeableTenantIds` and this
    // loop could pick different rows for the same tenant in the same cycle.
    const policyByTenant = pickPolicyPerTenant(tenantPolicyRows as any[]);

    for (const tenant of allTenants) {
      const tenantPolicy = policyByTenant.get(tenant.id);
      const ret = tenantPolicy ? resolveRetention(tenantPolicy) : defaultRet;

      // Opt-in gate: auto_delete_enabled defaults to false, so a tenant that set
      // a retention window (for tiering/planning) but left Auto-Delete OFF — or
      // has no policy and no auto-delete default — must have NOTHING purged. The
      // engine previously ignored the flag and hard-deleted every tenant's
      // security_logs/alerts/etc. past the window, destroying evidence a tenant
      // under legal hold never consented to delete.
      // Legal-hold / WORM: a tenant under a litigation or regulatory hold has ALL
      // destructive purge skipped, regardless of retention windows or auto-delete —
      // the hold overrides the purge, not the other way around.
      if (ret.legalHold) {
        // The hold stops every purge THIS ENGINE performs. It does NOT stop
        // ClickHouse's table TTL, which is global, tenant-blind and set from
        // CH_RAW_TTL_DAYS — and after the warm window ClickHouse holds the ONLY
        // copy of the raw log line (batchLogWriter nulls Postgres's rawPayload
        // once the ClickHouse insert succeeds; the cold export never carried
        // it). So the previous wording — "data retained regardless of window" —
        // was false for exactly the evidence a hold exists to preserve.
        // reconcileClickHouseHorizon() below raises the ClickHouse horizon to
        // cover holds, and shouts if it cannot; this message no longer promises
        // something this engine does not control.
        rlog.info(`Tenant ${tenant.name}: retention purge SKIPPED by this engine — complianceMode legal-hold/WORM active. Raw-log preservation additionally depends on the ClickHouse horizon; see reconcileClickHouseHorizon.`);
        continue;
      }

      if (!ret.autoDelete) continue;

      // Isolate each tenant: enforceRetentionForTenant issues unguarded DELETEs,
      // so one tenant's transient failure (deadlock, statement timeout on a huge
      // backlog) used to propagate out of the loop and SKIP every remaining
      // tenant that cycle — a tenant that consistently errored early starved all
      // tenants after it (unbounded storage growth + retention-SLA breach). Every
      // sibling engine wraps its per-tenant body; this one was the exception.
      try {
        const results = await enforceRetentionForTenant(tenant.id, ret);
        if (results.length > 0) {
          const summary = results.map(r => `${r.table}: ${r.deletedCount}`).join(", ");
          rlog.info(`Tenant ${tenant.name} (logs=${ret.logDays}d alerts=${ret.alertDays}d ai=${ret.aiInsightDays}d): ${summary}`);
          // Audit the destruction. The retention *policy change* was already
          // auditable, but the purge itself — which erases records including
          // login_events (the authentication-history trail) — produced no
          // security-audit event, so an admin could shorten retention (audited)
          // and then have auth history quietly deleted (unaudited). Record a
          // durable per-run event with the per-table deleted counts. Best-effort;
          // lazy import avoids a storage↔engine import cycle.
          const totalDeleted = results.reduce((n, r) => n + r.deletedCount, 0);
          import("./storage").then(({ storage }) =>
            storage.createSecurityAuditEvent({
              eventType: "retention_purge_executed",
              severity: "medium",
              source: "retention_engine",
              description: `Retention purge deleted ${totalDeleted} record(s) for tenant ${tenant.name}: ${summary}`,
              details: { tenantId: tenant.id, tables: results, windows: { logDays: ret.logDays, alertDays: ret.alertDays, aiInsightDays: ret.aiInsightDays } },
              userId: "system", tenantId: tenant.id, ipAddress: "system", userAgent: "retention-engine", outcome: "success",
            } as any),
          ).catch((e: any) => rlog.error(`Failed to record retention-purge audit event for ${tenant.id}: ${e?.message ?? String(e)}`));
        }
      } catch (tErr: any) {
        rlog.error(`Retention failed for tenant ${tenant.name} (${tenant.id}); continuing with remaining tenants: ${tErr?.message ?? String(tErr)}`, { stack: tErr?.stack });
      }
    }
  } catch (err: any) {
    const _c = err?.cause?.message ?? '';
    rlog.error(` Enforcement error: ${err?.message ?? String(err)}${_c ? ` | cause: ${_c}` : ''}`, { stack: err?.stack });
  } finally {
    retentionRunning = false;
  }
}

// ── Periodic Runner ──────────────────────────────────────────────────────────

let retentionTimer: NodeJS.Timeout | null = null;

/**
 * Turn a silently-failed ClickHouse retention mutation into a loud one.
 *
 * Runs on the retention cadence, immediately after the purge that submits them.
 * A FAILED mutation is a compliance event — rows the operator was told were
 * erased are still there — so it gets an error log and a critical audit event,
 * the same treatment a legal-hold horizon breach gets. A merely PENDING mutation
 * is normal on a busy table and is logged at info, not escalated.
 */
export async function reportClickHouseMutationHealth(): Promise<{ pending: number; failed: number }> {
  const { clickhouse } = await import("./clickhouseClient");
  if (!clickhouse.isEnabled) return { pending: 0, failed: 0 };
  const health = await clickhouse.getMutationHealth();
  if (health.failed > 0) {
    rlog.error(
      `ClickHouse retention deletes FAILED: ${health.failed} mutation(s) on security_logs carry a failure reason. ` +
      `The rows they were meant to erase are still queryable, and the purge already reported success. ` +
      `First reason: ${health.failures[0]?.reason ?? "unknown"}`,
    );
    const { storage } = await import("./storage");
    await storage.createSecurityAuditEvent({
      eventType: "retention_clickhouse_mutation_failed",
      severity: "critical",
      source: "retention-engine",
      description:
        `${health.failed} ClickHouse retention mutation(s) on security_logs failed after being accepted. ` +
        `ALTER ... DELETE is asynchronous, so the purge reported success on submission; the data was not erased.`,
      details: { failed: health.failed, pending: health.pending, failures: health.failures.slice(0, 10) },
      userId: "system",
      tenantId: null,
      ipAddress: "internal",
      userAgent: "retention-engine",
      outcome: "blocked",
    } as any).catch((e: any) => rlog.error(`mutation-failure audit write failed: ${e?.message ?? String(e)}`));
  } else if (health.pending > 0) {
    rlog.info(`ClickHouse retention: ${health.pending} mutation(s) still running on security_logs (normal on a busy table; no failures reported)`);
  }
  return { pending: health.pending, failed: health.failed };
}

export function startRetentionEnforcement(): void {
  // Idempotent: a re-promotion flap must not overwrite (orphan) a running interval —
  // stopRetentionEnforcement can only clear the most-recent handle.
  if (retentionTimer) return;
  const INTERVAL = 60 * 60 * 1000; // Every hour

  // The ClickHouse horizon is reconciled on the SAME cadence as the purge, and
  // once shortly after boot. It has to run even when every tenant has
  // auto-delete off or is under hold — those are exactly the tenants whose raw
  // evidence the global TTL would otherwise destroy — so it is deliberately
  // outside runRetentionEnforcement's per-tenant purge loop, which returns
  // early for both cases.
  const cycle = async () => {
    await reconcileClickHouseHorizon().catch((e: any) =>
      rlog.error(`horizon reconcile threw: ${e?.message ?? String(e)}`));
    await runRetentionEnforcement();
    // AFTER the purge, check that the deletions it submitted actually ran.
    // deleteLogsOlderThan issues an ALTER … DELETE, which is a ClickHouse
    // MUTATION: the call resolves once the mutation is SUBMITTED, not once it
    // has completed, so the purge above logged "deleted" on the strength of an
    // acknowledgement. A mutation that then fails records latest_fail_reason in
    // system.mutations and is visible nowhere else, leaving rows the operator
    // was told were erased still queryable.
    await reportClickHouseMutationHealth().catch((e: any) =>
      rlog.error(`mutation health check threw: ${e?.message ?? String(e)}`));
  };

  // First run after 5 minutes (let system stabilize)
  setTimeout(cycle, 5 * 60 * 1000).unref();
  retentionTimer = setInterval(cycle, INTERVAL);
  retentionTimer.unref();

  rlog.info(" Enforcement engine started (hourly cycle)");
}

export function stopRetentionEnforcement(): void {
  if (retentionTimer) { clearInterval(retentionTimer); retentionTimer = null; }
}

export { runRetentionEnforcement, pruneHarnessTelemetry };
