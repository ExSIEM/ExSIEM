/**
 * Re-attribution sweep for stored source='unknown' log rows.
 *
 * Most SIEMs make a bad parse permanent: once a row is stored with the wrong
 * identity, the answer is "re-ingest or live with it". ExSIEM keeps the raw
 * payload through the warm tier precisely so stored rows can be re-examined —
 * this sweep re-runs every 'unknown' row through the SAME identity chain the
 * live ingest path now applies (header hostname → format-parser hostname →
 * sender address; see recoverSourceIdentity in syslogWorker.ts), and updates
 * `source` where the chain resolves. Rows whose raw payload is gone (past the
 * warm tier with raw retention off) or that resolve to nothing stay 'unknown'
 * — the honest answer, not an invented one.
 *
 * Deliberately updates ONLY the `source` column. A full re-parse could also
 * retro-change level/category/timestamp, silently rewriting what alerts and
 * retention already acted on — identity is the one field that was simply
 * missing rather than decided.
 *
 * Deliberately does NOT create Log Sources registry rows. The stored
 * `source_ip` on a historical row may be the PARSED source address (message
 * content — for a firewall log, the attacker), not the sending socket, and
 * registering attacker-controlled addresses as ingestion sources would be a
 * poisoning primitive. Live traffic keeps auto-registering its senders at the
 * socket, where the address is real (sourceAutoDiscovery.ts).
 *
 * Batched with keyset pagination and a per-invocation row cap so the endpoint
 * stays bounded on a database with millions of unknowns; the response reports
 * what remains so the caller can simply run it again.
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { recoverSourceIdentity } from "./syslogWorker";
import { createChildLogger } from "./logger";

const log = createChildLogger("source-reattribution");

const BATCH = 2_000;
const DEFAULT_MAX_ROWS = 100_000;

export interface ReattributionResult {
  /** Rows examined this invocation (≤ the cap). */
  scanned: number;
  /** Rows whose source was recovered and updated. */
  reattributed: number;
  /** Rows examined but still unresolvable (no header, no parser hit, no sender). */
  unresolved: number;
  /** 'unknown' rows left in the tenant after this run (includes rows with no raw payload). */
  remainingUnknown: number;
  /** True when the run stopped at the row cap — run again to continue. */
  capped: boolean;
  /** The recovered identities with the most rows, for the operator's toast. */
  topSources: Array<{ source: string; count: number }>;
}

export async function reattributeUnknownSources(
  tenantId: string,
  opts?: { maxRows?: number },
): Promise<ReattributionResult> {
  const maxRows = Math.max(1, Math.min(opts?.maxRows ?? DEFAULT_MAX_ROWS, 1_000_000));
  let scanned = 0, reattributed = 0, unresolved = 0;
  let lastId = "";
  const bySource = new Map<string, number>();

  while (scanned < maxRows) {
    const limit = Math.min(BATCH, maxRows - scanned);
    const rows = ((await db.execute(sql`
      SELECT id, raw_payload->>'raw' AS raw, source_ip
      FROM security_logs
      WHERE tenant_id = ${tenantId}
        AND source = 'unknown'
        AND raw_payload->>'raw' IS NOT NULL
        AND (source_agent_type = 'syslog' OR source_agent_type IS NULL)
        AND id > ${lastId}
      ORDER BY id
      LIMIT ${limit}
    `)).rows ?? []) as Array<{ id: string; raw: string; source_ip: string | null }>;
    if (rows.length === 0) break;

    lastId = rows[rows.length - 1].id;
    scanned += rows.length;

    const ids: string[] = [];
    const sources: string[] = [];
    for (const r of rows) {
      const recovered = recoverSourceIdentity(r.raw, r.source_ip);
      if (recovered && recovered !== "unknown") {
        ids.push(r.id);
        sources.push(recovered);
        bySource.set(recovered, (bySource.get(recovered) ?? 0) + 1);
      } else {
        unresolved++;
      }
    }

    if (ids.length > 0) {
      // One JSONB parameter for the whole batch (the driver cannot bind a JS
      // array as varchar[]). The l.source = 'unknown' guard keeps the sweep
      // idempotent and safe against a concurrent run: a row someone else
      // already fixed is skipped, never overwritten.
      const pairs = JSON.stringify(ids.map((id, i) => ({ id, s: sources[i] })));
      const updated = await db.execute(sql`
        UPDATE security_logs AS l
        SET source = v.newsource
        FROM (SELECT e->>'id' AS id, e->>'s' AS newsource
              FROM jsonb_array_elements(${pairs}::jsonb) e) v
        WHERE l.id = v.id AND l.source = 'unknown'
      `);
      reattributed += Number((updated as any).rowCount ?? ids.length);
    }
  }

  const [{ n: remainingUnknown }] = ((await db.execute(sql`
    SELECT COUNT(*)::int AS n FROM security_logs
    WHERE tenant_id = ${tenantId} AND source = 'unknown'
  `)).rows ?? [{ n: 0 }]) as any[];

  const topSources = Array.from(bySource.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([source, count]) => ({ source, count }));

  const capped = scanned >= maxRows;
  log.info(
    `Re-attribution for tenant ${tenantId}: scanned=${scanned} reattributed=${reattributed} ` +
    `unresolved=${unresolved} remaining=${remainingUnknown}${capped ? " (capped — run again to continue)" : ""}`,
  );
  return { scanned, reattributed, unresolved, remainingUnknown: Number(remainingUnknown), capped, topSources };
}

/** How many 'unknown' rows a tenant has, and how many still carry a raw payload to re-run. */
export async function countUnknownSources(tenantId: string): Promise<{ unknown: number; recoverable: number }> {
  const [row] = ((await db.execute(sql`
    SELECT COUNT(*)::int AS unknown,
           COUNT(*) FILTER (WHERE raw_payload->>'raw' IS NOT NULL)::int AS recoverable
    FROM security_logs
    WHERE tenant_id = ${tenantId} AND source = 'unknown'
  `)).rows ?? [{ unknown: 0, recoverable: 0 }]) as any[];
  return { unknown: Number(row.unknown) || 0, recoverable: Number(row.recoverable) || 0 };
}

// ── Background sweeper ──────────────────────────────────────────────────────
// The deliberately SLOW path: a leader-gated interval that drains unknown-
// source rows in one small batch per tick, so stored history heals itself
// without a bulk operation competing with live ingest for the database. At
// the defaults (2,000 rows every 5 minutes) a backlog of ~27k rows — the
// measured size on one live install — is gone in about an hour of idle time,
// and a database with nothing to fix pays one indexed COUNT per tick.
//
// EXSIEM_SOURCE_REATTRIBUTION=false turns the sweeper off (read per tick, not
// at module load); EXSIEM_SOURCE_REATTRIBUTION_BATCH sizes the per-tick batch.
// The manual endpoint remains for an operator who wants it done now.

const TICK_MS = 5 * 60_000;
const TENANTS_PER_TICK = 5;

function sweeperEnabled(): boolean {
  return process.env.EXSIEM_SOURCE_REATTRIBUTION !== "false";
}

function tickBatch(): number {
  const n = Number(process.env.EXSIEM_SOURCE_REATTRIBUTION_BATCH);
  if (!Number.isFinite(n) || n <= 0) return 2_000;
  return Math.min(Math.floor(n), 50_000);
}

let sweepTimer: ReturnType<typeof setInterval> | null = null;
let tickRunning = false;

/** One sweep pass. Exported for the gate test; the interval calls this. */
export async function _reattributionTick(): Promise<void> {
  if (!sweeperEnabled() || tickRunning) return;
  tickRunning = true;
  try {
    const tenants = ((await db.execute(sql`
      SELECT tenant_id, COUNT(*)::int AS n FROM security_logs
      WHERE source = 'unknown' AND raw_payload->>'raw' IS NOT NULL
        AND (source_agent_type = 'syslog' OR source_agent_type IS NULL)
        AND tenant_id IS NOT NULL
      GROUP BY tenant_id ORDER BY n DESC LIMIT ${TENANTS_PER_TICK}
    `)).rows ?? []) as Array<{ tenant_id: string }>;
    for (const t of tenants) {
      const r = await reattributeUnknownSources(t.tenant_id, { maxRows: tickBatch() });
      if (r.reattributed === 0 && r.unresolved > 0) {
        // Everything examined this tick is unresolvable; the WHERE clause will
        // find the same rows next tick, forever. Nothing more this sweeper can
        // do for this tenant until better parsers ship — stop burning ticks.
        break;
      }
    }
  } catch (err: any) {
    log.warn(`Re-attribution sweep failed: ${err?.message ?? String(err)}`);
  } finally {
    tickRunning = false;
  }
}

export function startUnknownSourceReattribution(): void {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => { _reattributionTick().catch(() => {}); }, TICK_MS);
  sweepTimer.unref?.();
  log.info(`Unknown-source re-attribution sweeper armed (${tickBatch()} rows / ${TICK_MS / 60_000} min, leader only)`);
}

export function stopUnknownSourceReattribution(): void {
  if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
}
