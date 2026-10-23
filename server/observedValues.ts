/**
 * The host and user names a tenant's logs have carried, for search suggestions.
 *
 * Log Search suggests as you type: `host:fin` offers the hosts this tenant has
 * actually seen, `user:js` the users, and a bare word that a host name starts
 * with offers `host:<name>`; the Host and User quick filters drop the same
 * lists down. Without a list of what was seen, the analyst has to remember the
 * exact spelling of a host before the search can find it.
 *
 * Where the names come from:
 *   • every stored log, as it is stored (noteStoredLogs, called by the batch
 *     writer after a successful flush): its source, normalized host.name and
 *     host.hostname — the three places `host:` looks — and its user and
 *     normalized user.name. Names are collected in memory and written in one
 *     upsert per flush interval, so the ingest path pays a few property reads
 *     per log and no database round trip;
 *   • the tenant's most recent logs, once per tenant per process, the first time
 *     anyone asks (seedFromRecentLogs) — the names stored before this existed;
 *   • for hosts, the tenant's registered agents and network assets, which may not
 *     have logged anything yet.
 *
 * Not recorded: the names ExSIEM's own receivers write when a sender named no
 * source (`http-ingest`, `unknown` …), empty values, and values longer than 255
 * characters. IP addresses are not offered — there are too many of them to
 * keep a list of every one seen, and `ip:` takes a typed address.
 *
 * Names not seen for 180 days are dropped, so a fleet of short-lived container
 * hosts does not grow the list for ever.
 */
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";

const log = createChildLogger("observed-values");

export type ObservedKind = "host" | "user";

/** What ExSIEM's receivers write as a log's source when the sender named none. */
export const PLACEHOLDER_SOURCES: ReadonlySet<string> = new Set([
  "unknown", "http-ingest", "soc-api", "application", "quick-import", "manual",
  "exsiem-agent", "agent-mtls", "direct_api", "webhook", "syslog", "api", "none", "null", "undefined", "-",
]);

export const MAX_OBSERVED_VALUE_LENGTH = 255;
export const OBSERVED_RETENTION_DAYS = 180;
/** How many of a tenant's most recent logs seed its list on first use. */
export const SEED_LOG_ROWS = 50_000;

/** A value worth keeping, trimmed — or null. */
export function cleanObservedValue(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const t = v.trim();
  if (!t || t.length > MAX_OBSERVED_VALUE_LENGTH) return null;
  return t;
}

/** The host and user names one stored log carries. */
export function observedNamesOf(entry: any): { host: string[]; user: string[] } {
  const host: string[] = [];
  const user: string[] = [];
  const src = cleanObservedValue(entry?.source);
  if (src && !PLACEHOLDER_SOURCES.has(src.toLowerCase())) host.push(src);
  const np = entry?.normalizedPayload;
  if (np && typeof np === "object") {
    const h = (np as any).host;
    if (h && typeof h === "object") {
      for (const v of [h.name, h.hostname]) {
        const c = cleanObservedValue(v);
        if (c && !host.includes(c)) host.push(c);
      }
    }
    const un = cleanObservedValue((np as any).user?.name);
    if (un) user.push(un);
  }
  const u = cleanObservedValue(entry?.user);
  if (u && !user.includes(u)) user.push(u);
  return { host, user };
}

interface Pending { count: number; lastSeen: number; firstSeen: number }

/** Names collected since the last write, per tenant, keyed `kind\u0000value`. */
const pending = new Map<string, Map<string, Pending>>();
let pendingSize = 0;
/** Bounds the in-memory set between writes; names past it wait for the next interval. */
const MAX_PENDING = 50_000;
let droppedSinceLastWrite = 0;

function noteName(tenantId: string, kind: ObservedKind, value: string, at: number): void {
  let t = pending.get(tenantId);
  if (!t) { t = new Map(); pending.set(tenantId, t); }
  const key = `${kind}\u0000${value}`;
  const cur = t.get(key);
  if (cur) {
    cur.count++;
    if (at > cur.lastSeen) cur.lastSeen = at;
    if (at < cur.firstSeen) cur.firstSeen = at;
    return;
  }
  if (pendingSize >= MAX_PENDING) { droppedSinceLastWrite++; return; }
  t.set(key, { count: 1, lastSeen: at, firstSeen: at });
  pendingSize++;
}

/**
 * Note the names of logs that were just stored. Synchronous and cheap; the
 * database write happens later (flushObservedValues). Never throws.
 */
export function noteStoredLogs(entries: readonly any[]): void {
  try {
    const now = Date.now();
    for (const e of entries) {
      const tid = e?.tenantId;
      if (!tid || typeof tid !== "string") continue;
      const tsRaw = e?.timestamp ? new Date(e.timestamp).getTime() : now;
      // A future timestamp is a sender's clock, not a sighting in the future.
      const at = Number.isFinite(tsRaw) ? Math.min(tsRaw, now) : now;
      const { host, user } = observedNamesOf(e);
      for (const h of host) noteName(tid, "host", h, at);
      for (const u of user) noteName(tid, "user", u, at);
    }
  } catch (err) {
    log.warn(`noting observed names failed: ${(err as Error)?.message ?? String(err)}`);
  }
}

let lastPruneAt = 0;
const PRUNE_EVERY_MS = 60 * 60 * 1000;
const WRITE_CHUNK = 500;

let inFlight: Promise<{ written: number }> | null = null;

/**
 * Write every pending name in one upsert per chunk. Errors are logged, never
 * thrown. A call made while a write is running waits for it and then writes
 * what has arrived since, so an awaited flush (the graceful shutdown) never
 * returns while names it was meant to write are still on their way.
 */
export async function flushObservedValues(): Promise<{ written: number }> {
  while (inFlight) await inFlight.catch(() => undefined);
  inFlight = writePending();
  try { return await inFlight; } finally { inFlight = null; }
}

async function writePending(): Promise<{ written: number }> {
  if (pendingSize === 0) return { written: 0 };
  const rows: Array<{ tenantId: string; kind: string; value: string } & Pending> = [];
  for (const [tenantId, names] of pending) {
    for (const [key, p] of names) {
      const sep = key.indexOf("\u0000");
      rows.push({ tenantId, kind: key.slice(0, sep), value: key.slice(sep + 1), ...p });
    }
  }
  pending.clear();
  pendingSize = 0;
  if (droppedSinceLastWrite > 0) {
    log.warn(`${droppedSinceLastWrite} new name(s) were not recorded this interval — more than ${MAX_PENDING} distinct names between writes`);
    droppedSinceLastWrite = 0;
  }
  let written = 0;
  for (let i = 0; i < rows.length; i += WRITE_CHUNK) {
    const chunk = rows.slice(i, i + WRITE_CHUNK);
    try {
      const values = sql.join(chunk.map((r) => sql`(${r.tenantId}, ${r.kind}, ${r.value}, ${new Date(r.firstSeen)}, ${new Date(r.lastSeen)}, ${r.count})`), sql`, `);
      await db.execute(sql`
        INSERT INTO observed_values (tenant_id, kind, value, first_seen, last_seen, seen_count)
        VALUES ${values}
        ON CONFLICT (tenant_id, kind, value) DO UPDATE SET
          first_seen = LEAST(observed_values.first_seen, EXCLUDED.first_seen),
          last_seen  = GREATEST(observed_values.last_seen, EXCLUDED.last_seen),
          seen_count = observed_values.seen_count + EXCLUDED.seen_count`);
      written += chunk.length;
    } catch (err) {
      // A tenant deleted between the note and the write fails its foreign key;
      // the names of a gone tenant are not worth a retry.
      log.warn(`writing ${chunk.length} observed name(s) failed: ${(err as Error)?.message ?? String(err)}`);
    }
  }
  if (Date.now() - lastPruneAt > PRUNE_EVERY_MS) {
    lastPruneAt = Date.now();
    try {
      await db.execute(sql`DELETE FROM observed_values WHERE last_seen < now() - make_interval(days => ${OBSERVED_RETENTION_DAYS})`);
    } catch (err) {
      log.warn(`pruning observed names failed: ${(err as Error)?.message ?? String(err)}`);
    }
  }
  return { written };
}

let timer: NodeJS.Timeout | null = null;
/** Start the periodic write (idempotent). The timer never keeps the process alive. */
export function startObservedValuesWriter(intervalMs = 15_000): void {
  if (timer) return;
  timer = setInterval(() => { void flushObservedValues(); }, intervalMs);
  timer.unref?.();
}
/** Stop the periodic write. The graceful shutdown awaits flushObservedValues() itself. */
export function stopObservedValuesWriter(): void {
  if (timer) { clearInterval(timer); timer = null; }
}

const seeded = new Map<string, Promise<void>>();

/**
 * Fill a tenant's list from its most recent logs — once per tenant per process,
 * the first time a suggestion is asked for. Names stored before the list
 * existed are in those logs. Bounded: the newest SEED_LOG_ROWS rows, read
 * through the (tenant, timestamp) index.
 */
export function seedFromRecentLogs(tenantId: string): Promise<void> {
  const existing = seeded.get(tenantId);
  if (existing) return existing;
  const placeholders = sql.join([...PLACEHOLDER_SOURCES].map((p) => sql`${p}`), sql`, `);
  const p = db.execute(sql`
    INSERT INTO observed_values (tenant_id, kind, value, first_seen, last_seen, seen_count)
    SELECT ${tenantId}, x.kind, x.value, min(x.ts), max(x.ts), count(*)
    FROM (
      SELECT r.ts, k.kind, btrim(k.value) AS value
      FROM (
        SELECT timestamp AS ts, source, "user", normalized_payload
        FROM security_logs WHERE tenant_id = ${tenantId}
        ORDER BY timestamp DESC LIMIT ${SEED_LOG_ROWS}
      ) r
      CROSS JOIN LATERAL (VALUES
        ('host', CASE WHEN lower(btrim(r.source)) IN (${placeholders}) THEN NULL ELSE r.source END),
        ('host', r.normalized_payload #>> '{host,name}'),
        ('host', r.normalized_payload #>> '{host,hostname}'),
        ('user', r."user"),
        ('user', r.normalized_payload #>> '{user,name}')
      ) AS k(kind, value)
    ) x
    WHERE x.value IS NOT NULL AND x.value <> '' AND length(x.value) <= ${MAX_OBSERVED_VALUE_LENGTH}
    GROUP BY x.kind, x.value
    ON CONFLICT (tenant_id, kind, value) DO UPDATE SET
      first_seen = LEAST(observed_values.first_seen, EXCLUDED.first_seen),
      last_seen  = GREATEST(observed_values.last_seen, EXCLUDED.last_seen)`)
    .then(() => undefined)
    .catch((err: unknown) => {
      // Not cached as done: the next ask tries again.
      seeded.delete(tenantId);
      log.warn(`seeding observed names for a tenant failed: ${(err as Error)?.message ?? String(err)}`);
    });
  seeded.set(tenantId, p);
  return p;
}

export interface ObservedSuggestion {
  value: string;
  lastSeen: string | null;
  /** Where the name is known from: `logs`, `agent`, `asset`. */
  origins: string[];
}

function escapeLikeValue(s: string): string {
  return s.replace(/[\\%_]/g, (c) => `\\${c}`);
}

/**
 * The tenant's names of one kind containing `q` (case-insensitive) — names
 * that START with it first, then the most recently seen. `q` empty lists the
 * most recently seen.
 */
export async function suggestObservedValues(tenantId: string, kind: ObservedKind, q: string, limit = 10): Promise<ObservedSuggestion[]> {
  // The first ask for a tenant waits for the seed, but never long: a slow seed
  // finishes in the background and the next keystroke sees it.
  await Promise.race([seedFromRecentLogs(tenantId), new Promise((r) => setTimeout(r, 1500))]);
  const needle = q.trim().slice(0, MAX_OBSERVED_VALUE_LENGTH);
  const contains = `%${escapeLikeValue(needle)}%`;
  const prefix = `${escapeLikeValue(needle.toLowerCase())}%`;
  const n = Math.max(1, Math.min(50, Math.floor(limit)));
  const extra = kind === "host"
    ? sql`
      UNION ALL
      SELECT hostname AS value, last_seen, 'agent' AS origin FROM agents
        WHERE tenant_id = ${tenantId} AND hostname IS NOT NULL AND hostname <> '' AND hostname ILIKE ${contains}
      UNION ALL
      SELECT hostname AS value, last_seen, 'asset' AS origin FROM network_assets
        WHERE tenant_id = ${tenantId} AND hostname IS NOT NULL AND hostname <> '' AND hostname ILIKE ${contains}`
    : sql``;
  const res: any = await db.execute(sql`
    SELECT min(value) AS value, max(last_seen) AS last_seen, array_agg(DISTINCT origin) AS origins,
           bool_or(lower(value) LIKE ${prefix}) AS starts
    FROM (
      SELECT value, last_seen, 'logs' AS origin FROM observed_values
        WHERE tenant_id = ${tenantId} AND kind = ${kind} AND value ILIKE ${contains}
      ${extra}
    ) s
    GROUP BY lower(value)
    ORDER BY starts DESC, max(last_seen) DESC NULLS LAST, min(value)
    LIMIT ${n}`);
  const rows: any[] = res?.rows ?? res ?? [];
  return rows.map((r) => ({
    value: String(r.value),
    lastSeen: r.last_seen ? new Date(r.last_seen).toISOString() : null,
    origins: Array.isArray(r.origins) ? r.origins.map(String).sort() : [],
  }));
}
