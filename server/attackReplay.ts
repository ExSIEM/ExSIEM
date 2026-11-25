/**
 * ExSIEM — "did this happen to anyone else?"
 *
 * An MSSP that has just worked an incident for one customer has, in that
 * customer's logs, a description of the attack nobody else has: the particular
 * actions it took, in the hour it took them, and the outside addresses it
 * used. Every other customer's logs are sitting in the same SIEM. The question
 * that follows — is the same thing in any of them? — is asked today by an
 * analyst rewriting searches by hand, one tenant at a time, if at all.
 *
 * This takes one offense and asks it of every other tenant the caller may
 * read, in two ways:
 *
 *   BY ADDRESS   the public addresses in the offense's evidence, looked for
 *                as a source or a destination in the other tenants' logs.
 *   BY SHAPE     the offense's UNUSUAL actions — the (category, action) pairs
 *                in its evidence that few accounts or hosts in the home tenant
 *                ever perform — looked for together: one account or host in
 *                another tenant performing most of them within a span as long
 *                as the incident's.
 *
 * ── WHO MAY ASK, AND OF WHOM ───────────────────────────────────────────
 * Only what the caller can already read: the aggregated scope of a parent
 * tenant (X-Tenant-Scope: aggregated — its own tenants and those below it with
 * detection aggregation on), or every tenant for the server's superadmin. A
 * single-tenant caller has nobody else to ask and is told so. Nothing is
 * copied between tenants: the answer names a tenant, an account or host, and
 * counts — the caller opens that tenant to see the logs.
 *
 * ── LIMITS ─────────────────────────────────────────────────────────────
 * Shape needs structure: only evidence whose source reports an `action` takes
 * part, and an offense with fewer than three unusual actions is replayed by
 * address only (the answer says which). "Unusual" is measured in the home
 * tenant; an action rare there and routine elsewhere will match elsewhere, so
 * a match is a lead to open, not a finding. The same attack through different
 * tooling, or logged by a different product, has a different shape and is not
 * found. The search covers the last N days (14 by default, 90 at most) and
 * reads at most REPLAY_ROW_CAP grouped rows; `truncated` says when it stopped.
 */
import { sql } from "drizzle-orm";
import { db } from "./db";
import { isPrivateOrReservedIp } from "./ipScope";

export const REPLAY_DEFAULT_DAYS = 14;
export const REPLAY_MAX_DAYS = 90;
export const REPLAY_EVIDENCE_CAP = 500;
export const REPLAY_ROW_CAP = 200_000;
/** A pattern of fewer unusual actions than this is not a pattern. */
export const MIN_PATTERN = 3;
/** An entity elsewhere must show at least this share of the pattern… */
export const MATCH_SHARE = 0.6;
/** An action is "unusual" when at most this share of the home tenant's entities perform it (and never more than COMMON_FLOOR entities). */
export const COMMON_SHARE = 0.2;
export const COMMON_FLOOR = 5;

export interface EvidenceLog {
  timestamp: Date | string;
  category?: string | null;
  action?: string | null;
  sourceIp?: string | null;
  destinationIp?: string | null;
}

export interface ReplayPattern {
  /** `category|action`, lower case — the unusual ones. */
  shapes: string[];
  /** Structured actions in the evidence that were set aside as routine in the home tenant. */
  routine: string[];
  /** Public addresses in the evidence. */
  addresses: string[];
  /** How long the incident's evidence spans, in hours (at least 1). */
  spanHours: number;
}

const shapeOf = (l: { category?: string | null; action?: string | null }): string | null => {
  const a = (l.action ?? "").toString().trim().toLowerCase();
  if (!a || a === "unknown" || a === "none" || a === "n/a") return null;
  return `${(l.category ?? "").toString().trim().toLowerCase()}|${a}`;
};

/**
 * What to look for elsewhere. `homeUse` says, for each structured action in
 * the evidence, how many of the home tenant's entities perform it, out of
 * `homeEntities` — the routine ones are set aside.
 */
export function derivePattern(evidence: EvidenceLog[], homeUse: Map<string, number>, homeEntities: number): ReplayPattern {
  const seen = new Set<string>();
  const addresses = new Set<string>();
  let first = Infinity, last = -Infinity;
  for (const l of evidence) {
    const s = shapeOf(l);
    if (s) seen.add(s);
    for (const ip of [l.sourceIp, l.destinationIp]) if (ip && !isPrivateOrReservedIp(String(ip))) addresses.add(String(ip));
    const t = new Date(l.timestamp).getTime();
    if (Number.isFinite(t)) { if (t < first) first = t; if (t > last) last = t; }
  }
  const limit = Math.max(COMMON_FLOOR, Math.floor(homeEntities * COMMON_SHARE));
  const shapes: string[] = [], routine: string[] = [];
  for (const s of [...seen].sort()) ((homeUse.get(s) ?? 0) > limit ? routine : shapes).push(s);
  return {
    shapes: shapes.slice(0, 40), routine, addresses: [...addresses].sort().slice(0, 50),
    spanHours: Number.isFinite(first) ? Math.max(1, Math.ceil((last - first) / 3_600_000)) : 1,
  };
}

export interface ShapeRow { tenantId: string; entity: string; shape: string; hour: number; n: number }
export interface ShapeMatch { tenantId: string; entity: string; matched: string[]; of: number; firstSeen: string; lastSeen: string }

/** Entities elsewhere that performed most of the pattern within a span as long as the incident's. */
export function scoreShapeMatches(pattern: ReplayPattern, rows: ShapeRow[]): ShapeMatch[] {
  if (pattern.shapes.length < MIN_PATTERN) return [];
  const need = Math.max(MIN_PATTERN, Math.ceil(pattern.shapes.length * MATCH_SHARE));
  const byEntity = new Map<string, ShapeRow[]>();
  for (const r of rows) {
    const k = `${r.tenantId}\u0000${r.entity}`;
    let arr = byEntity.get(k);
    if (!arr) { arr = []; byEntity.set(k, arr); }
    arr.push(r);
  }
  const out: ShapeMatch[] = [];
  const span = pattern.spanHours * 3_600_000;
  for (const arr of byEntity.values()) {
    arr.sort((a, b) => a.hour - b.hour);
    let best: { set: Set<string>; from: number; to: number } | null = null;
    for (let i = 0; i < arr.length; i++) {
      const set = new Set<string>();
      let to = arr[i].hour;
      for (let j = i; j < arr.length && arr[j].hour - arr[i].hour <= span; j++) { set.add(arr[j].shape); to = arr[j].hour; }
      if (!best || set.size > best.set.size) best = { set, from: arr[i].hour, to };
      if (best.set.size === pattern.shapes.length) break;
    }
    if (best && best.set.size >= need) {
      out.push({ tenantId: arr[0].tenantId, entity: arr[0].entity, matched: [...best.set].sort(), of: pattern.shapes.length,
                 firstSeen: new Date(best.from).toISOString(), lastSeen: new Date(best.to + 3_600_000).toISOString() });
    }
  }
  return out.sort((a, b) => b.matched.length - a.matched.length || a.tenantId.localeCompare(b.tenantId));
}

export interface AddressHit { tenantId: string; address: string; events: number; firstSeen: string; lastSeen: string }
export interface ReplayResult {
  offenseId: string;
  homeTenantId: string;
  days: number;
  tenantsSearched: number;
  pattern: ReplayPattern;
  /** How the offense could be replayed: both ways, by address only, or not at all. */
  replayedBy: Array<"shape" | "address">;
  notes: string[];
  tenants: Array<{ tenantId: string; tenantName?: string; shapeMatches: ShapeMatch[]; addressHits: AddressHit[] }>;
  truncated: boolean;
}

const rowsOf = (r: unknown) => (((r as any)?.rows ?? []) as any[]);
const list = (xs: string[]) => sql.join(xs.map((x) => sql`${x}`), sql`, `);

/**
 * Replay one offense against the other tenants in `scope` (null: every tenant
 * on the server). Returns null when the offense does not exist or is not in
 * scope — the caller answers 404 either way.
 */
export async function replayOffense(offenseId: string, scope: string[] | null, daysIn: number): Promise<ReplayResult | null> {
  const days = Math.max(1, Math.min(Math.floor(daysIn) || REPLAY_DEFAULT_DAYS, REPLAY_MAX_DAYS));
  const since = new Date(Date.now() - days * 86_400_000);
  const off = rowsOf(await db.execute(sql`SELECT id, tenant_id FROM offenses WHERE id = ${offenseId} LIMIT 1`))[0];
  if (!off || !off.tenant_id) return null;
  const home = String(off.tenant_id);
  if (scope && !scope.includes(home)) return null;

  const others = scope
    ? scope.filter((t) => t !== home)
    : rowsOf(await db.execute(sql`SELECT id FROM tenants WHERE id <> ${home} ORDER BY id LIMIT 500`)).map((r) => String(r.id));

  const evidence = rowsOf(await db.execute(sql`
    SELECT l.timestamp, l.category, l.action, l.source_ip AS "sourceIp", l.destination_ip AS "destinationIp"
      FROM log_offense_mapping m JOIN security_logs l ON l.id = m.log_id
     WHERE m.offense_id = ${offenseId} AND l.tenant_id = ${home}
     ORDER BY l.timestamp LIMIT ${REPLAY_EVIDENCE_CAP}`)) as EvidenceLog[];

  const candidate = [...new Set(evidence.map(shapeOf).filter((s): s is string => !!s))];
  const homeUse = new Map<string, number>();
  let homeEntities = 0;
  if (candidate.length) {
    for (const r of rowsOf(await db.execute(sql`
      SELECT category || '|' || lower(action) AS shape, count(DISTINCT coalesce(nullif("user", ''), source))::int AS ents
        FROM security_logs
       WHERE tenant_id = ${home} AND timestamp >= ${since} AND (category || '|' || lower(action)) IN (${list(candidate)})
       GROUP BY 1`))) homeUse.set(String(r.shape), Number(r.ents));
    homeEntities = Number(rowsOf(await db.execute(sql`
      SELECT count(DISTINCT coalesce(nullif("user", ''), source))::int AS n FROM security_logs WHERE tenant_id = ${home} AND timestamp >= ${since}`))[0]?.n) || 0;
  }
  const pattern = derivePattern(evidence, homeUse, homeEntities);

  const notes: string[] = [];
  const replayedBy: ReplayResult["replayedBy"] = [];
  let truncated = false;
  let shapeMatches: ShapeMatch[] = [];
  let addressHits: AddressHit[] = [];

  if (evidence.length === 0) notes.push("No evidence logs are mapped to this offense, so there is nothing to replay.");
  if (others.length === 0) notes.push("There is no other tenant in your scope to ask.");

  if (others.length && pattern.shapes.length >= MIN_PATTERN) {
    replayedBy.push("shape");
    const rows = rowsOf(await db.execute(sql`
      SELECT tenant_id AS "tenantId", coalesce(nullif("user", ''), source) AS entity, category || '|' || lower(action) AS shape,
             extract(epoch FROM date_trunc('hour', timestamp))::bigint * 1000 AS hour, count(*)::int AS n
        FROM security_logs
       WHERE tenant_id IN (${list(others)}) AND timestamp >= ${since} AND (category || '|' || lower(action)) IN (${list(pattern.shapes)})
       GROUP BY 1, 2, 3, 4
       LIMIT ${REPLAY_ROW_CAP + 1}`));
    if (rows.length > REPLAY_ROW_CAP) { truncated = true; rows.length = REPLAY_ROW_CAP; }
    shapeMatches = scoreShapeMatches(pattern, rows.map((r) => ({ tenantId: String(r.tenantId), entity: String(r.entity), shape: String(r.shape), hour: Number(r.hour), n: Number(r.n) })));
  } else if (evidence.length) {
    notes.push(pattern.shapes.length === 0 && pattern.routine.length === 0
      ? "None of this offense's evidence comes from a source that reports an action, so it cannot be replayed by shape."
      : `Only ${pattern.shapes.length} of this offense's actions are unusual in its own tenant (${pattern.routine.length} are routine there); fewer than ${MIN_PATTERN} is not a pattern, so it was replayed by address only.`);
  }

  if (others.length && pattern.addresses.length) {
    replayedBy.push("address");
    addressHits = rowsOf(await db.execute(sql`
      SELECT tenant_id AS "tenantId",
             CASE WHEN source_ip IN (${list(pattern.addresses)}) THEN source_ip ELSE destination_ip END AS address,
             count(*)::int AS events, min(timestamp) AS first, max(timestamp) AS last
        FROM security_logs
       WHERE tenant_id IN (${list(others)}) AND timestamp >= ${since}
         AND (source_ip IN (${list(pattern.addresses)}) OR destination_ip IN (${list(pattern.addresses)}))
       GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 2000`)).map((r) => ({
      tenantId: String(r.tenantId), address: String(r.address), events: Number(r.events),
      firstSeen: new Date(r.first).toISOString(), lastSeen: new Date(r.last).toISOString(),
    }));
  } else if (evidence.length && pattern.addresses.length === 0) {
    notes.push("The offense's evidence holds no public address to look for.");
  }

  const byTenant = new Map<string, { tenantId: string; shapeMatches: ShapeMatch[]; addressHits: AddressHit[] }>();
  const slot = (t: string) => { let s = byTenant.get(t); if (!s) { s = { tenantId: t, shapeMatches: [], addressHits: [] }; byTenant.set(t, s); } return s; };
  for (const m of shapeMatches) slot(m.tenantId).shapeMatches.push(m);
  for (const h of addressHits) slot(h.tenantId).addressHits.push(h);

  return {
    offenseId, homeTenantId: home, days, tenantsSearched: others.length, pattern, replayedBy, notes, truncated,
    tenants: [...byTenant.values()].sort((a, b) => (b.shapeMatches.length - a.shapeMatches.length) || (b.addressHits.length - a.addressHits.length) || a.tenantId.localeCompare(b.tenantId)),
  };
}
