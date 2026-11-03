/**
 * The tenant hierarchy — the lookup and write half. The rule itself (who may
 * act where, and as what) is pure and lives in shared/tenantHierarchy.ts; this
 * module keeps the parent links in memory, answers the isolation middleware and
 * rbac.ts from them, and performs every change to them.
 *
 * WHY A SNAPSHOT, AND WHY IT IS SAFE. Whether a parent tenant's admin is an
 * admin inside a child is an authorization answer, and rbac.ts's
 * `effectiveRoleFor` must give it SYNCHRONOUSLY: on ~250 route registrations
 * the role guard runs before enforceTenantIsolation, so the guard cannot wait
 * for a query. So every worker holds the whole link table (one row per child
 * tenant — small at any estate size) as an immutable snapshot:
 *
 *   • A change is invalidated on EVERY worker at once, the way a revoked tenant
 *     grant is (README 2.1246.0, EX84-005): the writer drops its own snapshot
 *     and tells the cluster primary, which fans TENANT_HIERARCHY_INVALIDATE out
 *     to every other worker (cluster.ts); each applies it locally and never
 *     re-relays. HIERARCHY_CACHE_TTL_MS is only the backstop for a worker that
 *     missed the message.
 *   • An invalidation drops the snapshot outright rather than marking it for
 *     refresh: the synchronous reader then has NOTHING to answer from, and
 *     treats "unknown" as "not below" — a switched request falls to analyst
 *     for that instant, never to stale admin. The async reader (the isolation
 *     middleware, and primeTenantHierarchy ahead of every route) reloads.
 *   • A read that was in flight when an invalidation landed may predate the
 *     change, so it is discarded and re-read (`generation`).
 *
 * Fail closed throughout: a read error is "unavailable", and every caller turns
 * that into "no hierarchy access" — exactly the behaviour of an install that
 * has never set a parent.
 */
import { eq, sql } from "drizzle-orm";
import { db } from "./db";
import { tenantParentLinks, tenants } from "@shared/schema";
import {
  aggregationScope, buildHierarchyIndex, normalizeParentAccess, resolveHierarchyAccess,
  type AggregationTarget, type HierarchyIndex, type HierarchyLink, type ParentAccess, type ResolvedAccess,
} from "@shared/tenantHierarchy";
import { createChildLogger } from "./logger";

const log = createChildLogger("tenant-hierarchy");

/** Backstop only — see the header. Same window as the tenant-grant cache. */
export const HIERARCHY_CACHE_TTL_MS = 30_000;

/**
 * pg_advisory_xact_lock key shared with migrations/0041's trigger: one
 * hierarchy writer at a time, so two concurrent moves cannot each pass the
 * cycle check and together close a loop.
 */
export const HIERARCHY_LOCK_KEY = 1413828168;

export interface StoredHierarchyLink extends HierarchyLink {
  createdAt: string | null;
  createdBy: string | null;
  updatedAt: string | null;
  updatedBy: string | null;
}

export interface HierarchySnapshot extends HierarchyIndex {
  readonly stored: ReadonlyMap<string, StoredHierarchyLink>;
  readonly loadedAt: number;
}

function iso(v: unknown): string | null {
  if (!v) return null;
  const d = v instanceof Date ? v : new Date(String(v));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function toStoredLink(r: any): StoredHierarchyLink {
  return {
    tenantId: r.tenantId,
    parentTenantId: r.parentTenantId,
    policyPropagationEnabled: r.policyPropagationEnabled !== false,
    detectionAggregationEnabled: r.detectionAggregationEnabled !== false,
    parentAccess: normalizeParentAccess(r.parentAccess),
    parentVisibleToChild: r.parentVisibleToChild === true,
    createdAt: iso(r.createdAt),
    createdBy: r.createdBy ?? null,
    updatedAt: iso(r.updatedAt),
    updatedBy: r.updatedBy ?? null,
  };
}

function snapshotFrom(rows: any[]): HierarchySnapshot {
  const stored = new Map<string, StoredHierarchyLink>();
  for (const r of rows) {
    const l = toStoredLink(r);
    stored.set(l.tenantId, l);
  }
  const index = buildHierarchyIndex(stored.values());
  return { ...index, stored, loadedAt: Date.now() };
}

// ── The per-worker snapshot ──────────────────────────────────────────────────
let current: HierarchySnapshot | null = null;
let generation = 0;
let inflight: { gen: number; promise: Promise<HierarchySnapshot> } | null = null;
let unavailableSince: number | null = null;

// ── Cross-node invalidation (OPS-13) ─────────────────────────────────────────
// The IPC relay below reaches the workers of ONE node. Another node kept
// serving a revoked parent's access from its snapshot for up to the TTL. Every
// worker therefore LISTENs on a Postgres channel that a statement trigger on
// tenant_parent_links notifies on commit (migrations/0045), and the write path
// notifies too. A worker that is not (or no longer) listening cannot know
// whether another node changed the hierarchy, so it does not serve decisions
// from its snapshot at all: peekHierarchy answers null (callers fail closed)
// and getHierarchy reads the table every time until the listener is back.
// TENANT_HIERARCHY_CROSS_NODE=off restores TTL-only caching for a deployment
// that is genuinely one node.
export const HIERARCHY_NOTIFY_CHANNEL = "exsiem_tenant_hierarchy";
const crossNodeRequired = (): boolean => (process.env.TENANT_HIERARCHY_CROSS_NODE ?? "on").toLowerCase() !== "off";
let listenerHealthy = false;
let listenerClient: { query: (q: string) => Promise<any>; end: () => Promise<void> } | null = null;
let listenerStarting = false;
let listenerRetry: NodeJS.Timeout | null = null;
let listenerBackoffMs = 1_000;
let listenerStopped = false;

/** Whether this worker can currently hear other nodes' hierarchy changes. */
export function hierarchyListenerHealthy(): boolean { return listenerHealthy; }

function listenerLost(reason: string): void {
  if (listenerStopped) return;
  const c = listenerClient;
  listenerClient = null;
  if (c) c.end().catch(() => { /* already gone */ });
  if (listenerHealthy) log.warn(`tenant hierarchy change listener lost (${reason}) — re-reading the hierarchy per decision until it reconnects`);
  listenerHealthy = false;
  dropLocalHierarchyCache();
  if (!listenerRetry) {
    listenerRetry = setTimeout(() => { listenerRetry = null; void ensureHierarchyListener(); }, listenerBackoffMs);
    listenerRetry.unref?.();
    listenerBackoffMs = Math.min(listenerBackoffMs * 2, 30_000);
  }
}

/** Start (or restart) this worker's LISTEN connection. Never throws. */
export async function ensureHierarchyListener(): Promise<void> {
  if (!crossNodeRequired() || listenerClient || listenerStarting || listenerStopped) return;
  listenerStarting = true;
  let client: any = null;
  try {
    // A dedicated connection, not a pool client: it is held for the life of
    // the process, and a pool would wait for it on shutdown.
    const url = process.env.DATABASE_URL;
    if (!url) throw new Error("DATABASE_URL is not set");
    const { Client } = await import("pg");
    const c: any = new Client({ connectionString: url, application_name: "exsiem-hierarchy-listen" });
    client = c;
    // Handlers before connect, so a connection error is never unhandled. Only
    // the CURRENT connection's loss matters; a replaced one ending late must
    // not tear down its successor.
    c.on("error", (e: any) => { if (listenerClient === c) listenerLost(e?.message ?? String(e)); });
    c.on("end", () => { if (listenerClient === c) listenerLost("connection ended"); });
    c.on("notification", (m: any) => { if (m?.channel === HIERARCHY_NOTIFY_CHANNEL) dropLocalHierarchyCache(); });
    await c.connect();
    await c.query(`LISTEN ${HIERARCHY_NOTIFY_CHANNEL}`);
    // A listening connection must not keep a process alive on its own.
    try { c.connection?.stream?.unref?.(); } catch { /* best effort */ }
    if (listenerStopped) { await c.end().catch(() => {}); return; }
    listenerClient = c;
    listenerHealthy = true;
    listenerBackoffMs = 1_000;
    // Reconcile: anything another node changed while this worker was not
    // listening is unknown, so the snapshot is dropped and read again.
    dropLocalHierarchyCache();
  } catch (err: any) {
    if (client) client.end().catch(() => {});
    listenerLost(`could not listen: ${err?.message ?? String(err)}`);
  } finally {
    listenerStarting = false;
  }
}

/** Close the listening connection (shutdown, tests). Decisions then re-read per call. */
export async function stopHierarchyListener(): Promise<void> {
  listenerStopped = true;
  if (listenerRetry) { clearTimeout(listenerRetry); listenerRetry = null; }
  const c = listenerClient;
  listenerClient = null;
  listenerHealthy = false;
  if (c) await c.end().catch(() => {});
}

/** Test seam: force the listener state (no connection is opened or closed). */
export function _setHierarchyListenerHealthyForTests(healthy: boolean): void { listenerHealthy = healthy; }

/** The snapshot, if this worker holds a fresh one. Never waits, never reads. */
export function peekHierarchy(): HierarchySnapshot | null {
  const s = current;
  const fresh = s && Date.now() - s.loadedAt < HIERARCHY_CACHE_TTL_MS ? s : null;
  if (!fresh) return null;
  // Deaf to other nodes → the snapshot may hold a revoked grant (OPS-13).
  if (crossNodeRequired() && !listenerHealthy) return null;
  return fresh;
}

function startRead(gen: number): Promise<HierarchySnapshot> {
  const promise = db.select().from(tenantParentLinks).then((rows: any[]) => snapshotFrom(rows));
  inflight = { gen, promise };
  promise
    .finally(() => { if (inflight?.promise === promise) inflight = null; })
    .catch(() => { /* the awaiting caller handles the rejection */ });
  return promise;
}

/**
 * A fresh snapshot, reading the table when this worker has none. THROWS when
 * the table cannot be read — callers turn that into "no hierarchy access".
 */
export async function getHierarchy(): Promise<HierarchySnapshot> {
  if (crossNodeRequired() && !listenerHealthy && !listenerClient && !listenerRetry) void ensureHierarchyListener();
  for (let attempt = 0; attempt < 3; attempt++) {
    const fresh = peekHierarchy();
    if (fresh) return fresh;
    const gen = generation;
    const promise = inflight && inflight.gen === gen ? inflight.promise : startRead(gen);
    const snap = await promise;
    if (gen === generation) {
      current = snap;
      if (unavailableSince !== null) {
        log.info(`tenant hierarchy readable again after ${Math.round((Date.now() - unavailableSince) / 1000)}s`);
        unavailableSince = null;
      }
      return snap;
    }
    // An invalidation landed while this read was in flight; what it read may
    // predate the change it announced. Read again.
  }
  throw new Error("the tenant hierarchy kept changing while it was being read");
}

/** Drop this worker's snapshot, and every other worker's (via the cluster primary). */
export function invalidateHierarchyCache(): void {
  dropLocalHierarchyCache();
  // A no-op outside cluster mode, where the local drop is already the whole story.
  try { process.send?.({ type: "TENANT_HIERARCHY_INVALIDATE" }); } catch { /* not in cluster */ }
  // Other NODES (OPS-13). The trigger in migrations/0045 already notifies on
  // commit; this covers a database where it has not been applied yet.
  if (crossNodeRequired()) {
    db.execute(sql`SELECT pg_notify(${HIERARCHY_NOTIFY_CHANNEL}, 'app')`)
      .catch((err: any) => log.warn(`could not notify other nodes of a hierarchy change: ${err?.message ?? String(err)} — they converge within ${HIERARCHY_CACHE_TTL_MS / 1000}s`));
  }
}

/** The local half, shared by the origin worker and the workers the primary fans out to. */
function dropLocalHierarchyCache(): void {
  generation++;
  current = null;
  for (const fn of invalidationListeners) {
    try { fn(); } catch (err: any) { log.warn(`hierarchy invalidation listener failed: ${err?.message ?? String(err)}`); }
  }
}

const invalidationListeners = new Set<() => void>();

/**
 * Run `fn` on THIS worker every time the hierarchy is invalidated here —
 * whether this worker served the change or the primary relayed it. Phase 2's
 * rule engine subscribes, so a link change (propagation turned off, a tenant
 * moved) reaches the compiled rule set on every worker at its next refresh,
 * not after the snapshot TTL plus a refresh interval. Returns the unsubscribe.
 */
export function onHierarchyInvalidated(fn: () => void): () => void {
  invalidationListeners.add(fn);
  return () => { invalidationListeners.delete(fn); };
}

// Worker side: the primary fans the invalidation out here. Applied locally and
// NOT re-relayed, matching tenantGrants and the deception/live-log listeners.
if (typeof process !== "undefined" && process.on) {
  process.on("message", (msg: any) => {
    if (msg?.type === "TENANT_HIERARCHY_INVALIDATE") dropLocalHierarchyCache();
  });
}

// ── What the isolation middleware and rbac.ts ask ────────────────────────────

export type HierarchyAccessResult =
  | ({ status: "below" } & ResolvedAccess)
  | { status: "not_below" }
  | { status: "unavailable"; reason: string };

/**
 * Is `target` strictly below `home`, and with what access? Never throws: a
 * read error is `unavailable`, which every caller treats as "not below".
 */
export async function hierarchyAccessFor(home: string, target: string): Promise<HierarchyAccessResult> {
  try {
    const snap = await getHierarchy();
    const r = resolveHierarchyAccess(snap, home, target);
    return r ? { status: "below", ...r } : { status: "not_below" };
  } catch (err: any) {
    const reason = err?.message ?? String(err);
    if (unavailableSince === null) {
      unavailableSince = Date.now();
      log.error(`tenant hierarchy unreadable — parent tenants get NO access to their children until it is (fail closed). Has migrations/0041 been applied (npm run db:migrate)? ${reason}`);
    }
    return { status: "unavailable", reason };
  }
}

/**
 * The synchronous answer for rbac.ts: the access from a FRESH snapshot, or
 * null when this worker holds none (cold, just invalidated, or past the TTL).
 * Null means "unknown", and the caller fails closed on it.
 */
export function peekHierarchyAccess(home: string | null | undefined, target: string | null | undefined): ParentAccess | null {
  const snap = peekHierarchy();
  if (!snap) return null;
  return resolveHierarchyAccess(snap, home, target)?.access ?? null;
}

// ── Detection aggregation (phase 3): the set a parent reads ──────────────────

export interface AggregationScope {
  /** The parent (home) tenant. */
  home: string;
  /** The tenants below `home` whose detections aggregate to it — never home itself. */
  targets: AggregationTarget[];
  /** home + every target, in a stable order (home first, then breadth-first). */
  tenantIds: string[];
  /** The access the links give per target tenant (manage / triage). */
  access: ReadonlyMap<string, ParentAccess>;
}

/**
 * Memoised PER SNAPSHOT: the WeakMap is keyed on the snapshot object, so the
 * memo lives exactly as long as the links it was computed from. An
 * invalidation — this worker's own or one the cluster primary relayed — drops
 * the snapshot, and with it every scope derived from it; there is no second
 * cache to forget. Computing it is cheap (a breadth-first walk over the links
 * below one tenant), so the memo is for the per-request readers, not for
 * correctness.
 */
const scopeMemo = new WeakMap<HierarchySnapshot, Map<string, AggregationScope>>();

export function aggregationScopeOf(snap: HierarchySnapshot, home: string): AggregationScope {
  let perHome = scopeMemo.get(snap);
  if (!perHome) { perHome = new Map(); scopeMemo.set(snap, perHome); }
  let scope = perHome.get(home);
  if (!scope) {
    const targets = aggregationScope(snap, home);
    scope = {
      home,
      targets,
      tenantIds: [home, ...targets.map((t) => t.tenantId)],
      access: new Map(targets.map((t) => [t.tenantId, t.access])),
    };
    perHome.set(home, scope);
  }
  return scope;
}

/**
 * The aggregation scope of `home` from a fresh snapshot. THROWS when the
 * hierarchy cannot be read — the isolation middleware turns that into a
 * refusal of the aggregated view (never into a silently narrower one).
 */
export async function aggregationScopeFor(home: string): Promise<AggregationScope> {
  return aggregationScopeOf(await getHierarchy(), home);
}

/**
 * Express middleware, mounted ahead of every route (server/index.ts). A request
 * that selects a tenant gets a fresh snapshot BEFORE its route's own guards run,
 * so a role guard registered ahead of enforceTenantIsolation answers from data
 * rather than from "unknown". It only warms: a failed read is the isolation
 * middleware's to report, and it passes the request on either way.
 */
export function primeTenantHierarchy(req: any, _res: any, next: (err?: any) => void): void {
  const sel = String(req?.headers?.["x-selected-tenant"] ?? "");
  if (!sel || sel === "all" || sel === "*" || req?.authMethod === "api_key" || peekHierarchy()) return next();
  void getHierarchy().then(() => next(), () => next());
}

// ── Writes ───────────────────────────────────────────────────────────────────

/** A refusal the API reports as-is: an HTTP status, a stable code, and a sentence. */
export class HierarchyError extends Error {
  constructor(public readonly status: number, public readonly code: string, message: string) {
    super(message);
    this.name = "HierarchyError";
  }
}

export interface LinkSettings {
  policyPropagationEnabled: boolean;
  detectionAggregationEnabled: boolean;
  parentAccess: ParentAccess;
  parentVisibleToChild: boolean;
}

export const DEFAULT_LINK_SETTINGS: LinkSettings = {
  policyPropagationEnabled: true,
  detectionAggregationEnabled: true,
  parentAccess: "manage",
  parentVisibleToChild: false,
};

const BOOLEAN_SWITCHES = ["policyPropagationEnabled", "detectionAggregationEnabled", "parentVisibleToChild"] as const;

/**
 * Validate a partial settings body. Unknown keys are refused rather than
 * ignored: a typo in a switch name must not answer 200 for a change that did
 * not happen.
 */
export function parseLinkSettings(body: unknown, allowed: readonly string[] = []): Partial<LinkSettings> {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new HierarchyError(400, "invalid_body", "Expected a JSON object");
  }
  const out: Partial<LinkSettings> = {};
  for (const [k, v] of Object.entries(body as Record<string, unknown>)) {
    if ((BOOLEAN_SWITCHES as readonly string[]).includes(k)) {
      if (typeof v !== "boolean") throw new HierarchyError(400, "invalid_value", `${k} must be true or false`);
      (out as any)[k] = v;
    } else if (k === "parentAccess") {
      if (v !== "manage" && v !== "triage") throw new HierarchyError(400, "invalid_value", "parentAccess must be 'manage' or 'triage'");
      out.parentAccess = v;
    } else if (!allowed.includes(k)) {
      throw new HierarchyError(400, "unknown_field", `Unknown field "${k}". Link settings are: ${[...BOOLEAN_SWITCHES, "parentAccess"].join(", ")}`);
    }
  }
  return out;
}

async function lockHierarchy(tx: any): Promise<void> {
  await tx.execute(sql`SELECT pg_advisory_xact_lock(${HIERARCHY_LOCK_KEY})`);
}

async function readLink(tx: any, tenantId: string): Promise<StoredHierarchyLink | null> {
  const [row] = await tx.select().from(tenantParentLinks).where(eq(tenantParentLinks.tenantId, tenantId)).limit(1);
  return row ? toStoredLink(row) : null;
}

async function tenantName(tx: any, id: string): Promise<string | null> {
  const [row] = await tx.select({ name: tenants.name }).from(tenants).where(eq(tenants.id, id)).limit(1);
  return row ? (row.name as string) : null;
}

/** A trigger refusal from migrations/0041, reported as the API's own refusal. */
function fromDatabaseError(err: any): never {
  const code = err?.code ?? err?.cause?.code;
  const message = err?.message ?? err?.cause?.message ?? String(err);
  if (code === "23514") throw new HierarchyError(409, "hierarchy_refused", message);
  if (code === "23503") throw new HierarchyError(404, "tenant_not_found", "Tenant not found");
  throw err;
}

export interface HierarchyChange {
  tenantId: string;
  before: StoredHierarchyLink | null;
  after: StoredHierarchyLink | null;
}

/**
 * Put `childId` under `parentId`. Superadmin-only at the API (moving a tenant
 * between MSSPs is an estate decision). Refuses a cycle with a sentence naming
 * both tenants; the database trigger refuses it again for any other writer.
 *
 * Switch values given in `settings` win. Otherwise a link to the SAME parent
 * keeps its switches, and a link to a NEW parent starts from the defaults — a
 * new parent is a new relationship, and the old one's restrictions described
 * someone else.
 */
export async function setTenantParent(childId: string, parentId: string, settings: Partial<LinkSettings>, actorId: string | null): Promise<HierarchyChange> {
  if (childId === parentId) throw new HierarchyError(400, "self_parent", "A tenant cannot be its own parent");
  let change: HierarchyChange;
  try {
    change = await db.transaction(async (tx: any) => {
      await lockHierarchy(tx);
      const childName = await tenantName(tx, childId);
      if (childName === null) throw new HierarchyError(404, "tenant_not_found", "Tenant not found");
      const parentName = await tenantName(tx, parentId);
      if (parentName === null) throw new HierarchyError(404, "parent_not_found", "Parent tenant not found");
      // Walk UP from the new parent. Reaching the child means it is already one
      // of the parent's ancestors: the move would make it its own ancestor.
      const loop: any = await tx.execute(sql`
        WITH RECURSIVE up(id) AS (
          SELECT ${parentId}::varchar
          UNION
          SELECT l.parent_tenant_id FROM tenant_parent_links l JOIN up ON l.tenant_id = up.id
        )
        SELECT 1 AS hit FROM up WHERE id = ${childId} LIMIT 1`);
      if (((loop?.rows ?? loop) as any[]).length > 0) {
        throw new HierarchyError(409, "hierarchy_cycle",
          `"${parentName}" is already below "${childName}", so placing "${childName}" under it would make "${childName}" its own ancestor`);
      }
      const before = await readLink(tx, childId);
      const base: LinkSettings = before && before.parentTenantId === parentId
        ? { policyPropagationEnabled: before.policyPropagationEnabled, detectionAggregationEnabled: before.detectionAggregationEnabled, parentAccess: before.parentAccess, parentVisibleToChild: before.parentVisibleToChild }
        : { ...DEFAULT_LINK_SETTINGS };
      const next: LinkSettings = { ...base, ...settings };
      const now = new Date();
      await tx.insert(tenantParentLinks).values({
        tenantId: childId, parentTenantId: parentId, ...next,
        createdAt: now, createdBy: actorId, updatedAt: now, updatedBy: actorId,
      } as any).onConflictDoUpdate({
        target: tenantParentLinks.tenantId,
        set: { parentTenantId: parentId, ...next, updatedAt: now, updatedBy: actorId } as any,
      });
      return { tenantId: childId, before, after: await readLink(tx, childId) };
    });
  } catch (err: any) {
    if (err instanceof HierarchyError) throw err;
    fromDatabaseError(err);
  }
  invalidateHierarchyCache();
  return change;
}

/** Make `childId` top-level again. Answers `before: null` when it already was. */
export async function clearTenantParent(childId: string): Promise<HierarchyChange> {
  const change: HierarchyChange = await db.transaction(async (tx: any) => {
    await lockHierarchy(tx);
    if ((await tenantName(tx, childId)) === null) throw new HierarchyError(404, "tenant_not_found", "Tenant not found");
    const before = await readLink(tx, childId);
    if (before) await tx.delete(tenantParentLinks).where(eq(tenantParentLinks.tenantId, childId));
    return { tenantId: childId, before, after: null };
  });
  if (change.before) invalidateHierarchyCache();
  return change;
}

/**
 * Change switches on an existing link. The parent is not touched here.
 *
 * `authorize`, when given, runs INSIDE the transaction, after the hierarchy
 * lock is held, against the links exactly as they are then — so a decision
 * like "the caller manages this tenant" cannot be made on links a concurrent
 * change has already rewritten. It throws a HierarchyError to refuse.
 */
export async function updateTenantLink(
  childId: string,
  settings: Partial<LinkSettings>,
  actorId: string | null,
  authorize?: (index: HierarchyIndex) => void,
): Promise<HierarchyChange> {
  if (Object.keys(settings).length === 0) throw new HierarchyError(400, "nothing_to_change", "No link setting was given");
  let change: HierarchyChange;
  try {
    change = await db.transaction(async (tx: any) => {
      await lockHierarchy(tx);
      if (authorize) authorize(buildHierarchyIndex((await tx.select().from(tenantParentLinks)).map(toStoredLink)));
      const before = await readLink(tx, childId);
      if (!before) throw new HierarchyError(404, "not_linked", "This tenant has no parent, so it has no link to change");
      await tx.update(tenantParentLinks)
        .set({ ...settings, updatedAt: new Date(), updatedBy: actorId } as any)
        .where(eq(tenantParentLinks.tenantId, childId));
      return { tenantId: childId, before, after: await readLink(tx, childId) };
    });
  } catch (err: any) {
    if (err instanceof HierarchyError) throw err;
    fromDatabaseError(err);
  }
  invalidateHierarchyCache();
  return change;
}
