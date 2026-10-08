// INTEGRATION REQUIRED - Add to server/index.ts:
// import { registerFederatedRoutes, startFederatedPingCycle } from "./federatedSearch";
// registerFederatedRoutes(app);
// startFederatedPingCycle();

import { Router } from "express";
import { pgTable, text, varchar, timestamp, jsonb, integer, boolean, real, index } from "drizzle-orm/pg-core";
import { sql, eq, and, desc, inArray } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";
import { createRateLimiter } from "./security";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { requireAdmin, requireAnalyst } from "./rbac";
import { randomUUID, createCipheriv, createDecipheriv, randomBytes, createHash, createHmac, hkdfSync, timingSafeEqual } from "crypto";
import { isPublicFetchUrlSafe, safeFetchJson } from "./lib/ssrfGuard";
import { escapeLike } from "./storage";

const fedLog = createChildLogger("federated");

// SSRF guard for federated instance base URLs — must be HTTPS to a public host.
// The private-range checks are delegated to the shared guard, which (unlike the
// previous IPv4-only regex list) strips IPv6 brackets and blocks loopback,
// IPv4-mapped, link-local, ULA and cloud-metadata IPv6 literals, AND re-checks
// every DNS-resolved address so a public hostname that resolves to a private IP
// (DNS rebinding) is rejected too. The old inline list matched only dotted IPv4
// and compared against the bracketed hostname URL returns for IPv6, so
// https://[::1]/ , https://[fd00::1]/ and https://[fd00:ec2::254]/ all slipped
// through as "public".
async function isAllowedFederatedUrl(raw: string): Promise<boolean> {
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  // Federated instances must be reached over HTTPS (isPublicFetchUrlSafe itself
  // also permits http, so enforce the stricter scheme here).
  if (url.protocol !== 'https:') return false;
  const h = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h.endsWith('.local') || h.endsWith('.internal')) return false;
  return isPublicFetchUrlSafe(raw);
}

export async function ensureFederatedTables(): Promise<void> {
  // Gate DDL to worker 1 / single-process so parallel workers don't race
  // on CREATE TABLE IF NOT EXISTS at startup.
  if (workerId() > 1) return;
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS federated_instances (
        id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id varchar NOT NULL,
        name text NOT NULL,
        description text,
        base_url text NOT NULL,
        api_key text NOT NULL,
        api_key_lookup text,
        is_active boolean DEFAULT true,
        last_seen_at timestamp,
        last_ping_ms integer,
        version text,
        instance_tenant_id text,
        tags jsonb,
        created_at timestamp DEFAULT now(),
        updated_at timestamp DEFAULT now()
      )
    `);
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS federated_search_results (
        id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id varchar NOT NULL,
        query_id varchar NOT NULL,
        instance_id varchar REFERENCES federated_instances(id) ON DELETE CASCADE,
        instance_name text,
        result_type text NOT NULL,
        result_data jsonb NOT NULL,
        relevance_score real,
        created_at timestamp DEFAULT now()
      )
    `);
    // Existing installs predate the column; the table above only creates it on a
    // fresh database.
    await db.execute(sql`ALTER TABLE federated_instances ADD COLUMN IF NOT EXISTS api_key_lookup text`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_fed_instances_tenant ON federated_instances(tenant_id)`);
    // The whole point of the lookup column: authenticating an inbound federated
    // search must be ONE indexed read, not a scan.
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_fed_instances_key_lookup ON federated_instances(api_key_lookup)`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_fed_instances_active ON federated_instances(is_active)`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_fed_results_query ON federated_search_results(query_id)`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_fed_results_tenant ON federated_search_results(tenant_id)`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_fed_results_instance ON federated_search_results(instance_id)`);
    // The column exists now; give every pre-existing row its digest so the
    // inbound endpoint never has to decrypt anything to find a row.
    await backfillApiKeyLookups();
  } catch (err) {
    fedLog.warn(`ensureFederatedTables error (non-fatal): ${String(err)}`);
  }
}

// ── Drizzle schema (inline) ───────────────────────────────────────────────────

export const federatedInstances = pgTable("federated_instances", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").notNull(),
  name: text("name").notNull(),
  description: text("description"),
  baseUrl: text("base_url").notNull(),
  apiKey: text("api_key").notNull(), // stored AES-256-GCM encrypted (see encryptApiKey)
  // Keyed digest of the SAME plaintext, so an inbound request can be matched with
  // one indexed read instead of decrypting every stored key. See apiKeyLookup().
  apiKeyLookup: text("api_key_lookup"),
  isActive: boolean("is_active").default(true),
  lastSeenAt: timestamp("last_seen_at"),
  lastPingMs: integer("last_ping_ms"),
  version: text("version"),
  instanceTenantId: text("instance_tenant_id"),
  tags: jsonb("tags"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (t) => [
  index("idx_fed_instances_tenant").on(t.tenantId),
  index("idx_fed_instances_active").on(t.isActive),
  index("idx_fed_instances_key_lookup").on(t.apiKeyLookup),
]);

export const federatedSearchResults = pgTable("federated_search_results", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").notNull(),
  queryId: varchar("query_id").notNull(),
  instanceId: varchar("instance_id").references(() => federatedInstances.id, { onDelete: "cascade" }),
  instanceName: text("instance_name"),
  resultType: text("result_type", { enum: ["log", "alert", "offense", "ioc"] }).notNull(),
  resultData: jsonb("result_data").notNull(),
  relevanceScore: real("relevance_score"),
  createdAt: timestamp("created_at").defaultNow(),
}, (t) => [
  index("idx_fed_results_query").on(t.queryId),
  index("idx_fed_results_tenant").on(t.tenantId),
  index("idx_fed_results_instance").on(t.instanceId),
]);

// ── Types ─────────────────────────────────────────────────────────────────────

export type FederatedInstance = typeof federatedInstances.$inferSelect;
export type InsertFederatedInstance = typeof federatedInstances.$inferInsert;
export type FederatedSearchResult = typeof federatedSearchResults.$inferSelect;

export interface FederatedResult {
  id: string;
  queryId: string;
  instanceId: string;
  instanceName: string;
  resultType: "log" | "alert" | "offense" | "ioc";
  resultData: Record<string, unknown>;
  relevanceScore: number;
  error?: string;
}

/**
 * What happened to ONE instance the analyst asked to search. A fan-out used
 * to answer with results alone: an inactive instance was filtered out
 * silently, an SSRF-blocked one returned [] with no error entry, and a remote
 * failure became an empty list — so three partners down read as "no results".
 */
export interface FederatedInstanceStatus {
  instanceId: string;
  instanceName: string;
  status: "searched" | "zero" | "error" | "skipped";
  /** Why an instance was skipped or failed — shown to the analyst verbatim. */
  reason?: string;
  count: number;
}

export interface FederatedSearchOutcome {
  results: FederatedResult[];
  instances: FederatedInstanceStatus[];
}

// ── Encryption helpers (AES-256-GCM) ─────────────────────────────────────────
// Current format: base64( "EFK1" magic || 12-byte IV || 16-byte auth tag || ct ).
// The 4-byte magic lets decrypt UNAMBIGUOUSLY identify a GCM blob, so an auth-tag
// failure is treated as TAMPERING (throw) instead of silently falling through to the
// legacy path — which would nullify the AEAD integrity guarantee (fail-open) and hand
// the caller a bogus value. Pre-magic rows (older unmarked GCM, and the original
// repeating-key XOR) are still read for migration, but ONLY when the blob is not a
// valid magic-GCM blob; they are re-written under the magic format on the next save.

const AES_ALG = "aes-256-gcm";
const IV_LEN = 12;
const TAG_LEN = 16;
// A 4-byte magic prefix collides with a random IV (old unmarked-GCM) or an XOR
// keystream byte only with probability 2^-32, so classification is effectively exact.
const GCM_MAGIC = Buffer.from("EFK1", "ascii");

function getEncryptionKey(): Buffer {
  const raw = process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET;
  if (!raw) throw new Error("FIELD_ENCRYPTION_KEY or SESSION_SECRET required for federated API key encryption");
  return createHash("sha256").update(raw).digest();
}

function gcmDecrypt(key: Buffer, iv: Buffer, tag: Buffer, ciphertext: Buffer): string {
  if (iv.length !== IV_LEN || tag.length !== TAG_LEN) {
    throw new Error(`malformed federated key blob (iv ${iv.length}B, tag ${tag.length}B)`);
  }
  const decipher = createDecipheriv(AES_ALG, key, iv, { authTagLength: TAG_LEN });
  decipher.setAuthTag(tag);
  // .final() throws on any auth-tag mismatch (tampering / wrong key). We let it
  // propagate for magic-tagged blobs — an AEAD failure MUST NOT produce output.
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}

export function encryptApiKey(plain: string): string {
  const key = getEncryptionKey();
  const iv = randomBytes(IV_LEN);
  const cipher = createCipheriv(AES_ALG, key, iv);
  const ciphertext = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([GCM_MAGIC, iv, tag, ciphertext]).toString("base64");
}

/**
 * A keyed digest of a federated API key, used only to FIND its row.
 *
 * Authenticating an inbound federated search used to mean reading every active
 * instance and AES-decrypting each stored key until one matched — driven by an
 * anonymous, pre-authentication request body. Any caller who could reach
 * `POST /api/federated/search` made the server do N decryptions per attempt,
 * whatever they sent as the key, and the cost grew with the number of federated
 * partners an operator had configured. It also leaked the set of key LENGTHS,
 * because the constant-time compare was guarded by an early length check.
 *
 * So the plaintext also gets a deterministic digest, stored beside the
 * ciphertext and indexed: matching is one indexed read, and a wrong key costs
 * exactly one lookup that finds nothing.
 *
 * HMAC rather than a bare hash, under a key DERIVED from the master rather than
 * the master itself: a federated key is high-entropy enough that a plain digest
 * would not be brute-forceable, but a keyed one means a database read alone
 * cannot confirm a guess offline, and the derivation keeps this value from being
 * usable against anything else signed with FIELD_ENCRYPTION_KEY.
 */
const LOOKUP_KEY_INFO = "exsiem-federated-key-lookup-v1";
let _lookupKey: Buffer | null = null;
function lookupKey(): Buffer {
  if (!_lookupKey) _lookupKey = Buffer.from(hkdfSync("sha256", getEncryptionKey(), "", LOOKUP_KEY_INFO, 32));
  return _lookupKey;
}

export function apiKeyLookup(plain: string): string {
  return createHmac("sha256", lookupKey()).update(plain, "utf8").digest("hex");
}

export function decryptApiKey(enc: string): string {
  const key = getEncryptionKey();
  const buf = Buffer.from(enc, "base64");

  // Magic-tagged GCM (everything written by the current encryptApiKey): an auth-tag
  // failure is tampering and MUST throw — never fall through to a value-returning path.
  if (buf.length >= GCM_MAGIC.length + IV_LEN + TAG_LEN + 1 && buf.subarray(0, GCM_MAGIC.length).equals(GCM_MAGIC)) {
    const body = buf.subarray(GCM_MAGIC.length);
    const iv = body.subarray(0, IV_LEN);
    const tag = body.subarray(IV_LEN, IV_LEN + TAG_LEN);
    const ciphertext = body.subarray(IV_LEN + TAG_LEN);
    return gcmDecrypt(key, iv, tag, ciphertext); // throws on tamper — no fallback
  }

  // Transitional: rows written by the previous UNMARKED GCM format. Try GCM; only a
  // genuinely pre-GCM (XOR) blob is expected to fail here and fall through. This
  // branch disappears once federated instances are re-saved under the magic format.
  if (buf.length >= IV_LEN + TAG_LEN + 1) {
    try {
      const iv = buf.subarray(0, IV_LEN);
      const tag = buf.subarray(IV_LEN, IV_LEN + TAG_LEN);
      const ciphertext = buf.subarray(IV_LEN + TAG_LEN);
      return gcmDecrypt(key, iv, tag, ciphertext);
    } catch { /* fall through to legacy XOR (pre-GCM data only) */ }
  }

  // Legacy repeating-key XOR (deprecated — no confidentiality). Pre-GCM data only;
  // retained solely so a not-yet-migrated row is still readable during rollout.
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; i++) out[i] = buf[i] ^ key[i % key.length];
  return out.toString("utf8");
}

// ── Relevance scoring ─────────────────────────────────────────────────────────

function scoreResult(item: Record<string, unknown>, query: string): number {
  const q = query.toLowerCase();
  const text = JSON.stringify(item).toLowerCase();
  if (!text.includes(q)) return 0.1;

  let score = 0.5;
  // Boost for exact field matches
  const words = q.split(/\s+/).filter(Boolean);
  for (const word of words) {
    const occurrences = text.split(word).length - 1;
    score += Math.min(occurrences * 0.1, 0.3);
  }
  // Boost for higher severity/critical
  if (text.includes("critical") || text.includes("high")) score += 0.2;
  return Math.min(score, 1.0);
}

// ── Federated search engine ───────────────────────────────────────────────────

export async function federatedSearch(
  query: string,
  resultType: "logs" | "alerts" | "offenses" | "iocs" | "all",
  instanceIds: string[],
  tenantId: string,
): Promise<FederatedSearchOutcome> {
  const queryId = randomUUID();
  const statuses: FederatedInstanceStatus[] = [];

  // Fetch instance records — ACTIVE OR NOT, so an inactive one the analyst
  // selected is reported as skipped rather than vanishing from the answer.
  let rows: FederatedInstance[];
  try {
    rows = await db
      .select()
      .from(federatedInstances)
      .where(
        and(
          eq(federatedInstances.tenantId, tenantId),
          instanceIds.length > 0
            ? inArray(federatedInstances.id, instanceIds)
            : sql`TRUE`,
        ),
      );
  } catch (err: any) {
    fedLog.error(`Failed to fetch federated instances: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return { results: [], instances: [] };
  }

  const known = new Set(rows.map((r) => r.id));
  for (const id of instanceIds) {
    if (!known.has(id)) statuses.push({ instanceId: id, instanceName: id, status: "skipped", reason: "unknown instance — it may have been deleted", count: 0 });
  }
  const instances: FederatedInstance[] = [];
  for (const inst of rows) {
    if (inst.isActive === false) statuses.push({ instanceId: inst.id, instanceName: inst.name, status: "skipped", reason: "inactive — enable it on the Instances tab to search it", count: 0 });
    else instances.push(inst);
  }

  if (instances.length === 0) return { results: [], instances: statuses };

  // Fan out in parallel with 10s timeout
  const TIMEOUT_MS = 10_000;

  const searchPromises = instances.map(async (inst): Promise<FederatedResult[]> => {
    if (!(await isAllowedFederatedUrl(`${inst.baseUrl}/api/federated/search`))) {
      fedLog.warn(`SSRF guard blocked federated search to ${inst.baseUrl}`);
      statuses.push({ instanceId: inst.id, instanceName: inst.name, status: "error", reason: "blocked: the instance URL is not a public HTTPS host", count: 0 });
      return [];
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    const plainKey = decryptApiKey(inst.apiKey);

    try {
      // safeFetchJson (not global fetch): pins the SSRF check to the socket's actual
      // DNS resolution (guardedLookup) and refuses redirects. The pre-flight
      // isAllowedFederatedUrl above re-resolves independently, so a peer host with a
      // short-TTL record could rebind public→internal between the check and a global
      // fetch's own connect-time resolution (DNS-rebinding TOCTOU), and global fetch
      // would follow a 3xx to 169.254.169.254; safeFetchJson closes both.
      const res = await safeFetchJson(`${inst.baseUrl}/api/federated/search`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query,
          resultType,
          apiKey: plainKey,
          tenantId: inst.instanceTenantId,
        }),
        signal: controller.signal,
      });

      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${res.statusText}`);
      }

      const body = await res.json() as { results?: unknown[] };
      // Cap the result count from a remote peer. A configured peer is admin-provisioned
      // and SSRF-checked, but a compromised/hostile peer could otherwise return an
      // unbounded array; local queries already cap at 50, so match that ceiling here as
      // defense-in-depth against memory pressure from a rogue federation member.
      const REMOTE_RESULT_CAP = 500;
      const items: Record<string, unknown>[] = Array.isArray(body?.results)
        ? (body.results as Record<string, unknown>[]).slice(0, REMOTE_RESULT_CAP)
        : [];

      statuses.push({ instanceId: inst.id, instanceName: inst.name, status: items.length > 0 ? "searched" : "zero", count: items.length });
      return items.map((item) => ({
        id: randomUUID(),
        queryId,
        instanceId: inst.id,
        instanceName: inst.name,
        resultType: (item.resultType as "log" | "alert" | "offense" | "ioc") || "log",
        resultData: item,
        relevanceScore: scoreResult(item, query),
      }));
    } catch (err: any) {
      fedLog.warn("Federated search failed for instance", {
        instanceId: inst.id,
        instanceName: inst.name,
        error: err?.message,
      });
      // The failure is reported as the instance's STATUS, not smuggled in as a
      // pseudo-result that counted toward `count`.
      statuses.push({ instanceId: inst.id, instanceName: inst.name, status: "error", reason: err?.message || "Instance unreachable", count: 0 });
      return [];
    } finally {
      clearTimeout(timer);
    }
  });

  const settled = await Promise.allSettled(searchPromises);
  const allResults: FederatedResult[] = [];

  for (const result of settled) {
    if (result.status === "fulfilled") {
      allResults.push(...result.value);
    }
  }

  // Sort by relevance score descending, errors last
  allResults.sort((a, b) => {
    if (a.error && !b.error) return 1;
    if (!a.error && b.error) return -1;
    return b.relevanceScore - a.relevanceScore;
  });

  // Persist results asynchronously (don't block the response)
  const successResults = allResults.filter((r) => !r.error);
  if (successResults.length > 0) {
    db.insert(federatedSearchResults)
      .values(
        successResults.map((r) => ({
          id: r.id,
          tenantId,
          queryId: r.queryId,
          instanceId: r.instanceId,
          instanceName: r.instanceName,
          resultType: r.resultType,
          resultData: r.resultData,
          relevanceScore: r.relevanceScore,
        })),
      )
      .catch((e: any) =>
        fedLog.warn(`Failed to persist federated results: ${e?.message ?? String(e)}`, { stack: e?.stack }),
      );
  }

  // In the order the analyst selected them.
  const order = new Map(instanceIds.map((id, i) => [id, i]));
  statuses.sort((a, b) => (order.get(a.instanceId) ?? 1e9) - (order.get(b.instanceId) ?? 1e9));
  return { results: allResults, instances: statuses };
}

// ── Ping ─────────────────────────────────────────────────────────────────────

export async function pingInstance(
  instance: FederatedInstance,
): Promise<{ ok: boolean; ms: number; error?: string }> {
  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5_000);

  try {
    if (!(await isAllowedFederatedUrl(`${instance.baseUrl}/api/health`))) {
      clearTimeout(timer);
      return { ok: false, ms: 0, error: "SSRF: baseUrl resolves to a blocked address" };
    }
    // safeFetchJson: connect-time SSRF pin + no-redirect, closing the
    // rebinding/redirect TOCTOU a pre-flight check + global fetch leaves open.
    const res = await safeFetchJson(`${instance.baseUrl}/api/health`, {
      method: "GET",
      signal: controller.signal,
    });
    const ms = Date.now() - start;
    clearTimeout(timer);

    const ok = res.status < 500;
    await db
      .update(federatedInstances)
      .set({
        lastSeenAt: new Date(),
        lastPingMs: ms,
        updatedAt: new Date(),
      })
      .where(eq(federatedInstances.id, instance.id));

    return { ok, ms };
  } catch (err: any) {
    clearTimeout(timer);
    const ms = Date.now() - start;
    fedLog.warn("Ping failed", {
      instanceId: instance.id,
      instanceName: instance.name,
      error: err?.message,
    });
    return { ok: false, ms, error: err?.message };
  }
}

// ── Ping cycle ────────────────────────────────────────────────────────────────

let pingTimer: ReturnType<typeof setInterval> | null = null;

export function startFederatedPingCycle(): void {
  if (pingTimer) return; // already running

  const runPings = async () => {
    try {
      const instances = await db
        .select()
        .from(federatedInstances)
        .where(eq(federatedInstances.isActive, true));

      for (const inst of instances) {
        await pingInstance(inst).catch(() => {});
      }
    } catch (err: any) {
      fedLog.warn(`Ping cycle error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  };

  // Run once at start, then every 5 minutes
  void runPings().catch((e: any) => fedLog.warn(`peer ping sweep failed: ${e?.message ?? String(e)}`));
  pingTimer = setInterval(() => { void runPings().catch((e: any) => fedLog.warn(`peer ping sweep failed: ${e?.message ?? String(e)}`)); }, 5 * 60 * 1000).unref();
  fedLog.info("Federated ping cycle started (5-min interval)");
}

export function stopFederatedPingCycle(): void {
  if (pingTimer) {
    clearInterval(pingTimer);
    pingTimer = null;
  }
}

// ── Local endpoint: handle inbound search requests from other ExSIEM instances ──
// POST /api/federated/search  (no session auth — validated via apiKey in body)

const externalSearchLimiter = createRateLimiter(60_000, 10, "Rate limit: 10 federated searches per minute per API key");

/** Ceiling on the legacy not-yet-backfilled branch, so it can never become the
 *  scan it replaced even if the backfill has not run. */
const LEGACY_SCAN_LIMIT = 25;

/**
 * Give every stored key its lookup digest, once, at boot.
 *
 * This is the only place that decrypts every row, and it runs on the leader-ish
 * DDL path rather than on an anonymous request. Failure is not fatal: the
 * inbound endpoint still resolves an un-backfilled row, bounded, and heals it.
 */
export async function backfillApiKeyLookups(): Promise<number> {
  let filled = 0;
  try {
    const rows = await db
      .select()
      .from(federatedInstances)
      .where(sql`api_key_lookup IS NULL`);
    for (const inst of rows) {
      let plain: string;
      try { plain = decryptApiKey(inst.apiKey); } catch (err) {
        fedLog.warn(`federated instance ${inst.id} has an unreadable API key — leaving its lookup unset: ${String(err)}`);
        continue;
      }
      await db.update(federatedInstances)
        .set({ apiKeyLookup: apiKeyLookup(plain) })
        .where(eq(federatedInstances.id, inst.id));
      filled++;
    }
    if (filled > 0) fedLog.info(`Backfilled ${filled} federated API key lookup(s)`);
  } catch (err) {
    fedLog.warn(`federated API key lookup backfill failed (non-fatal): ${String(err)}`);
  }
  return filled;
}

export function registerExternalFederatedEndpoint(app: import("express").Express): void {
  // This must be registered BEFORE session auth middleware catches it.
  // The route handler validates the apiKey from body against stored instances.
  app.post(
    "/api/federated/search",
    externalSearchLimiter,
    async (req, res, next) => {
      // If the request is from an authenticated local session, pass it to the next handler
      if ((req as any).user) return next();

      const { query, resultType, apiKey } = req.body || {};
      // A JSON body can carry a number, an object or an array here. Everything
      // below hashes and compares bytes, so anything but a string is refused up
      // front rather than reaching Buffer.from with a surprising meaning.
      if (typeof apiKey !== "string" || apiKey.length === 0) {
        return res.status(401).json({ error: "apiKey required" });
      }

      try {
        // ONE indexed read. This used to load every active instance and decrypt
        // each stored key until one matched — work an anonymous caller could
        // drive with any request body at all, growing with the number of
        // federated partners configured.
        const presented = apiKeyLookup(apiKey);
        const byLookup = await db
          .select()
          .from(federatedInstances)
          .where(and(eq(federatedInstances.isActive, true), eq(federatedInstances.apiKeyLookup, presented)))
          .limit(1);
        let matched: FederatedInstance | undefined = byLookup[0];

        // Rows written before the lookup column existed have none. The boot
        // backfill fills them in, so this is normally an empty set; it is
        // bounded to those rows rather than the whole table, and it heals each
        // one it touches so the fallback shrinks to nothing on its own.
        if (!matched) {
          const unbackfilled = await db
            .select()
            .from(federatedInstances)
            .where(and(eq(federatedInstances.isActive, true), sql`api_key_lookup IS NULL`))
            .limit(LEGACY_SCAN_LIMIT);
          for (const inst of unbackfilled) {
            let plain: string;
            try { plain = decryptApiKey(inst.apiKey); } catch { continue; }
            await db.update(federatedInstances)
              .set({ apiKeyLookup: apiKeyLookup(plain) })
              .where(eq(federatedInstances.id, inst.id))
              .catch(() => undefined);
            const a = Buffer.from(plain, "utf8"), b = Buffer.from(apiKey, "utf8");
            if (a.length === b.length && timingSafeEqual(a, b)) { matched = inst; break; }
          }
        }

        if (!matched) {
          return res.status(403).json({ error: "Invalid API key" });
        }

        // The lookup found the ROW; the ciphertext is still what authenticates.
        // A digest collision, or a lookup value edited in the database to point
        // at someone else's row, must not be enough on its own.
        try {
          const plain = Buffer.from(decryptApiKey(matched.apiKey), "utf8");
          const given = Buffer.from(apiKey, "utf8");
          if (plain.length !== given.length || !timingSafeEqual(plain, given)) {
            return res.status(403).json({ error: "Invalid API key" });
          }
        } catch {
          return res.status(403).json({ error: "Invalid API key" });
        }

        const tenantId = matched.tenantId;
        // "logs" here silently narrowed every "All Types" search (no
        // resultType at all in the request body) to log records only — see
        // the "all" branch of queryLocalData().
        const type = (resultType || "all") as string;

        // Query local data based on resultType
        const results = await queryLocalData(query || "", type, tenantId);
        return res.json({ results, queryId: randomUUID() });
      } catch (err: any) {
        fedLog.error(`External federated search error: ${err?.message ?? String(err)}`, { stack: err?.stack });
        return res.status(500).json({ error: "Internal server error" });
      }
    },
  );
}

// ── Local data query ──────────────────────────────────────────────────────────

export async function queryLocalData(
  query: string,
  resultType: string,
  tenantId: string,
): Promise<Record<string, unknown>[]> {
  const q = query.toLowerCase();
  const limit = 50;

  try {
    // "All Types" (the default when a caller sends no resultType at all — see
    // both call sites below) used to fall through every branch below to the
    // final `return []`, or — before that — get silently coerced to "logs"
    // one level up, so a federated search with no type filter searched ONLY
    // log records and never alerts, offenses or IOCs. Each sub-call below
    // already caps at 50 and swallows its own query error (see the catch
    // below), so a failure in one type cannot blank out the others.
    if (resultType === "all") {
      const [logs, alertHits, offenseHits, iocHits] = await Promise.all([
        queryLocalData(query, "logs", tenantId),
        queryLocalData(query, "alerts", tenantId),
        queryLocalData(query, "offenses", tenantId),
        queryLocalData(query, "iocs", tenantId),
      ]);
      return [...logs, ...alertHits, ...offenseHits, ...iocHits];
    }

    if (resultType === "logs" || resultType === "log") {
      const { securityLogs } = await import("@shared/schema");
      const rows = await db
        .select()
        .from(securityLogs)
        .where(
          and(
            eq(securityLogs.tenantId, tenantId),
            sql`message ILIKE ${"%" + escapeLike(q) + "%"}`,
          ),
        )
        .orderBy(desc(securityLogs.timestamp))
        .limit(limit);
      return rows.map((r: Record<string, unknown>) => ({ ...r, resultType: "log" }));
    }

    if (resultType === "alerts" || resultType === "alert") {
      const { alerts } = await import("@shared/schema");
      const rows = await db
        .select()
        .from(alerts)
        .where(
          and(
            eq(alerts.tenantId, tenantId),
            // The alerts table has `title`/`description`, NOT `name`. `name ILIKE`
            // raised Postgres 42703 (column does not exist), which the function-level
            // try/catch swallowed → federated ALERT search silently returned zero
            // results for every query. Search the real searchable column (title),
            // matching the offenses branch (`description ILIKE`) and iocs (`value ILIKE`).
            sql`title ILIKE ${"%" + escapeLike(q) + "%"}`,
          ),
        )
        .orderBy(desc(alerts.createdAt))
        .limit(limit);
      return rows.map((r: Record<string, unknown>) => ({ ...r, resultType: "alert" }));
    }

    if (resultType === "offenses" || resultType === "offense") {
      const { offenses } = await import("@shared/schema");
      const rows = await db
        .select()
        .from(offenses)
        .where(
          and(
            eq(offenses.tenantId, tenantId),
            sql`description ILIKE ${"%" + escapeLike(q) + "%"}`,
          ),
        )
        .orderBy(desc(offenses.createdAt))
        .limit(limit);
      return rows.map((r: Record<string, unknown>) => ({ ...r, resultType: "offense" }));
    }

    if (resultType === "iocs" || resultType === "ioc") {
      const { iocEntries } = await import("@shared/schema");
      const rows = await db
        .select()
        .from(iocEntries)
        .where(
          and(
            eq(iocEntries.tenantId, tenantId),
            sql`value ILIKE ${"%" + escapeLike(q) + "%"}`,
          ),
        )
        .orderBy(desc(iocEntries.createdAt))
        .limit(limit);
      return rows.map((r: Record<string, unknown>) => ({ ...r, resultType: "ioc" }));
    }

    return [];
  } catch (err: any) {
    fedLog.warn(`Local data query error (type=${resultType}): ${err?.message ?? String(err)}`, { stack: err?.stack });
    return [];
  }
}

// ── REST routes ────────────────────────────────────────────────────────────────

export function registerFederatedRoutes(app: import("express").Express): void {
  // Ensure tables exist on startup (idempotent)
  ensureFederatedTables().catch(err => fedLog.warn(`Table init failed: ${String(err)}`));

  // Register the unauthenticated external endpoint first
  registerExternalFederatedEndpoint(app);

  const router = Router();
  router.use(isAuthenticated);
  router.use(enforceTenantIsolation);

  // GET /api/federated/instances
  router.get("/instances", async (req, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const instances = await db
        .select()
        .from(federatedInstances)
        .where(eq(federatedInstances.tenantId, tenantId))
        .orderBy(desc(federatedInstances.createdAt));

      // Strip encrypted apiKey before sending to client
      const sanitized = instances.map(({ apiKey: _key, ...rest }: FederatedInstance) => rest);
      return res.json(sanitized);
    } catch (err: any) {
      fedLog.error(`List instances error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // POST /api/federated/instances
  // Admin-only: a federated instance stores an encrypted apiKey to a remote SIEM
  // and defines cross-instance trust. A read-only viewer (or analyst) must not be
  // able to create/modify/delete this credential-bearing config.
  router.post("/instances", requireAdmin, async (req, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const { name, description, baseUrl, apiKey, instanceTenantId, tags } = req.body || {};

      if (!name || !baseUrl || !apiKey) {
        return res.status(400).json({ error: "name, baseUrl, and apiKey are required" });
      }

      if (!(await isAllowedFederatedUrl(baseUrl))) {
        return res.status(400).json({ error: "baseUrl must be an HTTPS URL pointing to a public host" });
      }

      // Test connection first
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5_000);
      let connectOk = false;
      let connectMs = 0;
      try {
        const start = Date.now();
        // safeFetchJson: connect-time SSRF pin + no-redirect (see search fan-out).
        const healthRes = await safeFetchJson(`${baseUrl}/api/health`, { signal: controller.signal });
        connectMs = Date.now() - start;
        connectOk = healthRes.status < 500;
        clearTimeout(timer);
      } catch {
        clearTimeout(timer);
      }

      const encKey = encryptApiKey(apiKey);
      const [inserted] = await db
        .insert(federatedInstances)
        .values({
          tenantId,
          name,
          description: description || null,
          baseUrl,
          apiKey: encKey,
          apiKeyLookup: apiKeyLookup(apiKey),
          isActive: true,
          instanceTenantId: instanceTenantId || null,
          tags: tags || null,
          lastSeenAt: connectOk ? new Date() : null,
          lastPingMs: connectOk ? connectMs : null,
        })
        .returning();

      const { apiKey: _k, ...safe } = inserted;
      return res.status(201).json({ ...safe, connectionTestPassed: connectOk });
    } catch (err: any) {
      fedLog.error(`Create instance error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // PATCH /api/federated/instances/:id
  router.patch("/instances/:id", requireAdmin, async (req, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const { id } = req.params;
      const { name, description, baseUrl, apiKey, isActive, instanceTenantId, tags } =
        req.body || {};

      if (baseUrl !== undefined && !(await isAllowedFederatedUrl(baseUrl))) {
        return res.status(400).json({ error: "baseUrl must be an HTTPS URL pointing to a public host" });
      }

      const updates: Partial<InsertFederatedInstance> = { updatedAt: new Date() };
      if (name !== undefined) updates.name = name;
      if (description !== undefined) updates.description = description;
      if (baseUrl !== undefined) updates.baseUrl = baseUrl;
      // Both or neither — a ciphertext whose lookup still points at the old key
      // would authenticate the wrong secret.
      if (apiKey !== undefined) {
        updates.apiKey = encryptApiKey(apiKey);
        updates.apiKeyLookup = apiKeyLookup(apiKey);
      }
      if (isActive !== undefined) updates.isActive = isActive;
      if (instanceTenantId !== undefined) updates.instanceTenantId = instanceTenantId;
      if (tags !== undefined) updates.tags = tags;

      const [updated] = await db
        .update(federatedInstances)
        .set(updates)
        .where(
          and(
            eq(federatedInstances.id, id),
            eq(federatedInstances.tenantId, tenantId),
          ),
        )
        .returning();

      if (!updated) return res.status(404).json({ error: "Instance not found" });

      const { apiKey: _k, ...safe } = updated;
      return res.json(safe);
    } catch (err: any) {
      fedLog.error(`Update instance error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // DELETE /api/federated/instances/:id
  router.delete("/instances/:id", requireAdmin, async (req, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const { id } = req.params;
      await db
        .delete(federatedInstances)
        .where(
          and(
            eq(federatedInstances.id, id),
            eq(federatedInstances.tenantId, tenantId),
          ),
        );
      return res.status(204).send();
    } catch (err: any) {
      fedLog.error(`Delete instance error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // POST /api/federated/instances/:id/ping
  // Analyst+ : writes ping metadata and makes an outbound request to the remote
  // instance — an operational action, not something a read-only viewer performs.
  router.post("/instances/:id/ping", requireAnalyst, async (req, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const { id } = req.params;
      const [instance] = await db
        .select()
        .from(federatedInstances)
        .where(
          and(
            eq(federatedInstances.id, id),
            eq(federatedInstances.tenantId, tenantId),
          ),
        );

      if (!instance) return res.status(404).json({ error: "Instance not found" });

      const result = await pingInstance(instance);
      return res.json(result);
    } catch (err: any) {
      fedLog.error(`Ping instance error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // POST /api/federated/search (authenticated, from local UI)
  // Analyst+ : fans a query out to remote SIEMs using stored credentials. Reading
  // the sanitized instance list stays open to viewers, but issuing cross-instance
  // queries is an operational action gated to write-capable users.
  router.post("/search", requireAnalyst, async (req, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const { query, resultType, instanceIds } = req.body || {};

      if (!query) return res.status(400).json({ error: "query is required" });

      // "All Types" (the client's default) sends no resultType at all — this
      // used to fall back to "logs", so a federated search across the whole
      // fleet with the type filter left on its default only ever searched
      // log records, never alerts, offenses or IOCs, with nothing telling
      // the analyst their query had been narrowed.
      const type = (resultType || "all") as "logs" | "alerts" | "offenses" | "iocs" | "all";
      // An empty selection is refused, not widened: federatedSearch() reads an
      // empty id list as "every active instance", so a caller that deselected
      // all partners and searched anyway used to query all of them.
      const ids: string[] = Array.isArray(instanceIds) ? instanceIds.filter((x: unknown): x is string => typeof x === "string" && x.length > 0) : [];
      if (ids.length === 0) return res.status(400).json({ error: "Select at least one instance to search" });

      const { results, instances } = await federatedSearch(query, type, ids, tenantId);
      // `instances` says what happened to EACH selected instance — searched,
      // nothing found, failed (with why), or skipped (with why) — so a partial
      // failure can never read as "no results".
      return res.json({ results, instances, queryId: results[0]?.queryId || randomUUID(), count: results.length });
    } catch (err: any) {
      fedLog.error(`Federated search error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/federated/search/history
  router.get("/search/history", async (req, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const rows = await db.execute(
        sql`SELECT query_id, instance_name, result_type, COUNT(*) as result_count, MAX(created_at) as searched_at
            FROM federated_search_results
            WHERE tenant_id = ${tenantId}
            GROUP BY query_id, instance_name, result_type
            ORDER BY searched_at DESC
            LIMIT 50`,
      );
      return res.json(rows.rows || []);
    } catch (err: any) {
      fedLog.error(`Search history error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  app.use("/api/federated", router);
}
